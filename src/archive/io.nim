## Zero-copy I/O core: memfile-backed inputs, reusable outputs.
##
## Replaces streams throughout the library. `Input` is a read cursor over
## either a memory-mapped file (zero-copy, no read syscalls, no buffer
## copies) or an owned/shared string. `Output` is a reusable growable
## buffer: pass the same Output across calls and `reset` it to avoid
## repeated allocation. `Span` is a borrowed pointer+length view, valid
## only while its parent Input/Output lives.

import std/memfiles
import buffalo
import ./crc32

const StreamChunkSize* = 65536
  ## Fixed-size working chunk for streaming extraction. All to-disk
  ## paths reuse buffers of this size; never scales with entry size.
const StreamWindowSize* = 32768
  ## DEFLATE sliding window (RFC 1951). Retained across flushes so
  ## matches referencing up to 32KB back stay valid.
const StreamBufCap* = StreamChunkSize + StreamWindowSize
  ## Max buffered bytes during streaming inflate (96KB).
const MaxScratchCap* = 1 shl 20
  ## Sensible maximum pool size (1MB). Reusable scratch buffers that
  ## grow beyond this are trimmed on reset to release excess.

type
  SinkKind = enum
    skNone, skFile, skCallback

  MapHandle* = ref object
    ## Owns a read-only file mapping. Closed idempotently.
    mf: MemFile
    size*: int
    closed: bool

  Input* = ref object of RootObj
    ## Read cursor. One of `str` (string-backed) or `map` (mmap-backed)
    ## keeps the memory alive; `keep` extends that to derived views
    ## (e.g. Output converted via toInput).
    str: string
    map: MapHandle
    keep: RootRef
    base: pointer
    len: int
    pos: int

  Output* = ref object of RootObj
    ## Write buffer in one of two modes:
    ## - memory (default): bytes accumulate in `buf`, `len` is the
    ##   used count; reusable across calls via `reset`.
    ## - file sink (`sinkFile != nil`, see `newSinkOutput`): bytes are
    ##   staged in `buf` and flushed to the file in 64KB chunks;
    ##   `len` is the logical total written (offsets stay correct for
    ##   zip/tar writers) while `used` counts currently staged bytes.
    ##   Sink outputs are write-only: `take`/`toInput` raise, and
    ##   `outputBytes` returns only the staged window.
    buf: string
    len*: int
    kind: SinkKind
    sinkFile: File
    sinkFn: proc(p: pointer; n: int) {.closure.}
    used: int

  Span* = object
    ## Borrowed view into Input/Output memory. Copy is a memcpy;
    ## the parent must outlive any use.
    p*: pointer
    len*: int

  IoError* = object of CatchableError

# ---------- file mapping ----------

proc closeMap*(h: MapHandle) =
  if h != nil and not h.closed:
    h.closed = true
    try:
      close(h.mf)
    except CatchableError:
      discard

proc openMap*(path: string): MapHandle =
  ## Memory-map a file read-only. Empty files map to size 0 (no mmap).
  result = MapHandle()
  var mf = memfiles.open(path, fmRead)
  result.mf = mf
  result.size = mf.size

proc close*(inp: Input) =
  ## Release the mapping/string reference. Idempotent.
  if inp == nil:
    return
  if inp.map != nil:
    closeMap(inp.map)
    inp.map = nil
  inp.str = ""
  inp.keep = nil
  inp.base = nil
  inp.len = 0
  inp.pos = 0

# ---------- constructors ----------

proc baseOf(s: string): pointer =
  if s.len == 0: nil
  else: unsafeAddr s[0]

proc openInputFile*(path: string): Input =
  ## Zero-copy input over a memory-mapped file.
  let h = openMap(path)
  result = Input(map: h, base: h.mf.mem, len: h.size, pos: 0)
  if h.size == 0:
    # mmap of an empty file is invalid; keep string-backed empty.
    closeMap(h)
    result.map = nil
    result.base = nil

proc openInputString*(s: string): Input =
  ## Input sharing `s` (no copy; string is refcounted).
  ## NOTE: assign-then-derive (never derive base from a dying local):
  ## the retained field is the single source of truth for `base`.
  result = Input(len: s.len, pos: 0)
  result.str = s
  result.base = baseOf(result.str)

proc openInputCopy*(p: pointer; length: int): Input =
  ## Input owning a copy of [p, p+length).
  result = Input(len: length, pos: 0)
  if length > 0:
    var s = newString(length)
    copyMem(addr s[0], p, length)
    result.str = s
    result.base = baseOf(result.str)

proc openInputBytes*(data: openArray[byte]): Input =
  result = Input(len: data.len, pos: 0)
  if data.len > 0:
    var s = newString(data.len)
    copyMem(addr s[0], unsafeAddr data[0], data.len)
    result.str = s
    result.base = baseOf(result.str)

proc openInputBorrowed*(p: pointer; length: int): Input =
  ## Input borrowing [p, p+length) without copying or retaining.
  ## Caller must keep the memory alive for the Input's lifetime;
  ## safe for one-shot calls that return before the caller exits
  ## (the borrow never outlives the caller's frame).
  Input(base: p, len: length, pos: 0)

proc openInputView*(s: Span; keep: RootRef): Input =
  ## Input borrowing a span; `keep` (usually the parent Input/Output)
  ## is retained so the memory outlives this cursor.
  Input(keep: keep, base: s.p, len: s.len, pos: 0)

proc newOutput*(cap = 0): Output =
  result = Output()
  if cap > 0:
    # Pre-size capacity WITHOUT truncating the length marker: buf.len
    # stays `cap` so ensureCap sees the reservation (a setLen(0) here
    # would hide it and force regrowth by doubling). Used bytes are
    # tracked separately in dst.len; unwritten bytes are never read.
    result.buf = newString(cap)

const SinkStageSize* = 65536
  ## Staging size for file-sink outputs: bytes flush to the file in
  ## chunks of this size, bounding sink memory regardless of output
  ## size.

proc newSinkOutput*(f: File): Output =
  ## File-backed sink output: everything written goes to `f` (caller
  ## owns the File and must `flushSink` + close it). Bounded memory
  ## (one SinkStageSize staging buffer) for arbitrarily large outputs.
  result = Output(kind: skFile, sinkFile: f)
  result.buf = newString(SinkStageSize)

proc newPipeOutput*(fn: proc(p: pointer; n: int) {.closure.}): Output =
  ## Callback sink output: staged bytes are handed to `fn`
  ## (borrowed pointer, valid only during the call) in
  ## SinkStageSize chunks -- compose writers without materializing
  ## intermediates (e.g. tar writer -> gzip compressor -> file).
  result = Output(kind: skCallback, sinkFn: fn)
  result.buf = newString(SinkStageSize)

proc flushStage(dst: Output) =
  if dst.used <= 0:
    return
  if dst.kind == skFile:
    var off = 0
    while off < dst.used:
      let n = writeBuffer(dst.sinkFile, addr dst.buf[off], dst.used - off)
      if n <= 0:
        raise newException(IoError, "short write to sink file")
      off += n
    dst.used = 0
  elif dst.kind == skCallback:
    # Indirect call confined to this statement (synchronous, the pipe
    # never escapes the caller's frame -- same pattern as the
    # progress callback in types.nim), keeping writers gcsafe.
    {.gcsafe.}:
      dst.sinkFn(unsafeAddr dst.buf[0], dst.used)
    dst.used = 0

proc flushSink*(dst: Output) =
  ## Flush staged bytes of a sink output to its file (no-op for
  ## memory outputs). Call before closing the underlying File.
  if dst != nil and dst.kind != skNone:
    flushStage(dst)

proc ensureStageCap(dst: Output; additional: int) =
  let need = dst.used + additional
  if need <= dst.buf.len:
    return
  var cap = max(dst.buf.len * 2, SinkStageSize)
  if cap < need:
    cap = need
  dst.buf.setLen(cap)

proc maybeFlushStage(dst: Output) {.inline.} =
  if dst.used >= SinkStageSize:
    flushStage(dst)

proc reset*(dst: Output) =
  ## Reuse the buffer without freeing capacity.
  dst.len = 0
  dst.used = 0

proc resetBounded*(dst: Output, maxCap = MaxScratchCap) =
  ## Reuse the buffer, releasing excess when it grew oversized.
  ## Call between entries so a single huge entry cannot pin a huge
  ## buffer for the rest of the extraction (pool stays bounded).
  dst.len = 0
  dst.used = 0
  if dst.kind != skNone:
    return
  if dst.buf.len > maxCap:
    dst.buf = ""
    # Next ensureCap reallocates on demand, bounded by actual use.

proc dropFront*(dst: Output; n: int) =
  ## Discard the first `n` used bytes (memmove down), keeping capacity.
  ## For sliding-window reuse (e.g. an inflater's 32 KiB history).
  if n <= 0 or dst.len == 0:
    return
  if n >= dst.len:
    dst.len = 0
    return
  let keep = dst.len - n
  moveMem(unsafeAddr dst.buf[0],
    cast[pointer](cast[int](unsafeAddr dst.buf[0]) + n), keep)
  dst.len = keep

proc outputCap*(dst: Output): int =
  ## Current buffer capacity (bytes retained for reuse).
  dst.buf.len

proc ensureFixedCap*(dst: Output, cap: int) =
  ## Ensure at least `cap` bytes of capacity for streaming reuse.
  ## Called once per extraction; streaming paths flush before exceeding
  ## it, so capacity never grows beyond `cap` afterwards.
  if dst.buf.len < cap:
    dst.buf.setLen(cap)
    # Output tracks used in dst.len, capacity in buf.len. setLen
    # preserves existing bytes; used count stays in dst.len.

when defined(linux) or defined(macosx):
  proc c_madvise(a1: pointer, a2: int, a3: cint): cint {.
    importc: "madvise", header: "<sys/mman.h>", gcsafe.}

proc releaseSpanPages*(s: Span) =
  ## Best-effort release of file-backed pages after streaming an entry.
  ## Keeps RSS bounded to working buffers + metadata, not total archive.
  ## `madvise(DONTNEED)` drops clean mapped pages; subsequent access
  ## would re-fault from disk, but streamed ranges are never re-read.
  ## No-op on failure or unsupported platforms; never raises, gcsafe.
  when defined(linux) or defined(macosx):
    if s.len <= 0 or s.p == nil:
      return
    const PageSize = 4096
    const MadvDontNeed = 4.cint
    let startAddr = cast[int](s.p)
    let alignedStart = startAddr and not (PageSize - 1)
    let endAddr = startAddr + s.len
    let alignedEnd = (endAddr + PageSize - 1) and not (PageSize - 1)
    let total = alignedEnd - alignedStart
    if total <= 0:
      return
    try:
      discard c_madvise(cast[pointer](alignedStart), total, MadvDontNeed)
    except CatchableError:
      discard

const ReleaseGranularity* = 1 shl 20
  ## Input pages are released in 1MB chunks during streaming so even a
  ## single huge entry stays bounded (working set ~1MB + 96KB scratch).

proc flushKeepWindow*(dst: Output, f: File, keep: int,
    crc: var uint32, total: var int) =
  ## Write all but the last `keep` buffered bytes to `f`, updating the
  ## running (inverted) `crc` and `total`, then compact the retained
  ## window to the front. Keeps peak buffered at StreamBufCap.
  ## `crc` starts as 0xFFFFFFFF; caller xors at the end.
  let toWrite = dst.len - keep
  if toWrite <= 0:
    return
  crc = crc32Update(crc, addr dst.buf[0], toWrite)
  var off = 0
  while off < toWrite:
    let n = writeBuffer(f,
      cast[pointer](cast[int](unsafeAddr dst.buf[0]) + off), toWrite - off)
    if n <= 0:
      raise newException(IoError, "short write")
    off += n
  total += toWrite
  if keep > 0:
    copyMem(addr dst.buf[0], addr dst.buf[toWrite], keep)
  dst.len = keep

proc flushAllToFile*(dst: Output, f: File, crc: var uint32, total: var int) =
  ## Final flush: write everything buffered, no window retained.
  flushKeepWindow(dst, f, 0, crc, total)

proc outputBaseAddr*(dst: Output): pointer =
  ## Base pointer of the reusable buffer for explicit checksum updates.
  ## Lets checksum-agnostic flushes (Adler, xxHash) scan flushed bytes
  ## before compaction while keeping `buf` itself private.
  if dst.buf.len == 0:
    nil
  else:
    unsafeAddr dst.buf[0]

proc flushKeepWindowNoCrc*(dst: Output, f: File, keep: int): int =
  ## Checksum-agnostic flush: write all but the last `keep` bytes,
  ## compact the window, return bytes written. Caller updates its own
  ## running checksum over `[base, base+result)` before/after.
  let toWrite = dst.len - keep
  if toWrite <= 0:
    return 0
  var off = 0
  while off < toWrite:
    let n = writeBuffer(f,
      cast[pointer](cast[int](unsafeAddr dst.buf[0]) + off), toWrite - off)
    if n <= 0:
      raise newException(IoError, "short write")
    off += n
  if keep > 0:
    copyMem(addr dst.buf[0], addr dst.buf[toWrite], keep)
  dst.len = keep
  toWrite

proc flushAllNoCrc*(dst: Output, f: File): int =
  ## Final checksum-agnostic flush; returns bytes written.
  flushKeepWindowNoCrc(dst, f, 0)

proc writeSpanToFile*(s: Span, f: File, crc: var uint32, total: var int) =
  ## Zero-copy stored path: CRC + write directly from the mapped span,
  ## no intermediate heap copy. Chunked in 1MB pieces with page release
  ## so even a huge stored entry never pins more than the working set;
  ## peak stays bounded, not proportional to entry size.
  if s.len == 0:
    return
  var off = 0
  while off < s.len:
    let chunk = min(s.len - off, ReleaseGranularity)
    let p = cast[pointer](cast[int](s.p) + off)
    crc = crc32Update(crc, p, chunk)
    var woff = 0
    while woff < chunk:
      let n = writeBuffer(f,
        cast[pointer](cast[int](p) + woff), chunk - woff)
      if n <= 0:
        raise newException(IoError, "short write")
      woff += n
    total += chunk
    releaseSpanPages(Span(p: p, len: chunk))
    off += chunk

proc toInput*(dst: Output): Input =
  ## Zero-copy read view over an Output's used bytes.
  if dst.kind != skNone:
    raise newException(IoError, "toInput on file-sink Output")
  Input(keep: dst, base: baseOf(dst.buf), len: dst.len, pos: 0)

proc takeOwned*(dst: Output): string =
  ## Move the backing buffer out as a string with NO copy: the string
  ## takes over the allocation (trimmed to the used length; excess
  ## capacity is surrendered, so `dst` must not be reused for capacity
  ## afterwards). Use for fresh one-shot buffers whose result escapes
  ## (the common case); use `take` when the caller reuses `dst`.
  if dst.kind != skNone:
    raise newException(IoError, "takeOwned on file-sink Output")
  dst.buf.setLen(dst.len)
  result = dst.buf
  dst.buf = ""
  dst.len = 0

proc take*(dst: Output): string =
  ## Copy the used bytes out as an exact-size string, reusing
  ## capacity for the next fill. Resets length to zero.
  if dst.kind != skNone:
    raise newException(IoError, "take on file-sink Output; use flushSink")
  result = newString(dst.len)
  if dst.len > 0:
    copyMem(addr result[0], addr dst.buf[0], dst.len)
  dst.len = 0

# ---------- cursor ----------

proc inputLen*(inp: Input): int = inp.len
proc inputPos*(inp: Input): int = inp.pos
proc remaining*(inp: Input): int = inp.len - inp.pos

proc seek*(inp: Input; pos: int) =
  if pos < 0 or pos > inp.len:
    raise newException(IoError, "seek out of range")
  inp.pos = pos

proc skip*(inp: Input; n: int) =
  seek(inp, inp.pos + n)

proc peek*(inp: Input; n: int): Span =
  ## Borrowed view of up to n bytes at the cursor (no advance).
  let avail = max(0, inp.len - inp.pos)
  let takeN = min(n, avail)
  if takeN == 0:
    Span(p: nil, len: 0)
  else:
    Span(p: cast[pointer](cast[int](inp.base) + inp.pos), len: takeN)

proc readSpan*(inp: Input; n: int): Span =
  ## Borrowed view of up to n bytes, advancing the cursor.
  result = peek(inp, n)
  inp.pos += result.len

proc readByte*(inp: Input): byte =
  if inp.pos >= inp.len:
    raise newException(IoError, "read past end of input")
  result = cast[ptr UncheckedArray[byte]](inp.base)[inp.pos]
  inc inp.pos

proc readBytes*(inp: Input; n: int): string =
  ## Copying read.
  let s = readSpan(inp, n)
  result = newString(s.len)
  if s.len > 0:
    copyMem(addr result[0], s.p, s.len)

proc readAll*(inp: Input): string =
  readBytes(inp, remaining(inp))

proc byteAt*(inp: Input; off: int): byte =
  if off < 0 or off >= inp.len:
    raise newException(IoError, "offset out of range")
  cast[ptr UncheckedArray[byte]](inp.base)[off]

proc spanAt*(inp: Input; off, n: int): Span =
  ## Borrowed absolute view (bounds-checked).
  if off < 0 or n < 0 or off + n > inp.len:
    raise newException(IoError, "span out of range")
  if n == 0:
    Span(p: nil, len: 0)
  else:
    Span(p: cast[pointer](cast[int](inp.base) + off), len: n)

proc basePointer*(inp: Input): pointer = inp.base

proc copyStreamToFile*(inp: Input; dest: string) =
  ## Streams an Input to a file in 64KB chunks (zero-copy views, no
  ## intermediate whole-content string). Used by archive extraction to
  ## keep peak memory proportional to one chunk, not the entry.
  var f: File
  if not open(f, dest, fmWrite):
    raise newException(IOError, "cannot open for writing: " & dest)
  try:
    while remaining(inp) > 0:
      let chunk = readSpan(inp, min(remaining(inp), 65536))
      if chunk.len == 0:
        break
      var off = 0
      while off < chunk.len:
        let n = writeBuffer(f,
          cast[pointer](cast[int](chunk.p) + off), chunk.len - off)
        if n <= 0:
          raise newException(IOError, "short write: " & dest)
        off += n
  finally:
    close(f)

# ---------- output writes ----------

proc ensureCap(dst: Output; additional: int) =
  let need = dst.len + additional
  if need <= dst.buf.len:
    return
  var cap = max(dst.buf.len * 2, 64)
  if cap < need:
    cap = need
  dst.buf.setLen(cap)

proc writeBytes*(dst: Output; p: pointer; n: int) {.inline.} =
  if n <= 0:
    return
  if dst.kind != skNone:
    ensureStageCap(dst, n)
    copyMem(addr dst.buf[dst.used], p, n)
    dst.used += n
    dst.len += n
    maybeFlushStage(dst)
    return
  ensureCap(dst, n)
  copyMem(addr dst.buf[dst.len], p, n)
  dst.len += n

proc writeStr*(dst: Output; s: string) =
  if s.len > 0:
    writeBytes(dst, unsafeAddr s[0], s.len)

proc writeByte*(dst: Output; c: char | byte) =
  if dst.kind != skNone:
    ensureStageCap(dst, 1)
    dst.buf[dst.used] = char(c)
    inc dst.used
    inc dst.len
    maybeFlushStage(dst)
    return
  ensureCap(dst, 1)
  dst.buf[dst.len] = char(c)
  inc dst.len

proc writeOpenArray*(dst: Output; data: openArray[byte]) =
  ## Write a contiguous view in one reservation + one copy, no
  ## intermediate string. The intended source is `buf.toOpenArray()`
  ## passed as an immediate argument inside a `withBorrow` scope (which
  ## the borrow rules explicitly allow); the callee copies out, so
  ## nothing escapes.
  if data.len <= 0:
    return
  if dst.kind != skNone:
    writeBytes(dst, unsafeAddr data[0], data.len)
    return
  ensureCap(dst, data.len)
  copyMem(addr dst.buf[dst.len], unsafeAddr data[0], data.len)
  dst.len += data.len

proc copySpanToPooled*(s: Span; buf: var PooledBuffer[byte]) =
  ## Stage span bytes in a caller-owned pool. `ensureLen` grows the
  ## backing geometrically without zero-filling the fresh region (every
  ## byte is overwritten by the copy); `maxCap` bounds growth and raises
  ## `RangeDefect` instead of allocating past it. The pool holds no
  ## entry state beyond this call's bytes.
  buf.clear()
  buf.ensureLen(s.len)
  if s.len > 0:
    copyMem(addr buf.data[0], s.p, s.len)

proc readSpanIntoPooled*(inp: Input; buf: var PooledBuffer[byte];
    n: int): int =
  ## Borrow up to `n` bytes, stage them in a caller-owned pool, advance.
  ## Returns bytes staged. Unlike `readBytes`, no string is allocated;
  ## the caller reuses `buf` across iterations (steady state: no growth,
  ## just the copy).
  let s = readSpan(inp, n)
  copySpanToPooled(s, buf)
  s.len

proc outputBytes*(dst: Output): Span =
  ## Borrowed view of used bytes. On a file-sink output this is only
  ## the currently staged window (already-flushed bytes are gone);
  ## sink outputs are for write-only streams (archive/compress to
  ## file), never for read-back.
  if dst.kind != skNone:
    if dst.used == 0:
      Span(p: nil, len: 0)
    else:
      Span(p: unsafeAddr dst.buf[0], len: dst.used)
  elif dst.len == 0:
    Span(p: nil, len: 0)
  else:
    Span(p: unsafeAddr dst.buf[0], len: dst.len)

proc reserve*(dst: Output; additional: int): pointer {.inline.} =
  ## Ensure room for `additional` bytes, return the write pointer at
  ## the current write position (`dst.len` in memory mode, the staging
  ## position in sink mode). Caller must call `advance` after filling.
  ## The pointer is valid only until the next growing operation.
  if dst.kind != skNone:
    ensureStageCap(dst, additional)
    if dst.buf.len == 0:
      nil
    else:
      addr dst.buf[dst.used]
  else:
    ensureCap(dst, additional)
    if dst.buf.len == 0:
      nil
    else:
      addr dst.buf[dst.len]

proc advance*(dst: Output; n: int) {.inline.} =
  ## Commit n bytes written via `reserve`.
  if dst.kind != skNone:
    if n < 0 or dst.used + n > dst.buf.len:
      raise newException(IoError, "advance out of range")
    dst.used += n
    dst.len += n
    maybeFlushStage(dst)
    return
  if n < 0 or dst.len + n > dst.buf.len:
    raise newException(IoError, "advance out of range")
  dst.len += n

# ---------- span helpers (LE integers, memcmp) ----------

proc spanLen*(s: Span): int = s.len

proc u16le*(s: Span; off: int): int =
  let b = cast[ptr UncheckedArray[byte]](s.p)
  b[off].int or (b[off + 1].int shl 8)

proc u32le*(s: Span; off: int): uint32 =
  let b = cast[ptr UncheckedArray[byte]](s.p)
  b[off].uint32 or (b[off + 1].uint32 shl 8) or
    (b[off + 2].uint32 shl 16) or (b[off + 3].uint32 shl 24)

proc spanToString*(s: Span): string =
  result = newString(s.len)
  if s.len > 0:
    copyMem(addr result[0], s.p, s.len)

proc spanEqual*(a: Span; s: string): bool =
  if a.len != s.len:
    return false
  if a.len == 0:
    return true
  equalMem(a.p, unsafeAddr s[0], a.len)
