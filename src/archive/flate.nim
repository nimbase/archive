## DEFLATE (RFC 1951) ported from Go compress/flate.
##
## Inflate supports all block types: stored, fixed Huffman and dynamic
## Huffman. Deflate tokenizes with a hash-chain LZ77 matcher (greedy at
## low levels, lazy at higher ones) and emits per block whichever of
## fixed Huffman, dynamic Huffman (package-merge length-limited
## codes), or stored is cheapest in exact bit cost. All entry points work on raw pointers and
## reusable `Output` buffers: no stream objects, no per-call output
## allocation when the caller reuses an Output. Archive codecs stay
## scalar pure Nim, with one exception: CRC32 folding via PCLMULQDQ
## intrinsics on x86_64 (see crc32fast.nim). Brotli via nbrotli
## carries its own internal SIMD.

import ./io
import buffalo
import std/algorithm

type FlateError* = object of CatchableError
  isTruncated*: bool ## input ended mid-stream (more bytes may follow)

proc truncatedError(msg: string): ref FlateError =
  result = newException(FlateError, msg)
  result.isTruncated = true

proc load64At(b: ptr UncheckedArray[byte]; pos: int): uint64 {.inline.} =
  ## Load 8 bytes little-endian. Single unaligned load on the targets
  ## that support it (x86_64, AArch64); composed byte loads elsewhere.
  when defined(amd64) or defined(arm64):
    result = cast[ptr uint64](
      cast[pointer](cast[int](b) + pos))[]
  else:
    for i in 0 ..< 8:
      result = result or (b[pos + i].uint64 shl (8 * i))

proc load32At(b: ptr UncheckedArray[byte]; pos: int): uint32 {.inline.} =
  when defined(amd64) or defined(arm64):
    result = cast[ptr uint32](cast[pointer](cast[int](b) + pos))[]
  else:
    for i in 0 ..< 4:
      result = result or (b[pos + i].uint32 shl (8 * i))

when defined(gcc) or defined(clang):
  proc cCtzll(x: uint64): cint {.importc: "__builtin_ctzll", header: "<stdint.h>".}
else:
  proc cCtzll(x: uint64): cint =
    ## Portable count-trailing-zeros fallback (x != 0).
    var v = x
    result = 0
    while (v and 1'u64) == 0:
      v = v shr 1
      inc result


# ---------- bit reader (LSB-first, pointer based) ----------

type BitReader = object
  ## LSB-first bit accumulator over a contiguous input span.
  ## `acc` holds the next `nbits` stream bits in its low bits (bit 0 is
  ## the next bit); `nextPos` is the next byte not yet loaded into
  ## `acc`; `bitPos` counts total bits consumed (absolute, for cursor
  ## returns and chunked-stream rollback via whole-object copies).
  p: pointer
  len: int # bytes available
  acc: uint64
  nbits: int
  nextPos: int
  bitPos: int

proc refillBits(br: var BitReader) {.inline.} =
  ## Load whole bytes into `acc` until it holds >56 bits or input ends.
  let b = cast[ptr UncheckedArray[byte]](br.p)
  while br.nbits <= 56 and br.nextPos < br.len:
    br.acc = br.acc or (b[br.nextPos].uint64 shl br.nbits)
    inc br.nextPos
    br.nbits += 8

proc initBitReader(p: pointer; length: int; startBit: int): BitReader =
  result.p = p
  result.len = length
  result.bitPos = startBit
  result.nextPos = startBit div 8
  result.refillBits()
  let drop = startBit mod 8
  if drop > 0:
    if result.nbits >= drop:
      result.acc = result.acc shr drop
      result.nbits -= drop
    else:
      result.acc = 0
      result.nbits = 0

proc dropBits(br: var BitReader; n: int) {.inline.} =
  ## Consume n bits; caller guarantees nbits >= n (after refill).
  br.acc = br.acc shr n
  br.nbits -= n
  br.bitPos += n

proc getBits(br: var BitReader; n: int): int {.inline.} =
  ## Read n bits LSB-first (n <= 64). Raises FlateError on truncation.
  if n == 0:
    return 0
  if br.nbits < n:
    br.refillBits()
  if br.nbits < n:
    raise truncatedError("flate: truncated input")
  result = int(br.acc and ((1'u64 shl n) - 1))
  br.dropBits(n)

proc alignToByte(br: var BitReader) {.inline.} =
  let drop = (8 - (br.bitPos and 7)) and 7
  if drop == 0:
    return
  if br.nbits < drop:
    br.refillBits()
  if br.nbits >= drop:
    br.dropBits(drop)
  else:
    # At EOF: consume phantom padding bits; the next getBits raises.
    br.bitPos += drop
    br.acc = 0
    br.nbits = 0

proc readRawSpan(br: var BitReader; n: int): Span {.inline.} =
  ## Borrowed view of n raw bytes (stored blocks: zero-copy). The span
  ## may start inside bytes already loaded into `acc`; the pointer is
  ## into the original contiguous input either way.
  br.alignToByte()
  let loaded = br.nbits div 8
  let start = br.nextPos - loaded
  if start + n > br.len:
    raise truncatedError("flate: truncated stored block")
  result = Span(p: cast[pointer](cast[int](br.p) + start), len: n)
  let fromAcc = min(n, loaded)
  br.acc = br.acc shr (8 * fromAcc)
  br.nbits -= 8 * fromAcc
  br.nextPos += n - fromAcc
  br.bitPos += n * 8

# ---------- canonical Huffman decoder (zlib-style ranges) ----------

type HuffDec = object
  counts: array[16, int] # counts[len] for len 1..15
  symbols: seq[int]      # symbols sorted by (len, symbol)
  maxLen: int
  tableBits: int         # 0 = no fast table (slow walk only)
  tabMask: uint32
  tab: seq[tuple[sym: int16, len: int8]]
    ## Flat lookup by the next `tableBits` stream bits (reversed-code
    ## order, as they arrive LSB-first in the accumulator). Entry len
    ## 0 means "longer code / invalid here": fall back to the walk.

proc revCodeBits(code, n: int): int {.inline.} =
  for i in 0 ..< n:
    if (code and (1 shl i)) != 0:
      result = result or (1 shl (n - 1 - i))

proc initHuffDec(lengths: openArray[int]): HuffDec =
  var kraft = 0'i64
  for l in lengths:
    if l < 0 or l > 15:
      raise newException(FlateError, "flate: bad code length")
    if l > 0:
      result.counts[l] += 1
      kraft += 1'i64 shl (15 - l)
      if l > result.maxLen:
        result.maxLen = l
  for l in 1 .. 15:
    for sym, ll in lengths:
      if ll == l:
        result.symbols.add(sym)
  # Fast table unless the code is overfull (Kraft > 1), in which case
  # only the permissive slow walk runs (preserves prior acceptance
  # behavior for corrupt dynamic headers).
  if kraft <= (1'i64 shl 15) and result.maxLen > 0:
    result.tableBits = min(result.maxLen, 9)
    result.tabMask = uint32((1 shl result.tableBits) - 1)
    result.tab = newSeq[tuple[sym: int16, len: int8]](1 shl result.tableBits)
    var nextCode: array[16, int]
    var code = 0
    for bits in 1 .. 15:
      code = (code + result.counts[bits - 1]) shl 1
      nextCode[bits] = code
    for sym, ll in lengths:
      if ll >= 1 and ll <= result.tableBits:
        let c = nextCode[ll]
        inc nextCode[ll]
        let rev = revCodeBits(c, ll)
        var idx = rev
        let step = 1 shl ll
        while idx < result.tab.len:
          result.tab[idx] = (sym.int16, ll.int8)
          idx += step

proc decode(d: HuffDec; br: var BitReader): int {.inline.} =
  ## Decode one symbol. Fast path: flat table on the next tableBits
  ## accumulator bits. Fallback: the canonical first/index range walk
  ## (wire bits accumulate MSB-first; equivalent to Go's tables).
  if d.tableBits > 0:
    if br.nbits < d.tableBits:
      br.refillBits()
    if br.nbits >= d.tableBits:
      let e = d.tab[int(br.acc.uint32 and d.tabMask)]
      if e.len > 0:
        br.dropBits(int(e.len))
        return int(e.sym)
  var code = 0
  var first = 0
  var index = 0
  for length in 1 .. d.maxLen:
    code = (code shl 1) or getBits(br, 1)
    let count = d.counts[length]
    if code - first < count:
      return d.symbols[index + (code - first)]
    index += count
    first = (first + count) shl 1
  raise newException(FlateError, "flate: invalid huffman code")

# ---------- length / distance base tables (RFC 1951 3.2.5) ----------

const
  lenBase = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258]
  lenExtra = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3,
    3, 4, 4, 4, 4, 5, 5, 5, 5, 0]
  distBase = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289,
    16385, 24577]
  distExtra = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7,
    8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]

proc fixedLitLengths(): array[288, int] =
  for i in 0 .. 143:
    result[i] = 8
  for i in 144 .. 255:
    result[i] = 9
  for i in 256 .. 279:
    result[i] = 7
  for i in 280 .. 287:
    result[i] = 8

proc fixedDistLengths(): array[32, int] =
  for i in 0 .. 31:
    result[i] = 5

# Fixed tables are built per use (cheap: a few hundred iterations)
# so every flate entry point stays GC-safe for Stream impls.
# Module-level `let` tables would break gcsafe.

proc fixedLitDec(): HuffDec = initHuffDec(fixedLitLengths())
proc fixedDistDec(): HuffDec = initHuffDec(fixedDistLengths())

# ---------- output helpers (direct into reusable Output) ----------

proc putByte(dst: Output; c: byte) {.inline.} =
  let w = reserve(dst, 1)
  cast[ptr UncheckedArray[byte]](w)[0] = c
  advance(dst, 1)

proc putSpan(dst: Output; s: Span) {.inline.} =
  if s.len > 0:
    writeBytes(dst, s.p, s.len)

proc copyMatch(dst, src: pointer; len, dist: int) {.inline.} =
  ## Overlap-safe LZ77 match copy (dist < len repeats the pattern).
  ## Scalar; system copyMem already beats naive AVX2 bulk loops here.
  if len <= 0 or dist <= 0:
    return
  if dist >= len:
    copyMem(dst, src, len)
    return
  when defined(amd64) or defined(arm64):
    if dist >= 8:
      ## Word-at-a-time overlap copy: each 8-byte chunk reads bytes
      ## already written (dist >= 8), so sequential stores are safe.
      let d = cast[ptr UncheckedArray[byte]](dst)
      let s = cast[ptr UncheckedArray[byte]](src)
      var done = 0
      while done + 8 <= len:
        cast[ptr uint64](cast[pointer](cast[int](dst) + done))[] =
          load64At(s, done)
        done += 8
      while done < len:
        d[done] = s[done]
        inc done
      return
  copyMem(dst, src, dist)
  var done = dist
  while done < len:
    let n = min(done, len - done)
    copyMem(cast[pointer](cast[int](dst) + done), dst, n)
    done += n

proc putMatch(dst: Output; dist, length: int) {.inline.} =
  ## Overlap-safe match copy from already-written bytes.
  let dpos = dst.len
  let src = dpos - dist
  if dist <= 0 or src < 0:
    raise newException(FlateError, "flate: distance too far back")
  discard reserve(dst, length)
  advance(dst, length)
  let ob = outputBytes(dst) # span AFTER growth: stable during copy
  copyMatch(cast[pointer](cast[int](ob.p) + dpos),
    cast[pointer](cast[int](ob.p) + src), length, dist)

# ---------- block decoding ----------

{.push checks: off.}
proc decodeBlock(br: var BitReader; lit, dist: HuffDec; output: Output) =
  ## Literals accumulate in a 64-byte staging buffer and flush as one
  ## `writeBytes` (flushed before every match and at end-of-block, so
  ## distances always count fully-written bytes). Staging in a stack
  ## buffer beat direct-reserve writes in measurement: literal runs
  ## between matches are short, so per-run reserve/advance calls cost
  ## more than the one staging memcpy they save.
  var litBuf {.noinit.}: array[64, byte]
  var litN = 0
  template flushLits() =
    if litN > 0:
      output.writeBytes(unsafeAddr litBuf[0], litN)
      litN = 0
  while true:
    let sym = decode(lit, br)
    if sym < 256:
      litBuf[litN] = byte(sym)
      inc litN
      if litN == litBuf.len:
        flushLits()
    elif sym == 256:
      flushLits()
      return
    else:
      let li = sym - 257
      if li < 0 or li > 28:
        raise newException(FlateError, "flate: bad length code")
      let length = lenBase[li] + getBits(br, lenExtra[li])
      let dsym = decode(dist, br)
      if dsym < 0 or dsym > 29:
        raise newException(FlateError, "flate: bad distance code")
      let distance = distBase[dsym] + getBits(br, distExtra[dsym])
      flushLits()
      putMatch(output, distance, length)
{.pop.}

const clOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2,
  14, 1, 15]

proc readDynamicTables(br: var BitReader): tuple[lit, dist: HuffDec] =
  let hlit = getBits(br, 5) + 257
  let hdist = getBits(br, 5) + 1
  let hclen = getBits(br, 4) + 4
  var clLens = newSeq[int](19)
  for i in 0 ..< hclen:
    clLens[clOrder[i]] = getBits(br, 3)
  let cl = initHuffDec(clLens)
  let total = hlit + hdist
  var lens = newSeq[int](total)
  var i = 0
  while i < total:
    let sym = decode(cl, br)
    case sym
    of 0 .. 15:
      lens[i] = sym
      inc i
    of 16:
      if i == 0:
        raise newException(FlateError, "flate: repeat with no previous")
      let rep = getBits(br, 2) + 3
      for _ in 0 ..< rep:
        if i >= total:
          raise newException(FlateError, "flate: too many lengths")
        lens[i] = lens[i - 1]
        inc i
    of 17:
      let rep = getBits(br, 3) + 3
      for _ in 0 ..< rep:
        if i >= total:
          raise newException(FlateError, "flate: too many lengths")
        lens[i] = 0
        inc i
    of 18:
      let rep = getBits(br, 7) + 11
      for _ in 0 ..< rep:
        if i >= total:
          raise newException(FlateError, "flate: too many lengths")
        lens[i] = 0
        inc i
    else:
      raise newException(FlateError, "flate: bad code-length code")
  let lit = initHuffDec(lens[0 ..< hlit])
  let dist =
    if hdist == 1 and lens[hlit] == 0:
      initHuffDec(newSeq[int](1))
    else:
      initHuffDec(lens[hlit ..< total])
  (lit, dist)

proc decodeOneBlock(br: var BitReader; output: Output): bool =
  ## Decode one block; returns its BFINAL flag.
  result = getBits(br, 1) == 1
  let btype = getBits(br, 2)
  case btype
  of 0: # stored: zero-copy straight into output
    br.alignToByte()
    let length = getBits(br, 16)
    let inv = getBits(br, 16)
    if (length xor 0xFFFF) != inv:
      raise newException(FlateError, "flate: stored length mismatch")
    putSpan(output, readRawSpan(br, length))
  of 1: # fixed Huffman
    decodeBlock(br, fixedLitDec(), fixedDistDec(), output)
  of 2: # dynamic Huffman
    let (lit, dist) = readDynamicTables(br)
    decodeBlock(br, lit, dist, output)
  else:
    raise newException(FlateError, "flate: reserved block type")

proc inflateBlocks(br: var BitReader; output: Output) =
  var done = false
  while not done:
    done = decodeOneBlock(br, output)

proc inflateStreamPtr*(base: pointer; totalLen, startBit: int;
    output: Output): int =
  ## Decompress one DEFLATE member; return the bit offset just past it.
  var br = initBitReader(base, totalLen, startBit)
  inflateBlocks(br, output)
  br.bitPos

proc inflateInto*(inp: Input; output: Output) =
  ## Decompress the stream at the cursor into `output` (reused buffer),
  ## advancing the cursor past the final block (callers round the bit
  ## offset up for trailers).
  let endBit = inflateStreamPtr(basePointer(inp), inputLen(inp),
    inputPos(inp) * 8, output)
  seek(inp, (endBit + 7) div 8)

# ---------- chunked inflate (packet-framed streams: SSH packets) ----------

type InflateStream* = object
  ## Stateful inflater for a continuous DEFLATE stream delivered in
  ## arbitrary chunks (e.g. SSH packet compression, where the peer
  ## flushes per packet with Z_PARTIAL_FLUSH and chunks may end
  ## mid-block / mid-byte). Compressed bytes accumulate in `acc`;
  ## blocks decode only when complete — an incomplete trailing block
  ## rolls back and retries whole on the next chunk, so no mid-block
  ## decoder state is kept. Decoded history is retained as the LZ77
  ## window (capped at 32 KiB + one chunk).
  acc: seq[byte]
  bitPos: int       ## absolute bit offset of the next block in `acc`
  window: Output
  finished: bool    ## BFINAL block consumed

proc openInflateStream*(s: var InflateStream) =
  ## Start a fresh chunked-inflate stream.
  s.window = newOutput(65536)
  s.acc = @[]
  s.bitPos = 0
  s.finished = false

proc inflateChunk*(s: var InflateStream; data: openArray[byte]): seq[byte] =
  ## Feed the next chunk; returns bytes newly decoded from it (possibly
  ## fewer than the chunk logically carries when it ends mid-block —
  ## the remainder arrives with a later chunk). Raises FlateError on
  ## corruption; truncation is *not* an error (see above).
  if s.window == nil:
    s.openInflateStream()
  if s.finished and data.len > 0:
    raise newException(FlateError, "flate: data after final block")
  if data.len > 0:
    let off = s.acc.len
    s.acc.setLen(off + data.len)
    copyMem(addr s.acc[off], unsafeAddr data[0], data.len)
  let before = s.window.len
  if s.acc.len > 0 and not s.finished:
    var br = initBitReader(unsafeAddr s.acc[0], s.acc.len, s.bitPos)
    while true:
      let savedBr = br
      let winStart = s.window.len
      var isFinal = false
      try:
        isFinal = decodeOneBlock(br, s.window)
      except FlateError as e:
        if not e.isTruncated:
          raise
        # Incomplete trailing block: roll back and wait for more data.
        br = savedBr
        s.window.len = winStart
        break
      s.bitPos = br.bitPos
      if isFinal:
        s.finished = true
        break
    # Compact consumed bytes once the prefix is large (keeps `acc`
    # bounded on long streams); bitPos is byte-relative after the drop.
    let wholeBytes = s.bitPos div 8
    if wholeBytes > 65536:
      let keep = s.acc.len - wholeBytes
      if keep > 0:
        moveMem(unsafeAddr s.acc[0],
          unsafeAddr s.acc[wholeBytes], keep)
      s.acc.setLen(keep)
      s.bitPos -= wholeBytes * 8
  let produced = s.window.len - before
  result = newSeq[byte](produced)
  if produced > 0:
    let ob = outputBytes(s.window)
    copyMem(addr result[0],
      cast[pointer](cast[int](ob.p) + before), produced)
  if s.window.len > 65536:
    dropFront(s.window, s.window.len - 32768)

proc inflateIntoFile*(inp: Input; f: File; scratch: Output):
    tuple[bytes: int, crc: uint32] =
  ## Streaming inflate directly to a file with bounded memory.
  ## `scratch` is a reusable buffer capped at StreamBufCap (~96KB);
  ## only a 32KB window is retained across flushes so matches stay
  ## valid. Returns (bytes written, IEEE CRC32). Raises FlateError on
  ## corruption, IoError on short writes. Advances `inp` past the
  ## deflate stream like inflateInto.
  ## No intermediate full-output buffer: peak heap is the fixed scratch
  ## plus tiny Huffman tables, not the uncompressed size.
  ensureFixedCap(scratch, StreamBufCap)
  # Caller reuses scratch across entries; start each entry empty.
  # Defensive: if a previous error left data, flush it out first would
  # corrupt the new file, so require empty (resetBounded between entries).
  if scratch.len != 0:
    resetBounded(scratch)
  var crc: uint32 = 0xFFFFFFFF'u32
  var total = 0
  var br = initBitReader(basePointer(inp), inputLen(inp),
    inputPos(inp) * 8)
  # Input page release: consumed compressed prefix is never re-read
  # (BitReader moves strictly forward), so drop it in 1MB chunks to
  # keep RSS bounded even for a single huge entry.
  let inBase = basePointer(inp)
  var releasedUpTo = 0

  template needRoom(n: int) =
    if scratch.len + n > StreamBufCap:
      flushKeepWindow(scratch, f, StreamWindowSize, crc, total)

  template maybeFlush() =
    if scratch.len >= StreamChunkSize + StreamWindowSize:
      flushKeepWindow(scratch, f, StreamWindowSize, crc, total)

  template maybeReleaseInput() =
    let byteIdx = br.bitPos div 8
    let pageEnd = byteIdx and not 4095
    if pageEnd - releasedUpTo >= ReleaseGranularity:
      let p = cast[pointer](cast[int](inBase) + releasedUpTo)
      releaseSpanPages(Span(p: p, len: pageEnd - releasedUpTo))
      releasedUpTo = pageEnd

  var done = false
  while not done:
    done = getBits(br, 1) == 1
    let btype = getBits(br, 2)
    case btype
    of 0: # stored: zero-copy from input, chunked through scratch
      br.alignToByte()
      let length = getBits(br, 16)
      let inv = getBits(br, 16)
      if (length xor 0xFFFF) != inv:
        raise newException(FlateError, "flate: stored length mismatch")
      let span = readRawSpan(br, length)
      # Route through scratch in bounded pieces so the window stays
      # valid for later matches; never holds the whole stored block
      # beyond StreamBufCap.
      var off = 0
      while off < span.len:
        let piece = min(span.len - off, StreamChunkSize)
        needRoom(piece)
        writeBytes(scratch,
          cast[pointer](cast[int](span.p) + off), piece)
        off += piece
        maybeFlush()
      maybeReleaseInput()
    of 1:
      let lit = fixedLitDec()
      let dist = fixedDistDec()
      while true:
        let sym = decode(lit, br)
        if sym < 256:
          needRoom(1)
          putByte(scratch, byte(sym))
          maybeFlush()
        elif sym == 256:
          break
        else:
          let li = sym - 257
          if li < 0 or li > 28:
            raise newException(FlateError, "flate: bad length code")
          let length = lenBase[li] + getBits(br, lenExtra[li])
          let dsym = decode(dist, br)
          if dsym < 0 or dsym > 29:
            raise newException(FlateError, "flate: bad distance code")
          let distance = distBase[dsym] + getBits(br, distExtra[dsym])
          needRoom(length)
          putMatch(scratch, distance, length)
          maybeFlush()
      maybeReleaseInput()
    of 2:
      let (lit, dist) = readDynamicTables(br)
      while true:
        let sym = decode(lit, br)
        if sym < 256:
          needRoom(1)
          putByte(scratch, byte(sym))
          maybeFlush()
        elif sym == 256:
          break
        else:
          let li = sym - 257
          if li < 0 or li > 28:
            raise newException(FlateError, "flate: bad length code")
          let length = lenBase[li] + getBits(br, lenExtra[li])
          let dsym = decode(dist, br)
          if dsym < 0 or dsym > 29:
            raise newException(FlateError, "flate: bad distance code")
          let distance = distBase[dsym] + getBits(br, distExtra[dsym])
          needRoom(length)
          putMatch(scratch, distance, length)
          maybeFlush()
      maybeReleaseInput()
    else:
      raise newException(FlateError, "flate: reserved block type")

  seek(inp, (br.bitPos + 7) div 8)
  flushAllToFile(scratch, f, crc, total)
  result = (total, crc xor 0xFFFFFFFF'u32)

proc inflateFileRange*(rf: File, compLen: int, wf: File, scratch: Output,
    inBuf: var string): tuple[bytes: int, crc: uint32] =
  ## Streaming inflate from a file range (current position, `compLen`
  ## bytes) directly to `wf` with bounded memory. `rf` must be positioned
  ## at the start of the deflate stream; exactly `compLen` bytes are
  ## consumed. `scratch` is the fixed ~96KB output window (reused),
  ## `inBuf` the fixed 64KB compressed-input buffer (reused). Peak heap
  ## is buffers + tiny Huffman tables, never the entry size. Raises
  ## FlateError on corruption, IoError on I/O failure. Gcsafe, no globals.
  ensureFixedCap(scratch, StreamBufCap)
  if scratch.len != 0:
    resetBounded(scratch)
  if inBuf.len < StreamChunkSize:
    inBuf = newString(StreamChunkSize)
  var bufLen = 0
  var bitPos = 0
  var remaining = compLen
  var crc: uint32 = 0xFFFFFFFF'u32
  var total = 0

  template needRoom(n: int) =
    if scratch.len + n > StreamBufCap:
      flushKeepWindow(scratch, wf, StreamWindowSize, crc, total)

  template maybeFlush() =
    if scratch.len >= StreamChunkSize + StreamWindowSize:
      flushKeepWindow(scratch, wf, StreamWindowSize, crc, total)

  template refill() =
    let bi = bitPos div 8
    if bi < bufLen:
      let unread = bufLen - bi
      if bi > 0 and unread > 0:
        moveMem(addr inBuf[0], addr inBuf[bi], unread)
      bufLen = unread
      bitPos = bitPos - bi * 8
    else:
      bufLen = 0
      bitPos = 0
    if remaining > 0:
      let free = inBuf.len - bufLen
      let toRead = min(free, remaining)
      if toRead > 0:
        let n = readBuffer(rf, addr inBuf[bufLen], toRead)
        if n <= 0:
          raise newException(FlateError, "flate: truncated input")
        bufLen += n
        remaining -= n

  template ensureBits(nbits: int) =
    while (bufLen * 8 - bitPos) < nbits:
      let beforeLen = bufLen
      let beforeRem = remaining
      refill()
      if (bufLen * 8 - bitPos) < nbits:
        if remaining == 0 and bufLen * 8 - bitPos < nbits:
          # No more bytes to read and still short: truncated.
          # Avoid infinite loop when refill made no progress.
          if bufLen == beforeLen and remaining == beforeRem:
            raise newException(FlateError, "flate: truncated input")
        # Otherwise loop again (refill may have made partial progress).

  template fGetBits(n: int): int =
    block:
      if n == 0:
        0
      else:
        ensureBits(n)
        let bi = bitPos div 8
        let off = bitPos mod 8
        let arr = cast[ptr UncheckedArray[byte]](unsafeAddr inBuf[0])
        var v: uint64 = 0
        for i in 0 ..< (off + n + 7) div 8:
          v = v or (arr[bi + i].uint64 shl (8 * i))
        bitPos += n
        int((v shr off) and ((1'u64 shl n) - 1))

  template fAlignToByte() =
    bitPos = (bitPos + 7) and not 7

  template fDecode(d: HuffDec): int =
    block:
      var sym = -1
      if d.tableBits > 0:
        if bufLen * 8 - bitPos < d.tableBits:
          refill()
        if bufLen * 8 - bitPos >= d.tableBits:
          let bi = bitPos div 8
          let off = bitPos mod 8
          let arr = cast[ptr UncheckedArray[byte]](unsafeAddr inBuf[0])
          var v: uint64 = 0
          for i in 0 ..< (off + d.tableBits + 7) div 8:
            v = v or (arr[bi + i].uint64 shl (8 * i))
          let e = d.tab[int((v shr off) and uint64(d.tabMask))]
          if e.len > 0:
            bitPos += int(e.len)
            sym = int(e.sym)
      if sym < 0:
        var code = 0
        var first = 0
        var index = 0
        for length in 1 .. d.maxLen:
          code = (code shl 1) or fGetBits(1)
          let count = d.counts[length]
          if code - first < count:
            sym = d.symbols[index + (code - first)]
            break
          index += count
          first = (first + count) shl 1
        if sym < 0:
          raise newException(FlateError, "flate: invalid huffman code")
      sym

  template fReadDynamicTables(): tuple[lit, dist: HuffDec] =
    block:
      let hlit = fGetBits(5) + 257
      let hdist = fGetBits(5) + 1
      let hclen = fGetBits(4) + 4
      var clLens = newSeq[int](19)
      for i in 0 ..< hclen:
        clLens[clOrder[i]] = fGetBits(3)
      let cl = initHuffDec(clLens)
      let totalLens = hlit + hdist
      var lens = newSeq[int](totalLens)
      var ii = 0
      while ii < totalLens:
        let sym = fDecode(cl)
        case sym
        of 0 .. 15:
          lens[ii] = sym
          inc ii
        of 16:
          if ii == 0:
            raise newException(FlateError, "flate: repeat with no previous")
          let rep = fGetBits(2) + 3
          for _ in 0 ..< rep:
            if ii >= totalLens:
              raise newException(FlateError, "flate: too many lengths")
            lens[ii] = lens[ii - 1]
            inc ii
        of 17:
          let rep = fGetBits(3) + 3
          for _ in 0 ..< rep:
            if ii >= totalLens:
              raise newException(FlateError, "flate: too many lengths")
            lens[ii] = 0
            inc ii
        of 18:
          let rep = fGetBits(7) + 11
          for _ in 0 ..< rep:
            if ii >= totalLens:
              raise newException(FlateError, "flate: too many lengths")
            lens[ii] = 0
            inc ii
        else:
          raise newException(FlateError, "flate: bad code-length code")
      let lit = initHuffDec(lens[0 ..< hlit])
      let dist =
        if hdist == 1 and lens[hlit] == 0:
          initHuffDec(newSeq[int](1))
        else:
          initHuffDec(lens[hlit ..< totalLens])
      (lit, dist)

  var done = false
  while not done:
    done = fGetBits(1) == 1
    let btype = fGetBits(2)
    case btype
    of 0: # stored: copy bytes from file stream through scratch window
      fAlignToByte()
      let length = fGetBits(16)
      let inv = fGetBits(16)
      if (length xor 0xFFFF) != inv:
        raise newException(FlateError, "flate: stored length mismatch")
      var toCopy = length
      while toCopy > 0:
        let bi = bitPos div 8
        if bi >= bufLen:
          refill()
          if bitPos div 8 >= bufLen:
            raise newException(FlateError, "flate: truncated stored block")
          continue
        let avail = min(toCopy, bufLen - bi)
        needRoom(avail)
        writeBytes(scratch, addr inBuf[bi], avail)
        bitPos += avail * 8
        toCopy -= avail
        maybeFlush()
    of 1:
      let lit = fixedLitDec()
      let dist = fixedDistDec()
      while true:
        let sym = fDecode(lit)
        if sym < 256:
          needRoom(1)
          putByte(scratch, byte(sym))
          maybeFlush()
        elif sym == 256:
          break
        else:
          let li = sym - 257
          if li < 0 or li > 28:
            raise newException(FlateError, "flate: bad length code")
          let length = lenBase[li] + fGetBits(lenExtra[li])
          let dsym = fDecode(dist)
          if dsym < 0 or dsym > 29:
            raise newException(FlateError, "flate: bad distance code")
          let distance = distBase[dsym] + fGetBits(distExtra[dsym])
          needRoom(length)
          putMatch(scratch, distance, length)
          maybeFlush()
    of 2:
      let (lit, dist) = fReadDynamicTables()
      while true:
        let sym = fDecode(lit)
        if sym < 256:
          needRoom(1)
          putByte(scratch, byte(sym))
          maybeFlush()
        elif sym == 256:
          break
        else:
          let li = sym - 257
          if li < 0 or li > 28:
            raise newException(FlateError, "flate: bad length code")
          let length = lenBase[li] + fGetBits(lenExtra[li])
          let dsym = fDecode(dist)
          if dsym < 0 or dsym > 29:
            raise newException(FlateError, "flate: bad distance code")
          let distance = distBase[dsym] + fGetBits(distExtra[dsym])
          needRoom(length)
          putMatch(scratch, distance, length)
          maybeFlush()
    else:
      raise newException(FlateError, "flate: reserved block type")

  flushAllToFile(scratch, wf, crc, total)
  result = (total, crc xor 0xFFFFFFFF'u32)

proc inflateFileRangePooled*(rf: File, compLen: int, wf: File,
    scratch: Output, pool: var PooledBuffer[byte]): tuple[bytes: int,
    crc: uint32] =
  ## Pooled twin of `inflateFileRange`: identical wire behavior, but the
  ## 64KB compressed-input chunk lives in a caller-owned pool instead of
  ## a `var string`. `reserve` (not `newString`) provides the backing, so
  ## steady-state iterations across entries perform no allocation and no
  ## zero-fill; `maxCap` (set by the caller, e.g. `MaxScratchCap`) bounds
  ## growth and raises `RangeDefect` instead of allocating past it. The
  ## pool holds no entry state on return (all bytes are consumed). `bufLen`
  ## tracks valid bytes, `pool.cap` is the fixed capacity — `pool.len` is
  ## left at 0 throughout.
  ensureFixedCap(scratch, StreamBufCap)
  if scratch.len != 0:
    resetBounded(scratch)
  pool.reserve(StreamChunkSize)
  var bufLen = 0
  var bitPos = 0
  var remaining = compLen
  var crc: uint32 = 0xFFFFFFFF'u32
  var total = 0

  template needRoom(n: int) =
    if scratch.len + n > StreamBufCap:
      flushKeepWindow(scratch, wf, StreamWindowSize, crc, total)

  template maybeFlush() =
    if scratch.len >= StreamChunkSize + StreamWindowSize:
      flushKeepWindow(scratch, wf, StreamWindowSize, crc, total)

  template refill() =
    let bi = bitPos div 8
    if bi < bufLen:
      let unread = bufLen - bi
      if bi > 0 and unread > 0:
        moveMem(addr pool.data[0], addr pool.data[bi], unread)
      bufLen = unread
      bitPos = bitPos - bi * 8
    else:
      bufLen = 0
      bitPos = 0
    if remaining > 0:
      let free = pool.cap - bufLen
      let toRead = min(free, remaining)
      if toRead > 0:
        let n = readBuffer(rf, addr pool.data[bufLen], toRead)
        if n <= 0:
          raise newException(FlateError, "flate: truncated input")
        bufLen += n
        remaining -= n

  template ensureBits(nbits: int) =
    while (bufLen * 8 - bitPos) < nbits:
      let beforeLen = bufLen
      let beforeRem = remaining
      refill()
      if (bufLen * 8 - bitPos) < nbits:
        if remaining == 0 and bufLen * 8 - bitPos < nbits:
          # No more bytes to read and still short: truncated.
          # Avoid infinite loop when refill made no progress.
          if bufLen == beforeLen and remaining == beforeRem:
            raise newException(FlateError, "flate: truncated input")
        # Otherwise loop again (refill may have made partial progress).

  template fGetBits(n: int): int =
    block:
      if n == 0:
        0
      else:
        ensureBits(n)
        let bi = bitPos div 8
        let off = bitPos mod 8
        let arr = cast[ptr UncheckedArray[byte]](unsafeAddr pool.data[0])
        var v: uint64 = 0
        for i in 0 ..< (off + n + 7) div 8:
          v = v or (arr[bi + i].uint64 shl (8 * i))
        bitPos += n
        int((v shr off) and ((1'u64 shl n) - 1))

  template fAlignToByte() =
    bitPos = (bitPos + 7) and not 7

  template fDecode(d: HuffDec): int =
    block:
      var sym = -1
      if d.tableBits > 0:
        if bufLen * 8 - bitPos < d.tableBits:
          refill()
        if bufLen * 8 - bitPos >= d.tableBits:
          let bi = bitPos div 8
          let off = bitPos mod 8
          let arr = cast[ptr UncheckedArray[byte]](unsafeAddr pool.data[0])
          var v: uint64 = 0
          for i in 0 ..< (off + d.tableBits + 7) div 8:
            v = v or (arr[bi + i].uint64 shl (8 * i))
          let e = d.tab[int((v shr off) and uint64(d.tabMask))]
          if e.len > 0:
            bitPos += int(e.len)
            sym = int(e.sym)
      if sym < 0:
        var code = 0
        var first = 0
        var index = 0
        for length in 1 .. d.maxLen:
          code = (code shl 1) or fGetBits(1)
          let count = d.counts[length]
          if code - first < count:
            sym = d.symbols[index + (code - first)]
            break
          index += count
          first = (first + count) shl 1
        if sym < 0:
          raise newException(FlateError, "flate: invalid huffman code")
      sym

  template fReadDynamicTables(): tuple[lit, dist: HuffDec] =
    block:
      let hlit = fGetBits(5) + 257
      let hdist = fGetBits(5) + 1
      let hclen = fGetBits(4) + 4
      var clLens = newSeq[int](19)
      for i in 0 ..< hclen:
        clLens[clOrder[i]] = fGetBits(3)
      let cl = initHuffDec(clLens)
      let totalLens = hlit + hdist
      var lens = newSeq[int](totalLens)
      var ii = 0
      while ii < totalLens:
        let sym = fDecode(cl)
        case sym
        of 0 .. 15:
          lens[ii] = sym
          inc ii
        of 16:
          if ii == 0:
            raise newException(FlateError, "flate: repeat with no previous")
          let rep = fGetBits(2) + 3
          for _ in 0 ..< rep:
            if ii >= totalLens:
              raise newException(FlateError, "flate: too many lengths")
            lens[ii] = lens[ii - 1]
            inc ii
        of 17:
          let rep = fGetBits(3) + 3
          for _ in 0 ..< rep:
            if ii >= totalLens:
              raise newException(FlateError, "flate: too many lengths")
            lens[ii] = 0
            inc ii
        of 18:
          let rep = fGetBits(7) + 11
          for _ in 0 ..< rep:
            if ii >= totalLens:
              raise newException(FlateError, "flate: too many lengths")
            lens[ii] = 0
            inc ii
        else:
          raise newException(FlateError, "flate: bad code-length code")
      let lit = initHuffDec(lens[0 ..< hlit])
      let dist =
        if hdist == 1 and lens[hlit] == 0:
          initHuffDec(newSeq[int](1))
        else:
          initHuffDec(lens[hlit ..< totalLens])
      (lit, dist)

  var done = false
  while not done:
    done = fGetBits(1) == 1
    let btype = fGetBits(2)
    case btype
    of 0: # stored: copy bytes from file stream through scratch window
      fAlignToByte()
      let length = fGetBits(16)
      let inv = fGetBits(16)
      if (length xor 0xFFFF) != inv:
        raise newException(FlateError, "flate: stored length mismatch")
      var toCopy = length
      while toCopy > 0:
        let bi = bitPos div 8
        if bi >= bufLen:
          refill()
          if bitPos div 8 >= bufLen:
            raise newException(FlateError, "flate: truncated stored block")
          continue
        let avail = min(toCopy, bufLen - bi)
        needRoom(avail)
        writeBytes(scratch, addr pool.data[bi], avail)
        bitPos += avail * 8
        toCopy -= avail
        maybeFlush()
    of 1:
      let lit = fixedLitDec()
      let dist = fixedDistDec()
      while true:
        let sym = fDecode(lit)
        if sym < 256:
          needRoom(1)
          putByte(scratch, byte(sym))
          maybeFlush()
        elif sym == 256:
          break
        else:
          let li = sym - 257
          if li < 0 or li > 28:
            raise newException(FlateError, "flate: bad length code")
          let length = lenBase[li] + fGetBits(lenExtra[li])
          let dsym = fDecode(dist)
          if dsym < 0 or dsym > 29:
            raise newException(FlateError, "flate: bad distance code")
          let distance = distBase[dsym] + fGetBits(distExtra[dsym])
          needRoom(length)
          putMatch(scratch, distance, length)
          maybeFlush()
    of 2:
      let (lit, dist) = fReadDynamicTables()
      while true:
        let sym = fDecode(lit)
        if sym < 256:
          needRoom(1)
          putByte(scratch, byte(sym))
          maybeFlush()
        elif sym == 256:
          break
        else:
          let li = sym - 257
          if li < 0 or li > 28:
            raise newException(FlateError, "flate: bad length code")
          let length = lenBase[li] + fGetBits(lenExtra[li])
          let dsym = fDecode(dist)
          if dsym < 0 or dsym > 29:
            raise newException(FlateError, "flate: bad distance code")
          let distance = distBase[dsym] + fGetBits(distExtra[dsym])
          needRoom(length)
          putMatch(scratch, distance, length)
          maybeFlush()
    else:
      raise newException(FlateError, "flate: reserved block type")

  flushAllToFile(scratch, wf, crc, total)
  result = (total, crc xor 0xFFFFFFFF'u32)

type FileInflateReader* = object
  ## Reusable file-backed bit reader (LSB-first) for streaming inflate.
  ## Owns a fixed 64KB input buffer; `bufLen` tracks valid bytes,
  ## `bitPos` bits consumed, `eof` set when file EOF reached. No globals,
  ## all state explicit so any thread can use it. Preserves leftover
  ## buffered bytes across members (no pushback loss) for gzip/zlib
  ## multistream handling.
  f*: File
  buf*: string
  bufLen*: int
  bitPos*: int
  eof*: bool

proc initFileInflateReader*(f: File): FileInflateReader =
  ## Allocate the fixed 64KB input buffer once per file.
  result.f = f
  result.buf = newString(StreamChunkSize)
  result.bufLen = 0
  result.bitPos = 0
  result.eof = false

proc fileRefill(rdr: var FileInflateReader) =
  ## Compact unread bytes to front, read more from file (up to cap).
  ## Sets eof when file returns 0 bytes. Never raises except I/O errors
  ## from readBuffer (which are IoError, preserved).
  let bi = rdr.bitPos div 8
  if bi < rdr.bufLen:
    let unread = rdr.bufLen - bi
    if bi > 0 and unread > 0:
      moveMem(addr rdr.buf[0], addr rdr.buf[bi], unread)
    rdr.bufLen = unread
    rdr.bitPos = rdr.bitPos - bi * 8
  else:
    rdr.bufLen = 0
    rdr.bitPos = 0
  if not rdr.eof:
    let free = rdr.buf.len - rdr.bufLen
    if free > 0:
      let n = readBuffer(rdr.f, addr rdr.buf[rdr.bufLen], free)
      if n <= 0:
        rdr.eof = true
      else:
        rdr.bufLen += n

proc fileEnsureBits*(rdr: var FileInflateReader; nbits: int) =
  ## Ensure at least nbits available from bitPos, refilling as needed.
  ## Raises FlateError on truncation (EOF with insufficient bits).
  while (rdr.bufLen * 8 - rdr.bitPos) < nbits:
    let beforeLen = rdr.bufLen
    let beforeEof = rdr.eof
    fileRefill(rdr)
    if (rdr.bufLen * 8 - rdr.bitPos) < nbits:
      if rdr.eof:
        raise newException(FlateError, "flate: truncated input")
      if rdr.bufLen == beforeLen and rdr.eof == beforeEof:
        raise newException(FlateError, "flate: truncated input")

proc fileGetBits*(rdr: var FileInflateReader; n: int): int =
  ## Read n bits LSB-first from file stream. Refills as needed.
  if n == 0:
    return 0
  fileEnsureBits(rdr, n)
  let bi = rdr.bitPos div 8
  let off = rdr.bitPos mod 8
  let arr = cast[ptr UncheckedArray[byte]](unsafeAddr rdr.buf[0])
  var v: uint64 = 0
  for i in 0 ..< (off + n + 7) div 8:
    v = v or (arr[bi + i].uint64 shl (8 * i))
  result = int((v shr off) and ((1'u64 shl n) - 1))
  rdr.bitPos += n

proc fileGetByte*(rdr: var FileInflateReader): byte =
  ## Byte-aligned read (caller must have aligned). Refills as needed.
  fileEnsureBits(rdr, 8)
  let bi = rdr.bitPos div 8
  result = cast[ptr UncheckedArray[byte]](unsafeAddr rdr.buf[0])[bi]
  rdr.bitPos += 8

proc fileAlignToByte*(rdr: var FileInflateReader) =
  rdr.bitPos = (rdr.bitPos + 7) and not 7

proc fileSkipBytes*(rdr: var FileInflateReader; n: int) =
  ## Skip n bytes (byte-aligned). Refills across buffer boundaries.
  var left = n
  while left > 0:
    let bi = rdr.bitPos div 8
    if bi >= rdr.bufLen:
      fileRefill(rdr)
      if rdr.bitPos div 8 >= rdr.bufLen:
        raise newException(FlateError, "flate: truncated input")
      continue
    let avail = min(left, rdr.bufLen - bi)
    rdr.bitPos += avail * 8
    left -= avail

proc fileDecode*(rdr: var FileInflateReader; d: HuffDec): int =
  ## Huffman decode one symbol from file stream. Fast table path when
  ## enough bits are buffered; canonical walk otherwise.
  if d.tableBits > 0:
    if rdr.bufLen * 8 - rdr.bitPos < d.tableBits:
      fileRefill(rdr)
    if rdr.bufLen * 8 - rdr.bitPos >= d.tableBits:
      let bi = rdr.bitPos div 8
      let off = rdr.bitPos mod 8
      let arr = cast[ptr UncheckedArray[byte]](unsafeAddr rdr.buf[0])
      var v: uint64 = 0
      for i in 0 ..< (off + d.tableBits + 7) div 8:
        v = v or (arr[bi + i].uint64 shl (8 * i))
      let e = d.tab[int((v shr off) and uint64(d.tabMask))]
      if e.len > 0:
        rdr.bitPos += int(e.len)
        return int(e.sym)
  var code = 0
  var first = 0
  var index = 0
  for length in 1 .. d.maxLen:
    code = (code shl 1) or fileGetBits(rdr, 1)
    let count = d.counts[length]
    if code - first < count:
      return d.symbols[index + (code - first)]
    index += count
    first = (first + count) shl 1
  raise newException(FlateError, "flate: invalid huffman code")

proc fileReadDynamicTables*(rdr: var FileInflateReader):
    tuple[lit, dist: HuffDec] =
  let hlit = fileGetBits(rdr, 5) + 257
  let hdist = fileGetBits(rdr, 5) + 1
  let hclen = fileGetBits(rdr, 4) + 4
  var clLens = newSeq[int](19)
  for i in 0 ..< hclen:
    clLens[clOrder[i]] = fileGetBits(rdr, 3)
  let cl = initHuffDec(clLens)
  let total = hlit + hdist
  var lens = newSeq[int](total)
  var i = 0
  while i < total:
    let sym = fileDecode(rdr, cl)
    case sym
    of 0 .. 15:
      lens[i] = sym
      inc i
    of 16:
      if i == 0:
        raise newException(FlateError, "flate: repeat with no previous")
      let rep = fileGetBits(rdr, 2) + 3
      for _ in 0 ..< rep:
        if i >= total:
          raise newException(FlateError, "flate: too many lengths")
        lens[i] = lens[i - 1]
        inc i
    of 17:
      let rep = fileGetBits(rdr, 3) + 3
      for _ in 0 ..< rep:
        if i >= total:
          raise newException(FlateError, "flate: too many lengths")
        lens[i] = 0
        inc i
    of 18:
      let rep = fileGetBits(rdr, 7) + 11
      for _ in 0 ..< rep:
        if i >= total:
          raise newException(FlateError, "flate: too many lengths")
        lens[i] = 0
        inc i
    else:
      raise newException(FlateError, "flate: bad code-length code")
  let lit = initHuffDec(lens[0 ..< hlit])
  let dist =
    if hdist == 1 and lens[hlit] == 0:
      initHuffDec(newSeq[int](1))
    else:
      initHuffDec(lens[hlit ..< total])
  (lit, dist)

proc inflateFileMember*(rdr: var FileInflateReader; wf: File;
    scratch: Output): tuple[bytes: int, crc: uint32] =
  ## Inflate one deflate member from file stream to `wf` with bounded
  ## memory (64KB input buffer in `rdr` + ~96KB `scratch` window).
  ## Preserves `rdr` buffer state (leftover trailer/next-header bytes stay
  ## buffered for caller). Returns (bytes, IEEE CRC32). Raises FlateError
  ## on corruption, IoError on short writes.
  ensureFixedCap(scratch, StreamBufCap)
  if scratch.len != 0:
    resetBounded(scratch)
  var crc: uint32 = 0xFFFFFFFF'u32
  var total = 0

  template needRoom(n: int) =
    if scratch.len + n > StreamBufCap:
      flushKeepWindow(scratch, wf, StreamWindowSize, crc, total)

  template maybeFlush() =
    if scratch.len >= StreamChunkSize + StreamWindowSize:
      flushKeepWindow(scratch, wf, StreamWindowSize, crc, total)

  var done = false
  while not done:
    done = fileGetBits(rdr, 1) == 1
    let btype = fileGetBits(rdr, 2)
    case btype
    of 0: # stored: copy bytes from file stream through scratch window
      fileAlignToByte(rdr)
      let length = fileGetBits(rdr, 16)
      let inv = fileGetBits(rdr, 16)
      if (length xor 0xFFFF) != inv:
        raise newException(FlateError, "flate: stored length mismatch")
      var toCopy = length
      while toCopy > 0:
        let bi = rdr.bitPos div 8
        if bi >= rdr.bufLen:
          fileRefill(rdr)
          if rdr.bitPos div 8 >= rdr.bufLen:
            raise newException(FlateError, "flate: truncated stored block")
          continue
        let avail = min(toCopy, rdr.bufLen - bi)
        needRoom(avail)
        writeBytes(scratch, addr rdr.buf[bi], avail)
        rdr.bitPos += avail * 8
        toCopy -= avail
        maybeFlush()
    of 1:
      let lit = fixedLitDec()
      let dist = fixedDistDec()
      while true:
        let sym = fileDecode(rdr, lit)
        if sym < 256:
          needRoom(1)
          putByte(scratch, byte(sym))
          maybeFlush()
        elif sym == 256:
          break
        else:
          let li = sym - 257
          if li < 0 or li > 28:
            raise newException(FlateError, "flate: bad length code")
          let length = lenBase[li] + fileGetBits(rdr, lenExtra[li])
          let dsym = fileDecode(rdr, dist)
          if dsym < 0 or dsym > 29:
            raise newException(FlateError, "flate: bad distance code")
          let distance = distBase[dsym] + fileGetBits(rdr, distExtra[dsym])
          needRoom(length)
          putMatch(scratch, distance, length)
          maybeFlush()
    of 2:
      let (lit, dist) = fileReadDynamicTables(rdr)
      while true:
        let sym = fileDecode(rdr, lit)
        if sym < 256:
          needRoom(1)
          putByte(scratch, byte(sym))
          maybeFlush()
        elif sym == 256:
          break
        else:
          let li = sym - 257
          if li < 0 or li > 28:
            raise newException(FlateError, "flate: bad length code")
          let length = lenBase[li] + fileGetBits(rdr, lenExtra[li])
          let dsym = fileDecode(rdr, dist)
          if dsym < 0 or dsym > 29:
            raise newException(FlateError, "flate: bad distance code")
          let distance = distBase[dsym] + fileGetBits(rdr, distExtra[dsym])
          needRoom(length)
          putMatch(scratch, distance, length)
          maybeFlush()
    else:
      raise newException(FlateError, "flate: reserved block type")

  flushAllToFile(scratch, wf, crc, total)
  result = (total, crc xor 0xFFFFFFFF'u32)

proc inflateFileMemberGeneric*(rdr: var FileInflateReader; wf: File;
    scratch: Output;
    update: proc (crc: uint32, p: pointer, len: int): uint32 {.nimcall.};
    initCrc: uint32): tuple[bytes: int, crc: uint32] =
  ## Checksum-generic variant of inflateFileMember for codecs with their
  ## own running checksum (zlib Adler-32). `update` folds each flushed
  ## chunk into the running value starting from `initCrc`; returns the
  ## running value un-finalized so callers apply their own finalization
  ## (gzip xors, Adler does not). Buffering, window retention and error
  ## behavior are otherwise identical to inflateFileMember.
  ensureFixedCap(scratch, StreamBufCap)
  if scratch.len != 0:
    resetBounded(scratch)
  var crc = initCrc
  var total = 0

  template needRoom(n: int) =
    if scratch.len + n > StreamBufCap:
      let toWrite = scratch.len - StreamWindowSize
      if toWrite > 0:
        crc = update(crc, outputBaseAddr(scratch), toWrite)
      total += flushKeepWindowNoCrc(scratch, wf, StreamWindowSize)

  template maybeFlush() =
    if scratch.len >= StreamChunkSize + StreamWindowSize:
      let toWrite = scratch.len - StreamWindowSize
      if toWrite > 0:
        crc = update(crc, outputBaseAddr(scratch), toWrite)
      total += flushKeepWindowNoCrc(scratch, wf, StreamWindowSize)

  var done = false
  while not done:
    done = fileGetBits(rdr, 1) == 1
    let btype = fileGetBits(rdr, 2)
    case btype
    of 0: # stored: copy bytes from file stream through scratch window
      fileAlignToByte(rdr)
      let length = fileGetBits(rdr, 16)
      let inv = fileGetBits(rdr, 16)
      if (length xor 0xFFFF) != inv:
        raise newException(FlateError, "flate: stored length mismatch")
      var toCopy = length
      while toCopy > 0:
        let bi = rdr.bitPos div 8
        if bi >= rdr.bufLen:
          fileRefill(rdr)
          if rdr.bitPos div 8 >= rdr.bufLen:
            raise newException(FlateError, "flate: truncated stored block")
          continue
        let avail = min(toCopy, rdr.bufLen - bi)
        needRoom(avail)
        writeBytes(scratch, addr rdr.buf[bi], avail)
        rdr.bitPos += avail * 8
        toCopy -= avail
        maybeFlush()
    of 1:
      let lit = fixedLitDec()
      let dist = fixedDistDec()
      while true:
        let sym = fileDecode(rdr, lit)
        if sym < 256:
          needRoom(1)
          putByte(scratch, byte(sym))
          maybeFlush()
        elif sym == 256:
          break
        else:
          let li = sym - 257
          if li < 0 or li > 28:
            raise newException(FlateError, "flate: bad length code")
          let length = lenBase[li] + fileGetBits(rdr, lenExtra[li])
          let dsym = fileDecode(rdr, dist)
          if dsym < 0 or dsym > 29:
            raise newException(FlateError, "flate: bad distance code")
          let distance = distBase[dsym] + fileGetBits(rdr, distExtra[dsym])
          needRoom(length)
          putMatch(scratch, distance, length)
          maybeFlush()
    of 2:
      let (lit, dist) = fileReadDynamicTables(rdr)
      while true:
        let sym = fileDecode(rdr, lit)
        if sym < 256:
          needRoom(1)
          putByte(scratch, byte(sym))
          maybeFlush()
        elif sym == 256:
          break
        else:
          let li = sym - 257
          if li < 0 or li > 28:
            raise newException(FlateError, "flate: bad length code")
          let length = lenBase[li] + fileGetBits(rdr, lenExtra[li])
          let dsym = fileDecode(rdr, dist)
          if dsym < 0 or dsym > 29:
            raise newException(FlateError, "flate: bad distance code")
          let distance = distBase[dsym] + fileGetBits(rdr, distExtra[dsym])
          needRoom(length)
          putMatch(scratch, distance, length)
          maybeFlush()
    else:
      raise newException(FlateError, "flate: reserved block type")

  let tail = scratch.len
  if tail > 0:
    crc = update(crc, outputBaseAddr(scratch), tail)
  total += flushAllNoCrc(scratch, wf)
  result = (total, crc)

proc inflateAll*(data: string): string =
  ## Convenience: decompress a raw DEFLATE stream to a fresh string.
  let dst = newOutput()
  if data.len > 0:
    let inp = openInputString(data)
    inflateInto(inp, dst)
  takeOwned(dst)

# ---------- bit writer (LSB-first, into reusable Output) ----------

type BitWriter = object
  dst: Output
  acc: uint32
  nbits: int

proc writeBits(w: var BitWriter; code, n: int) {.inline.} =
  w.acc = w.acc or (code.uint32 shl w.nbits)
  w.nbits += n
  while w.nbits >= 8:
    putByte(w.dst, byte(w.acc and 0xFF))
    w.acc = w.acc shr 8
    w.nbits -= 8

proc flushBits(w: var BitWriter) {.inline.} =
  if w.nbits > 0:
    putByte(w.dst, byte(w.acc and 0xFF))
    w.acc = 0
    w.nbits = 0

proc reverseBits(code, n: int): int =
  for i in 0 ..< n:
    if (code and (1 shl i)) != 0:
      result = result or (1 shl (n - 1 - i))

proc canonicalEncodeCodes(lens: openArray[int]): seq[tuple[code, len: int]] =
  var count = newSeq[int](17)
  for l in lens:
    if l > 0:
      if l > 16:
        raise newException(FlateError, "flate: code too long")
      count[l] += 1
  var next = newSeq[int](17)
  var code = 0
  for bits in 1 .. 16:
    code = (code + count[bits - 1]) shl 1
    next[bits] = code
  result = newSeq[tuple[code, len: int]](lens.len)
  for sym, l in lens:
    if l > 0:
      result[sym] = (reverseBits(next[l], l), l)
      next[l] += 1

proc fixedLitEnc(): seq[tuple[code, len: int]] =
  canonicalEncodeCodes(fixedLitLengths())
proc fixedDistEnc(): seq[tuple[code, len: int]] =
  canonicalEncodeCodes(fixedDistLengths())

# ---------- LZ77 matcher (hash chains) ----------

const
  windowSize = 32768
  minMatchLen = 3
  maxMatchLen = 258
  hashBits = 15
  hashSize = 1 shl hashBits
  hash4Bits = 16
  hash4Size = 1 shl hash4Bits
  maxChainLen = 256
  # Uncompressed bytes per emitted block (RFC 1951 3.2.3: BFINAL=0 on
  # every block but the last). Larger blocks amortize the dynamic
  # Huffman header; tables reset per block, same as
  # DeflateStream.writeDeflate.
  deflateBlockSize = 262144

proc hash3(p: pointer; pos: int): int {.inline.} =
  ## Multiplicative mix of the 3 bytes (Knuth), top hashBits bits.
  ## Better distributed than xor-shift folds for text trigrams, so
  ## chains contain fewer false candidates. Reads exactly 3 bytes.
  let b = cast[ptr UncheckedArray[byte]](p)
  let v = b[pos].uint32 or (b[pos + 1].uint32 shl 8) or
    (b[pos + 2].uint32 shl 16)
  int(((v * 2654435761'u32) shr (32 - hashBits)) and
    uint32(hashSize - 1))

proc hash4(p: pointer; pos: int): int {.inline.} =
  ## Multiplicative mix of 4 bytes (libdeflate-style len>=4 chains).
  let v = load32At(cast[ptr UncheckedArray[byte]](p), pos)
  int(((v * 2654435761'u32) shr (32 - hash4Bits)) and
    uint32(hash4Size - 1))

proc buildLenSymTable(): array[maxMatchLen + 1, int] =
  for length in minMatchLen .. maxMatchLen:
    if length == 258:
      result[length] = 285
    else:
      var li = 0
      while li < 28 and length >= lenBase[li + 1]:
        inc li
      result[length] = 257 + li

proc buildDistSymTable(): array[windowSize + 1, int] =
  for dist in 1 .. windowSize:
    var di = 0
    while di < 29 and dist >= distBase[di + 1]:
      inc di
    result[dist] = di

const
  lenSymTable = buildLenSymTable()
    ## Length -> literal/length code (257..285), O(1) per token.
  distSymTable = buildDistSymTable()
    ## Distance -> distance code (0..29), O(1) per token.

proc lengthCode(length: int): tuple[code, extra, extraBits: int] {.inline.} =
  let li = lenSymTable[length] - 257
  (257 + li, length - lenBase[li], lenExtra[li])

proc distCode(dist: int): tuple[code, extra, extraBits: int] {.inline.} =
  let di = distSymTable[dist]
  (di, dist - distBase[di], distExtra[di])

type DeflateToken = object
  length: int32 ## 0 = literal (byte in `lit`), else match length 3..258
  dist: int32
  lit: byte

type DeflateParams = object
  maxChain: int
  lazy: bool
  niceLen: int ## stop chain search early once a match reaches this length

func normalizeDeflateLevel(level: int): int {.inline.} =
  ## Level 0 (or negative) means the default, above 9 clamps to 9.
  if level <= 0: 6 elif level > 9: 9 else: level

func deflateParamsFor(level: int): DeflateParams =
  case normalizeDeflateLevel(level)
  of 1: DeflateParams(maxChain: 4, lazy: false, niceLen: 32)
  of 2: DeflateParams(maxChain: 8, lazy: false, niceLen: 64)
  of 3: DeflateParams(maxChain: 16, lazy: true, niceLen: 32)
  of 4: DeflateParams(maxChain: 24, lazy: true, niceLen: 32)
  of 5: DeflateParams(maxChain: 32, lazy: true, niceLen: 32)
  of 6: DeflateParams(maxChain: 64, lazy: true, niceLen: 16)
  of 7: DeflateParams(maxChain: 128, lazy: true, niceLen: 64)
  of 8: DeflateParams(maxChain: 192, lazy: true, niceLen: 128)
  else: DeflateParams(maxChain: 256, lazy: true, niceLen: 258)

const windowMask = windowSize - 1

proc matchLen(a, b: pointer; maxLen: int; startLen = 0): int {.inline.} =
  ## Length of longest common prefix up to maxLen: word-at-a-time
  ## compare; the first differing word resolves via xor + ctz
  ## (little-endian byte order), byte tail for the final <8 bytes.
  ## `startLen` bytes are already verified equal by the caller.
  let aa = cast[ptr UncheckedArray[byte]](a)
  let bb = cast[ptr UncheckedArray[byte]](b)
  var ln = startLen
  while ln + 8 <= maxLen:
    let x = load64At(aa, ln) xor load64At(bb, ln)
    if x != 0:
      return ln + (cCtzll(x).int div 8)
    ln += 8
  while ln < maxLen and aa[ln] == bb[ln]:
    inc ln
  ln

{.push checks: off.}
proc tokenizeBlock(bp: pointer; total: int;
    heads3, heads4, prev: var seq[int32];
    params: DeflateParams; tokens: var seq[DeflateToken]) =
  ## LZ77-tokenize one block [bp, bp+total), libdeflate-style dual
  ## matchfinder: `heads3` holds the latest position per 3-byte hash
  ## (length-3 matches), `heads4`/`prev` are hash chains over 4-byte
  ## hashes for length>=4 matches (prev is a circular predecessor
  ## ring; stale entries fail the window check, every emitted match
  ## is byte-verified by construction). Tables are caller-owned and
  ## reset per block by the caller. Lazy levels compare pos+1 first.
  tokens.setLen(0)
  let b = cast[ptr UncheckedArray[byte]](bp)
  template insertPos(p: int) =
    if p + 3 < total:
      # One load32 feeds both hashes (hash3 uses its low 3 bytes).
      let v = load32At(b, p)
      heads3[int((((v and 0xFFFFFF'u32) * 2654435761'u32) shr
        (32 - hashBits)) and uint32(hashSize - 1))] = p.int32
      let h4 = int(((v * 2654435761'u32) shr (32 - hash4Bits)) and
        uint32(hash4Size - 1))
      prev[p and windowMask] = heads4[h4]
      heads4[h4] = p.int32
    elif p + 2 < total:
      heads3[hash3(bp, p)] = p.int32
  template insertInside(start: int; length: int) =
    ## Insert positions inside a committed match. Long matches only
    ## insert their head (future matches rarely start deep inside a
    ## long match, and the match source positions are already in the
    ## tables) plus the last two positions.
    if length <= 64:
      for p in (start + 1) ..< (start + length):
        insertPos(p)
    else:
      for p in (start + 1) ..< (start + 33):
        insertPos(p)
      insertPos(start + length - 2)
      insertPos(start + length - 1)
  template search(p: int; bestLen, bestDist: var int; budget: int;
      floorLen = 0) =
    ## Find the longest match at p exceeding floorLen (the lazy
    ## lookahead passes the current match length: candidates then
    ## must beat it, which makes the filters below reject almost
    ## everything without a full match extension).
    bestLen = floorLen
    bestDist = 0
    if p + 2 < total:
      let maxLen = min(maxMatchLen, total - p)
      let wide = p + 3 < total
      let v32 = if wide: load32At(b, p) else: 0'u32
      if floorLen < 3:
        # Length-3 candidate: latest position with the same 3 bytes.
        let h3 = if wide:
            int((((v32 and 0xFFFFFF'u32) * 2654435761'u32) shr
              (32 - hashBits)) and uint32(hashSize - 1))
          else:
            hash3(bp, p)
        let cand3 = heads3[h3].int
        if cand3 >= 0 and p - cand3 <= windowSize:
          let eq3 =
            if p + 3 < total:
              (load32At(b, cand3) and 0xFFFFFF'u32) ==
                (load32At(b, p) and 0xFFFFFF'u32)
            else:
              b[cand3] == b[p] and b[cand3 + 1] == b[p + 1] and
                b[cand3 + 2] == b[p + 2]
          if eq3:
            bestLen = 3
            bestDist = p - cand3
      if wide:
        # Length>=4 chain: candidates share a 4-byte hash; to beat
        # bestLen a candidate must also share the 4 bytes ending at
        # offset bestLen (bounds: cand+bestLen < total and
        # p+bestLen < p+maxLen <= total when bestLen < maxLen).
        var cand = heads4[int(((v32 * 2654435761'u32) shr
          (32 - hash4Bits)) and uint32(hash4Size - 1))].int
        var chain = budget
        while cand >= 0 and p - cand <= windowSize and chain > 0:
          let plausible =
            if bestLen < 4:
              load32At(b, cand) == load32At(b, p)
            elif bestLen < maxLen:
              load32At(b, cand) == load32At(b, p) and
                load32At(b, cand + bestLen - 3) ==
                  load32At(b, p + bestLen - 3)
            else:
              false
          if plausible:
            let ln = matchLen(cast[pointer](cast[int](bp) + cand),
              cast[pointer](cast[int](bp) + p), maxLen, 4)
            if ln > bestLen:
              bestLen = ln
              bestDist = p - cand
              if ln >= params.niceLen or ln == maxLen:
                break
              # Good-match cut: once a solid match is in hand, only
              # a few more candidates are worth checking.
              if bestLen >= 16 and chain > 16:
                chain = 16
          cand = prev[cand and windowMask].int
          dec chain
  var pos = 0
  while pos < total:
    var bestLen, bestDist: int
    search(pos, bestLen, bestDist, params.maxChain)
    insertPos(pos)
    if bestLen >= minMatchLen and params.lazy and pos + 1 < total:
      var len2, dist2: int
      # Lookahead search with a shrunk budget (libdeflate-style): an
      # approximate len2 is enough to decide the lazy step, and only
      # matches beating the current bestLen matter.
      search(pos + 1, len2, dist2, max(4, params.maxChain div 4), bestLen)
      if len2 > bestLen:
        # One lazy step: literal here, then commit the better match
        # at pos+1 immediately (no duplicate re-search of pos+1).
        tokens.add(DeflateToken(lit: b[pos]))
        inc pos
        insertPos(pos)
        tokens.add(DeflateToken(length: len2.int32, dist: dist2.int32))
        insertInside(pos, len2)
        pos += len2
        continue
    if bestLen >= minMatchLen:
      tokens.add(DeflateToken(length: bestLen.int32, dist: bestDist.int32))
      insertInside(pos, bestLen)
      pos += bestLen
    else:
      tokens.add(DeflateToken(lit: b[pos]))
      inc pos

{.pop.}

# ---------- length-limited Huffman codes (package-merge) ----------

type PmNode = object
  weight: int64
  sym: int32    ## >= 0: leaf for this symbol; -1: package
  left, right: int32

proc cmpLeaf(a, b: tuple[w: int64, sym: int]): int =
  result = cmp(a.w, b.w)
  if result == 0:
    result = cmp(a.sym, b.sym)

proc limitedCodeLengths(freqs: openArray[int]; maxBits: int): seq[int] =
  result = newSeq[int](freqs.len)
  var leaves: seq[tuple[w: int64, sym: int]] = @[]
  for sym, f in freqs:
    if f > 0:
      leaves.add((f.int64, sym))
  if leaves.len == 0:
    return
  if leaves.len == 1:
    result[leaves[0].sym] = 1
    return
  leaves.sort(cmpLeaf)
  let n = leaves.len
  var nodes: seq[PmNode] = @[]
  proc addNode(weight: int64; sym, left, right: int32): int32 =
    result = nodes.len.int32
    nodes.add(PmNode(weight: weight, sym: sym, left: left, right: right))
  var prevList: seq[int32] = @[]
  for (w, sym) in leaves:
    prevList.add(addNode(w, sym.int32, -1, -1))
  for _ in 2 .. maxBits:
    var packages: seq[int32] = @[]
    var i = 0
    while i + 1 < prevList.len:
      let a = nodes[prevList[i]]
      let b = nodes[prevList[i + 1]]
      packages.add(addNode(a.weight + b.weight, -1,
        prevList[i], prevList[i + 1]))
      i += 2
    var fresh: seq[int32] = @[]
    for (w, sym) in leaves:
      fresh.add(addNode(w, sym.int32, -1, -1))
    var merged: seq[int32] = @[]
    var a, bb = 0
    while a < fresh.len or bb < packages.len:
      if bb >= packages.len or
          (a < fresh.len and nodes[fresh[a]].weight <= nodes[packages[bb]].weight):
        merged.add(fresh[a])
        inc a
      else:
        merged.add(packages[bb])
        inc bb
    prevList = merged
  var counts = newSeq[int](nodes.len)
  let take = min(2 * n - 2, prevList.len)
  for i in 0 ..< take:
    counts[prevList[i]] += 1
  for id in countdown(nodes.len - 1, 0):
    let c = counts[id]
    if c == 0:
      continue
    let nd = nodes[id]
    if nd.sym >= 0:
      result[nd.sym] += c
    else:
      counts[nd.left] += c
      counts[nd.right] += c


proc ensureTwoSymbolFreq(freqs: var seq[int]) =
  ## DEFLATE alphabets in a dynamic header must have at least two
  ## codes for decoders to accept the code as complete; when exactly
  ## one symbol is used, give a dummy symbol frequency 1 as well.
  var used = -1
  var count = 0
  for sym, f in freqs:
    if f > 0:
      used = sym
      inc count
  if count == 1:
    freqs[(used + 1) mod freqs.len] = max(freqs[(used + 1) mod freqs.len], 1)

# ---------- block emission ----------

type ClToken = object
  sym: int
  extra: int
  extraBits: int

proc emitEmptyFixed(w: var BitWriter; flc: openArray[tuple[code, len: int]];
    isFinal: bool) {.inline.} =
  w.writeBits(if isFinal: 1 else: 0, 1) # BFINAL
  w.writeBits(1, 2) # BTYPE fixed
  let (ecode, elen) = flc[256]
  w.writeBits(ecode, elen)

proc emitStoredBlock(w: var BitWriter; bp: pointer; total: int;
    isFinal: bool) =
  ## Stored (uncompressed) blocks, at most 65535 bytes each.
  var off = 0
  while true:
    let n = min(total - off, 65535)
    let fin = isFinal and off + n >= total
    w.writeBits(if fin: 1 else: 0, 1) # BFINAL
    w.writeBits(0, 2) # BTYPE stored
    w.flushBits() # align to byte boundary before LEN
    putByte(w.dst, byte(n and 0xFF))
    putByte(w.dst, byte((n shr 8) and 0xFF))
    putByte(w.dst, byte((not n) and 0xFF))
    putByte(w.dst, byte(((not n) shr 8) and 0xFF))
    if n > 0:
      w.dst.writeBytes(cast[pointer](cast[int](bp) + off), n)
    off += n
    if off >= total:
      break

proc emitToken(w: var BitWriter; tok: DeflateToken;
    litCodes, distCodes: openArray[tuple[code, len: int]]) {.inline.} =
  if tok.length == 0:
    let (code, len) = litCodes[tok.lit.int]
    w.writeBits(code, len)
  else:
    let (lc, lextra, lebits) = lengthCode(tok.length.int)
    let (dc, dextra, debits) = distCode(tok.dist.int)
    let (lcode, llen) = litCodes[lc]
    w.writeBits(lcode, llen)
    if lebits > 0:
      w.writeBits(lextra, lebits)
    let (dcode, dlen) = distCodes[dc]
    w.writeBits(dcode, dlen)
    if debits > 0:
      w.writeBits(dextra, debits)

proc emitFixedTokens(w: var BitWriter; tokens: openArray[DeflateToken];
    flc, fdc: openArray[tuple[code, len: int]]; isFinal: bool) =
  w.writeBits(if isFinal: 1 else: 0, 1) # BFINAL
  w.writeBits(1, 2) # BTYPE fixed
  for tok in tokens:
    emitToken(w, tok, flc, fdc)
  let (ecode, elen) = flc[256]
  w.writeBits(ecode, elen)

type DynHeader = object
  hlit: int
  hdist: int
  hclen: int
  clCodes: seq[tuple[code, len: int]]
  clTokens: seq[ClToken]
  headerBits: int
  litCodes: seq[tuple[code, len: int]]
  distCodes: seq[tuple[code, len: int]]

proc buildDynamicHeader(litLens, distLens: openArray[int]): DynHeader =
  var hlit = 257
  for i in 0 ..< litLens.len:
    if litLens[i] > 0:
      hlit = max(hlit, i + 1)
  var hdist = 1
  for i in 0 ..< distLens.len:
    if distLens[i] > 0:
      hdist = max(hdist, i + 1)
  var lens: seq[int] = @[]
  for i in 0 ..< hlit:
    lens.add(litLens[i])
  for i in 0 ..< hdist:
    lens.add(distLens[i])
  # Run-length encode the code lengths (16 = repeat prev 3..6,
  # 17 = zero 3..10, 18 = zero 11..138); greedy, not optimal, valid.
  var tokens: seq[ClToken] = @[]
  var i = 0
  while i < lens.len:
    let s = lens[i]
    var run = 1
    while i + run < lens.len and lens[i + run] == s:
      inc run
    if s == 0:
      var r = run
      while r >= 11:
        let take = min(r, 138)
        tokens.add(ClToken(sym: 18, extra: take - 11, extraBits: 7))
        r -= take
      if r >= 3:
        tokens.add(ClToken(sym: 17, extra: r - 3, extraBits: 3))
        r = 0
      for _ in 0 ..< r:
        tokens.add(ClToken(sym: 0))
    else:
      tokens.add(ClToken(sym: s))
      var r = run - 1
      while r >= 3:
        let take = min(r, 6)
        tokens.add(ClToken(sym: 16, extra: take - 3, extraBits: 2))
        r -= take
      for _ in 0 ..< r:
        tokens.add(ClToken(sym: s))
    i += run
  var clFreq = newSeq[int](19)
  for t in tokens:
    clFreq[t.sym] += 1
  ensureTwoSymbolFreq(clFreq)
  let clLens = limitedCodeLengths(clFreq, 7)
  let clCodes = canonicalEncodeCodes(clLens)
  var hclen = 4
  for idx in 0 ..< clOrder.len:
    if clLens[clOrder[idx]] > 0:
      hclen = max(hclen, idx + 1)
  var headerBits = 3 + 5 + 5 + 4 + 3 * hclen
  for t in tokens:
    headerBits += clCodes[t.sym].len + t.extraBits
  DynHeader(hlit: hlit, hdist: hdist, hclen: hclen, clCodes: clCodes,
    clTokens: tokens, headerBits: headerBits,
    litCodes: canonicalEncodeCodes(litLens),
    distCodes: canonicalEncodeCodes(distLens))

proc emitDynamicTokens(w: var BitWriter; tokens: openArray[DeflateToken];
    hdr: DynHeader; isFinal: bool) =
  w.writeBits(if isFinal: 1 else: 0, 1) # BFINAL
  w.writeBits(2, 2) # BTYPE dynamic
  w.writeBits(hdr.hlit - 257, 5)
  w.writeBits(hdr.hdist - 1, 5)
  w.writeBits(hdr.hclen - 4, 4)
  for i in 0 ..< hdr.hclen:
    w.writeBits(hdr.clCodes[clOrder[i]].len, 3)
  for t in hdr.clTokens:
    let (code, len) = hdr.clCodes[t.sym]
    w.writeBits(code, len)
    if t.extraBits > 0:
      w.writeBits(t.extra, t.extraBits)
  for tok in tokens:
    emitToken(w, tok, hdr.litCodes, hdr.distCodes)
  let (ecode, elen) = hdr.litCodes[256]
  w.writeBits(ecode, elen)

proc emitBestBlock(bp: pointer; total: int;
    heads3, heads4, prev: var seq[int32];
    tokens: var seq[DeflateToken]; w: var BitWriter;
    flc, fdc: openArray[tuple[code, len: int]];
    params: DeflateParams; isFinal: bool) =
  ## Tokenize one block, then emit whichever of fixed / dynamic /
  ## stored is cheapest in exact bit cost (dynamic only when the block
  ## contains at least one match).
  tokenizeBlock(bp, total, heads3, heads4, prev, params, tokens)
  if total == 0:
    emitEmptyFixed(w, flc, isFinal)
    return
  var litFreq = newSeq[int](286)
  var distFreq = newSeq[int](30)
  litFreq[256] = 1 # end-of-block
  for tok in tokens:
    if tok.length == 0:
      litFreq[tok.lit.int] += 1
    else:
      litFreq[lengthCode(tok.length.int).code] += 1
      distFreq[distCode(tok.dist.int).code] += 1
  var fixedBits = 3 + flc[256].len
  for tok in tokens:
    if tok.length == 0:
      fixedBits += flc[tok.lit.int].len
    else:
      let (lc, _, lebits) = lengthCode(tok.length.int)
      let (dc, _, debits) = distCode(tok.dist.int)
      fixedBits += flc[lc].len + lebits + fdc[dc].len + debits
  var distUsed = 0
  for f in distFreq:
    if f > 0:
      inc distUsed
  if distUsed > 0:
    ensureTwoSymbolFreq(distFreq)
    let litLens = limitedCodeLengths(litFreq, 15)
    let distLens = limitedCodeLengths(distFreq, 15)
    let hdr = buildDynamicHeader(litLens, distLens)
    var dynBits = hdr.headerBits + hdr.litCodes[256].len
    for tok in tokens:
      if tok.length == 0:
        dynBits += hdr.litCodes[tok.lit.int].len
      else:
        let (lc, _, lebits) = lengthCode(tok.length.int)
        let (dc, _, debits) = distCode(tok.dist.int)
        dynBits += hdr.litCodes[lc].len + lebits +
          hdr.distCodes[dc].len + debits
    if dynBits < fixedBits:
      emitDynamicTokens(w, tokens, hdr, isFinal)
      return
  # Stored: payload bytes plus per-65535-byte LEN/NLEN + alignment.
  let storedBits = total * 8 + 40 * ((total + 65534) div 65535) + 7
  if storedBits < fixedBits:
    emitStoredBlock(w, bp, total, isFinal)
    return
  emitFixedTokens(w, tokens, flc, fdc, isFinal)

proc deflateInto*(inp: Input; output: Output; level = 6) =
  ## Compress the remaining input bytes. Blocks of up to
  ## `deflateBlockSize` bytes; each block independently chooses
  ## fixed/dynamic Huffman or stored by exact bit cost, with matches
  ## never crossing a block boundary (the streaming writer shares the
  ## rule). `level` selects matcher effort: 1 fastest greedy ..
  ## 9 slowest lazy; 0 (or negative) means the default 6.
  let params = deflateParamsFor(level)
  let flc = fixedLitEnc()
  let fdc = fixedDistEnc()
  let base = basePointer(inp)
  let total = remaining(inp)
  var w = BitWriter(dst: output)
  let start = inputPos(inp)
  let bp = cast[pointer](cast[int](base) + start)
  var heads3 = newSeq[int32](hashSize)
  var heads4 = newSeq[int32](hash4Size)
  var prev = newSeq[int32](windowSize)
  var tokens: seq[DeflateToken] = @[]
  if total == 0:
    emitEmptyFixed(w, flc, true)
    w.flushBits()
    return
  var off = 0
  while off < total:
    let n = min(deflateBlockSize, total - off)
    for i in 0 ..< heads3.len:
      heads3[i] = -1
    for i in 0 ..< heads4.len:
      heads4[i] = -1
    for i in 0 ..< prev.len:
      prev[i] = -1
    emitBestBlock(cast[pointer](cast[int](bp) + off), n, heads3, heads4, prev,
      tokens, w, flc, fdc, params, off + n == total)
    off += n
  seek(inp, start + total)
  w.flushBits()


# ---------- streaming deflate writer ----------

type DeflateStream* = object
  ## Stateful compressor. `open` once, `write` any number of
  ## chunks (each becomes one non-final block — matches never cross a chunk
  ## boundary), then `finish`. Tables allocate on first `open` and are reused
  ## across `reset`, so a thread-local stream compresses unit after unit with
  ## no steady-state allocations. `level` selects matcher effort
  ## (see `deflateInto`); 0 means the default 6.
  bw: BitWriter
  flc, fdc: seq[tuple[code, len: int]]
  heads3, heads4, prev: seq[int32]
  tokens: seq[DeflateToken]
  level: int

proc clearTables(s: var DeflateStream) {.inline.} =
  for i in 0 ..< s.heads3.len:
    s.heads3[i] = -1
  for i in 0 ..< s.heads4.len:
    s.heads4[i] = -1
  for i in 0 ..< s.prev.len:
    s.prev[i] = -1

proc openDeflateStream*(s: var DeflateStream; output: Output; level = 6) =
  ## Start a new stream into `output`, allocating tables on first use.
  if s.flc.len == 0:
    s.flc = fixedLitEnc()
    s.fdc = fixedDistEnc()
    s.heads3 = newSeq[int32](hashSize)
    s.heads4 = newSeq[int32](hash4Size)
    s.prev = newSeq[int32](windowSize)
  s.clearTables()
  s.level = normalizeDeflateLevel(level)
  s.bw = BitWriter(dst: output, acc: 0, nbits: 0)

func deflateTablesReady*(s: DeflateStream): bool {.inline.} =
  ## True once `openDeflateStream` has allocated the tables (they persist
  ## for reuse across streams; lets wrappers pick open vs reset).
  s.flc.len > 0

proc resetDeflateStream*(s: var DeflateStream; output: Output;
    level = 0) {.inline.} =
  ## Start a new stream into `output`, reusing already-allocated tables.
  ## Call `openDeflateStream` first (it allocates on first use).
  ## `level` 0 keeps the level set by `openDeflateStream`; any other
  ## value (normalized) replaces it.
  s.clearTables()
  if level != 0:
    s.level = normalizeDeflateLevel(level)
  s.bw = BitWriter(dst: output, acc: 0, nbits: 0)

proc writeDeflate*(s: var DeflateStream; p: pointer; n: int) =
  ## Emit one non-final block over `[p, p+n)`. Empty writes are no-ops.
  if n <= 0:
    return
  s.clearTables()
  emitBestBlock(p, n, s.heads3, s.heads4, s.prev, s.tokens, s.bw, s.flc, s.fdc,
    deflateParamsFor(s.level), false)

proc writeDeflate*(s: var DeflateStream; data: openArray[byte]) {.inline.} =
  ## View overload: no copy, the bytes are read straight from the caller.
  if data.len > 0:
    s.writeDeflate(unsafeAddr data[0], data.len)

proc finishDeflate*(s: var DeflateStream) =
  ## Close the stream: an empty final block, then pad to the byte boundary.
  s.bw.writeBits(1, 1) # BFINAL
  s.bw.writeBits(1, 2) # BTYPE fixed
  let (ecode, elen) = s.flc[256]
  s.bw.writeBits(ecode, elen)
  s.bw.flushBits()

proc flushDeflate*(s: var DeflateStream) =
  ## Sync flush (zlib Z_SYNC_FLUSH semantics): terminate the current
  ## block sequence with an empty stored block and align to a byte
  ## boundary, so a streaming inflater can decode everything written
  ## so far and resume cleanly at the next chunk. Call after
  ## `writeDeflate` (which ends at a block boundary). The stream stays
  ## open; `finishDeflate` still closes it later.
  s.bw.writeBits(0, 1) # BFINAL = 0
  s.bw.writeBits(0, 2) # BTYPE = 00 (stored)
  s.bw.flushBits()     # align to byte boundary
  putByte(s.bw.dst, 0)     # LEN = 0 (LE)
  putByte(s.bw.dst, 0)
  putByte(s.bw.dst, 0xFF)  # NLEN = ~LEN (LE)
  putByte(s.bw.dst, 0xFF)

proc deflateFixed*(data: string): string =
  ## Convenience: compress to a fresh string.
  let dst = newOutput(data.len div 2 + 64)
  let inp = openInputString(data)
  deflateInto(inp, dst)
  takeOwned(dst)
