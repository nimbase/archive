## Zstandard format backend, spec 0.4.8 (pure Nim, no C bindings).
##
## Own frame/block parser, FSE and Huffman entropy codecs, xxHash64
## checksums, LZ match finder and sequence encoder. Works on
## `Input`/`Output`: zero-copy in, reusable output buffers, no stream
## objects. Raw-content and formatted dictionaries are supported
## in both directions.
##
## Decoder accepts the full wire format (raw/RLE/compressed blocks,
## Huffman and treeless literals, predefined/RLE/FSE/repeat sequence
## tables, skippable and concatenated frames, dictionaries).
## Encoder emits single frames with Huffman literals and per-block
## FSE sequence tables, with treeless/repeat table reuse across
## blocks within a frame when that is cheaper.

import ./io
from std/os import removeFile

type ZstdError* = object of CatchableError

const
  zstdMagic* = 0xFD2FB528'u32 ## LE bytes 28 B5 2F FD
  zstdSkipLo* = 0x184D2A50'u32
  zstdSkipHi* = 0x184D2A5F'u32
  zstdBlockMax* = 128 * 1024
  zstdMaxOffCode* = 31
  zstdDefaultLevel* = 3
  zstdMaxLevel* = 22
  zstdMaxWindowDefault* = 64 * 1024 * 1024
  zstdMaxOutDefault* = 4'i64 * 1024 * 1024 * 1024

# ---------- xxHash64 (seed 0), scalar + streaming ----------

const
  xxP1 = 0x9E3779B185EBCA87'u64
  xxP2 = 0xC2B2AE3D27D4EB4F'u64
  xxP3 = 0x165667B19E3779F9'u64
  xxP4 = 0x85EBCA77C2B2AE63'u64
  xxP5 = 0x27D4EB2F165667C5'u64

proc rotl64(x: uint64; r: int): uint64 {.inline.} =
  (x shl r) or (x shr (64 - r))

proc xxRound(acc, v: uint64): uint64 {.inline.} =
  rotl64(acc + v * xxP2, 31) * xxP1

proc xxMerge(acc, v: uint64): uint64 {.inline.} =
  (acc xor xxRound(0, v)) * xxP1 + xxP4

proc u64leAt(p: pointer; off: int): uint64 {.inline.} =
  let b = cast[ptr UncheckedArray[byte]](p)
  b[off].uint64 or (b[off + 1].uint64 shl 8) or
    (b[off + 2].uint64 shl 16) or (b[off + 3].uint64 shl 24) or
    (b[off + 4].uint64 shl 32) or (b[off + 5].uint64 shl 40) or
    (b[off + 6].uint64 shl 48) or (b[off + 7].uint64 shl 56)

proc u32leAt(p: pointer; off: int): uint32 {.inline.} =
  let b = cast[ptr UncheckedArray[byte]](p)
  b[off].uint32 or (b[off + 1].uint32 shl 8) or
    (b[off + 2].uint32 shl 16) or (b[off + 3].uint32 shl 24)

proc xxh64*(p: pointer; length: int; seed = 0'u64): uint64 =
  ## Standard one-shot xxHash64. Safe on empty input (no dereference).
  var h: uint64
  var i = 0
  if length >= 32:
    var v1 = seed + xxP1 + xxP2
    var v2 = seed + xxP2
    var v3 = seed
    var v4 = seed - xxP1
    while i + 32 <= length:
      v1 = xxRound(v1, u64leAt(p, i)); i += 8
      v2 = xxRound(v2, u64leAt(p, i)); i += 8
      v3 = xxRound(v3, u64leAt(p, i)); i += 8
      v4 = xxRound(v4, u64leAt(p, i)); i += 8
    h = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18)
    h = xxMerge(h, v1)
    h = xxMerge(h, v2)
    h = xxMerge(h, v3)
    h = xxMerge(h, v4)
  else:
    h = seed + xxP5
  h += length.uint64
  while i + 8 <= length:
    h = rotl64(h xor xxRound(0, u64leAt(p, i)), 27) * xxP1 + xxP4
    i += 8
  if i + 4 <= length:
    h = rotl64(h xor (u32leAt(p, i).uint64 * xxP1), 23) * xxP2 + xxP3
    i += 4
  let b = cast[ptr UncheckedArray[byte]](p)
  while i < length:
    h = rotl64(h xor (b[i].uint64 * xxP5), 11) * xxP1
    inc i
  h = (h xor (h shr 33)) * xxP2
  h = (h xor (h shr 29)) * xxP3
  h xor (h shr 32)

proc xxh64*(data: string; seed = 0'u64): uint64 =
  if data.len == 0:
    xxh64(nil, 0, seed)
  else:
    xxh64(unsafeAddr data[0], data.len, seed)

type Xxh64State* = object
  ## Streaming xxHash64: init once, update per chunk, digest at end.
  v1, v2, v3, v4, total: uint64
  mem: array[32, byte]
  memSize: int

proc xxInit*(s: var Xxh64State; seed = 0'u64) =
  s.v1 = seed + xxP1 + xxP2
  s.v2 = seed + xxP2
  s.v3 = seed
  s.v4 = seed - xxP1
  s.total = 0
  s.memSize = 0

proc xxUpdate*(s: var Xxh64State; p: pointer; length: int) =
  if length <= 0:
    return
  let b = cast[ptr UncheckedArray[byte]](p)
  var i = 0
  s.total += length.uint64
  if s.memSize + length < 32:
    for j in 0 ..< length:
      s.mem[s.memSize + j] = b[j]
    s.memSize += length
    return
  if s.memSize > 0:
    let fill = 32 - s.memSize
    for j in 0 ..< fill:
      s.mem[s.memSize + j] = b[j]
    let mp = unsafeAddr s.mem[0]
    s.v1 = xxRound(s.v1, u64leAt(mp, 0))
    s.v2 = xxRound(s.v2, u64leAt(mp, 8))
    s.v3 = xxRound(s.v3, u64leAt(mp, 16))
    s.v4 = xxRound(s.v4, u64leAt(mp, 24))
    i = fill
    s.memSize = 0
  while i + 32 <= length:
    s.v1 = xxRound(s.v1, u64leAt(p, i)); i += 8
    s.v2 = xxRound(s.v2, u64leAt(p, i)); i += 8
    s.v3 = xxRound(s.v3, u64leAt(p, i)); i += 8
    s.v4 = xxRound(s.v4, u64leAt(p, i)); i += 8
  while i < length:
    s.mem[s.memSize] = b[i]
    inc s.memSize
    inc i

proc xxDigest*(s: Xxh64State): uint64 =
  var h: uint64
  if s.total >= 32:
    h = rotl64(s.v1, 1) + rotl64(s.v2, 7) +
      rotl64(s.v3, 12) + rotl64(s.v4, 18)
    h = xxMerge(h, s.v1)
    h = xxMerge(h, s.v2)
    h = xxMerge(h, s.v3)
    h = xxMerge(h, s.v4)
  else:
    h = s.v3 + xxP5 # v3 holds seed while total < 32
  h += s.total
  let mp = unsafeAddr s.mem[0]
  var i = 0
  while i + 8 <= s.memSize:
    h = rotl64(h xor xxRound(0, u64leAt(mp, i)), 27) * xxP1 + xxP4
    i += 8
  if i + 4 <= s.memSize:
    h = rotl64(h xor (u32leAt(mp, i).uint64 * xxP1), 23) * xxP2 + xxP3
    i += 4
  while i < s.memSize:
    h = rotl64(h xor (s.mem[i].uint64 * xxP5), 11) * xxP1
    inc i
  h = (h xor (h shr 33)) * xxP2
  h = (h xor (h shr 29)) * xxP3
  h xor (h shr 32)

# ---------- LE integer helpers over Input/Output ----------

proc writeU32le(dst: Output; v: uint32) {.inline.} =
  for i in 0 ..< 4:
    dst.writeByte(char((v shr (8 * i)) and 0xFF))

proc writeU64le(dst: Output; v: uint64) {.inline.} =
  for i in 0 ..< 8:
    dst.writeByte(char((v shr (8 * i)) and 0xFF))

proc readU16le(inp: Input): uint16 =
  let s = readSpan(inp, 2)
  if spanLen(s) != 2:
    raise newException(ZstdError, "zstd: truncated input")
  let b = cast[ptr UncheckedArray[byte]](s.p)
  b[0].uint16 or (b[1].uint16 shl 8)

proc readU32le(inp: Input): uint32 =
  let s = readSpan(inp, 4)
  if spanLen(s) != 4:
    raise newException(ZstdError, "zstd: truncated input")
  u32leAt(s.p, 0)

proc peekU32le(inp: Input): uint32 =
  let s = peek(inp, 4)
  if spanLen(s) != 4:
    raise newException(ZstdError, "zstd: truncated input")
  u32leAt(s.p, 0)

proc readU64le(inp: Input): uint64 =
  let s = readSpan(inp, 8)
  if spanLen(s) != 8:
    raise newException(ZstdError, "zstd: truncated input")
  u64leAt(s.p, 0)

# ---------- forward (LSB-first) bit reader over a slice ----------

type FwdBr* = object
  base*: pointer
  len*: int
  pos*: int ## bit position consumed so far

proc initFwdBr*(p: pointer; len: int): FwdBr {.inline.} =
  FwdBr(base: p, len: len, pos: 0)

proc fwdBits*(br: var FwdBr; n: int): uint64 =
  ## Read n bits LSB-first (first-read bit is value LSB).
  if n == 0:
    return 0
  if n < 0 or n > 32 or br.pos + n > br.len * 8:
    raise newException(ZstdError, "zstd: truncated bitstream")
  let b = cast[ptr UncheckedArray[byte]](br.base)
  let startByte = br.pos div 8
  let off = br.pos mod 8
  var v = 0'u64
  for i in 0 ..< (off + n + 7) div 8:
    v = v or (b[startByte + i].uint64 shl (8 * i))
  br.pos += n
  (v shr off) and ((1'u64 shl n) - 1)

proc fwdBytesUsed*(br: FwdBr): int {.inline.} =
  (br.pos + 7) div 8

# ---------- reverse bit reader (reads from stream end backward) ----------
#
# Consumes bits from the highest index downward. An n-bit element is
# assembled MSB-first (first-consumed bit becomes value MSB), which
# inverts the encoder's LSB-first packing and yields LE values.

type RevBr* = object
  ## Reverse bit reader with a left-aligned accumulator: the next
  ## stream bit (from the top) is acc's MSB; `pos` counts bits not yet
  ## loaded into `acc`, so total remaining = pos + accBits.
  base: pointer
  pos: int
  acc: uint64
  accBits: int

proc initRevBr*(p: pointer; len: int): RevBr {.inline.} =
  RevBr(base: p, pos: len * 8, acc: 0, accBits: 0)

proc revRemain*(br: RevBr): int {.inline.} =
  br.pos + br.accBits

proc revBitAt(br: RevBr; idx: int): int {.inline.} =
  let b = cast[ptr UncheckedArray[byte]](br.base)
  ((b[idx shr 3] shr (idx and 7)) and 1).int

proc revRefill(br: var RevBr) {.inline.} =
  ## Load whole/partial bytes from the top (highest indices) into the
  ## low end of the left-aligned accumulator, preserving MSB-first
  ## order (highest stream index first).
  let b = cast[ptr UncheckedArray[byte]](br.base)
  while br.accBits <= 56 and br.pos > 0:
    let byteIdx = (br.pos - 1) div 8
    let k = br.pos - byteIdx * 8 # 1..8 bits in the topmost byte
    # The topmost k stream bits live in the byte's low k bits
    # (bit positions 0..k-1); descending order makes bit k-1 first.
    let chunk = b[byteIdx].uint64 and ((1'u64 shl k) - 1)
    br.acc = br.acc or (chunk shl (64 - br.accBits - k))
    br.accBits += k
    br.pos -= k

proc revPeek(br: var RevBr; n: int): uint64 {.inline.} =
  if n == 0:
    return 0
  if n < 0 or n > 32:
    raise newException(ZstdError, "zstd: truncated bitstream")
  if br.accBits < n:
    br.revRefill()
  if br.accBits < n:
    raise newException(ZstdError, "zstd: truncated bitstream")
  br.acc shr (64 - n)

proc revBits*(br: var RevBr; n: int): uint64 {.inline.} =
  if n == 0:
    return 0
  if n < 0 or n > 32:
    raise newException(ZstdError, "zstd: truncated bitstream")
  if br.accBits < n:
    br.revRefill()
  if br.accBits < n:
    raise newException(ZstdError, "zstd: truncated bitstream")
  result = br.acc shr (64 - n)
  br.acc = br.acc shl n
  br.accBits -= n

proc revSkip(br: var RevBr; n: int) {.inline.} =
  if n < 0 or revRemain(br) < n:
    raise newException(ZstdError, "zstd: truncated bitstream")
  if n == 0:
    return
  if br.accBits < n:
    br.revRefill()
  br.acc = br.acc shl n
  br.accBits -= n

proc revSkipPad*(br: var RevBr) =
  ## Skip 0-7 zero pad bits plus the terminating 1-bit at stream end.
  var zeros = 0
  while true:
    if revRemain(br) <= 0:
      raise newException(ZstdError, "zstd: corrupt bitstream padding")
    if revBits(br, 1) == 1:
      break
    inc zeros
    if zeros > 7:
      raise newException(ZstdError, "zstd: corrupt bitstream padding")

# ---------- FSE decoding tables ----------

type FseRow* = object
  sym*: int   ## decoded symbol (LL/ML code or offset code)
  nb*: int    ## bits to read for next state
  base*: int  ## baseline added to bits read

type FseTable* = object
  log*: int
  size*: int
  rows*: seq[FseRow]
  maxSym*: int

proc highbit32(x: uint32): int {.inline.} =
  if x == 0:
    return 0
  var v = x
  result = 0
  while v > 1:
    v = v shr 1
    inc result

proc buildFseTable*(norm: openArray[int]; log: int): FseTable =
  ## Build a decode table from normalized counts (`-1` = less-than-1).
  ## Matches the reference spread (`step = (T>>1)+(T>>3)+3`) and the
  ## `nb = log - highbit(nextState)` / `base = (next<<nb) - T` rule.
  let T = 1 shl log
  if log < 1 or log > 15:
    raise newException(ZstdError, "zstd: bad FSE accuracy log")
  var total = 0
  var minus = 0
  for c in norm:
    if c == -1:
      inc minus
      inc total
    elif c < 0:
      raise newException(ZstdError, "zstd: bad FSE distribution")
    else:
      total += c
  if total != T:
    raise newException(ZstdError, "zstd: bad FSE distribution sum")
  result.log = log
  result.size = T
  result.maxSym = norm.len - 1
  result.rows = newSeq[FseRow](T)
  var occupied = newSeq[bool](T)
  var hi = T - 1
  for s in 0 ..< norm.len:
    if norm[s] == -1:
      result.rows[hi].sym = s
      occupied[hi] = true
      dec hi
  let step = (T shr 1) + (T shr 3) + 3
  let mask = T - 1
  var pos = 0
  for s in 0 ..< norm.len:
    for _ in 0 ..< norm[s]:
      var guard = 0
      while occupied[pos]:
        pos = (pos + step) and mask
        inc guard
        if guard > T + 1:
          raise newException(ZstdError, "zstd: bad FSE spread")
      result.rows[pos].sym = s
      occupied[pos] = true
      pos = (pos + step) and mask
  var nextState = newSeq[int](norm.len)
  for s in 0 ..< norm.len:
    nextState[s] = if norm[s] == -1: 1 else: norm[s]
  for u in 0 ..< T:
    let s = result.rows[u].sym
    let ns = nextState[s]
    inc nextState[s]
    let nb = log - highbit32(ns.uint32)
    result.rows[u].nb = nb
    result.rows[u].base = (ns shl nb) - T

# ---------- predefined default distributions (spec 0.4.8) ----------

const
  llDefaultDist* = [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1]
  mlDefaultDist* = [1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1,
    -1, -1, -1, -1, -1]
  offDefaultDist* = [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1]

type FseState* = object
  tab: FseTable
  state: int

proc fseInit*(st: var FseState; tab: FseTable; br: var RevBr) =
  st.tab = tab
  st.state = revBits(br, tab.log).int
  if st.state >= tab.size:
    raise newException(ZstdError, "zstd: bad FSE initial state")

proc fseSymbol*(st: FseState): int {.inline.} =
  st.tab.rows[st.state].sym

proc fseUpdate*(st: var FseState; br: var RevBr) =
  let r = st.tab.rows[st.state]
  st.state = r.base + revBits(br, r.nb).int
  if st.state < 0 or st.state >= st.tab.size:
    raise newException(ZstdError, "zstd: bad FSE state")

# ---------- FSE encoder through the decode table (inverse map) ----------
#
# For each symbol we keep its decode rows sorted by baseline range.
# Encoding state `st` finds the range containing it, emits `st - base`
# with `nb` bits forward, and moves to that row. This exactly inverts
# decode, so no separate CTable construction is needed.

type FseEncSym* = object
  rows: seq[tuple[base, nb, row: int]] ## sorted by base ascending

proc buildFseEnc*(tab: FseTable; maxSym: int): seq[FseEncSym] =
  result = newSeq[FseEncSym](maxSym + 1)
  for r in 0 ..< tab.size:
    let row = tab.rows[r]
    if row.sym < 0 or row.sym > maxSym:
      continue
    result[row.sym].rows.add((row.base, row.nb, r))
  for s in 0 .. maxSym:
    if result[s].rows.len == 0:
      continue
    var a = result[s].rows
    for i in 1 ..< a.len:
      let k = a[i]
      var j = i - 1
      while j >= 0 and a[j].base > k.base:
        a[j + 1] = a[j]
        dec j
      a[j + 1] = k
    result[s].rows = a

type FwdBw* = object
  ## Forward LSB-first bit writer over an Output.
  dst: Output
  acc: uint64
  nbits: int

proc initFwdBw*(dst: Output): FwdBw {.inline.} =
  FwdBw(dst: dst, acc: 0, nbits: 0)

proc bwBits*(bw: var FwdBw; v: uint64; n: int) =
  if n <= 0:
    return
  bw.acc = bw.acc or ((v and ((1'u64 shl n) - 1)) shl bw.nbits)
  bw.nbits += n
  while bw.nbits >= 32:
    var outBytes {.noinit.}: array[4, byte]
    for i in 0 ..< 4:
      outBytes[i] = byte((bw.acc shr (8 * i)) and 0xFF)
    bw.dst.writeBytes(unsafeAddr outBytes[0], 4)
    bw.acc = bw.acc shr 32
    bw.nbits -= 32

proc bwFlushEnd*(bw: var FwdBw) =
  ## Terminating 1-bit plus zero pad to the byte boundary.
  bwBits(bw, 1, 1)
  while bw.nbits > 0:
    bw.dst.writeByte(char(bw.acc and 0xFF))
    bw.acc = bw.acc shr 8
    bw.nbits -= 8
  bw.acc = 0

proc fseEncodeSym*(enc: FseEncSym; st: var int; sym: int; bw: var FwdBw) =
  ## Encode one symbol, updating the running state. Rows are sorted
  ## by base and partition the state range, so binary search finds
  ## the covering row (largest base <= st) in O(log n).
  if sym < 0 or enc.rows.len == 0:
    raise newException(ZstdError, "zstd: cannot encode symbol")
  var lo = 0
  var hi = enc.rows.len - 1
  var found = -1
  while lo <= hi:
    let mid = (lo + hi) div 2
    if enc.rows[mid].base <= st:
      found = mid
      lo = mid + 1
    else:
      hi = mid - 1
  if found >= 0:
    let e = enc.rows[found]
    if st < e.base + (1 shl e.nb):
      bwBits(bw, (st - e.base).uint64, e.nb)
      st = e.row
      return
  raise newException(ZstdError, "zstd: FSE encoder state out of range")

# ---------- FSE distribution parsing (forward reader) ----------

proc readFseDist*(br: var FwdBr; maxSym: int; maxLog: int): tuple[norm: seq[int]; log: int] =
  ## Parse an FSE table description per spec (accuracy log, per-symbol
  ## probabilities with the dynamic threshold scheme, 2-bit zero runs).
  ## Mirrors the reference NCount reader: R starts at T+1 and the
  ## (threshold, nbBits) pair shrinks as points are distributed.
  if maxSym < 0 or maxSym > 255:
    raise newException(ZstdError, "zstd: bad FSE symbol range")
  let first = fwdBits(br, 4).int
  let log = first + 5
  if log > maxLog:
    raise newException(ZstdError, "zstd: FSE accuracy log too large")
  let T = 1 shl log
  var norm = newSeq[int](maxSym + 1)
  var R = T + 1
  var Th = T
  var nb = log + 1
  var total = 0
  var sym = 0
  var pendingZeros = 0
  while true:
    if pendingZeros > 0:
      if sym > maxSym:
        raise newException(ZstdError, "zstd: bad FSE distribution")
      norm[sym] = 0
      inc sym
      dec pendingZeros
      continue
    if sym > maxSym:
      raise newException(ZstdError, "zstd: bad FSE distribution")
    let max = 2 * Th - 1 - R
    var count = fwdBits(br, nb - 1).int
    if count >= max:
      let b = fwdBits(br, 1).int
      var c = count + (b shl (nb - 1))
      if c >= Th:
        c -= max
      count = c
    let prob = count - 1
    if prob == -1:
      norm[sym] = -1
      inc total
      dec R
    elif prob == 0:
      norm[sym] = 0
      var r = fwdBits(br, 2).int
      var zeros = r
      while r == 3:
        r = fwdBits(br, 2).int
        zeros += r
      pendingZeros = zeros
    elif prob < 0:
      raise newException(ZstdError, "zstd: bad FSE distribution")
    else:
      norm[sym] = prob
      total += prob
      R -= prob
    inc sym
    if R < Th:
      if R <= 1:
        break
      nb = highbit32(R.uint32) + 1
      Th = 1 shl (nb - 1)
    if total > T:
      raise newException(ZstdError, "zstd: bad FSE distribution sum")
    if total == T:
      break
    if sym > maxSym + 1:
      raise newException(ZstdError, "zstd: bad FSE distribution")
  if total != T:
    raise newException(ZstdError, "zstd: bad FSE distribution sum")
  # Trim trailing zero-probability symbols (maxSym is the last present).
  var last = norm.len - 1
  while last > 0 and norm[last] == 0:
    dec last
  result = (norm[0 .. last], log)

proc fseDistBytesUsed*(br: FwdBr): int {.inline.} =
  fwdBytesUsed(br)

proc bwAlignByte*(bw: var FwdBw) =
  ## Flush a partial byte (zero-padded), no endmark. Used between
  ## byte-aligned FSE distribution descriptions.
  while bw.nbits >= 8:
    bw.dst.writeByte(char(bw.acc and 0xFF))
    bw.acc = bw.acc shr 8
    bw.nbits -= 8
  if bw.nbits > 0:
    bw.dst.writeByte(char(bw.acc and 0xFF))
  bw.acc = 0
  bw.nbits = 0

proc normalizeFseCounts*(counts: openArray[int]; log: int): seq[int] =
  ## Normalize symbol counts to probabilities summing to 1<<log.
  ## Symbols too rare for one full point become -1 ("less than 1").
  ## Caller guarantees 1<<log >= number of present symbols.
  let T = 1 shl log
  var total = 0
  for c in counts:
    if c < 0:
      raise newException(ZstdError, "zstd: bad symbol counts")
    total += c
  if total <= 0:
    raise newException(ZstdError, "zstd: bad symbol counts")
  var pts = newSeq[int](counts.len) # points per symbol (-1 flag kept apart)
  var isMinus = newSeq[bool](counts.len)
  var present: seq[int] = @[]
  var rem = newSeq[int](counts.len)
  for s in 0 ..< counts.len:
    if counts[s] == 0:
      continue
    present.add(s)
    let scaled = counts[s] * T
    pts[s] = scaled div total
    rem[s] = scaled mod total
    if pts[s] == 0:
      pts[s] = 1
      isMinus[s] = true
  var sumPts = 0
  for s in present:
    sumPts += pts[s]
  var diff = T - sumPts
  if diff > 0:
    # Largest-remainder first (ties: larger count, then smaller symbol).
    var order = present
    for i in 1 ..< order.len:
      let k = order[i]
      var j = i - 1
      while j >= 0 and (rem[order[j]] < rem[k] or
          (rem[order[j]] == rem[k] and (counts[order[j]] < counts[k] or
          (counts[order[j]] == counts[k] and order[j] > k)))):
        order[j + 1] = order[j]
        dec j
      order[j + 1] = k
    var i = 0
    while diff > 0:
      let s = order[i mod order.len]
      inc pts[s]
      isMinus[s] = false
      dec diff
      inc i
  elif diff < 0:
    while diff < 0:
      # Take points from the largest probability above 1.
      var best = -1
      for s in present:
        if pts[s] > 1 and (best < 0 or pts[s] > pts[best] or
            (pts[s] == pts[best] and counts[s] > counts[best])):
          best = s
      if best < 0:
        raise newException(ZstdError, "zstd: cannot normalize counts")
      dec pts[best]
      inc diff
  result = newSeq[int](counts.len)
  for s in 0 ..< counts.len:
    if counts[s] == 0:
      result[s] = 0
    elif isMinus[s] and pts[s] == 1:
      result[s] = -1
    else:
      result[s] = pts[s]

proc writeFseDist*(norm: openArray[int]; log: int; bw: var FwdBw) =
  ## Serialize a normalized distribution (inverse of `readFseDist`).
  ## Leaves the writer byte-aligned. `norm` must be trimmed so its
  ## last entry is non-zero and sum to 1<<log.
  let T = 1 shl log
  var total = 0
  for c in norm:
    if c < 0:
      total += 1
    else:
      total += c
  if total != T or norm.len == 0 or norm[^1] == 0:
    raise newException(ZstdError, "zstd: cannot serialize distribution")
  bwBits(bw, (log - 5).uint64, 4)
  var R = T + 1
  var Th = T
  var nb = log + 1
  var acc = 0
  var i = 0
  template emitValue(v: int) =
    let maxv = 2 * Th - 1 - R
    if v < maxv:
      bwBits(bw, v.uint64, nb - 1)
    elif v < Th:
      bwBits(bw, v.uint64, nb - 1)
      bwBits(bw, 0, 1)
    else:
      bwBits(bw, (v + maxv - Th).uint64, nb - 1)
      bwBits(bw, 1, 1)
  while i < norm.len:
    if acc >= T:
      break
    let p = norm[i]
    if p == 0:
      var j = i
      while j < norm.len and norm[j] == 0:
        inc j
      emitValue(1) # probability 0
      var z = (j - i) - 1
      while z >= 3:
        bwBits(bw, 3, 2)
        z -= 3
      bwBits(bw, z.uint64, 2)
      i = j
      continue
    emitValue(if p < 0: 0 else: p + 1)
    if p < 0:
      dec R
      inc acc
    else:
      R -= p
      acc += p
    inc i
    if R < Th:
      if R <= 1:
        break
      nb = highbit32(R.uint32) + 1
      Th = 1 shl (nb - 1)
  bwAlignByte(bw)

# ---------- generic FSE byte decompress (Huffman weights) ----------

proc fseDecompressBytes*(dst: var string; maxOut: int; src: pointer;
    srcLen: int; maxLog: int): int =
  ## Decode a standalone FSE bitstream (distribution header + 2-state
  ## interleaved symbols). Returns the number of symbols written.
  ## Mirrors the reference tail protocol: pairs from S1/S2, stopping at
  ## exact exhaustion, with one extra lookup on over-read.
  if srcLen <= 0:
    raise newException(ZstdError, "zstd: truncated FSE stream")
  var fbr = initFwdBr(src, srcLen)
  let (norm, log) = readFseDist(fbr, 255, maxLog)
  let headLen = fseDistBytesUsed(fbr)
  if headLen > srcLen:
    raise newException(ZstdError, "zstd: truncated FSE stream")
  let tab = buildFseTable(norm, log)
  var br = initRevBr(cast[pointer](cast[int](src) + headLen),
    srcLen - headLen)
  revSkipPad(br)
  if revRemain(br) < 2 * log:
    raise newException(ZstdError, "zstd: truncated FSE states")
  var s1 = revBits(br, log).int
  var s2 = revBits(br, log).int
  if s1 >= tab.size or s2 >= tab.size:
    raise newException(ZstdError, "zstd: bad FSE initial state")
  dst.setLen(0)
  var guard = 0
  while true:
    inc guard
    if guard > 300 or dst.len > maxOut:
      raise newException(ZstdError, "zstd: bad FSE stream")
    # Even symbol from S1. The loop stops only on over-read (an update
    # needing more bits than remain), never on exact exhaustion: nb==0
    # updates consume nothing and must not terminate decoding.
    dst.add(char(tab.rows[s1].sym))
    let r1 = tab.rows[s1]
    if revRemain(br) >= r1.nb:
      s1 = r1.base + revBits(br, r1.nb).int
    else:
      if r1.nb > 0:
        s1 = r1.base + revBits(br, revRemain(br)).int
      if dst.len > maxOut:
        raise newException(ZstdError, "zstd: bad FSE stream")
      dst.add(char(tab.rows[s2].sym))
      break
    # Odd symbol from S2.
    dst.add(char(tab.rows[s2].sym))
    if dst.len > maxOut:
      raise newException(ZstdError, "zstd: bad FSE stream")
    let r2 = tab.rows[s2]
    if revRemain(br) >= r2.nb:
      s2 = r2.base + revBits(br, r2.nb).int
    else:
      if r2.nb > 0:
        s2 = r2.base + revBits(br, revRemain(br)).int
      dst.add(char(tab.rows[s1].sym))
      break
  dst.len

# ---------- Huffman tables ----------

type HuffDecTab* = object
  maxBits*: int
  table*: seq[tuple[sym, bits: int]] ## size 1 shl maxBits; bits 0 = invalid
  numSyms*: int
  child0*: seq[int] ## binary decode tree, MSB-first; -1 = none
  child1*: seq[int]
  symOf*: seq[int]  ## symbol at node, -1 = internal

proc buildHuffTable*(weights: openArray[int]): HuffDecTab =
  ## Build a decode table from literal weights (last symbol deduced).
  ## Weights cover symbols 0 ..< n; symbol n weight is implied.
  if weights.len < 1 or weights.len > 255:
    raise newException(ZstdError, "zstd: bad Huffman weights")
  for w in weights:
    if w < 0 or w > 11:
      raise newException(ZstdError, "zstd: bad Huffman weight")
  var sum = 0
  var nonZero = 0
  var hasOne = false
  for w in weights:
    if w > 0:
      inc nonZero
      if w == 1:
        hasOne = true
      sum += 1 shl (w - 1)
  if sum == 0:
    raise newException(ZstdError, "zstd: bad Huffman weights")
  var p2 = 1
  while p2 <= sum:
    p2 = p2 shl 1
  let rest = p2 - sum
  if rest < 1 or (rest and (rest - 1)) != 0:
    # Nearest larger power of 2 must be reachable with one weight.
    raise newException(ZstdError, "zstd: bad Huffman weights")
  let maxBits = highbit32(p2.uint32)
  if maxBits < 1 or maxBits > 11:
    raise newException(ZstdError, "zstd: bad Huffman depth")
  let lastW = highbit32(rest.uint32) + 1
  var lens = newSeq[int](weights.len + 1)
  for i, w in weights:
    lens[i] = if w == 0: 0 else: maxBits + 1 - w
  lens[weights.len] = maxBits + 1 - lastW
  var totalSyms = 0
  var oneCount = 0
  for L in lens:
    if L > 0:
      inc totalSyms
      if L == maxBits:
        inc oneCount
  if totalSyms < 2 or not (hasOne or lastW == 1):
    raise newException(ZstdError, "zstd: bad Huffman weights")
  # Canonical MSB-first codes, sorted by (len desc, sym asc).
  var order: seq[int] = @[]
  for L in countdown(maxBits, 1):
    for s in 0 ..< lens.len:
      if lens[s] == L:
        order.add(s)
  result.maxBits = maxBits
  result.numSyms = lens.len
  result.table = newSeq[tuple[sym, bits: int]](1 shl maxBits)
  result.child0 = @[-1]
  result.child1 = @[-1]
  result.symOf = @[-1]
  var code = 0
  var curLen = -1
  for s in order:
    let L = lens[s]
    if curLen >= 0:
      code = (code + 1) shr (curLen - L)
    curLen = L
    let base = code shl (maxBits - L)
    for i in 0 ..< (1 shl (maxBits - L)):
      result.table[base + i] = (s, L)
    # Insert into the MSB-first decode tree for boundary reads.
    var node = 0
    for b in countdown(L - 1, 0):
      let bit = (code shr b) and 1
      if bit == 0:
        if result.child0[node] < 0:
          result.child0[node] = result.child0.len
          result.child0.add(-1)
          result.child1.add(-1)
          result.symOf.add(-1)
        node = result.child0[node]
      else:
        if result.child1[node] < 0:
          result.child1[node] = result.child0.len
          result.child0.add(-1)
          result.child1.add(-1)
          result.symOf.add(-1)
        node = result.child1[node]
    result.symOf[node] = s

proc huffDecodeSym*(t: HuffDecTab; br: var RevBr): int =
  if t.maxBits <= 0 or t.maxBits > 11:
    raise newException(ZstdError, "zstd: bad Huffman table")
  if revRemain(br) >= t.maxBits:
    let v = revPeek(br, t.maxBits).int
    let e = t.table[v]
    if e.bits <= 0:
      raise newException(ZstdError, "zstd: corrupt Huffman stream")
    revSkip(br, e.bits)
    return e.sym
  # Tail: fewer than maxBits remain. Walk the tree bit by bit so a
  # short final code consumes exactly its bits (a fixed-width peek
  # would over-read past the stream end).
  var node = 0
  while true:
    if revRemain(br) <= 0:
      raise newException(ZstdError, "zstd: truncated Huffman stream")
    let b = revBits(br, 1).int
    node = if b == 0: t.child0[node] else: t.child1[node]
    if node < 0:
      raise newException(ZstdError, "zstd: corrupt Huffman stream")
    if t.symOf[node] >= 0:
      return t.symOf[node]

# ---------- Huffman encoding ----------

type PmItem = object
  weight: int64
  syms: seq[int]

proc buildHuffLengths*(counts: openArray[int]): seq[int] =
  ## Optimal length-limited (11-bit) code lengths via package-merge
  ## (L-1 packaging rounds). Absent symbols get length 0.
  result = newSeq[int](counts.len)
  var leaves: seq[PmItem] = @[]
  for s, c in counts:
    if c > 0:
      leaves.add(PmItem(weight: c.int64, syms: @[s]))
  let n = leaves.len
  if n == 0:
    return
  if n == 1:
    result[leaves[0].syms[0]] = 1
    return
  # Sort leaves by (count asc, symbol asc).
  for i in 1 ..< n:
    let k = leaves[i]
    var j = i - 1
    while j >= 0 and (leaves[j].weight > k.weight or
        (leaves[j].weight == k.weight and
        leaves[j].syms[0] > k.syms[0])):
      leaves[j + 1] = leaves[j]
      dec j
    leaves[j + 1] = k
  var cur = leaves
  for _ in 0 ..< 10: # L-1 rounds for L = 11
    var packages: seq[PmItem] = @[]
    var i = 0
    while i + 1 < cur.len:
      packages.add(PmItem(weight: cur[i].weight + cur[i + 1].weight,
        syms: cur[i].syms & cur[i + 1].syms))
      i += 2
    cur = @[]
    var a = 0
    var b = 0
    while a < leaves.len or b < packages.len:
      if b >= packages.len or (a < leaves.len and
          leaves[a].weight <= packages[b].weight):
        cur.add(leaves[a])
        inc a
      else:
        cur.add(packages[b])
        inc b
  let takeN = min(2 * n - 2, cur.len)
  for idx in 0 ..< takeN:
    for s in cur[idx].syms:
      inc result[s]

proc huffCodesFromLens*(lens: openArray[int]): seq[int] =
  ## Canonical MSB-first codes, mirroring `buildHuffTable` assignment
  ## exactly (sorted by length desc, then symbol asc).
  var maxBits = 0
  for L in lens:
    maxBits = max(maxBits, L)
  result = newSeq[int](lens.len)
  var code = 0
  var curLen = -1
  for L in countdown(maxBits, 1):
    for s in 0 ..< lens.len:
      if lens[s] != L:
        continue
      if curLen >= 0:
        code = (code + 1) shr (curLen - L)
      curLen = L
      result[s] = code

proc encodeHuffStream*(dst: Output; p: pointer; len: int;
    codes, lens: openArray[int]) =
  ## Encode one backward Huffman stream: symbols in reverse order,
  ## codes LSB-packed (same mechanics as the FSE encoder), so the
  ## backward reader consumes each code MSB-first. Verified against
  ## the reference CLI, not the spec's worked example (which swaps
  ## E/F relative to its own assignment table).
  let b = cast[ptr UncheckedArray[byte]](p)
  var bw = initFwdBw(dst)
  for i in countdown(len - 1, 0):
    bwBits(bw, codes[b[i]].uint64, lens[b[i]])
  bwFlushEnd(bw)

proc encodeFseWeightsStream*(norm: openArray[int]; log: int;
    weights: openArray[int]): string =
  ## 2-state FSE encode of the weight series (mirrors the reference
  ## pairing: S1 even indices, S2 odd indices, flushed S2 then S1).
  let tab = buildFseTable(norm, log)
  var maxV = 0
  for w in weights:
    maxV = max(maxV, w)
  let enc = buildFseEnc(tab, maxV)
  let tmp = newOutput()
  var bw = initFwdBw(tmp)
  template smallest(sym: int): int =
    enc[sym].rows[0].row
  template smallestNbPos(sym: int): int =
    # The seed at index n-2 must land on a decoder row with nb > 0:
    # its post-emission update is what triggers the decoder's
    # over-read stop. Smallest-base rows can have nb == 0 for a
    # dominant symbol, which would emit one extra symbol.
    var r = enc[sym].rows[0].row
    for e in enc[sym].rows:
      if e.nb > 0:
        r = e.row
        break
    r
  let n = weights.len
  var s1, s2: int
  var i: int
  if (n and 1) == 1:
    s1 = smallest(weights[n - 1])
    s2 = smallestNbPos(weights[n - 2])
    i = n - 3
    fseEncodeSym(enc[weights[i]], s1, weights[i], bw)
    dec i
  else:
    s2 = smallest(weights[n - 1])
    s1 = smallestNbPos(weights[n - 2])
    i = n - 3
  while i >= 1:
    fseEncodeSym(enc[weights[i]], s2, weights[i], bw)
    fseEncodeSym(enc[weights[i - 1]], s1, weights[i - 1], bw)
    i -= 2
  bwBits(bw, s2.uint64, log)
  bwBits(bw, s1.uint64, log)
  bwFlushEnd(bw)
  take(tmp)

proc writeHuffTreeDesc*(dst: Output; weights: openArray[int]): bool =
  ## Serialize Huffman weights (last symbol already excluded):
  ## direct nibbles when that fits and wins, else FSE-compressed.
  ## Returns false when neither representation is legal (caller
  ## falls back to raw literals).
  let n = weights.len
  if n < 1 or n > 255:
    raise newException(ZstdError, "zstd: bad Huffman weights")
  var maxV = 0
  for w in weights:
    maxV = max(maxV, w)
  let directSize = if n <= 128: 1 + (n + 1) div 2 else: int.high
  var bestFse = ""
  var bestFseSize = int.high
  block:
    var counts = newSeq[int](maxV + 1)
    var nDistinct = 0
    for w in weights:
      if counts[w] == 0:
        inc nDistinct
      inc counts[w]
    if nDistinct >= 2 and n >= 2:
      for log in 5 .. 6:
        let normFull = normalizeFseCounts(counts, log)
        var last = normFull.len - 1
        while last > 0 and normFull[last] == 0:
          dec last
        let norm = normFull[0 .. last]
        let distTmp = newOutput()
        var bw = initFwdBw(distTmp)
        writeFseDist(norm, log, bw)
        let dist = take(distTmp)
        let stream = encodeFseWeightsStream(norm, log, weights)
        let tot = dist.len + stream.len
        if tot < 128 and tot < bestFseSize:
          bestFseSize = tot
          bestFse = dist & stream
  if bestFse.len > 0 and 1 + bestFse.len < directSize:
    dst.writeByte(char(bestFse.len))
    dst.writeStr(bestFse)
    return true
  if n <= 128:
    dst.writeByte(char(127 + n))
    var i = 0
    while i < n:
      let hi = (weights[i] and 0xF) shl 4
      let lo = if i + 1 < n: weights[i + 1] and 0xF else: 0
      dst.writeByte(char(hi or lo))
      i += 2
    return true
  false

# ---------- dictionaries ----------

const dictMagic* = 0xEC30A437'u32 ## LE bytes 37 A4 30 EC

type ZstdDictionary* = object
  ## Parsed dictionary: raw content (ID 0, no tables) or formatted
  ## dictionary (ID, entropy tables, repeat offsets, content).
  id*: uint32
  content*: string
  present*: bool
  tree*: HuffDecTab
  treeLens*: seq[int] ## padded to 256 entries (encoder form)
  treeCodes*: seq[int]
  hasTree*: bool
  llTab*, mlTab*, ofTab*: FseTable
  llNorm*, mlNorm*, ofNorm*: seq[int] ## trimmed distributions
  hasLl*, hasMl*, hasOf*: bool
  reps*: array[3, int]

proc decodeWeightsDirect(weights: var seq[int]; inp: Input; numW: int) {.gcsafe.}
  ## Forward declaration (defined in the literals section).

proc huffLensFromWeights(weights: openArray[int]): seq[int] =
  ## Code lengths for a weight list (last symbol deduced), mirroring
  ## `buildHuffTable` (caller validates via that proc first).
  var sum = 0
  for w in weights:
    if w > 0:
      sum += 1 shl (w - 1)
  var p2 = 1
  while p2 <= sum:
    p2 = p2 shl 1
  let maxBits = highbit32(p2.uint32)
  let lastW = highbit32((p2 - sum).uint32) + 1
  result = newSeq[int](weights.len + 1)
  for i, w in weights:
    result[i] = if w == 0: 0 else: maxBits + 1 - w
  result[weights.len] = maxBits + 1 - lastW

proc parseDictHuffTree(inp: Input; endPos: int):
    tuple[tree: HuffDecTab; lens: seq[int]; codes: seq[int]] =
  ## Parse a Huffman tree description at the cursor (dictionary form:
  ## same encoding as literals-block tree descriptions).
  if inputPos(inp) >= endPos:
    raise newException(ZstdError, "zstd: truncated dictionary Huffman table")
  let hb = readByte(inp).int
  var weights: seq[int] = @[]
  if hb >= 128:
    let numW = hb - 127
    let nbytes = (numW + 1) div 2
    if inputPos(inp) + nbytes > endPos:
      raise newException(ZstdError, "zstd: truncated dictionary Huffman table")
    decodeWeightsDirect(weights, inp, numW)
  else:
    let clen = hb
    if clen <= 0 or inputPos(inp) + clen > endPos:
      raise newException(ZstdError, "zstd: truncated dictionary Huffman table")
    let s = readSpan(inp, clen)
    if spanLen(s) != clen:
      raise newException(ZstdError, "zstd: truncated dictionary Huffman table")
    var wstr = ""
    discard fseDecompressBytes(wstr, 255, s.p, clen, 6)
    weights = newSeq[int](wstr.len)
    for i in 0 ..< wstr.len:
      weights[i] = wstr[i].int
  let tree = buildHuffTable(weights)
  let lens = huffLensFromWeights(weights)
  var padded = newSeq[int](256)
  for i in 0 ..< min(lens.len, 256):
    padded[i] = lens[i]
  (tree, padded, huffCodesFromLens(padded))

proc parseDictFseTab(inp: Input; endPos: int; maxSym: int; maxLog: int):
    tuple[tab: FseTable; norm: seq[int]] =
  ## Parse one dictionary FSE distribution at the cursor.
  let start = inputPos(inp)
  let avail = endPos - start
  if avail <= 0:
    raise newException(ZstdError, "zstd: truncated dictionary FSE table")
  let s = peek(inp, avail)
  var br = initFwdBr(s.p, s.len)
  let (norm, log) = readFseDist(br, maxSym, maxLog)
  let used = fwdBytesUsed(br)
  if used <= 0 or used > avail:
    raise newException(ZstdError, "zstd: bad dictionary FSE table size")
  skip(inp, used)
  (buildFseTable(norm, log), norm)

proc zstdDictId*(data: string): uint32 =
  ## Dictionary ID stored in `data` (0 for raw content dictionaries).
  if data.len < 8:
    return 0
  let b = cast[ptr UncheckedArray[byte]](unsafeAddr data[0])
  let magic = b[0].uint32 or (b[1].uint32 shl 8) or
    (b[2].uint32 shl 16) or (b[3].uint32 shl 24)
  if magic != dictMagic:
    return 0
  b[4].uint32 or (b[5].uint32 shl 8) or (b[6].uint32 shl 16) or
    (b[7].uint32 shl 24)

proc parseZstdDictionary*(data: string): ZstdDictionary =
  ## Parse a zstd dictionary. Buffers shorter than 8 bytes or without
  ## the formatted-dictionary magic are raw content dictionaries
  ## (whole buffer is content, ID 0, no entropy tables), matching
  ## the reference loader.
  result.reps = [1, 4, 8]
  if data.len == 0:
    return
  result.present = true
  result.id = zstdDictId(data)
  var magicOk = false
  if data.len >= 4:
    let b = cast[ptr UncheckedArray[byte]](unsafeAddr data[0])
    magicOk = (b[0].uint32 or (b[1].uint32 shl 8) or
      (b[2].uint32 shl 16) or (b[3].uint32 shl 24)) == dictMagic
  if not (magicOk and data.len >= 8):
    result.id = 0
    result.content = data
    return
  if result.id == 0:
    raise newException(ZstdError, "zstd: bad dictionary ID")
  let inp = openInputString(data)
  discard readSpan(inp, 8) # magic + ID
  let endPos = data.len
  let ht = parseDictHuffTree(inp, endPos)
  result.tree = ht.tree
  result.treeLens = ht.lens
  result.treeCodes = ht.codes
  result.hasTree = true
  let ofT = parseDictFseTab(inp, endPos, 31, 8)
  result.ofTab = ofT.tab
  result.ofNorm = ofT.norm
  result.hasOf = true
  let mlT = parseDictFseTab(inp, endPos, 52, 9)
  result.mlTab = mlT.tab
  result.mlNorm = mlT.norm
  result.hasMl = true
  let llT = parseDictFseTab(inp, endPos, 35, 9)
  result.llTab = llT.tab
  result.llNorm = llT.norm
  result.hasLl = true
  if endPos - inputPos(inp) < 12:
    raise newException(ZstdError, "zstd: truncated dictionary offsets")
  let contentSize = endPos - inputPos(inp) - 12
  for i in 0 ..< 3:
    let rep = readU32le(inp)
    if rep == 0 or rep.uint64 > contentSize.uint64:
      raise newException(ZstdError, "zstd: bad dictionary repeat offset")
    result.reps[i] = rep.int
  let cstart = inputPos(inp)
  result.content = if cstart < data.len: data[cstart .. ^1] else: ""

# ---------- literal/match/offset code tables (spec 0.4.8) ----------

const
  llBase* = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024,
    2048, 4096, 8192, 16384, 32768, 65536]
  llBits* = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
  mlBase* = [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
    35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515,
    1027, 2051, 4099, 8195, 16387, 32771, 65539]
  mlBits* = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
  ofBase* = [0'u32, 1, 1, 5, 0xD, 0x1D, 0x3D, 0x7D,
    0xFD, 0x1FD, 0x3FD, 0x7FD, 0xFFD, 0x1FFD, 0x3FFD, 0x7FFD,
    0xFFFD, 0x1FFFD, 0x3FFFD, 0x7FFFD, 0xFFFFD, 0x1FFFFD, 0x3FFFFD, 0x7FFFFD,
    0xFFFFFD, 0x1FFFFFD, 0x3FFFFFD, 0x7FFFFFD, 0xFFFFFFD, 0x1FFFFFFD,
    0x3FFFFFFD, 0x7FFFFFFD]

# ---------- output sink (one-shot buffer or bounded file + window) ----------

type ZstdSink* = object
  dst: Output      ## one-shot target (nil in file mode)
  f: File          ## file handle in file mode
  useFile: bool
  win: string      ## retained tail (file mode only), contiguous
  winStart: int
  winLen: int
  W: int           ## Window_Size of current frame
  total: int64     ## decoded bytes in current frame
  dictContent: string ## dictionary prefix (virtual history before frame)
  outBase: int     ## buffer-mode offset of current frame in dst
  xx: Xxh64State
  maxOut: int64
  wrote: int64

proc sinkInitFile(s: var ZstdSink; f: File; W: int; maxOut: int64;
    dictContent = "") =
  s.f = f
  s.useFile = true
  s.dst = nil
  s.win = ""
  s.winStart = 0
  s.winLen = 0
  s.W = W
  s.total = 0
  s.wrote = 0
  s.maxOut = maxOut
  s.dictContent = dictContent
  s.outBase = 0
  xxInit(s.xx)

proc sinkInitBuf(s: var ZstdSink; dst: Output; W: int; maxOut: int64;
    dictContent = "") =
  s.dst = dst
  s.useFile = false
  s.win = ""
  s.winStart = 0
  s.winLen = 0
  s.W = W
  s.total = 0
  s.wrote = 0
  s.maxOut = maxOut
  s.dictContent = dictContent
  s.outBase = dst.len
  xxInit(s.xx)

proc sinkCheckCap(s: ZstdSink; n: int64) =
  if s.maxOut > 0 and s.total + n > s.maxOut:
    raise newException(ZstdError, "zstd: output size limit exceeded")

proc sinkBytes(s: var ZstdSink; p: pointer; n: int) =
  ## Append n bytes from p: checksum, cap, target, window retain.
  if n <= 0:
    return
  s.sinkCheckCap(n.int64)
  xxUpdate(s.xx, p, n)
  if s.useFile:
    var off = 0
    while off < n:
      let m = writeBuffer(s.f,
        cast[pointer](cast[int](p) + off), n - off)
      if m <= 0:
        raise newException(ZstdError, "zstd: short write")
      off += m
    s.win.add(newString(n))
    copyMem(addr s.win[s.win.len - n], p, n)
    s.winLen += n
    if s.winLen > s.W:
      let excess = s.winLen - s.W
      s.winStart += excess
      s.winLen = s.W
    if s.winStart > 16 * 1024 * 1024:
      s.win = s.win[s.winStart .. ^1]
      s.winStart = 0
  else:
    writeBytes(s.dst, p, n)
  s.total += n.int64
  s.wrote += n.int64

proc copyProduced(s: ZstdSink; scratch: Output; srcVirt: int64; n: int) {.inline.} =
  ## Copy n already-produced bytes starting at virtual position
  ## `srcVirt` (0 = dictionary start) into scratch. Regions are
  ## dictionary content, retained frame history, then block scratch.
  var src = srcVirt
  var left = n
  let dictLen = s.dictContent.len.int64
  while left > 0:
    var chunk = 0
    if src < dictLen:
      chunk = min(left, (dictLen - src).int)
      writeBytes(scratch,
        cast[pointer](cast[int](unsafeAddr s.dictContent[0]) + src),
        chunk)
    elif src < dictLen + s.total:
      let fp = src - dictLen
      chunk = min(left, (s.total - fp).int)
      if s.useFile:
        let rel = fp - (s.total - s.winLen.int64)
        if rel < 0:
          raise newException(ZstdError, "zstd: offset before retained window")
        writeBytes(scratch,
          unsafeAddr s.win[s.winStart + rel.int], chunk)
      else:
        writeBytes(scratch,
          cast[pointer](cast[int](outputBaseAddr(s.dst)) +
            s.outBase.int64 + fp), chunk)
    else:
      let scPos = (src - dictLen - s.total).int
      chunk = min(left, scratch.len - scPos)
      if chunk <= 0:
        raise newException(ZstdError, "zstd: offset before frame start")
      let dest = reserve(scratch, chunk)
      copyMem(dest,
        cast[pointer](cast[int](outputBaseAddr(scratch)) + scPos), chunk)
      advance(scratch, chunk)
    src += chunk.int64
    left -= chunk

proc matchCopy(s: var ZstdSink; scratch: Output; offset, ln: int) =
  ## Append an LZ match to scratch, reading from (dictionary, window,
  ## scratch). offset counts back from the current end (scratch end).
  ## While fewer than Window_Size bytes have been decoded in this
  ## frame, offsets may reach back into the dictionary prefix even
  ## beyond Window_Size; afterwards offsets are bounded by Window_Size.
  if offset < 1:
    raise newException(ZstdError, "zstd: bad offset")
  let decodedBefore = s.total + scratch.len.int64
  let dictLen = s.dictContent.len.int64
  if decodedBefore < s.W.int64:
    if offset.int64 > dictLen + decodedBefore:
      raise newException(ZstdError, "zstd: offset before frame start")
  elif offset > s.W:
    raise newException(ZstdError, "zstd: offset beyond window")
  if s.maxOut > 0 and decodedBefore + ln.int64 > s.maxOut:
    raise newException(ZstdError, "zstd: output size limit exceeded")
  let srcVirt = dictLen + decodedBefore - offset.int64
  var left = ln
  # First chunk: source fully produced (up to `offset` bytes, no overlap).
  let first = min(left, offset)
  if first > 0:
    copyProduced(s, scratch, srcVirt, first)
    left -= first
  # Doubling tail: source is the scratch tail itself (no overlap hazard).
  var run = offset
  while left > 0:
    let n = min(run, left)
    let dest = reserve(scratch, n)
    copyMem(dest,
      cast[pointer](cast[int](outputBaseAddr(scratch)) +
        scratch.len - run), n)
    advance(scratch, n)
    left -= n
    run += n

# ---------- per-frame decoder state ----------

type SeqTabKind = enum
  stkTable, stkRle

type SeqTab = object
  case kind: SeqTabKind
  of stkTable:
    tab: FseTable
  of stkRle:
    sym: int

type FrameState = object
  ll: FseState
  ml: FseState
  ofS: FseState
  hasLl, hasMl, hasOf: bool
  storedLl, storedMl, storedOf: SeqTab
  reps: array[3, int]
  tree: HuffDecTab
  hasTree: bool

# ---------- literals section ----------

proc decodeWeightsDirect(weights: var seq[int]; inp: Input; numW: int) {.gcsafe.} =
  let nbytes = (numW + 1) div 2
  let s = readSpan(inp, nbytes)
  if spanLen(s) != nbytes:
    raise newException(ZstdError, "zstd: truncated Huffman weights")
  let b = cast[ptr UncheckedArray[byte]](s.p)
  weights.setLen(0)
  for i in 0 ..< numW:
    let v = if (i and 1) == 0: (b[i shr 1] shr 4) and 0xF
            else: b[i shr 1] and 0xF
    weights.add(v.int)

proc decodeLiteralsTail(inp: Input; blockEnd: int; fs: var FrameState;
    litBuf: var string; regen, comp: int; fourStreams: bool;
    typ: int): int =
  ## Shared tail for Huffman/treeless literals (tree desc + streams).
  if regen < 0 or regen > zstdBlockMax:
    raise newException(ZstdError, "zstd: bad literals size")
  if comp < 1:
    raise newException(ZstdError, "zstd: bad compressed literals size")
  var treeBytes = 0
  if typ == 3:
    if not fs.hasTree:
      raise newException(ZstdError,
        "zstd: treeless literals without previous tree")
  else:
    if inputPos(inp) >= blockEnd:
      raise newException(ZstdError, "zstd: truncated Huffman tree")
    let hb = readByte(inp).int
    if hb >= 128:
      let numW = hb - 127
      let nbytes = (numW + 1) div 2
      if inputPos(inp) + nbytes > blockEnd:
        raise newException(ZstdError, "zstd: truncated Huffman weights")
      var weights: seq[int] = @[]
      decodeWeightsDirect(weights, inp, numW)
      treeBytes = 1 + nbytes
      fs.tree = buildHuffTable(weights)
      fs.hasTree = true
    else:
      let clen = hb
      if inputPos(inp) + clen > blockEnd:
        raise newException(ZstdError, "zstd: truncated Huffman weights")
      var weights = ""
      if clen > 0:
        let s = readSpan(inp, clen)
        if spanLen(s) != clen:
          raise newException(ZstdError, "zstd: truncated Huffman weights")
        discard fseDecompressBytes(weights, 255, s.p, clen, 6)
      else:
        raise newException(ZstdError, "zstd: bad Huffman weights size")
      treeBytes = 1 + clen
      var wseq = newSeq[int](weights.len)
      for i in 0 ..< weights.len:
        wseq[i] = weights[i].int
      fs.tree = buildHuffTable(wseq)
      fs.hasTree = true
  let total = comp - treeBytes
  if fourStreams:
    if total < 10:
      raise newException(ZstdError, "zstd: bad literals streams size")
  else:
    if total < 1:
      raise newException(ZstdError, "zstd: bad literals streams size")
  if inputPos(inp) + total > blockEnd:
    raise newException(ZstdError, "zstd: truncated literals streams")
  litBuf.setLen(regen)
  if not fourStreams:
    let s = readSpan(inp, total)
    if spanLen(s) != total:
      raise newException(ZstdError, "zstd: truncated literals stream")
    var br = initRevBr(s.p, s.len)
    revSkipPad(br)
    for i in 0 ..< regen:
      litBuf[i] = char(huffDecodeSym(fs.tree, br))
    if revRemain(br) != 0:
      raise newException(ZstdError, "zstd: corrupt literals stream")
  else:
    if total < 6:
      raise newException(ZstdError, "zstd: truncated jump table")
    let s1 = readU16le(inp).int
    let s2 = readU16le(inp).int
    let s3 = readU16le(inp).int
    let s4 = total - 6 - s1 - s2 - s3
    if s4 < 1 or s1 < 1 or s2 < 1 or s3 < 1:
      raise newException(ZstdError, "zstd: bad literals stream sizes")
    if inputPos(inp) + s1 + s2 + s3 + s4 > blockEnd:
      raise newException(ZstdError, "zstd: truncated literals streams")
    let q = (regen + 3) div 4
    let sizes = [s1, s2, s3, s4]
    let dsizes = [q, q, q, regen - 3 * q]
    if dsizes[3] < 0:
      raise newException(ZstdError, "zstd: bad literals size")
    var off = 0
    for i in 0 ..< 4:
      let s = readSpan(inp, sizes[i])
      if spanLen(s) != sizes[i]:
        raise newException(ZstdError, "zstd: truncated literals stream")
      var br = initRevBr(s.p, s.len)
      revSkipPad(br)
      for j in 0 ..< dsizes[i]:
        litBuf[off + j] = char(huffDecodeSym(fs.tree, br))
      if revRemain(br) != 0:
        raise newException(ZstdError, "zstd: corrupt literals stream")
      off += dsizes[i]
  regen

proc decodeLiterals(inp: Input; blockEnd: int; fs: var FrameState;
    litBuf: var string): int =
  ## Decode the literals section at the cursor. Returns literals length;
  ## bytes land in litBuf (resized). Cursor ends after the section.
  if inputPos(inp) >= blockEnd:
    raise newException(ZstdError, "zstd: truncated literals section")
  let b0 = readByte(inp).int
  let typ = b0 and 3
  if typ <= 1:
    # Raw or RLE: no compressed size.
    let sfmt = (b0 shr 2) and 3
    var regen = 0
    if sfmt == 0 or sfmt == 2:
      regen = b0 shr 3
    elif sfmt == 1:
      if inputPos(inp) + 1 > blockEnd:
        raise newException(ZstdError, "zstd: truncated literals header")
      let b1 = readByte(inp).int
      regen = (b0 shr 4) or (b1 shl 4)
    else:
      if inputPos(inp) + 2 > blockEnd:
        raise newException(ZstdError, "zstd: truncated literals header")
      let b1 = readByte(inp).int
      let b2 = readByte(inp).int
      regen = (b0 shr 4) or (b1 shl 4) or (b2 shl 12)
    if regen < 0 or regen > zstdBlockMax:
      raise newException(ZstdError, "zstd: bad literals size")
    litBuf.setLen(regen)
    if typ == 0:
      if regen > 0:
        let s = readSpan(inp, regen)
        if spanLen(s) != regen:
          raise newException(ZstdError, "zstd: truncated literals")
        copyMem(addr litBuf[0], s.p, regen)
    else:
      if inputPos(inp) >= blockEnd:
        raise newException(ZstdError, "zstd: truncated RLE literal")
      let v = readByte(inp)
      if regen > 0:
        for i in 0 ..< regen:
          litBuf[i] = char(v)
    return regen
  # Compressed or treeless.
  let sfmt = (b0 shr 2) and 3
  var hdr = b0
  if sfmt == 0 or sfmt == 1:
    if inputPos(inp) + 2 > blockEnd:
      raise newException(ZstdError, "zstd: truncated literals header")
    hdr = hdr or (readByte(inp).int shl 8)
    hdr = hdr or (readByte(inp).int shl 16)
  elif sfmt == 2:
    if inputPos(inp) + 3 > blockEnd:
      raise newException(ZstdError, "zstd: truncated literals header")
    hdr = hdr or (readByte(inp).int shl 8)
    hdr = hdr or (readByte(inp).int shl 16)
    hdr = hdr or (readByte(inp).int shl 24)
  else:
    if inputPos(inp) + 4 > blockEnd:
      raise newException(ZstdError, "zstd: truncated literals header")
    hdr = hdr or (readByte(inp).int shl 8)
    hdr = hdr or (readByte(inp).int shl 16)
    hdr = hdr or (readByte(inp).int shl 24)
    let b4 = readByte(inp).int
    # 40-bit header: type[0-1], sizeFormat[2-3], regen[4-21],
    # comp[22-39]. Bits 22..31 sit in hdr, bits 32..39 in b4.
    return decodeLiteralsTail(inp, blockEnd, fs, litBuf,
      (hdr shr 4) and 0x3FFFF,
      ((hdr shr 22) and 0x3FF) or (b4 shl 10),
      true, typ)
  var regen = 0
  var comp = 0
  if sfmt == 0 or sfmt == 1:
    regen = (hdr shr 4) and 0x3FF
    comp = (hdr shr 14) and 0x3FF
  else:
    regen = (hdr shr 4) and 0x3FFF
    comp = (hdr shr 18) and 0x3FFF
  return decodeLiteralsTail(inp, blockEnd, fs, litBuf, regen, comp,
    (sfmt != 0), typ)

# ---------- sequences section ----------

type SeqDec = object
  ## One symbol type's decoder: fixed RLE symbol or FSE table + state.
  isRle: bool
  sym: int
  tab: FseTable
  state: int

proc seqInit(d: var SeqDec; t: SeqTab; br: var RevBr) =
  if t.kind == stkRle:
    d.isRle = true
    d.sym = t.sym
    d.state = 0
  else:
    d.isRle = false
    d.tab = t.tab
    d.state = revBits(br, d.tab.log).int
    if d.state >= d.tab.size:
      raise newException(ZstdError, "zstd: bad sequence initial state")

proc seqSym(d: SeqDec): int {.inline.} =
  if d.isRle: d.sym
  else: d.tab.rows[d.state].sym

proc seqUpdate(d: var SeqDec; br: var RevBr) {.inline.} =
  if d.isRle:
    return
  let r = d.tab.rows[d.state]
  d.state = r.base + revBits(br, r.nb).int
  if d.state < 0 or d.state >= d.tab.size:
    raise newException(ZstdError, "zstd: bad sequence state")

proc decodeFseTabInline(inp: Input; blockEnd: int; maxSym: int;
    maxLog: int): tuple[tab: FseTable; used: int] =
  ## Parse an FSE table description at the cursor (forward), build it,
  ## and return bytes consumed.
  let start = inputPos(inp)
  let avail = blockEnd - start
  if avail <= 0:
    raise newException(ZstdError, "zstd: truncated sequence table")
  let s = peek(inp, avail)
  var br = initFwdBr(s.p, s.len)
  let (norm, log) = readFseDist(br, maxSym, maxLog)
  let used = fwdBytesUsed(br)
  if used <= 0 or used > avail:
    raise newException(ZstdError, "zstd: bad sequence table size")
  skip(inp, used)
  (buildFseTable(norm, log), used)

proc decodeSequences(inp: Input; blockEnd: int; fs: var FrameState;
    litBuf: string; preLl, preMl, preOf: FseTable; hist: var ZstdSink;
    scratch: Output; blockMax: int) =
  ## Decode the sequences section and execute into scratch.
  if inputPos(inp) >= blockEnd:
    raise newException(ZstdError, "zstd: truncated sequences header")
  let b0 = readByte(inp).int
  var nseq = 0
  if b0 < 128:
    nseq = b0
  elif b0 < 255:
    if inputPos(inp) >= blockEnd:
      raise newException(ZstdError, "zstd: truncated sequences header")
    nseq = ((b0 - 0x80) shl 8) + readByte(inp).int
  else:
    if inputPos(inp) + 2 > blockEnd:
      raise newException(ZstdError, "zstd: truncated sequences header")
    nseq = readByte(inp).int + (readByte(inp).int shl 8) + 0x7F00
  if nseq == 0:
    # Literals-only block: no tables, no bitstream; history untouched.
    if litBuf.len > 0:
      writeBytes(scratch, unsafeAddr litBuf[0], litBuf.len)
    return
  if nseq > blockMax:
    raise newException(ZstdError, "zstd: too many sequences")
  if inputPos(inp) >= blockEnd:
    raise newException(ZstdError, "zstd: truncated sequence modes")
  let mb = readByte(inp).int
  let llMode = (mb shr 6) and 3
  let ofMode = (mb shr 4) and 3
  let mlMode = (mb shr 2) and 3
  if (mb and 3) != 0:
    raise newException(ZstdError, "zstd: reserved sequence mode bits set")
  var llTab, mlTab, ofTab: SeqTab
  case llMode
  of 0:
    llTab = SeqTab(kind: stkTable, tab: preLl)
  of 1:
    if inputPos(inp) >= blockEnd:
      raise newException(ZstdError, "zstd: truncated RLE table")
    let v = readByte(inp).int
    if v > 35:
      raise newException(ZstdError, "zstd: bad literals-length code")
    llTab = SeqTab(kind: stkRle, sym: v)
  of 2:
    let (t, _) = decodeFseTabInline(inp, blockEnd, 35, 9)
    llTab = SeqTab(kind: stkTable, tab: t)
  else:
    if not fs.hasLl:
      raise newException(ZstdError,
        "zstd: repeat literals-length table without history")
    llTab = fs.storedLl
  case ofMode
  of 0:
    ofTab = SeqTab(kind: stkTable, tab: preOf)
  of 1:
    if inputPos(inp) >= blockEnd:
      raise newException(ZstdError, "zstd: truncated RLE table")
    let v = readByte(inp).int
    if v > zstdMaxOffCode:
      raise newException(ZstdError, "zstd: bad offset code")
    ofTab = SeqTab(kind: stkRle, sym: v)
  of 2:
    let (t, _) = decodeFseTabInline(inp, blockEnd, zstdMaxOffCode, 8)
    ofTab = SeqTab(kind: stkTable, tab: t)
  else:
    if not fs.hasOf:
      raise newException(ZstdError,
        "zstd: repeat offset table without history")
    ofTab = fs.storedOf
  case mlMode
  of 0:
    mlTab = SeqTab(kind: stkTable, tab: preMl)
  of 1:
    if inputPos(inp) >= blockEnd:
      raise newException(ZstdError, "zstd: truncated RLE table")
    let v = readByte(inp).int
    if v > 52:
      raise newException(ZstdError, "zstd: bad match-length code")
    mlTab = SeqTab(kind: stkRle, sym: v)
  of 2:
    let (t, _) = decodeFseTabInline(inp, blockEnd, 52, 9)
    mlTab = SeqTab(kind: stkTable, tab: t)
  else:
    if not fs.hasMl:
      raise newException(ZstdError,
        "zstd: repeat match-length table without history")
    mlTab = fs.storedMl
  # Bitstream: the rest of the block, read backward.
  let bsStart = inputPos(inp)
  let bsLen = blockEnd - bsStart
  if bsLen <= 0:
    raise newException(ZstdError, "zstd: truncated sequences bitstream")
  let bs = peek(inp, bsLen)
  var br = initRevBr(bs.p, bs.len)
  revSkipPad(br)
  var llD, mlD, ofD: SeqDec
  seqInit(llD, llTab, br)
  seqInit(ofD, ofTab, br)
  seqInit(mlD, mlTab, br)
  var litPos = 0
  var i = 0
  while i < nseq:
    let llCode = seqSym(llD)
    let mlCode = seqSym(mlD)
    let ofCode = seqSym(ofD)
    if llCode > 35 or mlCode > 52 or ofCode > zstdMaxOffCode:
      raise newException(ZstdError, "zstd: bad sequence code")
    # Extra bits: offset, then match length, then literals length.
    var off = 0
    var repBit = -1
    if ofCode >= 2:
      off = ofBase[ofCode].int + revBits(br, ofCode).int
    elif ofCode == 1:
      # Repeat discriminator lives in offset position: it must be read
      # before the match-length and literals-length extra bits.
      repBit = revBits(br, 1).int
    let mLen = mlBase[mlCode] + revBits(br, mlBits[mlCode]).int
    let litLen = llBase[llCode] + revBits(br, llBits[llCode]).int
    if litPos + litLen > litBuf.len:
      raise newException(ZstdError, "zstd: literals length overrun")
    if ofCode < 2:
      let ll0 = (litLen == 0)
      if ofCode == 0:
        if ll0:
          off = fs.reps[1]
          fs.reps[1] = fs.reps[0]
          fs.reps[0] = off
        else:
          off = fs.reps[0]
      else:
        let v = repBit
        let t = 1 + (if ll0: 1 else: 0) + v
        if t == 1:
          off = fs.reps[1]
          fs.reps[1] = fs.reps[0]
          fs.reps[0] = off
        elif t == 2:
          off = fs.reps[2]
          let oldR1 = fs.reps[0]
          let oldR2 = fs.reps[1]
          fs.reps[0] = off
          fs.reps[1] = oldR1
          fs.reps[2] = oldR2
        else:
          off = fs.reps[0] - 1
          if off < 1:
            raise newException(ZstdError, "zstd: bad repeat offset")
          fs.reps[2] = fs.reps[1]
          fs.reps[1] = fs.reps[0]
          fs.reps[0] = off
    else:
      fs.reps[2] = fs.reps[1]
      fs.reps[1] = fs.reps[0]
      fs.reps[0] = off
    # Execute: literals then match.
    if litLen > 0:
      writeBytes(scratch, unsafeAddr litBuf[litPos], litLen)
      litPos += litLen
    matchCopy(hist, scratch, off, mLen)
    if scratch.len > blockMax:
      raise newException(ZstdError, "zstd: block output too large")
    if i < nseq - 1:
      seqUpdate(llD, br)
      seqUpdate(mlD, br)
      seqUpdate(ofD, br)
    inc i
  if revRemain(br) != 0:
    raise newException(ZstdError, "zstd: corrupt sequences bitstream")
  seek(inp, blockEnd)
  # Trailing literals.
  if litPos < litBuf.len:
    writeBytes(scratch, unsafeAddr litBuf[litPos], litBuf.len - litPos)
  if scratch.len > blockMax:
    raise newException(ZstdError, "zstd: block output too large")
  # Store tables for repeat mode (repeat keeps previous).
  if llMode != 3:
    fs.storedLl = llTab
    fs.hasLl = true
  if mlMode != 3:
    fs.storedMl = mlTab
    fs.hasMl = true
  if ofMode != 3:
    fs.storedOf = ofTab
    fs.hasOf = true

# ---------- frame decoder ----------

proc sinkNewFrame(s: var ZstdSink; W: int) =
  s.W = W
  s.total = 0
  s.win = ""
  s.winStart = 0
  s.winLen = 0
  if not s.useFile:
    s.outBase = s.dst.len
  xxInit(s.xx)

proc decodeOneFrame(inp: Input; hist: var ZstdSink; fs: var FrameState;
    preLl, preMl, preOf: FseTable; maxWindow: int; maxOut: int64;
    dict: ZstdDictionary) =
  ## Decode a single zstd frame at the cursor (magic already verified).
  discard readSpan(inp, 4) # magic
  if remaining(inp) < 1:
    raise newException(ZstdError, "zstd: truncated frame header")
  let fhd = readByte(inp).int
  let fcsFlag = (fhd shr 6) and 3
  let singleSeg = ((fhd shr 5) and 1) != 0
  if ((fhd shr 3) and 1) != 0:
    raise newException(ZstdError, "zstd: reserved frame bit set")
  let hasCksum = ((fhd shr 2) and 1) != 0
  let didFlag = fhd and 3
  var window = 0
  if not singleSeg:
    if remaining(inp) < 1:
      raise newException(ZstdError, "zstd: truncated window descriptor")
    let wd = readByte(inp).int
    let exp = wd shr 3
    let man = wd and 7
    let windowLog = 10 + exp
    if windowLog > 41:
      raise newException(ZstdError, "zstd: bad window descriptor")
    let base = 1'i64 shl windowLog
    window = (base + (base shr 3) * man.int64).int
  var did = 0'u32
  case didFlag
  of 0: discard
  of 1:
    if remaining(inp) < 1:
      raise newException(ZstdError, "zstd: truncated dictionary ID")
    did = readByte(inp).uint32
  of 2: did = readU16le(inp).uint32
  else: did = readU32le(inp)
  if did != 0:
    if not dict.present:
      raise newException(ZstdError,
        "zstd: dictionary required for frame (id " & $did & ")")
    if dict.id != did:
      raise newException(ZstdError, "zstd: dictionary ID mismatch")
  var fcsKnown = false
  var fcs = 0'u64
  if singleSeg:
    case fcsFlag
    of 0:
      if remaining(inp) < 1:
        raise newException(ZstdError, "zstd: truncated content size")
      fcs = readByte(inp).uint64
    of 1:
      if remaining(inp) < 2:
        raise newException(ZstdError, "zstd: truncated content size")
      fcs = (readU16le(inp).uint64) + 256
    of 2:
      if remaining(inp) < 4:
        raise newException(ZstdError, "zstd: truncated content size")
      fcs = readU32le(inp).uint64
    else:
      if remaining(inp) < 8:
        raise newException(ZstdError, "zstd: truncated content size")
      fcs = readU64le(inp)
    window = fcs.int
    fcsKnown = true
  else:
    case fcsFlag
    of 0: discard
    of 1:
      if remaining(inp) < 2:
        raise newException(ZstdError, "zstd: truncated content size")
      fcs = (readU16le(inp).uint64) + 256
      fcsKnown = true
    of 2:
      if remaining(inp) < 4:
        raise newException(ZstdError, "zstd: truncated content size")
      fcs = readU32le(inp).uint64
      fcsKnown = true
    else:
      if remaining(inp) < 8:
        raise newException(ZstdError, "zstd: truncated content size")
      fcs = readU64le(inp)
      fcsKnown = true
  if fcsKnown and (fcs == 0xFFFFFFFFFFFFFFFE'u64 or
      fcs == 0xFFFFFFFFFFFFFFFF'u64):
    raise newException(ZstdError, "zstd: bad content size")
  if window > maxWindow:
    raise newException(ZstdError, "zstd: window size exceeds limit")
  let blockMax = min(window, zstdBlockMax)
  sinkNewFrame(hist, window)
  hist.maxOut = maxOut
  let frameStart = hist.total
  fs.reps = dict.reps
  fs.hasLl = false
  fs.hasMl = false
  fs.hasOf = false
  fs.hasTree = false
  if dict.hasTree:
    fs.tree = dict.tree
    fs.hasTree = true
  if dict.hasLl:
    fs.storedLl = SeqTab(kind: stkTable, tab: dict.llTab)
    fs.hasLl = true
  if dict.hasMl:
    fs.storedMl = SeqTab(kind: stkTable, tab: dict.mlTab)
    fs.hasMl = true
  if dict.hasOf:
    fs.storedOf = SeqTab(kind: stkTable, tab: dict.ofTab)
    fs.hasOf = true
  let scratch = newOutput(min(blockMax, 1 shl 16))
  var litBuf = ""
  var lastBlock = false
  while not lastBlock:
    if remaining(inp) < 3:
      raise newException(ZstdError, "zstd: truncated block header")
    let h0 = readByte(inp).int
    let h1 = readByte(inp).int
    let h2 = readByte(inp).int
    let h = h0 or (h1 shl 8) or (h2 shl 16)
    lastBlock = (h and 1) != 0
    let btyp = (h shr 1) and 3
    let bsize = h shr 3
    if btyp == 3:
      raise newException(ZstdError, "zstd: reserved block type")
    if bsize > remaining(inp):
      raise newException(ZstdError, "zstd: truncated block")
    let blockEnd = inputPos(inp) + bsize
    if bsize > blockMax and btyp != 2:
      # Raw/RLE content and output both equal bsize.
      raise newException(ZstdError, "zstd: block too large")
    if btyp == 2 and bsize > blockMax:
      raise newException(ZstdError, "zstd: block too large")
    reset(scratch)
    if btyp == 0:
      let s = readSpan(inp, bsize)
      writeBytes(scratch, s.p, s.len)
    elif btyp == 1:
      if bsize > 0:
        if inputPos(inp) >= blockEnd:
          raise newException(ZstdError, "zstd: truncated RLE block")
        let v = readByte(inp)
        for _ in 0 ..< bsize:
          scratch.writeByte(v)
    else:
      let litLen = decodeLiterals(inp, blockEnd, fs, litBuf)
      decodeSequences(inp, blockEnd, fs, litBuf, preLl, preMl, preOf,
        hist, scratch, blockMax)
      if inputPos(inp) != blockEnd:
        raise newException(ZstdError, "zstd: corrupt block size")
      discard litLen
    if scratch.len > blockMax:
      raise newException(ZstdError, "zstd: block output too large")
    if scratch.len > 0:
      let ob = outputBytes(scratch)
      sinkBytes(hist, ob.p, ob.len)
    if inputPos(inp) != blockEnd:
      raise newException(ZstdError, "zstd: corrupt block size")
  let frameLen = hist.total - frameStart
  if fcsKnown and frameLen != fcs.int64:
    raise newException(ZstdError, "zstd: content size mismatch")
  if hasCksum:
    if remaining(inp) < 4:
      raise newException(ZstdError, "zstd: truncated content checksum")
    let want = readU32le(inp)
    if (xxDigest(hist.xx) and 0xFFFFFFFF'u64).uint32 != want:
      raise newException(ZstdError, "zstd: content checksum mismatch")

proc zstdDecompressInto*(inp: Input; dst: Output;
    maxWindow = zstdMaxWindowDefault; maxOut = zstdMaxOutDefault;
    dict = "") =
  ## Decompress concatenated zstd frames at the cursor into `dst`.
  ## Skippable frames are skipped. `dict` is an optional raw-content
  ## or formatted dictionary applied to every frame. Raises
  ## ZstdError on corruption.
  if remaining(inp) == 0:
    return
  # Capacity hint from the first frame's declared content size (when
  # present): pre-sizing avoids doubling regrowth during decode.
  # Best-effort only -- any shortfall just falls back to growth, and
  # the hint is capped so a lying header cannot force a huge alloc.
  block:
    let avail = remaining(inp)
    if avail >= 9:
      let s = peek(inp, min(avail, 18))
      let b = cast[ptr UncheckedArray[byte]](s.p)
      if (b[0].uint32 or (b[1].uint32 shl 8) or (b[2].uint32 shl 16) or
          (b[3].uint32 shl 24)) == zstdMagic.uint32:
        let fhd = b[4].int
        let fcsFlag = (fhd shr 6) and 3
        let single = ((fhd shr 5) and 1) == 1
        let didFlag = fhd and 3
        var off = 5
        if not single:
          inc off # window descriptor
        off += [0, 1, 2, 4][didFlag]
        let fcsSize =
          if fcsFlag == 0: (if single: 1 else: 0)
          elif fcsFlag == 1: 2
          elif fcsFlag == 2: 4
          else: 8
        if fcsSize > 0 and off + fcsSize <= spanLen(s):
          var hint = 0'u64
          for i in 0 ..< fcsSize:
            hint = hint or (b[off + i].uint64 shl (8 * i))
          if fcsFlag == 1:
            hint += 256
          if hint > 0 and hint <= 64 * 1024 * 1024'u64:
            ensureFixedCap(dst, dst.len + hint.int)
  let parsed = parseZstdDictionary(dict)
  let preLl = buildFseTable(llDefaultDist, 6)
  let preMl = buildFseTable(mlDefaultDist, 6)
  let preOf = buildFseTable(offDefaultDist, 5)
  var hist: ZstdSink
  sinkInitBuf(hist, dst, maxWindow, maxOut, parsed.content)
  var fs: FrameState
  var frames = 0
  while true:
    if remaining(inp) == 0:
      break
    if remaining(inp) < 4:
      raise newException(ZstdError, "zstd: trailing garbage")
    let magic = peekU32le(inp)
    if magic >= zstdSkipLo and magic <= zstdSkipHi:
      discard readSpan(inp, 4)
      let sz = readU32le(inp).int
      if sz > remaining(inp):
        raise newException(ZstdError, "zstd: truncated skippable frame")
      skip(inp, sz)
      continue
    if magic != zstdMagic:
      if frames == 0:
        raise newException(ZstdError, "zstd: not a zstd frame")
      raise newException(ZstdError, "zstd: trailing garbage")
    decodeOneFrame(inp, hist, fs, preLl, preMl, preOf, maxWindow, maxOut,
      parsed)
    inc frames
  if frames == 0:
    raise newException(ZstdError, "zstd: no zstd frame found")

proc zstdDecompress*(data: string;
    maxWindow = zstdMaxWindowDefault;
    maxOut = zstdMaxOutDefault; dict = ""): string =
  ## Convenience: decompress to a fresh string.
  let inp = openInputString(data)
  let dst = newOutput()
  zstdDecompressInto(inp, dst, maxWindow, maxOut, dict)
  takeOwned(dst)

proc zstdDecompressFile*(srcPath, dstPath: string;
    maxWindow = zstdMaxWindowDefault; maxOut = zstdMaxOutDefault;
    dict = "") =
  ## Bounded file-to-file decompress: mmap input, per-block scratch
  ## (<= 128KB + literals), retained window (<= Window_Size), streaming
  ## xxHash64. Partial output deleted on failure.
  let inp = openInputFile(srcPath)
  try:
    var wf: File
    if not open(wf, dstPath, fmWrite):
      raise newException(ZstdError,
        "zstd: cannot open for writing: " & dstPath)
    var ok = false
    try:
      if remaining(inp) == 0:
        ok = true
      else:
        let parsed = parseZstdDictionary(dict)
        let preLl = buildFseTable(llDefaultDist, 6)
        let preMl = buildFseTable(mlDefaultDist, 6)
        let preOf = buildFseTable(offDefaultDist, 5)
        var hist: ZstdSink
        sinkInitFile(hist, wf, maxWindow, maxOut, parsed.content)
        var fs: FrameState
        var frames = 0
        while true:
          if remaining(inp) == 0:
            break
          if remaining(inp) < 4:
            raise newException(ZstdError, "zstd: trailing garbage")
          let magic = peekU32le(inp)
          if magic >= zstdSkipLo and magic <= zstdSkipHi:
            discard readSpan(inp, 4)
            let sz = readU32le(inp).int
            if sz > remaining(inp):
              raise newException(ZstdError,
                "zstd: truncated skippable frame")
            skip(inp, sz)
            continue
          if magic != zstdMagic:
            if frames == 0:
              raise newException(ZstdError, "zstd: not a zstd frame")
            raise newException(ZstdError, "zstd: trailing garbage")
          decodeOneFrame(inp, hist, fs, preLl, preMl, preOf, maxWindow,
            maxOut, parsed)
          inc frames
        if frames == 0:
          raise newException(ZstdError, "zstd: no zstd frame found")
      ok = true
    finally:
      close(wf)
      if not ok:
        try: removeFile(dstPath)
        except CatchableError: discard
  finally:
    close(inp)

# ---------- encoder: LZ match finder + entropy-coded blocks ----------

const zstdBlockTarget = 100 * 1024

proc zstdWindowForLevel(level: int): tuple[window: int; desc: byte] =
  ## Window size and descriptor byte per level (CLI-like, capped at
  ## the spec-recommended 8MB encoder ceiling).
  let want =
    if level <= 1: 512 * 1024
    elif level == 2: 1024 * 1024
    elif level <= 4: 2 * 1024 * 1024
    elif level <= 6: 4 * 1024 * 1024
    else: 8 * 1024 * 1024
  let wl = highbit32(want.uint32)
  let base = 1 shl wl
  let man = ((want - base) shl 3) div base
  let eff = base + (base shr 3) * man
  (eff, byte(((wl - 10) shl 3) or man))

proc zload64At(b: ptr UncheckedArray[byte]; pos: int): uint64 {.inline.} =
  when defined(amd64) or defined(arm64):
    result = cast[ptr uint64](cast[pointer](cast[int](b) + pos))[]
  else:
    for i in 0 ..< 8:
      result = result or (b[pos + i].uint64 shl (8 * i))

proc zload32At(b: ptr UncheckedArray[byte]; pos: int): uint32 {.inline.} =
  when defined(amd64) or defined(arm64):
    result = cast[ptr uint32](cast[pointer](cast[int](b) + pos))[]
  else:
    for i in 0 ..< 4:
      result = result or (b[pos + i].uint32 shl (8 * i))

when defined(gcc) or defined(clang):
  proc zctzll(x: uint64): cint {.importc: "__builtin_ctzll", header: "<stdint.h>".}
else:
  proc zctzll(x: uint64): cint =
    var v = x
    result = 0
    while (v and 1'u64) == 0:
      v = v shr 1
      inc result

proc zmatchLen(b: ptr UncheckedArray[byte]; cand, p, maxLen: int): int
    {.inline.} =
  ## Common-prefix length of b[cand..] and b[p..], capped at maxLen:
  ## word-at-a-time compare, first differing word via xor + ctz.
  var ln = 0
  while ln + 8 <= maxLen:
    let x = zload64At(b, cand + ln) xor zload64At(b, p + ln)
    if x != 0:
      return ln + (zctzll(x).int div 8)
    ln += 8
  while ln < maxLen and b[cand + ln] == b[p + ln]:
    inc ln
  ln

{.push checks: off.}

proc zstdHash4(p: pointer; pos: int): int {.inline.} =
  let b = cast[ptr UncheckedArray[byte]](p)
  let v = zload32At(b, pos)
  ((v * 2654435761'u32) shr (32 - 15)).int

type ZstdMatch = object
  mPos: int ## absolute match start
  mLen: int
  off: int

type ZstdSeq = object
  litLen: int
  off: int
  mLen: int

proc findMatches(base: pointer; totalLen, start, stop, window: int;
    lazy: bool; depth: int; litBits256: int;
    heads: var openArray[int32]; prevs: var openArray[int32];
    matches: var seq[ZstdMatch]) =
  ## Greedy (or cost-aware lazy) LZ parse over [start, stop) with
  ## hash-chain candidate search (chain depth by level), matching
  ## into [max(0,start-window), start). A match is taken only when
  ## its estimated gain over literals is positive: literals cost
  ## roughly `litBits256`/256 bits per byte, a sequence costs roughly
  ## 12 bits plus the offset extra bits.
  matches.setLen(0)
  let b = cast[ptr UncheckedArray[byte]](base)
  template insertPos(p: int) =
    if p + 4 <= totalLen:
      let hh = zstdHash4(base, p)
      prevs[p] = heads[hh]
      heads[hh] = p.int32
  template search(p: int; c: var int; L: var int; budget: int) =
    L = 0
    c = -1
    if p + 4 <= totalLen:
      var cand = heads[zstdHash4(base, p)].int
      var tries = budget
      let maxLen = stop - p
      while cand >= 0 and tries > 0 and p - cand <= window:
        # Cheap rejects (all necessary conditions for beating L):
        # byte at offset L must match, and for L >= 4 the first 4
        # bytes and the 4 bytes ending at L must match. Bounds:
        # cand+L < stop and p+L < stop hold when L < maxLen.
        if L < maxLen and (L == 0 or b[cand + L] == b[p + L]) and
            (L < 4 or (zload32At(b, cand) == zload32At(b, p) and
              zload32At(b, cand + L - 3) == zload32At(b, p + L - 3))):
          let ln = zmatchLen(b, cand, p, maxLen)
          if ln > L:
            L = ln
            c = cand
            if L >= stop - p or L >= 2048:
              break
        cand = prevs[cand].int
        dec tries
  template gain256(mLen, off: int): int =
    mLen * litBits256 - (12 * 256 + highbit32((off + 3).uint32) * 256)
  var i = start
  var cand = 0
  var mLen = 0
  while i < stop:
    search(i, cand, mLen, depth)
    insertPos(i)
    if mLen >= 3:
      let g1 = gain256(mLen, i - cand)
      if lazy and i + 1 < stop:
        var cand2 = -1
        var l2 = 0
        # Lookahead only needs to beat the current gain: shrunk
        # budget (libdeflate-style) keeps lazy levels linear-ish.
        search(i + 1, cand2, l2, max(4, depth div 4))
        if l2 >= 3 and gain256(l2, i + 1 - cand2) > g1:
          inc i
          continue
      if g1 > 0:
        matches.add(ZstdMatch(mPos: i, mLen: mLen, off: i - cand))
        # Insert inside the match: short matches fully (their inner
        # positions are the useful future match starts); long matches
        # only head + last two (the source positions are already
        # indexed, and future starts deep inside a long match are
        # rare) -- same thinning as the DEFLATE tokenizer.
        if mLen <= 64:
          for p in (i + 1) ..< (i + mLen):
            insertPos(p)
        else:
          for p in (i + 1) ..< (i + 33):
            insertPos(p)
          insertPos(i + mLen - 2)
          insertPos(i + mLen - 1)
        i += mLen
        continue
    inc i

{.pop.}

proc llCodeForSlow(L: int): tuple[code, extra, base: int] =
  for c in countdown(35, 0):
    if L >= llBase[c]:
      let top = llBase[c] + (1 shl llBits[c]) - 1
      if L <= top:
        return (c, L - llBase[c], llBase[c])
  raise newException(ZstdError, "zstd: literals length too large")

proc mlCodeForSlow(M: int): tuple[code, extra, base: int] =
  for c in countdown(52, 0):
    if M >= mlBase[c]:
      let top = mlBase[c] + (1 shl mlBits[c]) - 1
      if M <= top:
        return (c, M - mlBase[c], mlBase[c])
  raise newException(ZstdError, "zstd: match length too large")

proc buildLlCodeTable(): array[8192, tuple[code, extra, base: int]] =
  for L in 0 ..< result.len:
    result[L] = llCodeForSlow(L)

proc buildMlCodeTable(): array[4099, tuple[code, extra, base: int]] =
  for M in 0 ..< result.len:
    result[M] = mlCodeForSlow(max(M, 3))

const
  llCodeTable = buildLlCodeTable()
  mlCodeTable = buildMlCodeTable()

proc llCodeFor(L: int): tuple[code, extra, base: int] {.inline.} =
  ## O(1) table lookup for the litLen range splitBlocks emits
  ## (<= 8191); linear scan fallback for larger values.
  if L >= 0 and L < llCodeTable.len:
    llCodeTable[L]
  else:
    llCodeForSlow(L)

proc mlCodeFor(M: int): tuple[code, extra, base: int] {.inline.} =
  ## O(1) table lookup for match pieces (<= 4098); scan fallback.
  if M >= 3 and M < mlCodeTable.len:
    mlCodeTable[M]
  else:
    mlCodeForSlow(M)

proc writeNumSeq(dst: Output; n: int) =
  if n < 128:
    dst.writeByte(char(n))
  elif n < 32512:
    dst.writeByte(char(0x80 + (n shr 8)))
    dst.writeByte(char(n and 0xFF))
  else:
    dst.writeByte(char(255))
    let v = n - 0x7F00
    dst.writeByte(char(v and 0xFF))
    dst.writeByte(char((v shr 8) and 0xFF))

proc isUniformBlock(base: pointer; off, ln: int): tuple[u: bool; b: byte] =
  if ln <= 0:
    return (false, 0)
  let b = cast[ptr UncheckedArray[byte]](base)
  let v = b[off]
  for i in 1 ..< ln:
    if b[off + i] != v:
      return (false, 0)
  (true, v)

type ZstdBlockKind = enum
  zbkRaw, zbkRle, zbkComp

type ZstdBlock = object
  kind: ZstdBlockKind
  start: int
  len: int
  seqs: seq[ZstdSeq]  # valid when kind == zbkComp

iterator splitBlocks(base: pointer; totalLen, window: int; lazy: bool;
    depth: int; heads: var openArray[int32];
    prevs: var openArray[int32]; dataStart: int): (ZstdBlock, bool) =
  ## Yield blocks (with isLast flag) one at a time, honoring the
  ## sequence limits (litLen <= 8191, match pieces <= 4098) and the
  ## frame block maximum (min(window, 128KB)), so the caller can
  ## encode each block immediately and the token buffers (`found`,
  ## `curSeqs`) are reused across the whole frame instead of
  ## materializing every block's sequences up front. The yielded
  ## block's `seqs` aliases the iterator's reused buffer: consume it
  ## synchronously before advancing the iterator.
  ## `base[0 ..< dataStart]` is dictionary prefix available for
  ## matching but is not emitted.
  let maxChunk = min(zstdBlockTarget, min(window, zstdBlockMax))
  if dataStart > 0:
    for p in 0 ..< dataStart:
      if p + 4 <= totalLen:
        let hh = zstdHash4(base, p)
        prevs[p] = heads[hh]
        heads[hh] = p.int32
  var found: seq[ZstdMatch] = @[]
    ## Reused across chunks: findMatches refills it in place.
  var curSeqs: seq[ZstdSeq] = @[]
    ## Reused across blocks: yielded blocks alias this buffer.
  var pos = dataStart
  while pos < totalLen:
    let chunkEnd = min(pos + maxChunk, totalLen)
    # Literal entropy estimate for cost-aware match acceptance.
    var litBits256 = 8 * 256
    block:
      var counts = newSeq[int](256)
      let bb = cast[ptr UncheckedArray[byte]](base)
      for i in pos ..< chunkEnd:
        inc counts[bb[i]]
      let clens = buildHuffLengths(counts)
      var bits = 0
      for s in 0 ..< 256:
        bits += counts[s] * clens[s]
      if chunkEnd > pos:
        litBits256 = bits * 256 div (chunkEnd - pos)
    findMatches(base, totalLen, pos, chunkEnd, window, lazy,
      depth, litBits256, heads, prevs, found)
    var bs = pos
    var cur = pos
    curSeqs.setLen(0)
    for m in found:
      if m.mPos - cur > 8191:
        # Incompressible gap: flush pending sequences, store the gap raw.
        if curSeqs.len > 0:
          yield (ZstdBlock(kind: zbkComp, start: bs,
            len: cur - bs, seqs: curSeqs), false)
          curSeqs.setLen(0)
        let uni = isUniformBlock(base, cur, m.mPos - cur)
        if uni.u:
          yield (ZstdBlock(kind: zbkRle, start: cur,
            len: m.mPos - cur), false)
        else:
          # Literals-only compressed block (Huffman or raw fallback
          # inside the block encoder decides the cheaper form).
          yield (ZstdBlock(kind: zbkComp, start: cur,
            len: m.mPos - cur, seqs: @[]), false)
        bs = m.mPos
        cur = m.mPos
      var mLen = m.mLen
      var first = true
      while mLen > 0:
        let piece = min(mLen, 4098)
        let ll = if first: m.mPos - cur else: 0
        curSeqs.add(ZstdSeq(litLen: ll, off: m.off, mLen: piece))
        mLen -= piece
        first = false
      cur = m.mPos + m.mLen
      if cur - bs >= maxChunk and cur < chunkEnd:
        yield (ZstdBlock(kind: zbkComp, start: bs, len: cur - bs,
          seqs: curSeqs), false)
        curSeqs.setLen(0)
        bs = cur
    let isLastChunk = chunkEnd >= totalLen
    if curSeqs.len == 0:
      let uni = isUniformBlock(base, bs, chunkEnd - bs)
      if uni.u:
        yield (ZstdBlock(kind: zbkRle, start: bs,
          len: chunkEnd - bs), isLastChunk)
      else:
        yield (ZstdBlock(kind: zbkComp, start: bs,
          len: chunkEnd - bs, seqs: @[]), isLastChunk)
    else:
      yield (ZstdBlock(kind: zbkComp, start: bs, len: chunkEnd - bs,
        seqs: curSeqs), isLastChunk)
    pos = chunkEnd

type EncSeq = object
  litLen, off, mLen: int
  llCode, llExtra: int
  mlCode, mlExtra: int
  offCode, offExtra: int
  usedRep: int ## -1 normal, -2 rep0-1 special, else 0/1/2

proc planSeqs(seqs: seq[ZstdSeq]; reps: var array[3, int];
    buf: var seq[EncSeq]) =
  ## Forward pass: codes, extras, and repeat-slot evolution.
  ## `reps` carries the frame's repeat-offset state in and out
  ## (initial values come from the dictionary or {1,4,8}).
  ## `buf` is caller-owned scratch reused across blocks (capacity
  ## retained; length reset to seqs.len here).
  buf.setLen(seqs.len)
  for i, s in seqs:
    var e: EncSeq
    e.litLen = s.litLen
    e.mLen = s.mLen
    e.off = s.off
    let (llc, lle, _) = llCodeFor(s.litLen)
    e.llCode = llc
    e.llExtra = lle
    let (mlc, mle, _) = mlCodeFor(s.mLen)
    e.mlCode = mlc
    e.mlExtra = mle
    if s.litLen > 0:
      if s.off == reps[0]:
        e.offCode = 0
        e.usedRep = 0
      elif s.off == reps[1]:
        e.offCode = 1
        e.offExtra = 0
        e.usedRep = 1
      elif s.off == reps[2]:
        e.offCode = 1
        e.offExtra = 1
        e.usedRep = 2
      else:
        let ov = s.off + 3
        let c = highbit32(ov.uint32)
        e.offCode = c
        e.offExtra = ov - (1 shl c)
        e.usedRep = -1
    else:
      if s.off == reps[1]:
        e.offCode = 0
        e.usedRep = 1
      elif s.off == reps[2]:
        e.offCode = 1
        e.offExtra = 0
        e.usedRep = 2
      elif s.off == reps[0] - 1 and reps[0] > 1:
        e.offCode = 1
        e.offExtra = 1
        e.usedRep = -2
      else:
        let ov = s.off + 3
        let c = highbit32(ov.uint32)
        e.offCode = c
        e.offExtra = ov - (1 shl c)
        e.usedRep = -1
    if e.usedRep == -1 or e.usedRep == -2:
      reps[2] = reps[1]
      reps[1] = reps[0]
      reps[0] = s.off
    elif e.usedRep == 0:
      discard
    elif e.usedRep == 1:
      let r0 = reps[0]
      reps[0] = reps[1]
      reps[1] = r0
    else:
      let r0 = reps[0]
      let r1 = reps[1]
      reps[0] = reps[2]
      reps[1] = r0
      reps[2] = r1
    buf[i] = e

proc scaledLog2x256(x: int): int {.inline.} =
  ## floor(256 * log2(x)) linear approximation; mode-choice only.
  if x <= 1:
    return 0
  let h = highbit32(x.uint32)
  let base = 1 shl h
  h * 256 + (((x - base) shl 8) div base)

proc symCost256(p: int; log: int): int {.inline.} =
  ## Estimated bits x256 to encode one symbol with probability p/2^log.
  if p == -1:
    log * 256
  elif p <= 0:
    int.high div 4
  else:
    log * 256 - scaledLog2x256(p)

type SeqChoice = object
  mode: int ## 0 predefined, 1 RLE, 2 FSE-compressed, 3 repeat previous
  tab: FseTable
  enc: seq[FseEncSym]
  rleSym: int
  log: int
  header: string ## serialized distribution (mode 2)
  norm: seq[int] ## effective distribution (for repeat costing/storage)
  effRle: bool ## encodes with no FSE bits (mode 1, or repeat of RLE)

proc chooseSeqTable(counts: openArray[int]; maxLog: int;
    preNorm: openArray[int]; preLog: int; preTab: FseTable;
    preEnc: seq[FseEncSym]; prev: SeqChoice; hasPrev: bool): SeqChoice =
  ## Pick the cheapest sequence table mode for one symbol type by
  ## estimated coded size (header bytes included for custom tables;
  ## repeat of the previous block's table costs no header).
  var nDistinct = 0
  var single = -1
  var lastPresent = 0
  for s, c in counts:
    if c > 0:
      inc nDistinct
      single = s
      lastPresent = s
  if nDistinct == 1:
    return SeqChoice(mode: 1, rleSym: single, effRle: true)
  var bestCost = int64.high div 4
  result = SeqChoice(mode: 0, tab: preTab, enc: preEnc, log: preLog)
  for i in 0 ..< preNorm.len:
    result.norm.add(preNorm[i])
  var preCost: int64 = 0
  var preOk = true
  for s, c in counts:
    if c == 0:
      continue
    if s >= preNorm.len:
      preOk = false
      break
    preCost += c.int64 * symCost256(preNorm[s], preLog).int64
  if preOk:
    bestCost = preCost
  if hasPrev:
    if prev.effRle:
      var ok = true
      for s, c in counts:
        if c > 0 and s != prev.rleSym:
          ok = false
          break
      if ok:
        return SeqChoice(mode: 3, rleSym: prev.rleSym, effRle: true,
          norm: prev.norm)
    else:
      var pc: int64 = 0
      var ok = true
      for s, c in counts:
        if c == 0:
          continue
        if s >= prev.norm.len or prev.norm[s] == 0:
          ok = false
          break
        pc += c.int64 * symCost256(prev.norm[s], prev.log).int64
      if ok and pc < bestCost:
        bestCost = pc
        result = SeqChoice(mode: 3, tab: prev.tab, enc: prev.enc,
          log: prev.log, norm: prev.norm)
  var minLog = 5
  while (1 shl minLog) < nDistinct:
    inc minLog
  for log in minLog .. maxLog:
    let normFull = normalizeFseCounts(counts, log)
    let norm = normFull[0 .. lastPresent]
    let tmp = newOutput()
    var bw = initFwdBw(tmp)
    writeFseDist(norm, log, bw)
    let hdr = take(tmp)
    var cost: int64 = hdr.len.int64 * 8 * 256
    for s, c in counts:
      if c > 0:
        cost += c.int64 * symCost256(normFull[s], log).int64
    if cost < bestCost:
      bestCost = cost
      let tab = buildFseTable(norm, log)
      result = SeqChoice(mode: 2, tab: tab,
        enc: buildFseEnc(tab, lastPresent), log: log, header: hdr,
        norm: norm)

proc writeRawLitHeader(dst: Output; typ: int; regen: int) =
  if regen < 32:
    dst.writeByte(char((regen shl 3) or typ))
  elif regen < 4096:
    dst.writeByte(char((0x01 shl 2) or ((regen and 0xF) shl 4) or typ))
    dst.writeByte(char((regen shr 4) and 0xFF))
  else:
    dst.writeByte(char((0x03 shl 2) or ((regen and 0xF) shl 4) or typ))
    dst.writeByte(char((regen shr 4) and 0xFF))
    dst.writeByte(char((regen shr 12) and 0xFF))

proc rawLitSectionSize(regen: int): int {.inline.} =
  (if regen < 32: 1 elif regen < 4096: 2 else: 3) + regen

proc shortenHeaderSize(sfmt: int): int {.inline.} =
  if sfmt <= 1: 3 elif sfmt == 2: 4 else: 5

proc huffStreamBufs(p: pointer; len: int; four: bool;
    codes, lens: openArray[int]): tuple[bufs: seq[Output]; sizes: seq[int]] =
  let q = (len + 3) div 4
  var offs: seq[int] = @[]
  var segLens: seq[int] = @[]
  if four:
    offs = @[0, q, 2 * q, 3 * q]
    segLens = @[q, q, q, len - 3 * q]
  else:
    offs = @[0]
    segLens = @[len]
  result.sizes = newSeq[int](offs.len)
  for si in 0 ..< offs.len:
    let tmp = newOutput(segLens[si] + 8)
    encodeHuffStream(tmp, cast[pointer](cast[int](p) + offs[si]),
      segLens[si], codes, lens)
    result.sizes[si] = tmp.len
    result.bufs.add(tmp)

proc litSfmt(four: bool; regen, comp: int): int {.inline.} =
  if not four and regen <= 1023 and comp <= 1023: 0
  elif four and regen <= 1023 and comp <= 1023: 1
  elif four and regen <= 16383 and comp <= 16383: 2
  elif four and regen <= 262143 and comp <= 262143: 3
  else: -1

proc encodeLiteralsSection(dst: Output; p: pointer; len: int;
    prevLens, prevCodes: openArray[int]; hasPrev: bool):
    tuple[kind: int; lens: seq[int]; codes: seq[int]] =
  ## Write the cheapest literals section: RLE, fresh Huffman (1 or 4
  ## streams), treeless Huffman reusing `prevLens`, or raw, by actual
  ## encoded size. Returns kind (0 raw/RLE, 2 fresh, 3 treeless) plus
  ## the tree to store for the next block.
  result = (0, @[], @[])
  if len == 0:
    dst.writeByte(char(0))
    return
  let b = cast[ptr UncheckedArray[byte]](p)
  var counts = newSeq[int](256)
  var nDistinct = 0
  for i in 0 ..< len:
    if counts[b[i]] == 0:
      inc nDistinct
    inc counts[b[i]]
  if nDistinct == 1:
    let hdr = if len < 32: 1 elif len < 4096: 2 else: 3
    if hdr + 1 < rawLitSectionSize(len):
      writeRawLitHeader(dst, 1, len)
      dst.writeByte(char(b[0]))
      return
  if nDistinct >= 2:
    let lens = buildHuffLengths(counts)
    var maxBits = 0
    var lastSym = 0
    for s in 0 ..< 256:
      if lens[s] > 0:
        maxBits = max(maxBits, lens[s])
        lastSym = s
    if maxBits >= 1 and maxBits <= 11 and lastSym >= 1:
      var weights = newSeq[int](lastSym)
      for s in 0 ..< lastSym:
        weights[s] = if lens[s] == 0: 0 else: maxBits + 1 - lens[s]
      let codes = huffCodesFromLens(lens)
      let four = len >= 1024
      let fresh = huffStreamBufs(p, len, four, codes, lens)
      let treeTmp = newOutput(160)
      let treeOk = writeHuffTreeDesc(treeTmp, weights)
      var freshTotal = 0
      for s in fresh.sizes:
        freshTotal += s
      let freshComp = (if treeOk: treeTmp.len else: 0) +
        (if four: 6 else: 0) + freshTotal
      var tlBufs: seq[Output] = @[]
      var tlSizes: seq[int] = @[]
      var tlComp = int.high
      if hasPrev:
        var covers = true
        for s in 0 ..< 256:
          if counts[s] > 0 and prevLens[s] == 0:
            covers = false
            break
        if covers:
          let tl = huffStreamBufs(p, len, four, prevCodes, prevLens)
          tlBufs = tl.bufs
          tlSizes = tl.sizes
          var tt = 0
          for s in tlSizes:
            tt += s
          tlComp = (if four: 6 else: 0) + tt
      var bestKind = 0
      var bestComp = 0
      var bestSfmt = -1
      var bestSize = int.high
      if treeOk:
        let sf = litSfmt(four, len, freshComp)
        if sf >= 0:
          let tot = shortenHeaderSize(sf) + freshComp
          if tot < bestSize:
            bestSize = tot
            bestKind = 2
            bestComp = freshComp
            bestSfmt = sf
      if tlBufs.len > 0:
        let sf = litSfmt(four, len, tlComp)
        if sf >= 0:
          let tot = shortenHeaderSize(sf) + tlComp
          if tot < bestSize:
            bestSize = tot
            bestKind = 3
            bestComp = tlComp
            bestSfmt = sf
      if bestKind > 0 and bestSize < rawLitSectionSize(len):
        let regenBits = if bestSfmt <= 1: 10 elif bestSfmt == 2: 14 else: 18
        let hdrVal = bestKind or (bestSfmt shl 2) or (len shl 4) or
          (bestComp shl (4 + regenBits))
        let headerSize = shortenHeaderSize(bestSfmt)
        for i in 0 ..< headerSize:
          dst.writeByte(char((hdrVal shr (8 * i)) and 0xFF))
        if bestKind == 2:
          let tb = outputBytes(treeTmp)
          writeBytes(dst, tb.p, tb.len)
          if four:
            for si in 0 ..< 3:
              dst.writeByte(char(fresh.sizes[si] and 0xFF))
              dst.writeByte(char((fresh.sizes[si] shr 8) and 0xFF))
          for tmp in fresh.bufs:
            let sb = outputBytes(tmp)
            writeBytes(dst, sb.p, sb.len)
          return (2, lens, codes)
        else:
          if four:
            for si in 0 ..< 3:
              dst.writeByte(char(tlSizes[si] and 0xFF))
              dst.writeByte(char((tlSizes[si] shr 8) and 0xFF))
          for tmp in tlBufs:
            let sb = outputBytes(tmp)
            writeBytes(dst, sb.p, sb.len)
          var pl = newSeq[int](prevLens.len)
          var pc = newSeq[int](prevCodes.len)
          for i in 0 ..< prevLens.len:
            pl[i] = prevLens[i]
          for i in 0 ..< prevCodes.len:
            pc[i] = prevCodes[i]
          return (3, pl, pc)
  writeRawLitHeader(dst, 0, len)
  writeBytes(dst, p, len)

type EncFrameState = object
  ## Cross-block encoder state within one frame, mirroring decoder
  ## table/tree retention: previous Huffman tree and per-type FSE
  ## tables available for treeless/repeat modes.
  huffLens: seq[int]
  huffCodes: seq[int]
  hasHuff: bool
  storedLl, storedMl, storedOf: SeqChoice
  hasLl, hasMl, hasOf: bool
  reps: array[3, int]
  planBuf: seq[EncSeq] ## reused across blocks
  litTmp: Output       ## reused literal staging (reset per block)
  bodyTmp: Output      ## reused block body staging (reset per block)

proc encStateFromDict(dict: ZstdDictionary): EncFrameState =
  ## Initial encoder frame state from a (possibly empty) dictionary.
  result.reps = dict.reps
  if dict.hasTree:
    result.huffLens = dict.treeLens
    result.huffCodes = dict.treeCodes
    result.hasHuff = true
  if dict.hasLl:
    result.storedLl = SeqChoice(mode: 2, tab: dict.llTab,
      enc: buildFseEnc(dict.llTab, dict.llNorm.len - 1),
      log: dict.llTab.log, norm: dict.llNorm)
    result.hasLl = true
  if dict.hasMl:
    result.storedMl = SeqChoice(mode: 2, tab: dict.mlTab,
      enc: buildFseEnc(dict.mlTab, dict.mlNorm.len - 1),
      log: dict.mlTab.log, norm: dict.mlNorm)
    result.hasMl = true
  if dict.hasOf:
    result.storedOf = SeqChoice(mode: 2, tab: dict.ofTab,
      enc: buildFseEnc(dict.ofTab, dict.ofNorm.len - 1),
      log: dict.ofTab.log, norm: dict.ofNorm)
    result.hasOf = true

proc encodeBlockInto(base: pointer; blk: ZstdBlock; dst: Output;
    preLl, preMl, preOf: FseTable; encLl, encMl, encOff: seq[FseEncSym];
    fs: var EncFrameState; last: bool) =
  ## Encode one block (raw/RLE/compressed-with-raw-fallback).
  if blk.kind == zbkRaw:
    var h = (blk.len shl 3) or (0 shl 1) or (if last: 1 else: 0)
    for i in 0 ..< 3:
      dst.writeByte(char((h shr (8 * i)) and 0xFF))
    if blk.len > 0:
      writeBytes(dst, cast[pointer](cast[int](base) + blk.start),
        blk.len)
    return
  if blk.kind == zbkRle:
    var h = (blk.len shl 3) or (1 shl 1) or (if last: 1 else: 0)
    for i in 0 ..< 3:
      dst.writeByte(char((h shr (8 * i)) and 0xFF))
    let b = cast[ptr UncheckedArray[byte]](base)
    dst.writeByte(char(b[blk.start]))
    return
  # Compressed: gather literals, plan sequences, encode to temp first
  # for the raw-fallback comparison.
  var blkReps = fs.reps
  planSeqs(blk.seqs, blkReps, fs.planBuf)
  let enc = fs.planBuf
  var litTotal = 0
  var matchBytes = 0
  for e in enc:
    litTotal += e.litLen
    matchBytes += e.mLen
  let trailing = blk.len - litTotal - matchBytes
  # Gather literal runs into the reused staging buffer.
  if fs.litTmp == nil:
    fs.litTmp = newOutput(max(litTotal + trailing, 1))
  else:
    reset(fs.litTmp)
  let litTmp = fs.litTmp
  var lp = blk.start
  for e in enc:
    if e.litLen > 0:
      writeBytes(litTmp, cast[pointer](cast[int](base) + lp), e.litLen)
    lp += e.litLen + e.mLen
  if trailing > 0:
    writeBytes(litTmp, cast[pointer](cast[int](base) + lp), trailing)
  # Literals section: cheapest of RLE/Huffman/treeless/raw.
  if fs.bodyTmp == nil:
    fs.bodyTmp = newOutput(blk.len + 32)
  else:
    reset(fs.bodyTmp)
  let body = fs.bodyTmp
  let regen = litTotal + trailing
  var litRes: tuple[kind: int; lens: seq[int]; codes: seq[int]] =
    (0, @[], @[])
  if regen > 0:
    let lb = outputBytes(litTmp)
    litRes = encodeLiteralsSection(body, lb.p, lb.len, fs.huffLens,
      fs.huffCodes, fs.hasHuff)
  else:
    body.writeByte(char(0))
  # Sequences section: per-type table mode chosen by estimated cost.
  var chLl, chMl, chOf: SeqChoice
  writeNumSeq(body, enc.len)
  if enc.len > 0:
    var llCounts = newSeq[int](36)
    var mlCounts = newSeq[int](53)
    var ofCounts = newSeq[int](32)
    for e in enc:
      inc llCounts[e.llCode]
      inc mlCounts[e.mlCode]
      inc ofCounts[e.offCode]
    chLl = chooseSeqTable(llCounts, 9, llDefaultDist, 6, preLl, encLl,
      fs.storedLl, fs.hasLl)
    chMl = chooseSeqTable(mlCounts, 9, mlDefaultDist, 6, preMl, encMl,
      fs.storedMl, fs.hasMl)
    chOf = chooseSeqTable(ofCounts, 8, offDefaultDist, 5, preOf, encOff,
      fs.storedOf, fs.hasOf)
    body.writeByte(char((chLl.mode shl 6) or (chOf.mode shl 4) or
      (chMl.mode shl 2)))
    for choice in [chLl, chOf, chMl]:
      case choice.mode
      of 1: body.writeByte(char(choice.rleSym))
      of 2: body.writeStr(choice.header)
      else: discard
    var bw = initFwdBw(body)
    template initState(ch: SeqChoice; code: int): int =
      (if ch.effRle: 0 else: ch.enc[code].rows[0].row)
    var eLL = initState(chLl, enc[^1].llCode)
    var eOff = initState(chOf, enc[^1].offCode)
    var eML = initState(chMl, enc[^1].mlCode)
    for idx in countdown(enc.high, 0):
      let es = enc[idx]
      if idx < enc.high:
        if not chOf.effRle:
          fseEncodeSym(chOf.enc[es.offCode], eOff, es.offCode, bw)
        if not chMl.effRle:
          fseEncodeSym(chMl.enc[es.mlCode], eML, es.mlCode, bw)
        if not chLl.effRle:
          fseEncodeSym(chLl.enc[es.llCode], eLL, es.llCode, bw)
      bwBits(bw, es.llExtra.uint64, llBits[es.llCode])
      bwBits(bw, es.mlExtra.uint64, mlBits[es.mlCode])
      if es.offCode >= 2:
        bwBits(bw, es.offExtra.uint64, es.offCode)
      elif es.offCode == 1:
        bwBits(bw, es.offExtra.uint64, 1)
    if not chMl.effRle:
      bwBits(bw, eML.uint64, chMl.log)
    if not chOf.effRle:
      bwBits(bw, eOff.uint64, chOf.log)
    if not chLl.effRle:
      bwBits(bw, eLL.uint64, chLl.log)
    bwFlushEnd(bw)
  # Raw fallback.
  if body.len >= blk.len:
    var h = (blk.len shl 3) or (0 shl 1) or (if last: 1 else: 0)
    for i in 0 ..< 3:
      dst.writeByte(char((h shr (8 * i)) and 0xFF))
    if blk.len > 0:
      writeBytes(dst, cast[pointer](cast[int](base) + blk.start),
        blk.len)
    return
  # Compressed block committed: update cross-block table state
  # (mirrors decoder retention rules).
  if enc.len > 0:
    fs.reps = blkReps
  if litRes.kind == 2:
    fs.huffLens = litRes.lens
    fs.huffCodes = litRes.codes
    fs.hasHuff = true
  if enc.len > 0:
    if chLl.mode != 3:
      fs.storedLl = chLl
      fs.hasLl = true
    if chMl.mode != 3:
      fs.storedMl = chMl
      fs.hasMl = true
    if chOf.mode != 3:
      fs.storedOf = chOf
      fs.hasOf = true
  var h = (body.len shl 3) or (2 shl 1) or (if last: 1 else: 0)
  for i in 0 ..< 3:
    dst.writeByte(char((h shr (8 * i)) and 0xFF))
  let bb = outputBytes(body)
  writeBytes(dst, bb.p, bb.len)

proc zstdCompressInto*(inp: Input; dst: Output; level = 0; dict = "") =
  ## One-shot zstd compress: single frame, Huffman literals and
  ## per-block FSE sequence tables, xxHash64 content checksum.
  ## Level 0 selects the default (3); 1..22 map to window size and
  ## greedy/lazy parse. `dict` is an optional raw-content or
  ## formatted dictionary used as match prefix (and for the frame
  ## Dictionary_ID when the dictionary carries one).
  let lvl = if level == 0: zstdDefaultLevel else: level
  if lvl < 1 or lvl > zstdMaxLevel:
    raise newException(ZstdError, "zstd: invalid compression level")
  let parsed = parseZstdDictionary(dict)
  let (window, descByte) = zstdWindowForLevel(lvl)
  let lazy = lvl >= 6
  let total = remaining(inp)
  let start = inputPos(inp)
  let base = basePointer(inp)
  let inputBase = cast[pointer](cast[int](base) + start)
  # With a dictionary, matching runs over dict||input in one buffer
  # (dictionary bytes are searchable history but never emitted).
  var combined = ""
  var workBase = inputBase
  var workLen = total
  var dataStart = 0
  if parsed.content.len > 0:
    combined = newString(parsed.content.len + total)
    copyMem(addr combined[0], unsafeAddr parsed.content[0],
      parsed.content.len)
    if total > 0:
      let s = peek(inp, total)
      copyMem(addr combined[parsed.content.len], s.p, total)
    workBase = unsafeAddr combined[0]
    workLen = combined.len
    dataStart = parsed.content.len
  let single = total.uint64 <= window.uint64
  # Frame header.
  dst.writeByte(char(0x28))
  dst.writeByte(char(0xB5))
  dst.writeByte(char(0x2F))
  dst.writeByte(char(0xFD))
  var fcsFlag = 0
  if single:
    if total <= 255:
      fcsFlag = 0
    elif total <= 65791:
      fcsFlag = 1
    elif total <= 0xFFFFFFFF:
      fcsFlag = 2
    else:
      fcsFlag = 3
  else:
    if total <= 255:
      fcsFlag = 0
    elif total <= 65791:
      fcsFlag = 1
    elif total <= 0xFFFFFFFF:
      fcsFlag = 2
    else:
      fcsFlag = 3
  let didFlag =
    if parsed.id == 0: 0
    elif parsed.id <= 0xFF'u32: 1
    elif parsed.id <= 0xFFFF'u32: 2
    else: 3
  let fhd = (fcsFlag shl 6) or ((if single: 1 else: 0) shl 5) or
    (1 shl 2) or didFlag
  dst.writeByte(char(fhd))
  if not single:
    dst.writeByte(char(descByte))
  case didFlag
  of 1: dst.writeByte(char(parsed.id and 0xFF))
  of 2:
    dst.writeByte(char(parsed.id and 0xFF))
    dst.writeByte(char((parsed.id shr 8) and 0xFF))
  of 3: writeU32le(dst, parsed.id)
  else: discard
  case fcsFlag
  of 0:
    if single:
      dst.writeByte(char(total and 0xFF))
  of 1:
    let v = total - 256
    dst.writeByte(char(v and 0xFF))
    dst.writeByte(char((v shr 8) and 0xFF))
  of 2:
    writeU32le(dst, total.uint32)
  else:
    writeU64le(dst, total.uint64)
  # Blocks.
  let preLl = buildFseTable(llDefaultDist, 6)
  let preMl = buildFseTable(mlDefaultDist, 6)
  let preOf = buildFseTable(offDefaultDist, 5)
  let encLl = buildFseEnc(preLl, 35)
  let encMl = buildFseEnc(preMl, 52)
  let encOff = buildFseEnc(preOf, zstdMaxOffCode)
  if total == 0:
    var h = (0 shl 3) or (0 shl 1) or 1
    for i in 0 ..< 3:
      dst.writeByte(char((h shr (8 * i)) and 0xFF))
  else:
    if workLen > int32.high:
      raise newException(ZstdError, "zstd: input too large")
    var heads = newSeq[int32](1 shl 15)
    for i in 0 ..< heads.len:
      heads[i] = -1
    var prevs = newSeq[int32](workLen)
    let depth =
      if lvl <= 2: 8
      elif lvl <= 5: 32
      elif lvl <= 9: 64
      else: 512
    var encState = encStateFromDict(parsed)
    for (blk, isLast) in splitBlocks(workBase, workLen, window, lazy,
        depth, heads, prevs, dataStart):
      encodeBlockInto(workBase, blk, dst,
        preLl, preMl, preOf, encLl, encMl, encOff, encState, isLast)
  # Content checksum (low 32 bits, LE).
  let cksum =
    if total == 0: xxh64(nil, 0)
    else: xxh64(cast[pointer](cast[int](base) + start), total)
  writeU32le(dst, (cksum and 0xFFFFFFFF'u64).uint32)
  seek(inp, start + total)

proc zstdCompress*(data: string; level = 0; dict = ""): string =
  ## Convenience: compress to a fresh string.
  let inp = openInputString(data)
  let dst = newOutput(data.len div 8 + 32)
  zstdCompressInto(inp, dst, level, dict)
  takeOwned(dst)

# __APPEND6__

