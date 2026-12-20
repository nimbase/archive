## RAR5/7.0 Unpack50/70 LZ+Huffman decoder (STORE is handled inline).
##
## Clean-room implementation from the format specification: MSB-first
## bitstream, canonical Huffman tables per the DEFLATE rule (max 15 bits),
## length/distance slot codecs, repeat-distance ring, circular LZ window
## with out-of-window zero-fill, and hardcoded post-filters (DELTA, E8,
## E8E9, ARM) applied once per file at end of stream over disjoint regions.
##
## No globals: all mutable state lives in UnpackState (per solid group),
## so every proc is safe to call from any thread. Memory is bounded by
## the caller's dictionary cap (window) plus the decoded entry, itself
## bounded by the unpacked-size cap.

import ../types
import ../crc32
import buffalo

type RarCodecError* = object of ArchiveError

const
  rarMainSyms* = 306
  rarDistSyms50* = 64
  rarDistSyms70* = 80
  rarAlignSyms* = 16
  rarLenSyms* = 44
  rarLevelSyms* = 20
  rarMaxCodeLen* = 15
  rarMaxFilters* = 8192
  rarMaxFilterLen* = 1 shl 22
  rarBonusDist1* = 0x100'u64
  rarBonusDist2* = 0x2000'u64
  rarBonusDist3* = 0x40000'u64

# ---------- MSB-first bit reader ----------

type BitReader = object
  p: ptr UncheckedArray[byte]
  len: int
  bytePos: int
  cache: uint64 ## valid bits left-aligned in the high `bits` positions
  bits: int
  read: int     ## total bits consumed (payload bound)

proc initBitReader(p: pointer; len: int): BitReader =
  BitReader(p: cast[ptr UncheckedArray[byte]](p), len: len)

proc refill(br: var BitReader) =
  while br.bits <= 56 and br.bytePos < br.len:
    br.cache = br.cache or (br.p[br.bytePos].uint64 shl (56 - br.bits))
    inc br.bytePos
    br.bits += 8

proc readBits(br: var BitReader; n: int): uint64 =
  ## Read 0..32 bits, MSB-first. Raises on truncation.
  if n == 0:
    return 0
  doAssert n > 0 and n <= 32
  if br.bits < n:
    refill(br)
    if br.bits < n:
      raise newException(RarCodecError, "rar: truncated block stream")
  result = br.cache shr (64 - n)
  br.cache = br.cache shl n
  br.bits -= n
  br.read += n

proc readBitsWide(br: var BitReader; n: int): uint64 =
  ## Read 0..64 bits in 16-bit chunks (for Unpack70 large distances).
  var left = n
  while left > 0:
    let take = min(left, 16)
    result = (result shl take) or br.readBits(take)
    left -= take

# ---------- canonical Huffman (DEFLATE rule) ----------

const rarFastBits* = 10
  ## Prefix-lookup width for `decodeSym`. Short codes (<= 10 bits) resolve
  ## with one table load; longer codes fall back to the bit-by-bit walk.

type HuffTable = object
  counts: array[16, int] ## per length 1..15
  first: array[16, int]  ## first code per length
  base: array[16, int]   ## symbol index base per length
  syms: seq[int]         ## symbols ordered by (length, index)
  fast: seq[int32]       ## (symbol shl 4) or length per 10-bit prefix,
                         ## -1 = use the slow path (long or invalid code)

proc buildHuff*(lengths: openArray[int]): HuffTable =
  for L in lengths:
    if L < 0 or L > rarMaxCodeLen:
      raise newException(RarCodecError, "rar: bad huffman length")
    if L != 0:
      inc result.counts[L]
  # Kraft check: reject oversubscribed, allow incomplete.
  var left = 1 shl rarMaxCodeLen
  for L in 1 .. rarMaxCodeLen:
    left -= result.counts[L] * (1 shl (rarMaxCodeLen - L))
    if left < 0:
      raise newException(RarCodecError, "rar: oversubscribed huffman table")
  var code = 0
  var off = 0
  for L in 1 .. rarMaxCodeLen:
    result.first[L] = code
    result.base[L] = off
    off += result.counts[L]
    code = (code + result.counts[L]) shl 1
  result.syms = newSeq[int](off)
  var pos = result.base
  for sym, L in lengths:
    if L != 0:
      result.syms[pos[L]] = sym
      inc pos[L]
  # Prefix lookup for short codes. Canonical codes are prefix-free, so a
  # short code's 2^(fast-L) entries never collide with another code's.
  # Long codes (> fast bits) and unused prefixes stay -1 (slow path,
  # which raises on truly invalid codes exactly as before).
  result.fast = newSeq[int32](1 shl rarFastBits)
  for i in 0 ..< result.fast.len:
    result.fast[i] = -1
  for L in 1 .. min(rarFastBits, rarMaxCodeLen):
    if result.counts[L] == 0:
      continue
    for idx in 0 ..< result.counts[L]:
      let sym = result.syms[result.base[L] + idx]
      let prefix = (result.first[L] + idx) shl (rarFastBits - L)
      for e in 0 ..< (1 shl (rarFastBits - L)):
        result.fast[prefix or e] = int32((sym shl 4) or L)

proc decodeSym*(t: HuffTable; br: var BitReader): int =
  if br.bits < rarFastBits:
    refill(br)
  if br.bits >= rarFastBits and t.fast.len > 0:
    let e = t.fast[int(br.cache shr (64 - rarFastBits))]
    if e >= 0:
      let L = int(e) and 15
      br.cache = br.cache shl L
      br.bits -= L
      br.read += L
      return int(e) shr 4
  var code = 0
  for L in 1 .. rarMaxCodeLen:
    code = (code shl 1) or int(br.readBits(1))
    if t.counts[L] > 0:
      let idx = code - t.first[L]
      if idx >= 0 and idx < t.counts[L]:
        return t.syms[t.base[L] + idx]
  raise newException(RarCodecError, "rar: invalid huffman code")

# ---------- table-length codec ----------

proc readLevelLengths(br: var BitReader): array[rarLevelSyms, int] =
  var pos = 0
  while pos < rarLevelSyms:
    let L = int(br.readBits(4))
    if L == 15:
      let n = int(br.readBits(4))
      if n == 0:
        result[pos] = 15
        inc pos
      else:
        for _ in 0 ..< n + 2:
          if pos >= rarLevelSyms:
            break
          result[pos] = 0
          inc pos
    else:
      result[pos] = L
      inc pos

proc decodeLengths(br: var BitReader; level: HuffTable;
    total: int): seq[int] =
  result = @[]
  var prev = -1
  while result.len < total:
    let s = decodeSym(level, br)
    if s < 16:
      result.add(s)
      prev = s
    elif s == 16:
      if prev < 0:
        raise newException(RarCodecError, "rar: repeat with no previous length")
      for _ in 0 ..< 3 + int(br.readBits(3)):
        result.add(prev)
    elif s == 17:
      if prev < 0:
        raise newException(RarCodecError, "rar: repeat with no previous length")
      for _ in 0 ..< 11 + int(br.readBits(7)):
        result.add(prev)
    elif s == 18:
      for _ in 0 ..< 3 + int(br.readBits(3)):
        result.add(0)
    elif s == 19:
      for _ in 0 ..< 11 + int(br.readBits(7)):
        result.add(0)
    else:
      raise newException(RarCodecError, "rar: bad level symbol")
  if result.len > total:
    raise newException(RarCodecError, "rar: length table overrun")
  result.setLen(total)

# ---------- slot codecs ----------

proc lengthExtraBits(slot: int): int =
  if slot < 8: 0 else: (slot shr 2) - 1

proc lengthFromSlot(slot: int; extra: uint64): uint64 =
  if slot < 8:
    result = slot.uint64 + 2
  else:
    let n = (slot shr 2) - 1
    result = (((4 or (slot and 3)) shl n).uint64 or extra) + 2

proc distBitCount(slot: int): int =
  if slot < 4: 0 else: (slot - 2) shr 1

proc distFromSlot(slot: int; nbits: int; extra: uint64): uint64 =
  if slot < 4:
    result = slot.uint64 + 1
  else:
    result = (((2 or (slot and 1)) shl nbits).uint64 or extra) + 1

proc lengthBonus(dist: uint64): uint64 =
  (if dist > rarBonusDist1: 1'u64 else: 0) +
  (if dist > rarBonusDist2: 1'u64 else: 0) +
  (if dist > rarBonusDist3: 1'u64 else: 0)

# ---------- filters ----------

type RarFilterKind = enum
  fkDelta, fkE8, fkE8E9, fkArm

type RarFilter* = object
  ## Post-filter region (opaque to callers outside rarcodec except as a
  ## sequence passed back to `applyRarFiltersToFile`). Fields stay
  ## private; the file patcher interprets them.
  start: uint64 ## file-relative region start
  len: uint64
  kind: RarFilterKind
  channels: int

proc readFilter(br: var BitReader; curPos: uint64): RarFilter =
  proc readU32(br: var BitReader): uint64 =
    let nbytes = int(br.readBits(2)) + 1
    for i in 0 ..< nbytes:
      result = result or (br.readBits(8) shl (i * 8))
  let off = readU32(br)
  let flen = readU32(br)
  let t = br.readBits(3)
  result.kind =
    case t
    of 0: fkDelta
    of 1: fkE8
    of 2: fkE8E9
    of 3: fkArm
    else: raise newException(RarCodecError, "rar: bad filter type")
  result.start = curPos + off
  result.len = flen
  if result.kind == fkDelta:
    result.channels = int(br.readBits(5)) + 1

proc applyDelta*(data: var string; start: int; len: int; channels: int) =
  ## Delta decode: input is channel-major (sequential read), output is
  ## deinterleaved. Decodes into a temp buffer first: naive in-place
  ## corrupts because later channels read bytes earlier channels wrote.
  if channels <= 0 or channels > 32:
    raise newException(RarCodecError, "rar: bad delta channels")
  var tmp = newString(len)
  var src = start
  for c in 0 ..< channels:
    var prev = 0
    var p = c
    while p < len:
      if src >= start + len:
        raise newException(RarCodecError, "rar: truncated delta")
      let v = (prev - ord(data[src])) and 0xFF
      inc src
      tmp[p] = chr(v)
      prev = v
      p += channels
  if src != start + len:
    raise newException(RarCodecError, "rar: bad delta length")
  for i in 0 ..< len:
    data[start + i] = tmp[i]

proc le32At(s: string; at: int): uint32 =
  ord(s[at]).uint32 or (ord(s[at + 1]).uint32 shl 8) or
    (ord(s[at + 2]).uint32 shl 16) or (ord(s[at + 3]).uint32 shl 24)

proc putLe32At(s: var string; at: int; v: uint32) =
  s[at] = chr(int(v and 0xFF))
  s[at + 1] = chr(int((v shr 8) and 0xFF))
  s[at + 2] = chr(int((v shr 16) and 0xFF))
  s[at + 3] = chr(int((v shr 24) and 0xFF))

proc applyE8*(data: var string; start: int; len: int; fileStart: uint64;
    e9: bool) =
  const fileSize = 0x1000000'u32
  var p = start
  let stop = start + len
  while p + 5 <= stop:
    let b = ord(data[p])
    if (if e9: (b and 0xFE) == 0xE8 else: b == 0xE8):
      let offset = uint32((fileStart + uint64(p - start) + 1) and
        (fileSize - 1))
      let a = le32At(data, p + 1)
      if a < fileSize:
        putLe32At(data, p + 1, a - offset)
      elif a > 0xFFFFFFFF'u32 - offset:
        putLe32At(data, p + 1, a + fileSize)
      p += 5
    else:
      inc p

proc applyArm*(data: var string; start: int; len: int; fileStart: uint64) =
  ## Fixed 4-byte stride from region offset 0 (the encoder must place
  ## the region start so instructions land aligned; there is no
  ## alignment search on decode). Offset arithmetic wraps at 32 bits
  ## like the reference decoder: identical for files under 4 GiB.
  var p = start
  let stop = start + len
  let base = uint32(fileStart and 0xFFFFFFFF'u64)
  while p + 4 <= stop:
    if ord(data[p + 3]) == 0xEB:
      let offset = (base + uint32(p - start)) shr 2
      var v = le32At(data, p) - offset
      v = (v and 0x00FFFFFF'u32) or 0xEB000000'u32
      putLe32At(data, p, v)
    p += 4

proc applyFilters(data: var string; filters: seq[RarFilter]) =
  for f in filters:
    let s = int(f.start)
    let e = s + int(f.len)
    if f.len > rarMaxFilterLen.uint64 or e > data.len or s < 0:
      raise newException(RarCodecError, "rar: filter range invalid")
    case f.kind
    of fkDelta: applyDelta(data, s, int(f.len), f.channels)
    of fkE8: applyE8(data, s, int(f.len), f.start, false)
    of fkE8E9: applyE8(data, s, int(f.len), f.start, true)
    of fkArm: applyArm(data, s, int(f.len), f.start)

# ---------- decoder state ----------

type UnpackState* = ref object
  ## Retained across a solid group (nil window = fresh). Per-call object.
  window*: seq[byte]
  dictSize*: int
  wpos*: int
  total*: uint64 ## bytes produced in current group
  reps*: array[4, uint64]
  lastLen*: uint64
  mainT*, distT*, alignT*, lenT*: HuffTable
  tablesOk*: bool
  alignMode*: bool
  algoVer*: int  ## 0 = Unpack50, 1 = Unpack70

proc resetUnpack*(st: UnpackState; dictSize, algoVer: int) =
  st.window = newSeq[byte](dictSize)
  st.dictSize = dictSize
  st.wpos = 0
  st.total = 0
  st.reps = [0'u64, 0, 0, 0]
  st.lastLen = 0
  st.tablesOk = false
  st.alignMode = false
  st.algoVer = algoVer

proc emitByte(st: UnpackState; output: var string; b: byte;
    outLimit: uint64) =
  ## Append to the window always; append to `output` only within the
  ## declared size. Bytes past the limit are overrun: retained in the
  ## window for later solid members, never emitted (UnRAR semantics).
  if output.len.uint64 < outLimit:
    output.add(char(b))
  st.window[st.wpos] = b
  st.wpos += 1
  if st.wpos >= st.dictSize:
    st.wpos = 0
  inc st.total

proc windowAppend(st: UnpackState; src: pointer; n: int) =
  ## Append n bytes from src into the circular window (wrap = 2 segments
  ## max). Caller guarantees n >= 0 and dictSize >= 1 (decode dictionaries
  ## are always >= 128 KiB by the size formula).
  var off = 0
  while off < n:
    let seg = min(n - off, st.dictSize - st.wpos)
    copyMem(addr st.window[st.wpos],
      cast[pointer](cast[int](src) + off), seg)
    st.wpos += seg
    if st.wpos >= st.dictSize:
      st.wpos = 0
    off += seg
  st.total += n.uint64

proc windowZeros(st: UnpackState; n: int) =
  ## Append n zero bytes (out-of-window match rule).
  var off = 0
  while off < n:
    let seg = min(n - off, st.dictSize - st.wpos)
    zeroMem(addr st.window[st.wpos], seg)
    st.wpos += seg
    if st.wpos >= st.dictSize:
      st.wpos = 0
    off += seg
  st.total += n.uint64

proc emitMatch(st: UnpackState; output: var string; dist, length: uint64;
    outLimit: uint64) =
  ## Generate the full run into `output` and the window (so doubling and
  ## window evolution are exact), then truncate `output` back to the
  ## declared size: overrun bytes stay in the window for later solid
  ## members but are not part of this member's output. The transient
  ## excess is one match length, bounded by the length-slot alphabet.
  let totalLen = int(length)
  let start = output.len
  output.setLen(start + totalLen)
  # Out-of-window bytes are zero (dist 0, beyond the dictionary, or
  # beyond the bytes produced so far). total only grows, so once it
  # catches up to dist the rest of the match resolves from history.
  var zeroCount = 0
  if dist == 0 or dist > st.dictSize.uint64:
    zeroCount = totalLen
  elif dist > st.total:
    zeroCount = min(totalLen, int(dist - st.total))
  if zeroCount > 0:
    zeroMem(addr output[start], zeroCount)
    st.windowZeros(zeroCount)
  var produced = zeroCount
  if produced < totalLen:
    # Seed: exactly min(dist, remaining) bytes from window history.
    # Segmented copies stay exact (every byte's source predates what this
    # match writes); the total never exceeds dist, so source and
    # destination cannot overlap.
    var need = min(totalLen - produced, int(dist))
    while need > 0:
      var srcIdx = st.wpos - int(dist)
      if srcIdx < 0:
        srcIdx += st.dictSize
      var chunk = min(need, st.dictSize - srcIdx)
      chunk = min(chunk, st.dictSize - st.wpos)
      copyMem(addr output[start + produced], addr st.window[srcIdx], chunk)
      st.windowAppend(addr output[start + produced], chunk)
      produced += chunk
      need -= chunk
    # Doubling: the emitted run is dist-periodic by construction and
    # `done` stays a multiple of dist, so copying the last `done` bytes
    # (contiguous in output) extends it exactly.
    var done = int(dist)
    while produced < totalLen:
      let n = min(done, totalLen - produced)
      copyMem(addr output[start + produced],
        addr output[start + produced - done], n)
      st.windowAppend(addr output[start + produced], n)
      produced += n
      done += n
  if output.len.uint64 > outLimit:
    output.setLen(int(outLimit))

# ---------- past-declared stream handling ----------
#
# Decoders stop emitting symbols at the declared size. What remains in the
# block must then be only filter records and zero padding; genuine symbols
# past the declared size fail the member (matching reference decoders).
# The crossing match's tail has already been retained in the window by
# emitMatch/emitStagedMatchOverrun. Later blocks of the same member are
# walked only to harvest their tables for a solid successor.

proc refusePastDeclared(st: UnpackState; br: BitReader; payloadBits: int) =
  ## Skip whole filter records in the block remainder, then require every
  ## remaining payload bit to be zero. Raises when genuine symbols remain.
  var bits = br
  while true:
    var record = bits
    var whole = false
    try:
      whole = decodeSym(st.mainT, record) == 256
      if whole:
        discard readFilter(record, 0)
        whole = record.read <= payloadBits
    except CatchableError:
      whole = false
    if not whole:
      break
    bits = record
  while bits.read < payloadBits:
    let n = min(payloadBits - bits.read, 32)
    if readBits(bits, n) != 0:
      raise newException(RarCodecError,
        "rar: stream continues past declared size")

proc tryReadBlockHeader(bytes: ptr UncheckedArray[byte]; pos, dataLen: int):
    tuple[ok: bool; flags: byte; payloadSize: int; headerLen: int] =
  ## Parse one LZ block header at `pos`; ok=false on truncation or
  ## checksum mismatch (past-declared harvesting treats both as the
  ## member stream simply ending).
  if pos + 2 > dataLen:
    return
  let flags = bytes[pos]
  let checksum = bytes[pos + 1]
  let nb =
    case (flags shr 3) and 3
    of 0: 1
    of 1: 2
    of 2: 3
    else: return
  if pos + 2 + nb > dataLen:
    return
  var acc = checksum xor flags
  var payloadSize = 0
  for i in 0 ..< nb:
    let b = bytes[pos + 2 + i]
    acc = acc xor b
    payloadSize = payloadSize or (int(b) shl (i * 8))
  if acc != 0x5A:
    return
  result = (true, flags, payloadSize, 2 + nb)

proc installTablesFrom(br: var BitReader; st: UnpackState; algoVer: int) =
  ## Read one block's table lengths and install them (harvest path; the
  ## main decode loops inline the same steps).
  let lvl = readLevelLengths(br)
  let levelT = buildHuff(lvl)
  let distSyms = if algoVer == 1: rarDistSyms70 else: rarDistSyms50
  let totalLens = rarMainSyms + distSyms + rarAlignSyms + rarLenSyms
  let lens = decodeLengths(br, levelT, totalLens)
  var o = 0
  st.mainT = buildHuff(lens[o ..< o + rarMainSyms]); o += rarMainSyms
  st.distT = buildHuff(lens[o ..< o + distSyms]); o += distSyms
  let alens = lens[o ..< o + rarAlignSyms]; o += rarAlignSyms
  st.alignT = buildHuff(alens)
  st.lenT = buildHuff(lens[o ..< o + rarLenSyms])
  st.alignMode = false
  for L in alens:
    if L != 4:
      st.alignMode = true
      break
  st.tablesOk = true
  st.algoVer = algoVer

proc harvestPastDeclared(st: UnpackState;
    bytes: ptr UncheckedArray[byte]; pos: var int; dataLen, algoVer: int) =
  ## Walk blocks after the declared size was reached: harvest tables for
  ## a solid successor, refuse-check bits. Structural failure ends the
  ## harvest quietly (the packed slice simply ends — e.g. intermediate
  ## solid members whose last block carries no last-block flag); a
  ## refuse failure (genuine symbols) propagates.
  while true:
    let hdr = tryReadBlockHeader(bytes, pos, dataLen)
    if not hdr.ok:
      return
    if pos + hdr.headerLen + hdr.payloadSize > dataLen:
      return
    var br = initBitReader(
      cast[pointer](addr bytes[pos + hdr.headerLen]), hdr.payloadSize)
    try:
      if (hdr.flags and 0x80) != 0:
        installTablesFrom(br, st, algoVer)
      elif not st.tablesOk:
        return
    except CatchableError:
      return
    let finalBits = min(int(hdr.flags and 7) + 1, 8)
    let payloadBits =
      if hdr.payloadSize == 0: 0
      else: (hdr.payloadSize - 1) * 8 + finalBits
    refusePastDeclared(st, br, payloadBits)
    pos += hdr.headerLen + hdr.payloadSize
    if (hdr.flags and 0x40) != 0:
      return

proc decodeMember*(st: UnpackState; data: pointer; dataLen: int;
    outLimit: uint64; algoVer: int): string =
  ## Decode one file's compressed stream (STORE excluded by caller).
  ## Stops at the last-block marker; bytes produced past `outLimit` (the
  ## declared size) are retained in the window for later solid members
  ## but excluded from the result (final-match-overrun semantics).
  ## Raises on truncation or structural errors.
  let bytes = cast[ptr UncheckedArray[byte]](data)
  let totalStart = st.total
  var pos = 0
  var filters: seq[RarFilter] = @[]
  let distSyms = if algoVer == 1: rarDistSyms70 else: rarDistSyms50
  while true:
    if pos + 2 > dataLen:
      raise newException(RarCodecError, "rar: truncated block header")
    let flags = bytes[pos]
    let checksum = bytes[pos + 1]
    let nb =
      case (flags shr 3) and 3
      of 0: 1
      of 1: 2
      of 2: 3
      else: raise newException(RarCodecError, "rar: bad block size length")
    if pos + 2 + nb > dataLen:
      raise newException(RarCodecError, "rar: truncated block header")
    var acc = checksum xor flags
    var payloadSize = 0
    for i in 0 ..< nb:
      let b = bytes[pos + 2 + i]
      acc = acc xor b
      payloadSize = payloadSize or (int(b) shl (i * 8))
    if acc != 0x5A:
      raise newException(RarCodecError, "rar: block checksum mismatch")
    let isLast = (flags and 0x40) != 0
    let hasTables = (flags and 0x80) != 0
    let finalBits = min(int(flags and 7) + 1, 8)
    let payloadBits =
      if payloadSize == 0: 0
      else: (payloadSize - 1) * 8 + finalBits
    if pos + 2 + nb + payloadSize > dataLen:
      raise newException(RarCodecError, "rar: truncated block payload")
    var br = initBitReader(cast[pointer](addr bytes[pos + 2 + nb]),
      payloadSize)
    if hasTables:
      let lvl = readLevelLengths(br)
      let levelT = buildHuff(lvl)
      let totalLens = rarMainSyms + distSyms + rarAlignSyms + rarLenSyms
      let lens = decodeLengths(br, levelT, totalLens)
      var o = 0
      st.mainT = buildHuff(lens[o ..< o + rarMainSyms]); o += rarMainSyms
      st.distT = buildHuff(lens[o ..< o + distSyms]); o += distSyms
      let alens = lens[o ..< o + rarAlignSyms]; o += rarAlignSyms
      st.alignT = buildHuff(alens)
      st.lenT = buildHuff(lens[o ..< o + rarLenSyms])
      st.alignMode = false
      for L in alens:
        if L != 4:
          st.alignMode = true
          break
      st.tablesOk = true
      st.algoVer = algoVer
    elif not st.tablesOk:
      raise newException(RarCodecError, "rar: block reuses missing tables")
    while br.read < payloadBits and result.len.uint64 < outLimit:
      let s = decodeSym(st.mainT, br)
      if s < 256:
        st.emitByte(result, byte(s), outLimit)
      elif s == 256:
        if filters.len >= rarMaxFilters:
          raise newException(RarCodecError, "rar: too many filters")
        let f = readFilter(br, st.total - totalStart)
        if f.len > rarMaxFilterLen.uint64:
          raise newException(RarCodecError, "rar: filter too large")
        filters.add(f)
      elif s == 257:
        if st.lastLen != 0:
          st.emitMatch(result, st.reps[0], st.lastLen, outLimit)
      elif s <= 261:
        let repIdx = s - 258
        let d = st.reps[repIdx]
        let lslot = decodeSym(st.lenT, br)
        let lextra = br.readBits(lengthExtraBits(lslot))
        let length = lengthFromSlot(lslot, lextra)
        if d == 0:
          # Uninitialized rep: zero-fill per format rule.
          for _ in 0 ..< length:
            st.emitByte(result, 0, outLimit)
        else:
          for i in countdown(repIdx, 1):
            st.reps[i] = st.reps[i - 1]
          st.reps[0] = d
          st.lastLen = length
          st.emitMatch(result, d, length, outLimit)
      else:
        let lslot = s - 262
        let lextra = br.readBits(lengthExtraBits(lslot))
        var length = lengthFromSlot(lslot, lextra)
        let dslot = decodeSym(st.distT, br)
        if (algoVer == 0 and dslot >= rarDistSyms50) or
            dslot >= rarDistSyms70:
          raise newException(RarCodecError, "rar: bad distance slot")
        let nbits = distBitCount(dslot)
        if algoVer == 0 and nbits > 31:
          raise newException(RarCodecError, "rar: bad distance slot")
        var dextra: uint64
        if nbits >= 4 and st.alignMode:
          let high = br.readBitsWide(nbits - 4)
          let low = uint64(decodeSym(st.alignT, br))
          dextra = (high shl 4) or low
        else:
          dextra = br.readBitsWide(nbits)
        let dist = distFromSlot(dslot, nbits, dextra)
        length += lengthBonus(dist)
        for i in countdown(3, 1):
          st.reps[i] = st.reps[i - 1]
        st.reps[0] = dist
        st.lastLen = length
        st.emitMatch(result, dist, length, outLimit)
    pos += 2 + nb + payloadSize
    if result.len.uint64 >= outLimit:
      # Declared size reached: the block remainder must be padding/filter
      # records only, and later blocks (if any) only contribute tables.
      refusePastDeclared(st, br, payloadBits)
      if not isLast:
        harvestPastDeclared(st, bytes, pos, dataLen, algoVer)
      break
    if isLast:
      break
  applyFilters(result, filters)

# ---------- streaming decode to file ----------

const rarFileStageCap* = 65536
  ## Staging buffer for streaming decode-to-file (mirrors StreamChunkSize).
  ## The caller owns the pool, reserves it once, and reuses it across
  ## entries; `stage.len` is 0 on entry and 0 on return.

proc flushRarStage(stage: var PooledBuffer[byte]; wf: File;
    crc: var uint32) {.inline.} =
  ## Write all staged bytes to `wf`, folding them into `crc`, and reset.
  if stage.len > 0:
    var off = 0
    while off < stage.len:
      let w = writeBuffer(wf, addr stage.data[off], stage.len - off)
      if w <= 0:
        raise newException(RarCodecError, "rar: short write")
      off += w
    crc = crc32Update(crc, addr stage.data[0], stage.len)
    stage.len = 0

proc emitStagedZeros(st: UnpackState; stage: var PooledBuffer[byte];
    wf: File; crc: var uint32; outCnt: var uint64; outLimit: uint64;
    n: int) {.inline.} =
  ## Zero-fill `n` bytes (out-of-window match rule): the window always
  ## takes all `n`; staging (file + CRC) takes only the part within the
  ## declared size — the rest is overrun retained for solid followers.
  let room =
    if outLimit > outCnt: outLimit - outCnt else: 0'u64
  let staged = int(min(n.uint64, room))
  var left = staged
  while left > 0:
    if stage.len >= stage.cap:
      flushRarStage(stage, wf, crc)
    let take = min(left, stage.cap - stage.len)
    zeroMem(addr stage.data[stage.len], take)
    windowZeros(st, take)
    stage.len += take
    outCnt += take.uint64
    left -= take
  if n > staged:
    windowZeros(st, n - staged)

proc emitStagedByte(st: UnpackState; stage: var PooledBuffer[byte];
    wf: File; crc: var uint32; outCnt: var uint64; outLimit: uint64;
    b: byte) {.inline.} =
  ## Single literal byte: mirrors `emitByte` exactly, through staging.
  ## Past the declared size the byte lands only in the window (overrun).
  if stage.cap < rarFileStageCap:
    raise newException(RarCodecError, "rar: stage too small")
  if outCnt < outLimit:
    if stage.len >= stage.cap:
      flushRarStage(stage, wf, crc)
    stage.data[stage.len] = b
    stage.len += 1
    outCnt += 1
  st.window[st.wpos] = b
  st.wpos += 1
  if st.wpos >= st.dictSize:
    st.wpos = 0
  inc st.total

proc emitStagedMatchOverrun(st: UnpackState; stage: var PooledBuffer[byte];
    wf: File; crc: var uint32; outCnt: var uint64; outLimit: uint64;
    dist, length: uint64) =
  ## Overrun twin of emitStagedMatch: the full run lands in the window;
  ## only the part within the declared size is staged to the file.
  ## Production is chunked through a stack buffer — each chunk snapshots
  ## the dist-back ring bytes before appending them, which reproduces
  ## seed + doubling exactly (the run is dist-periodic) without needing
  ## a stage-sized buffer for the discarded tail.
  let totalLen = int(length)
  let stagedTotal = int(min(length,
    if outLimit > outCnt: outLimit - outCnt else: 0'u64))
  var zeroCount = 0
  if dist == 0 or dist > st.dictSize.uint64:
    zeroCount = totalLen
  elif dist > st.total:
    zeroCount = min(totalLen, int(dist - st.total))
  var staged = 0
  if zeroCount > 0:
    emitStagedZeros(st, stage, wf, crc, outCnt, outLimit, zeroCount)
    staged = min(zeroCount, stagedTotal)
  var buf: array[8192, byte]
  var produced = zeroCount
  while produced < totalLen:
    let chunk = min(totalLen - produced, buf.len)
    var srcIdx = st.wpos - int(dist)
    if srcIdx < 0:
      srcIdx += st.dictSize
    let seg1 = min(chunk, st.dictSize - srcIdx)
    copyMem(addr buf[0], addr st.window[srcIdx], seg1)
    if chunk > seg1:
      copyMem(addr buf[seg1], addr st.window[0], chunk - seg1)
    windowAppend(st, addr buf[0], chunk)
    produced += chunk
    let sTake = min(chunk, stagedTotal - staged)
    var soff = 0
    while soff < sTake:
      if stage.len >= stage.cap:
        flushRarStage(stage, wf, crc)
      let t = min(sTake - soff, stage.cap - stage.len)
      copyMem(addr stage.data[stage.len], addr buf[soff], t)
      stage.len += t
      soff += t
    staged += sTake
    outCnt += sTake.uint64

proc emitStagedMatch(st: UnpackState; stage: var PooledBuffer[byte];
    wf: File; crc: var uint32; outCnt: var uint64; outLimit: uint64;
    dist, length: uint64) =
  ## Streaming twin of `emitMatch`: identical output bytes and window
  ## evolution. Matches are short by format (length slots top out near
  ## 4KB; the stage is 64KB), so the whole run stages contiguously —
  ## flushed first when short on room — and the seed reads window history
  ## exactly like the original while the doubling extends within the
  ## stable stage exactly like the original extends within its output
  ## string (never from a window region concurrently being written).
  ## The window then takes the run in one bulk append from the stage.
  ## A run crossing the declared size takes the overrun path instead.
  if stage.cap < rarFileStageCap:
    raise newException(RarCodecError, "rar: stage too small")
  if outCnt + length > outLimit:
    emitStagedMatchOverrun(st, stage, wf, crc, outCnt, outLimit,
      dist, length)
    return
  let totalLen = int(length)
  if totalLen > stage.cap - stage.len:
    flushRarStage(stage, wf, crc)
    if totalLen > stage.cap - stage.len:
      raise newException(RarCodecError, "rar: match too large")
  var zeroCount = 0
  if dist == 0 or dist > st.dictSize.uint64:
    zeroCount = totalLen
  elif dist > st.total:
    zeroCount = min(totalLen, int(dist - st.total))
  let t0 = stage.len
  if zeroCount > 0:
    zeroMem(addr stage.data[t0], zeroCount)
    stage.len += zeroCount
    st.windowZeros(zeroCount)
  var produced = zeroCount
  if produced < totalLen:
    # Seed: exactly min(dist, remaining) bytes from window history into
    # the stage; the window takes each piece from the stable stage copy.
    var need = min(totalLen - produced, dist.int)
    while need > 0:
      var srcIdx = st.wpos - dist.int
      if srcIdx < 0:
        srcIdx += st.dictSize
      var chunk = min(need, st.dictSize - srcIdx)
      chunk = min(chunk, st.dictSize - st.wpos)
      copyMem(addr stage.data[stage.len], addr st.window[srcIdx], chunk)
      windowAppend(st, addr stage.data[stage.len], chunk)
      stage.len += chunk
      produced += chunk
      need -= chunk
    # Doubling: the emitted run is dist-periodic by construction and
    # `done` stays a multiple of dist, so copying the last `done` stage
    # bytes (contiguous in the staged run) extends it exactly.
    let seeded = produced
    var done = dist.int
    while produced < totalLen:
      let n = min(done, totalLen - produced)
      copyMem(addr stage.data[t0 + produced],
        addr stage.data[t0 + produced - done], n)
      produced += n
      done += n
    # Commit the doubling tail to the window in one bulk append (the
    # seed pieces already went in progressively above).
    let tail = totalLen - seeded
    if tail > 0:
      windowAppend(st, addr stage.data[t0 + seeded], tail)
  stage.len = t0 + totalLen
  outCnt += totalLen.uint64

proc decodeRarMemberToFile*(st: UnpackState; data: pointer; dataLen: int;
    outLimit: uint64; algoVer: int; wf: File;
    stage: var PooledBuffer[byte]): tuple[bytes: uint64, crc: uint32,
    filters: seq[RarFilter]] =
  ## Streaming twin of `decodeMember`: identical wire semantics (same
  ## blocks, tables, limits, filter markers), but output streams to `wf`
  ## through the caller-owned `stage` pool (64KB backing, `stage.len` 0 on
  ## entry and return) instead of a retained string. Returns the raw byte
  ## count, CRC32 of the raw bytes, and the post-filter list for the
  ## caller to apply via `applyRarFiltersToFile`. Solid-group state
  ## (`st`) evolves exactly as in `decodeMember`, including retaining
  ## overrun bytes past `outLimit` in the window (never staged).
  if stage.cap < rarFileStageCap:
    raise newException(RarCodecError, "rar: stage too small")
  if stage.len != 0:
    raise newException(RarCodecError, "rar: stage not empty")
  let bytes = cast[ptr UncheckedArray[byte]](data)
  var pos = 0
  var filters: seq[RarFilter] = @[]
  var outCnt: uint64 = 0
  var crc: uint32 = 0xFFFFFFFF'u32
  let totalStart = st.total
  let distSyms = if algoVer == 1: rarDistSyms70 else: rarDistSyms50
  while true:
    if pos + 2 > dataLen:
      raise newException(RarCodecError, "rar: truncated block header")
    let flags = bytes[pos]
    let checksum = bytes[pos + 1]
    let nb =
      case (flags shr 3) and 3
      of 0: 1
      of 1: 2
      of 2: 3
      else: raise newException(RarCodecError, "rar: bad block size length")
    if pos + 2 + nb > dataLen:
      raise newException(RarCodecError, "rar: truncated block header")
    var acc = checksum xor flags
    var payloadSize = 0
    for i in 0 ..< nb:
      let b = bytes[pos + 2 + i]
      acc = acc xor b
      payloadSize = payloadSize or (int(b) shl (i * 8))
    if acc != 0x5A:
      raise newException(RarCodecError, "rar: block checksum mismatch")
    let isLast = (flags and 0x40) != 0
    let hasTables = (flags and 0x80) != 0
    let finalBits = min(int(flags and 7) + 1, 8)
    let payloadBits =
      if payloadSize == 0: 0
      else: (payloadSize - 1) * 8 + finalBits
    if pos + 2 + nb + payloadSize > dataLen:
      raise newException(RarCodecError, "rar: truncated block payload")
    var br = initBitReader(cast[pointer](addr bytes[pos + 2 + nb]),
      payloadSize)
    if hasTables:
      let lvl = readLevelLengths(br)
      let levelT = buildHuff(lvl)
      let totalLens = rarMainSyms + distSyms + rarAlignSyms + rarLenSyms
      let lens = decodeLengths(br, levelT, totalLens)
      var o = 0
      st.mainT = buildHuff(lens[o ..< o + rarMainSyms]); o += rarMainSyms
      st.distT = buildHuff(lens[o ..< o + distSyms]); o += distSyms
      let alens = lens[o ..< o + rarAlignSyms]; o += rarAlignSyms
      st.alignT = buildHuff(alens)
      st.lenT = buildHuff(lens[o ..< o + rarLenSyms])
      st.alignMode = false
      for L in alens:
        if L != 4:
          st.alignMode = true
          break
      st.tablesOk = true
      st.algoVer = algoVer
    elif not st.tablesOk:
      raise newException(RarCodecError, "rar: block reuses missing tables")
    while br.read < payloadBits and outCnt < outLimit:
      let s = decodeSym(st.mainT, br)
      if s < 256:
        emitStagedByte(st, stage, wf, crc, outCnt, outLimit, byte(s))
      elif s == 256:
        if filters.len >= rarMaxFilters:
          raise newException(RarCodecError, "rar: too many filters")
        let f = readFilter(br, st.total - totalStart)
        if f.len > rarMaxFilterLen.uint64:
          raise newException(RarCodecError, "rar: filter too large")
        filters.add(f)
      elif s == 257:
        if st.lastLen != 0:
          emitStagedMatch(st, stage, wf, crc, outCnt, outLimit, st.reps[0],
            st.lastLen)
      elif s <= 261:
        let repIdx = s - 258
        let d = st.reps[repIdx]
        let lslot = decodeSym(st.lenT, br)
        let lextra = br.readBits(lengthExtraBits(lslot))
        let length = lengthFromSlot(lslot, lextra)
        if d == 0:
          # Uninitialized rep: zero-fill per format rule.
          emitStagedZeros(st, stage, wf, crc, outCnt, outLimit, int(length))
        else:
          for i in countdown(repIdx, 1):
            st.reps[i] = st.reps[i - 1]
          st.reps[0] = d
          st.lastLen = length
          emitStagedMatch(st, stage, wf, crc, outCnt, outLimit, d, length)
      else:
        let lslot = s - 262
        let lextra = br.readBits(lengthExtraBits(lslot))
        var length = lengthFromSlot(lslot, lextra)
        let dslot = decodeSym(st.distT, br)
        if (algoVer == 0 and dslot >= rarDistSyms50) or
            dslot >= rarDistSyms70:
          raise newException(RarCodecError, "rar: bad distance slot")
        let nbits = distBitCount(dslot)
        if algoVer == 0 and nbits > 31:
          raise newException(RarCodecError, "rar: bad distance slot")
        var dextra: uint64
        if nbits >= 4 and st.alignMode:
          let high = br.readBitsWide(nbits - 4)
          let low = uint64(decodeSym(st.alignT, br))
          dextra = (high shl 4) or low
        else:
          dextra = br.readBitsWide(nbits)
        let dist = distFromSlot(dslot, nbits, dextra)
        length += lengthBonus(dist)
        for i in countdown(3, 1):
          st.reps[i] = st.reps[i - 1]
        st.reps[0] = dist
        st.lastLen = length
        emitStagedMatch(st, stage, wf, crc, outCnt, outLimit, dist, length)
    pos += 2 + nb + payloadSize
    if outCnt >= outLimit:
      refusePastDeclared(st, br, payloadBits)
      if not isLast:
        harvestPastDeclared(st, bytes, pos, dataLen, algoVer)
      break
    if isLast:
      break
  flushRarStage(stage, wf, crc)
  result = (outCnt, crc xor 0xFFFFFFFF'u32, filters)

proc applyRarFiltersToFile*(wf: File; filters: seq[RarFilter];
    scratch: var PooledBuffer[byte]): uint32 =
  ## Apply post-filters to member bytes in `wf` in place (same order and
  ## semantics as `applyFilters`), then return CRC32 of the final content.
  ## Each region (validated ≤ `rarMaxFilterLen`, in-bounds) stages through
  ## a transient region string, so peak is one region, never the file.
  ## The final CRC streams through the caller-owned `scratch` backing
  ## (64KB; `len` untouched, stays 0). File cursor ends at 0.
  if scratch.cap < rarFileStageCap:
    raise newException(RarCodecError, "rar: stage too small")
  let fsize = getFileSize(wf)
  for f in filters:
    if f.len > rarMaxFilterLen.uint64:
      raise newException(RarCodecError, "rar: filter range invalid")
    let e = f.start + f.len
    if e < f.start or e > fsize.uint64:
      raise newException(RarCodecError, "rar: filter range invalid")
    var region = newString(int(f.len))
    if region.len > 0:
      setFilePos(wf, f.start.int64)
      var roff = 0
      while roff < region.len:
        let n = readBuffer(wf, addr region[roff], region.len - roff)
        if n <= 0:
          raise newException(RarCodecError, "rar: short read")
        roff += n
    case f.kind
    of fkDelta: applyDelta(region, 0, region.len, f.channels)
    of fkE8: applyE8(region, 0, region.len, f.start, false)
    of fkE8E9: applyE8(region, 0, region.len, f.start, true)
    of fkArm: applyArm(region, 0, region.len, f.start)
    if region.len > 0:
      setFilePos(wf, f.start.int64)
      var woff = 0
      while woff < region.len:
        let n = writeBuffer(wf, addr region[woff], region.len - woff)
        if n <= 0:
          raise newException(RarCodecError, "rar: short write")
        woff += n
  setFilePos(wf, 0)
  var crc: uint32 = 0xFFFFFFFF'u32
  while true:
    let n = readBuffer(wf, addr scratch.data[0], scratch.cap)
    if n <= 0:
      break
    crc = crc32Update(crc, addr scratch.data[0], n)
  setFilePos(wf, 0)
  crc xor 0xFFFFFFFF'u32
