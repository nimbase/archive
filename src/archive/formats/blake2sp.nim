## BLAKE2sp, the RAR 5 file hash (RFC 7693 tree mode, fanout 8, depth 2).
##
## Pure-Nim BLAKE2s with tree parameters: consecutive 64-byte input blocks
## are distributed round-robin over eight leaves (node_depth 0, node_offset
## = leaf index, last_node on leaf 7); the root (node_depth 1, last_node)
## hashes the concatenated 32-byte leaf digests. Parameters follow the
## BLAKE2 tree-hash parameter block (digest 32, fanout 8, max_depth 2,
## inner_length 32). Verified against the public BLAKE2sp test vectors and
## boundary lengths in `tests/test_rar.nim`.
##
## No globals; all state lives in the hasher values.

const
  blake2sIv: array[8, uint32] = [
    0x6A09E667'u32, 0xBB67AE85'u32, 0x3C6EF372'u32, 0xA54FF53A'u32,
    0x510E527F'u32, 0x9B05688C'u32, 0x1F83D9AB'u32, 0x5BE0CD19'u32]
  blake2sSigma: array[10, array[16, int]] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]]

type
  Blake2sState = object
    h: array[8, uint32]
    buf: array[64, byte]
    bufLen: int
    total: uint64 ## bytes already compressed (counter excluding buf)
    lastNode: bool

  Blake2spHasher* = object
    ## Incremental BLAKE2sp hasher: feed with `updateBlake2sp`, finish
    ## with `finalizeBlake2sp`.
    leaves: array[8, Blake2sState]
    blk: array[64, byte]
    blkLen: int
    blockIdx: uint64

proc rotr32(x: uint32; n: static int): uint32 {.inline.} =
  (x shr n) or (x shl (32 - n))

proc blake2sCompress(st: Blake2sState; blockPtr: ptr byte; t: uint64;
    isLast, isLastNode: bool): array[8, uint32] =
  var m: array[16, uint32]
  let bytes = cast[ptr UncheckedArray[byte]](blockPtr)
  for i in 0 ..< 16:
    let o = i * 4
    m[i] = bytes[o].uint32 or (bytes[o + 1].uint32 shl 8) or
      (bytes[o + 2].uint32 shl 16) or (bytes[o + 3].uint32 shl 24)
  var v: array[16, uint32]
  for i in 0 ..< 8:
    v[i] = st.h[i]
  for i in 0 ..< 4:
    v[8 + i] = blake2sIv[i]
  v[12] = blake2sIv[4] xor uint32(t and 0xFFFFFFFF'u64)
  v[13] = blake2sIv[5] xor uint32(t shr 32)
  v[14] = blake2sIv[6] xor (if isLast: 0xFFFFFFFF'u32 else: 0'u32)
  v[15] = blake2sIv[7] xor (if isLastNode: 0xFFFFFFFF'u32 else: 0'u32)
  template g(a, b, c, d: int; x, y: uint32) =
    v[a] = v[a] + v[b] + x
    v[d] = rotr32(v[d] xor v[a], 16)
    v[c] = v[c] + v[d]
    v[b] = rotr32(v[b] xor v[c], 12)
    v[a] = v[a] + v[b] + y
    v[d] = rotr32(v[d] xor v[a], 8)
    v[c] = v[c] + v[d]
    v[b] = rotr32(v[b] xor v[c], 7)
  template rnd(r: int) =
    g(0, 4, 8, 12, m[blake2sSigma[r][0]], m[blake2sSigma[r][1]])
    g(1, 5, 9, 13, m[blake2sSigma[r][2]], m[blake2sSigma[r][3]])
    g(2, 6, 10, 14, m[blake2sSigma[r][4]], m[blake2sSigma[r][5]])
    g(3, 7, 11, 15, m[blake2sSigma[r][6]], m[blake2sSigma[r][7]])
    g(0, 5, 10, 15, m[blake2sSigma[r][8]], m[blake2sSigma[r][9]])
    g(1, 6, 11, 12, m[blake2sSigma[r][10]], m[blake2sSigma[r][11]])
    g(2, 7, 8, 13, m[blake2sSigma[r][12]], m[blake2sSigma[r][13]])
    g(3, 4, 9, 14, m[blake2sSigma[r][14]], m[blake2sSigma[r][15]])
  for r in 0 ..< 10:
    rnd(r)
  for i in 0 ..< 8:
    result[i] = st.h[i] xor v[i] xor v[i + 8]

proc initBlake2s(fanout, maxDepth: uint32; nodeOffset: uint64;
    nodeDepth, innerLen: uint32; lastNode: bool): Blake2sState =
  ## Parameter block (RFC 7693 §2.5): w0 = digest|key<<8|fanout<<16|
  ## depth<<24 (digest 32, key 0 here), w1 = leaf_length (0), w2/w3 =
  ## node_offset (48-bit) with node_depth at byte 14 and inner_length at
  ## byte 15, w4..7 = 0.
  var w: array[8, uint32]
  w[0] = 32'u32 or (fanout shl 16) or (maxDepth shl 24)
  w[2] = uint32(nodeOffset and 0xFFFFFFFF'u64)
  w[3] = uint32((nodeOffset shr 32) and 0xFFFF'u64) or
    (nodeDepth shl 16) or (innerLen shl 24)
  for i in 0 ..< 8:
    result.h[i] = blake2sIv[i] xor w[i]
  result.lastNode = lastNode

proc updateBlake2s(st: var Blake2sState; data: openArray[byte]) =
  var pos = 0
  if st.bufLen > 0:
    let take = min(64 - st.bufLen, data.len)
    if take > 0:
      copyMem(addr st.buf[st.bufLen], unsafeAddr data[0], take)
      st.bufLen += take
      pos += take
    if st.bufLen == 64 and pos < data.len:
      st.total += 64
      st.h = blake2sCompress(st, addr st.buf[0], st.total, false, false)
      st.bufLen = 0
  while data.len - pos > 64:
    st.total += 64
    st.h = blake2sCompress(st, unsafeAddr data[pos], st.total, false, false)
    pos += 64
  if pos < data.len:
    let take = data.len - pos
    copyMem(addr st.buf[st.bufLen], unsafeAddr data[pos], take)
    st.bufLen += take

proc finalizeBlake2s(st: Blake2sState): array[32, byte] =
  var fin = st
  fin.total += uint64(fin.bufLen)
  for i in fin.bufLen ..< 64:
    fin.buf[i] = 0
  let h = blake2sCompress(fin, addr fin.buf[0], fin.total, true,
    fin.lastNode)
  for i in 0 ..< 8:
    let w = h[i]
    result[i * 4] = byte(w and 0xFF)
    result[i * 4 + 1] = byte((w shr 8) and 0xFF)
    result[i * 4 + 2] = byte((w shr 16) and 0xFF)
    result[i * 4 + 3] = byte((w shr 24) and 0xFF)

proc initBlake2spHasher*(): Blake2spHasher =
  ## Fresh BLAKE2sp hasher (eight leaves, fanout 8, depth 2).
  for i in 0 ..< 8:
    result.leaves[i] = initBlake2s(8, 2, uint64(i), 0, 32, i == 7)

proc updateBlake2sp*(h: var Blake2spHasher; data: openArray[byte]) =
  ## Feed bytes; 64-byte blocks route round-robin to leaves 0..7.
  var pos = 0
  while pos < data.len:
    let take = min(64 - h.blkLen, data.len - pos)
    copyMem(addr h.blk[h.blkLen], unsafeAddr data[pos], take)
    h.blkLen += take
    pos += take
    if h.blkLen == 64:
      updateBlake2s(h.leaves[int(h.blockIdx mod 8)],
        h.blk.toOpenArray(0, 63))
      h.blkLen = 0
      inc h.blockIdx

proc finalizeBlake2sp*(h: Blake2spHasher): array[32, byte] =
  ## Finish and return the 32-byte BLAKE2sp digest. `h` is taken by value
  ## (finalizing leaf states does not consume the caller's copy).
  var hh = h
  if hh.blkLen > 0:
    updateBlake2s(hh.leaves[int(hh.blockIdx mod 8)],
      hh.blk.toOpenArray(0, hh.blkLen - 1))
  var digests: array[256, byte]
  for i in 0 ..< 8:
    let d = finalizeBlake2s(hh.leaves[i])
    copyMem(addr digests[i * 32], unsafeAddr d[0], 32)
  var root = initBlake2s(8, 2, 0, 1, 32, true)
  updateBlake2s(root, digests.toOpenArray(0, 255))
  result = finalizeBlake2s(root)

proc hashBlake2sp*(data: openArray[byte]): array[32, byte] =
  ## One-shot BLAKE2sp of `data`.
  var h = initBlake2spHasher()
  updateBlake2sp(h, data)
  result = finalizeBlake2sp(h)
