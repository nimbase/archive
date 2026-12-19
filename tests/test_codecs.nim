import std/[unittest, strutils]
from std/os import getTempDir, joinPath
import archive/types
import archive/io
import archive/registry
import archive/zlibf
import archive/lz4f
import archive/bz2f
import archive/zstdf
import archive/formats/zlib
import archive/formats/lz4
import archive/formats/bz2
import archive/formats/zstd
import archive/gzipf



suite "codecs":
  test "gzip round trip via reusable buffer":
    let payload = "the quick brown fox jumps over the lazy dog".repeat(20)
    let dst = newOutput()
    compressInto(cfGz, openInputString(payload), dst)
    check(outputBytes(dst).len > 0)
    let magic = peek(toInput(dst), 2)
    check(spanLen(magic) == 2)
    let mb = cast[ptr UncheckedArray[byte]](magic.p)
    check(mb[0] == 0x1f'u8 and mb[1] == 0x8b'u8)
    let enc = take(dst)
    let plain = newOutput()
    decompressInto(cfGz, openInputString(enc), plain)
    check(take(plain) == payload)

  test "gzip stream chunked writes decode":
    let payload = "the quick brown fox jumps over the lazy dog".repeat(60)
    for splits in [1, 13, 5000, 70000]:
      let dst = newOutput()
      var gs: GzipStream
      openGzipStream(gs, dst)
      var pos = 0
      while pos < payload.len:
        let n = min(splits, payload.len - pos)
        writeGzip(gs, unsafeAddr payload[pos], n)
        pos += n
      finishGzip(gs)
      let back = newOutput()
      decompressInto(cfGz, toInput(dst), back)
      check(take(back) == payload)

  test "gzip stream empty payload":
    let dst = newOutput()
    var gs: GzipStream
    openGzipStream(gs, dst)
    finishGzip(gs)
    let back = newOutput()
    decompressInto(cfGz, toInput(dst), back)
    check(take(back) == "")

  test "gzip stream reuse across members":
    var gs: GzipStream
    for round in 0 ..< 2:
      let payload = ("member " & $round & " ").repeat(300)
      let dst = newOutput()
      openGzipStream(gs, dst)
      writeGzip(gs, payload.toOpenArrayByte(0, payload.high))
      finishGzip(gs)
      let back = newOutput()
      decompressInto(cfGz, toInput(dst), back)
      check(take(back) == payload)

  test "gzip empty payload":
    let dst = newOutput()
    compressInto(cfGz, openInputString(""), dst)
    let back = newOutput()
    decompressInto(cfGz, toInput(dst), back)
    check(take(back) == "")

  test "decodes system gzip fixture (dynamic Huffman)":
    let inp = openInputFile("tests/testdata/interop.txt.gz")
    let want = openInputFile("tests/testdata/interop.txt")
    let dst = newOutput()
    decompressInto(cfGz, inp, dst)
    check(take(dst) == readAll(want))

  test "brotli round trip":
    let payload = "Hello, Brotli! ".repeat(50)
    let dst = newOutput()
    compressInto(cfBrotli, openInputString(payload), dst)
    check(outputBytes(dst).len > 0)
    let back = newOutput()
    decompressInto(cfBrotli, toInput(dst), back)
    check(take(back) == payload)

  test "brotli decode is store-wrapped but correct":
    let payload = "abc123".repeat(100)
    let dst = newOutput()
    compressInto(cfBrotli, openInputString(payload), dst)
    let back = newOutput()
    decompressInto(cfBrotli, toInput(dst), back)
    check(take(back) == payload)

  test "brotli corrupt input raises":
    expect(ArchiveError):
      let dst = newOutput()
      decompressInto(cfBrotli, openInputString("definitely not brotli!!!"), dst)

  test "zlib round trip via reusable buffer":
    let payload = "the quick brown fox jumps over the lazy dog".repeat(20)
    let dst = newOutput()
    compressInto(cfZlib, openInputString(payload), dst)
    check(outputBytes(dst).len > 0)
    let magic = peek(toInput(dst), 2)
    check(spanLen(magic) == 2)
    let mb = cast[ptr UncheckedArray[byte]](magic.p)
    check(mb[0] == 0x78'u8)
    check(isValidZlibHeader(mb[0], mb[1]))
    let enc = take(dst)
    let plain = newOutput()
    decompressInto(cfZlib, openInputString(enc), plain)
    check(take(plain) == payload)

  test "zlib empty payload":
    let dst = newOutput()
    compressInto(cfZlib, openInputString(""), dst)
    let back = newOutput()
    decompressInto(cfZlib, toInput(dst), back)
    check(take(back) == "")

  test "zlib all byte values round trip":
    var s = newString(256)
    for i in 0 ..< 256:
      s[i] = chr(i)
    let dst = newOutput()
    compressInto(cfZlib, openInputString(s), dst)
    let back = newOutput()
    decompressInto(cfZlib, toInput(dst), back)
    check(take(back) == s)

  test "zlib levels produce valid headers":
    check(zlibHeaderForLevel(1) == (0x78'u8, 0x01'u8))
    check(zlibHeaderForLevel(6) == (0x78'u8, 0x9C'u8))
    check(zlibHeaderForLevel(9) == (0x78'u8, 0xDA'u8))
    let dst = newOutput()
    zlibCompressInto(openInputString("x".repeat(100)), dst, 1)
    let hdr = peek(toInput(dst), 2)
    let hb = cast[ptr UncheckedArray[byte]](hdr.p)
    check(hb[0] == 0x78'u8 and hb[1] == 0x01'u8)

  test "zlib decodes python reference fixture":
    let inp = openInputFile("tests/testdata/interop.txt.zz")
    let want = openInputFile("tests/testdata/interop.txt")
    let dst = newOutput()
    decompressInto(cfZlib, inp, dst)
    check(take(dst) == readAll(want))

  test "zlib corrupt input raises":
    expect(ZlibError):
      let dst = newOutput()
      decompressInto(cfZlib, openInputString("definitely not zlib!!!"), dst)

  test "zlib bad checksum raises":
    let good = zlibCompress("hello world".repeat(10))
    var bad = good
    bad[^1] = chr(ord(bad[^1]) xor 0xFF)
    expect(ZlibError):
      discard zlibDecompress(bad)

  test "lz4 round trip via reusable buffer":
    let payload = "the quick brown fox jumps over the lazy dog".repeat(20)
    let dst = newOutput()
    compressInto(cfLz4, openInputString(payload), dst)
    check(outputBytes(dst).len > 0)
    let magic = peek(toInput(dst), 4)
    check(spanLen(magic) == 4)
    let mb = cast[ptr UncheckedArray[byte]](magic.p)
    check(mb[0] == 0x04'u8 and mb[1] == 0x22'u8)
    check(mb[2] == 0x4D'u8 and mb[3] == 0x18'u8)
    let enc = take(dst)
    let plain = newOutput()
    decompressInto(cfLz4, openInputString(enc), plain)
    check(take(plain) == payload)

  test "lz4 empty payload":
    let dst = newOutput()
    compressInto(cfLz4, openInputString(""), dst)
    check(outputBytes(dst).len == 7 + 4 + 4) # header + EndMark + checksum
    let back = newOutput()
    decompressInto(cfLz4, toInput(dst), back)
    check(take(back) == "")

  test "lz4 all byte values round trip":
    var s = newString(256)
    for i in 0 ..< 256:
      s[i] = chr(i)
    let dst = newOutput()
    compressInto(cfLz4, openInputString(s), dst)
    let back = newOutput()
    decompressInto(cfLz4, toInput(dst), back)
    check(take(back) == s)

  test "lz4 writer header flags":
    let enc = lz4Compress("hello world")
    check(enc.len > 7)
    check(enc[4].uint8 == 0x64'u8) # independent, content checksum
    check(enc[5].uint8 == 0x40'u8) # 64KB blocks

  test "lz4 multi-block and stored blocks round trip":
    var rnd = newString(100000)
    var x = 0x12345678'u32
    for i in 0 ..< rnd.len:
      x = x * 1664525'u32 + 1013904223'u32
      rnd[i] = chr((x shr 16) and 0xFF)
    let encRnd = lz4Compress(rnd)
    check(encRnd.len > rnd.len) # incompressible: stored blocks + framing
    check(lz4Decompress(encRnd) == rnd)
    let big = "abcdefgh".repeat(30000) # 240KB: multiple compressed blocks
    let encBig = lz4Compress(big)
    check(encBig.len < big.len div 4)
    check(lz4Decompress(encBig) == big)

  test "lz4 xxh32 known vectors":
    check(xxh32(nil, 0) == 0x02CC5D05'u32)
    check(xxh32("abc") == 0x32D153FF'u32)
    check(xxh32("0123456789ABCDEF") == 0xF9F50986'u32) # lz4 CLI ground truth

  test "lz4 decodes reference cli fixture":
    let inp = openInputFile("tests/testdata/interop.txt.lz4")
    let want = openInputFile("tests/testdata/interop.txt")
    let dst = newOutput()
    decompressInto(cfLz4, inp, dst)
    check(take(dst) == readAll(want))

  test "lz4 decodes multi-block fixture with block checksums":
    let dst = newOutput()
    decompressInto(cfLz4, openInputFile("tests/testdata/big-blocks.lz4"), dst)
    let back = take(dst)
    check(back.len == 220000)
    check(back[0 ..< 64] == "abcdefghabcdefgh".repeat(4))
    check(back[^96 .. ^1] == "xyzzy-plugh-".repeat(8))

  test "lz4 content-size frame decodes":
    let payload = "sized content ".repeat(100)
    let enc = lz4Compress(payload)
    var desc = newString(10)
    desc[0] = char(0x6C) # FLG: content size + content checksum
    desc[1] = char(0x40)
    let sz = payload.len.uint64
    for i in 0 ..< 8:
      desc[2 + i] = char((sz shr (8 * i)) and 0xFF)
    let hc = xxh32(unsafeAddr desc[0], 10)
    let frame = "\x04\x22\x4D\x18" & desc &
      char((hc shr 8) and 0xFF) & enc[7 .. ^1]
    check(lz4Decompress(frame) == payload)

  test "lz4 corrupt input raises":
    expect(Lz4Error):
      let dst = newOutput()
      decompressInto(cfLz4, openInputString("definitely not lz4!!!"), dst)

  test "lz4 bad content checksum raises":
    let good = lz4Compress("hello world".repeat(10))
    var bad = good
    bad[^1] = chr(ord(bad[^1]) xor 0xFF)
    expect(Lz4Error):
      discard lz4Decompress(bad)

  test "bzip2 round trip via reusable buffer":
    let payload = "the quick brown fox jumps over the lazy dog".repeat(20)
    let dst = newOutput()
    compressInto(cfBz2, openInputString(payload), dst)
    check(outputBytes(dst).len > 0)
    let magic = peek(toInput(dst), 3)
    check(spanLen(magic) == 3)
    let mb = cast[ptr UncheckedArray[byte]](magic.p)
    check(mb[0] == byte('B') and mb[1] == byte('Z') and mb[2] == byte('h'))
    let enc = take(dst)
    let plain = newOutput()
    decompressInto(cfBz2, openInputString(enc), plain)
    check(take(plain) == payload)

  test "bzip2 empty payload":
    let dst = newOutput()
    compressInto(cfBz2, openInputString(""), dst)
    let enc = take(dst)
    check(enc[0 .. 3] == "BZh6") # default level 6
    let back = newOutput()
    decompressInto(cfBz2, openInputString(enc), back)
    check(take(back) == "")

  test "bzip2 all byte values round trip":
    var s = newString(256)
    for i in 0 ..< 256:
      s[i] = chr(i)
    let dst = newOutput()
    compressInto(cfBz2, openInputString(s), dst)
    let back = newOutput()
    decompressInto(cfBz2, toInput(dst), back)
    check(take(back) == s)

  test "bzip2 levels produce valid headers":
    check(bz2Compress("hello world", 1)[0 .. 3] == "BZh1")
    check(bz2Compress("hello world", 9)[0 .. 3] == "BZh9")
    check(bz2Decompress(bz2Compress("level one ".repeat(50), 1)) ==
      "level one ".repeat(50))
    check(bz2Decompress(bz2Compress("level nine ".repeat(50), 9)) ==
      "level nine ".repeat(50))
    expect(Bz2Error):
      discard bz2Compress("x", 10)

  test "bzip2 crc32 known vector":
    check(bzCrcChecksum("") == 0'u32)
    check(bzCrcChecksum("123456789") == 0xFC891918'u32)

  test "bzip2 decodes python reference fixture":
    let inp = openInputFile("tests/testdata/interop.txt.bz2")
    let want = openInputFile("tests/testdata/interop.txt")
    let dst = newOutput()
    decompressInto(cfBz2, inp, dst)
    check(take(dst) == readAll(want))

  test "bzip2 multi-block round trip":
    let payload = "abcdefgh".repeat(30000) # 240KB: 3 blocks at level 1
    let enc = bz2Compress(payload, 1)
    check(enc.len < payload.len div 4)
    check(bz2Decompress(enc) == payload)

  test "bzip2 concatenated streams decode":
    let enc = bz2Compress("first-") & bz2Compress("second")
    check(bz2Decompress(enc) == "first-second")

  test "bzip2 decodes multi-block cli fixture":
    let dst = newOutput()
    decompressInto(cfBz2, openInputFile("tests/testdata/multi-blocks.bz2"), dst)
    let back = take(dst)
    check(back.len == 247200)
    check(back[0 ..< 64] ==
      "The quick brown fox jumps over the lazy dog. Pack my box with fi")

  test "bzip2 corrupt input raises":
    expect(Bz2Error):
      let dst = newOutput()
      decompressInto(cfBz2, openInputString("definitely not bzip2!!"), dst)

  test "bzip2 bad block checksum raises":
    let good = bz2Compress("hello world".repeat(10), 9)
    var bad = good
    bad[12] = chr(ord(bad[12]) xor 0xFF) # inside stored block CRC
    expect(Bz2Error):
      discard bz2Decompress(bad)

  test "bzip2 bad stream checksum raises":
    let good = bz2Compress("hello world".repeat(10), 9)
    var bad = good
    bad[^1] = chr(ord(bad[^1]) xor 0xFF) # inside combined CRC
    expect(Bz2Error):
      discard bz2Decompress(bad)

  test "bzip2 bwt edge cases round trip":
    for s in ["", "a", "aaaa", "abababab", "banana", "mississippi"]:
      var bb = newSeq[byte](s.len)
      for i in 0 ..< s.len:
        bb[i] = byte(s[i])
      let (enc, origin) = bwtEncode(bb)
      var dec = enc
      bwtDecode(dec, origin)
      check(cast[string](dec) == s)

  test "lz4 blocks obey end-of-block parsing restrictions":
    # lz4_Block_format.md: last sequence is literals-only with >= 5 bytes,
    # last match starts >= 12 bytes before block end. liblz4 rejects
    # violations, so enforce structurally (no CLI available in tests).
    proc checkBlocks(enc: string) =
      var pos = 7 # our header: magic(4) + FLG + BD + hc
      while true:
        check(pos + 4 <= enc.len)
        let sz = enc[pos].uint32 or (enc[pos + 1].uint32 shl 8) or
          (enc[pos + 2].uint32 shl 16) or (enc[pos + 3].uint32 shl 24)
        pos += 4
        if sz == 0:
          break # EndMark
        let stored = (sz and 0x80000000'u32) != 0
        let size = (sz and 0x7FFFFFFF'u32).int
        check(pos + size <= enc.len)
        if not stored:
          var p = pos
          let blkEnd = pos + size
          var lastLit = -1
          var endedByMatch = false
          while p < blkEnd:
            let tok = enc[p].uint8
            inc p
            var lit = (tok shr 4).int
            if lit == 15:
              while enc[p] == '\xFF':
                lit += 255
                inc p
              lit += enc[p].uint8.int
              inc p
            p += lit
            lastLit = lit
            if p >= blkEnd:
              endedByMatch = false # trailing literals end the block
              break
            p += 2 # offset
            var ml = (tok and 0x0F).int + 4
            if (tok and 0x0F) == 15:
              while enc[p] == '\xFF':
                ml += 255
                inc p
              ml += enc[p].uint8.int
              inc p
            endedByMatch = true
          check(p == blkEnd)
          check(not endedByMatch) # ends right after literals
          check(lastLit >= 5)
        pos += size
    checkBlocks(lz4Compress("hello world. hello world. hello world. "))
    checkBlocks(lz4Compress("a"))
    checkBlocks(lz4Compress("ab"))
    var rnd = newString(70000)
    var x = 0x9E3779B9'u32
    for i in 0 ..< rnd.len:
      x = x * 1664525'u32 + 1013904223'u32
      rnd[i] = chr((x shr 16) and 0xFF)
    checkBlocks(lz4Compress(rnd))
    checkBlocks(lz4Compress("abcdefgh".repeat(30000)))
    var tiny = ""
    for i in 1 .. 20:
      tiny.add(chr(ord('a') + i mod 26))
      check(lz4Decompress(lz4Compress(tiny)) == tiny)
      checkBlocks(lz4Compress(tiny))

suite "zstd":
  test "round trip via reusable buffer":
    let payload = "the quick brown fox jumps over the lazy dog".repeat(20)
    let dst = newOutput()
    compressInto(cfZstd, openInputString(payload), dst)
    check(outputBytes(dst).len > 0)
    let magic = peek(toInput(dst), 4)
    check(spanLen(magic) == 4)
    let mb = cast[ptr UncheckedArray[byte]](magic.p)
    check(mb[0] == 0x28'u8 and mb[1] == 0xB5'u8)
    check(mb[2] == 0x2F'u8 and mb[3] == 0xFD'u8)
    let enc = take(dst)
    let plain = newOutput()
    decompressInto(cfZstd, openInputString(enc), plain)
    check(take(plain) == payload)

  test "empty payload":
    let dst = newOutput()
    compressInto(cfZstd, openInputString(""), dst)
    let back = newOutput()
    decompressInto(cfZstd, toInput(dst), back)
    check(take(back) == "")

  test "all byte values round trip":
    var s = newString(256)
    for i in 0 ..< 256:
      s[i] = chr(i)
    let dst = newOutput()
    compressInto(cfZstd, openInputString(s), dst)
    let back = newOutput()
    decompressInto(cfZstd, toInput(dst), back)
    check(take(back) == s)

  test "incompressible input falls back to raw blocks":
    var rnd = newString(100000)
    var x = 0x12345678'u32
    for i in 0 ..< rnd.len:
      x = x * 1664525'u32 + 1013904223'u32
      rnd[i] = chr((x shr 16) and 0xFF)
    let enc = zstdCompress(rnd)
    check(enc.len >= rnd.len) # framing overhead, no false compression
    check(zstdDecompress(enc) == rnd)

  test "levels accepted, invalid rejected":
    check(zstdCompress("hello world".repeat(100), 1).len > 0)
    check(zstdCompress("hello world".repeat(100), 22).len > 0)
    check(zstdCompress("hello world".repeat(100)).len > 0) # default 3
    expect(ZstdError):
      discard zstdCompress("x", 23)
    expect(ZstdError):
      discard zstdCompress("x", -1)

  test "decodes reference cli fixtures":
    for (enc, plain) in [("tests/testdata/interop.txt.zst",
        "tests/testdata/interop.txt"),
        ("tests/testdata/interop.txt.19.zst",
        "tests/testdata/interop.txt"),
        ("tests/testdata/big.txt.zst", "tests/testdata/big.txt"),
        ("tests/testdata/big.txt.1.zst", "tests/testdata/big.txt"),
        ("tests/testdata/allbytes.bin.zst",
        "tests/testdata/allbytes.bin"),
        ("tests/testdata/corpus.txt.19.zst", "tests/testdata/corpus.txt"),
        ("tests/testdata/skew.bin.19.zst", "tests/testdata/skew.bin"),
        ("tests/testdata/mid.txt.19.zst", "tests/testdata/mid.txt"),
        ("tests/testdata/random.bin.zst", "tests/testdata/random.bin")]:
      let dst = newOutput()
      decompressInto(cfZstd, openInputFile(enc), dst)
      check(take(dst) == readFile(plain))

  test "decodes empty, concatenated and skippable frames":
    block:
      let dst = newOutput()
      decompressInto(cfZstd, openInputFile("tests/testdata/empty.zst"), dst)
      check(take(dst) == "")
    block:
      let dst = newOutput()
      decompressInto(cfZstd, openInputFile("tests/testdata/concat.zst"),
        dst)
      check(take(dst) == readFile("tests/testdata/interop.txt").repeat(2))
    block:
      let dst = newOutput()
      decompressInto(cfZstd, openInputFile("tests/testdata/withskip.zst"),
        dst)
      check(take(dst) == readFile("tests/testdata/interop.txt"))

  test "file streaming matches one-shot":
    let tmp = joinPath(getTempDir(), "zstd_stream_check.bin")
    decompressFileInto(cfZstd, "tests/testdata/corpus.txt.19.zst", tmp)
    check(readFile(tmp) == readFile("tests/testdata/corpus.txt"))

  test "corrupt input raises":
    expect(ZstdError):
      let dst = newOutput()
      decompressInto(cfZstd, openInputString("definitely not zstd!!!"), dst)

  test "bad checksum raises":
    let good = zstdCompress("hello world".repeat(100))
    var bad = good
    bad[^1] = chr(ord(bad[^1]) xor 0xFF)
    expect(ZstdError):
      discard zstdDecompress(bad)

  test "truncated header raises":
    expect(ZstdError):
      discard zstdDecompress("\x28\xB5\x2F\xFD\x64")

  test "reserved block type raises":
    # magic + FHD(single, fcs1B, checksum) + fcs + reserved block header
    var blob = "\x28\xB5\x2F\xFD\x64\x00\x03\x00\x00\x1B"
    expect(ZstdError):
      discard zstdDecompress(blob)

  test "dictionary id raises cleanly":
    # FHD with didFlag=1 and dictID=7 (unsupported in v1)
    var blob = "\x28\xB5\x2F\xFD\x65\x07\x00\x03\x00\x00\x1B"
    expect(ZstdError):
      discard zstdDecompress(blob)

  test "predefined FSE tables match spec appendix A":
    let ll = buildFseTable(llDefaultDist, 6)
    check((ll.rows[0].sym, ll.rows[0].nb, ll.rows[0].base) == (0, 4, 0))
    check((ll.rows[10].sym, ll.rows[10].nb, ll.rows[10].base) ==
      (14, 6, 0))
    check((ll.rows[60].sym, ll.rows[60].nb, ll.rows[60].base) ==
      (35, 6, 0))
    let ml = buildFseTable(mlDefaultDist, 6)
    check((ml.rows[0].sym, ml.rows[0].nb, ml.rows[0].base) == (0, 6, 0))
    check((ml.rows[57].sym, ml.rows[57].nb, ml.rows[57].base) ==
      (52, 6, 0))
    let ofT = buildFseTable(offDefaultDist, 5)
    check((ofT.rows[0].sym, ofT.rows[0].nb, ofT.rows[0].base) ==
      (0, 5, 0))
    check((ofT.rows[27].sym, ofT.rows[27].nb, ofT.rows[27].base) ==
      (28, 5, 0))

suite "zstd entropy":
  test "huffman spec example codes and stream":
    # Weights A=4 B=3 C=2 D=0 E=1 (F deduced 1) at byte values 65..70.
    # Encoder uses mirror-consistent packing (reverse order, plain
    # codes); decoder assignment is the spec's (len desc, sym asc).
    var lens = newSeq[int](256)
    lens[65] = 1
    lens[66] = 2
    lens[67] = 3
    lens[69] = 4
    lens[70] = 4
    let codes = huffCodesFromLens(lens)
    check(codes[65] == 1 and codes[66] == 1 and codes[67] == 1)
    check(codes[69] == 0 and codes[70] == 1)
    let dst = newOutput()
    let syms = "ABEF"
    encodeHuffStream(dst, unsafeAddr syms[0], 4, codes, lens)
    let blob = take(dst)
    var w = newSeq[int](70)
    w[65] = 4
    w[66] = 3
    w[67] = 2
    w[69] = 1
    let t = buildHuffTable(w)
    var br = initRevBr(unsafeAddr blob[0], blob.len)
    revSkipPad(br)
    var back = ""
    for _ in 0 ..< 4:
      back.add(char(huffDecodeSym(t, br)))
    check(back == "ABEF")

  test "two-symbol huffman table accepted":
    # Transmitted weight sum is an exact power of two here; the
    # reference picks the first power strictly greater than the sum.
    let t = buildHuffTable([1])
    check(t.maxBits == 1)

  test "package-merge lengths are complete and bounded":
    let counts = [0, 5, 1, 100, 3, 0, 42, 7]
    let lens = buildHuffLengths(counts)
    var kraft = 0
    for s, c in counts:
      if c > 0:
        check(lens[s] >= 1 and lens[s] <= 11)
        kraft += 1 shl (11 - lens[s])
      else:
        check(lens[s] == 0)
    check(kraft == 1 shl 11)
    # Fibonacci counts force a deep plain tree; limit must hold.
    var fib = newSeq[int](20)
    fib[0] = 1
    fib[1] = 1
    for i in 2 ..< 20:
      fib[i] = fib[i - 1] + fib[i - 2]
    let fl = buildHuffLengths(fib)
    for L in fl:
      check(L >= 1 and L <= 11)

  test "fse distribution serialization round trips":
    proc rtDist(norm: seq[int]; log: int) =
      let tmp = newOutput()
      var bw = initFwdBw(tmp)
      writeFseDist(norm, log, bw)
      let bytes = take(tmp)
      var fbr = initFwdBr(unsafeAddr bytes[0], bytes.len)
      let (got, gl) = readFseDist(fbr, norm.len - 1, 9)
      var want = norm
      while want.len > 1 and want[^1] == 0:
        discard want.pop()
      check(gl == log)
      check(got == want)
    rtDist(@[23, 1, 3, 3, 1, 1], 5)
    rtDist(@[123, 1, 0, 1, 1, 1, 0, 1], 7)
    rtDist(@[-1, -1, 27, 0, 0, 2, 1], 5)
    let norm2 = normalizeFseCounts([100, 3, 0, 50, 1, 0, 0, 7], 6)
    var s2 = 0
    for c in norm2:
      s2 += (if c < 0: 1 else: c)
    check(s2 == 64)
    rtDist(norm2, 6)

  test "fse weights stream dominant-symbol tail":
    # Dominant zero weight: the n-2 seed row must have nb > 0 or the
    # decoder emits one extra symbol.
    let weights = @[0, 0, 0, 0, 0, 0, 0, 0, 5]
    var counts = newSeq[int](6)
    for w in weights:
      inc counts[w]
    let normFull = normalizeFseCounts(counts, 5)
    var last = normFull.len - 1
    while last > 0 and normFull[last] == 0:
      dec last
    let norm = normFull[0 .. last]
    let distTmp = newOutput()
    var bw = initFwdBw(distTmp)
    writeFseDist(norm, 5, bw)
    let blob = take(distTmp) & encodeFseWeightsStream(norm, 5, weights)
    var got = ""
    discard fseDecompressBytes(got, 255, unsafeAddr blob[0], blob.len, 6)
    check(got.len == weights.len)
    for i in 0 ..< weights.len:
      check(got[i].int == weights[i])

  test "entropy ratios on fixtures":
    let corpus = readFile("tests/testdata/corpus.txt")
    check(zstdCompress(corpus, 3).len < 29000)
    let mid = readFile("tests/testdata/mid.txt")
    check(zstdCompress(mid, 3).len < 42500) # CLI reference: 41545
    for name in ["corpus.txt.19.zst", "skew.bin.19.zst", "mid.txt.19.zst"]:
      let dst = newOutput()
      decompressInto(cfZstd, openInputFile("tests/testdata/" & name), dst)
      check(dst.len > 0)

  test "multi-block table reuse round trip":
    let data = readFile("tests/testdata/corpus.txt").repeat(4)
    let enc = zstdCompress(data, 3)
    check(enc.len < data.len div 4)
    check(zstdDecompress(enc) == data)

suite "zstd dictionaries":
  # Fixtures generated with the reference CLI (v1.5.7):
  #   samples: 120 word-salad files (seed 1234)
  #   zstd --train samples/*.txt -o dict-formatted.zdict --maxdict=2048
  #   zstd -D dict-raw.txt -o dict-target-raw.zst dict-target.txt
  #   zstd -D dict-formatted.zdict -o dict-target-formatted.zst dict-target.txt
  test "parse raw and formatted dictionaries":
    let raw = parseZstdDictionary(readFile("tests/testdata/dict-raw.txt"))
    check(raw.present)
    check(raw.id == 0)
    check(raw.content.len > 1000)
    check(not raw.hasTree and not raw.hasLl)
    check(raw.reps == [1, 4, 8])
    let fmt = parseZstdDictionary(
      readFile("tests/testdata/dict-formatted.zdict"))
    check(fmt.present)
    check(fmt.id != 0)
    check(fmt.id == zstdDictId(readFile("tests/testdata/dict-formatted.zdict")))
    check(fmt.hasTree and fmt.hasLl and fmt.hasMl and fmt.hasOf)
    check(fmt.content.len > 0)
    check(zstdDictId(readFile("tests/testdata/dict-raw.txt")) == 0)

  test "decodes cli dictionary fixtures":
    let want = readFile("tests/testdata/dict-target.txt")
    block:
      let dst = newOutput()
      zstdDecompressInto(
        openInputFile("tests/testdata/dict-target-raw.zst"), dst,
        dict = readFile("tests/testdata/dict-raw.txt"))
      check(take(dst) == want)
    block:
      let dst = newOutput()
      zstdDecompressInto(
        openInputFile("tests/testdata/dict-target-formatted.zst"), dst,
        dict = readFile("tests/testdata/dict-formatted.zdict"))
      check(take(dst) == want)

  test "dictionary mismatch and missing raise":
    expect(ZstdError):
      discard zstdDecompress(
        readFile("tests/testdata/dict-target-formatted.zst"))
    expect(ZstdError):
      discard zstdDecompress(
        readFile("tests/testdata/dict-target-formatted.zst"),
        dict = readFile("tests/testdata/dict-raw.txt"))
    expect(ZstdError):
      discard zstdDecompress(
        readFile("tests/testdata/dict-target-raw.zst"))

  test "file streaming with dictionary":
    let tmp = joinPath(getTempDir(), "zstd_dict_stream.out")
    zstdDecompressFile("tests/testdata/dict-target-formatted.zst", tmp,
      dict = readFile("tests/testdata/dict-formatted.zdict"))
    check(readFile(tmp) == readFile("tests/testdata/dict-target.txt"))

  test "encode with dictionary round trips":
    let target = readFile("tests/testdata/dict-target.txt")
    for dict in [readFile("tests/testdata/dict-raw.txt"),
        readFile("tests/testdata/dict-formatted.zdict")]:
      for lvl in [1, 19]:
        let enc = zstdCompress(target, lvl, dict)
        check(enc.len < target.len)
        check(zstdDecompress(enc, dict = dict) == target)
    let fmtEnc = zstdCompress(target, 3,
      readFile("tests/testdata/dict-formatted.zdict"))
    expect(ZstdError):
      discard zstdDecompress(fmtEnc)

  test "corrupt formatted dictionary raises":
    let good = readFile("tests/testdata/dict-formatted.zdict")
    expect(ZstdError):
      discard parseZstdDictionary(good[0 ..< 24])
    expect(ZstdError):
      discard parseZstdDictionary("\x37\xA4\x30\xEC\x01\x00\x00\x00\xFF")
