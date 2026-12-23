import std/[unittest, strutils]
import archive/io
import archive/flate
import archive/zlibf

suite "flate":
  test "empty":
    check(inflateAll("") == "")
    check(inflateAll(deflateFixed("")) == "")

  test "round trip text":
    let payload = "hello world. ".repeat(50)
    check(inflateAll(deflateFixed(payload)) == payload)

  test "round trip all byte values":
    var s = newString(256)
    for i in 0 ..< 256:
      s[i] = chr(i)
    check(inflateAll(deflateFixed(s)) == s)

  test "round trip random-looking data":
    var s = newString(4096)
    var x = 0x12345678'u32
    for i in 0 ..< s.len:
      x = x * 1664525'u32 + 1013904223'u32
      s[i] = chr((x shr 16) and 0xFF)
    check(inflateAll(deflateFixed(s)) == s)

  test "stored block hand-decoded":
    # BFINAL=1, BTYPE=00, LEN=2, NLEN=~2, "Hi"
    check(inflateAll("\x01\x02\x00\xFD\xFFHi") == "Hi")

  test "long matches across window":
    let payload = "abcdefgh".repeat(5000)
    let enc = deflateFixed(payload)
    check(enc.len < payload.len div 2)
    check(inflateAll(enc) == payload)

  test "truncated input raises":
    expect(FlateError):
      discard inflateAll("\x03") # final fixed block header, no end code

  test "reserved block type raises":
    expect(FlateError):
      discard inflateAll("\x07\x00") # BFINAL=1, BTYPE=11

  test "fixed empty block is 03 00":
    check(deflateFixed("") == "\x03\x00")

  test "inflateInto reuses caller buffer":
    let payload = "reuse me ".repeat(100)
    let enc = deflateFixed(payload)
    let dst = newOutput(4) # tiny cap forces growth path
    inflateInto(openInputString(enc), dst)
    check(take(dst) == payload)

  test "stream chunked writes decode":
    let payload = "stream me ".repeat(3000)
    for splits in [1, 7, 1000, 65536]:
      let dst = newOutput()
      var st: DeflateStream
      openDeflateStream(st, dst)
      var pos = 0
      while pos < payload.len:
        let n = min(splits, payload.len - pos)
        writeDeflate(st, unsafeAddr payload[pos], n)
        pos += n
      finishDeflate(st)
      check(inflateAll(take(dst)) == payload)

  test "stream empty is 03 00":
    let dst = newOutput()
    var st: DeflateStream
    openDeflateStream(st, dst)
    finishDeflate(st)
    check(take(dst) == "\x03\x00")

  test "stream reset reuses tables":
    var st: DeflateStream
    for round in 0 ..< 2:
      let payload = "round " & $round & " "
      let full = payload.repeat(500)
      let dst = newOutput()
      if round == 0:
        openDeflateStream(st, dst)
      else:
        resetDeflateStream(st, dst)
      writeDeflate(st, full.toOpenArrayByte(0, full.high))
      finishDeflate(st)
      check(inflateAll(take(dst)) == full)

  test "stream matches one-shot on decode":
    let payload = "hello world. ".repeat(50)
    check(inflateAll(deflateFixed(payload)) == payload)
    let dst = newOutput()
    var st: DeflateStream
    openDeflateStream(st, dst)
    writeDeflate(st, payload.toOpenArrayByte(0, payload.high))
    finishDeflate(st)
    check(inflateAll(take(dst)) == payload)

  test "borrowed input round trip":
    let payload = "borrowed-window. ".repeat(4000)
    var plain = newString(payload.len)
    copyMem(addr plain[0], unsafeAddr payload[0], payload.len)
    var dst = newOutput()
    zlibCompressInto(openInputBorrowed(unsafeAddr plain[0], plain.len),
      dst, 6)
    let enc = take(dst)
    var dec = newOutput()
    var encCopy = enc
    zlibDecompressInto(openInputBorrowed(unsafeAddr encCopy[0], encCopy.len), dec)
    check(take(dec) == payload)

  test "newOutput capacity is honored":
    var o = newOutput(64)
    check(outputCap(o) == 64)
    for i in 0..<64: o.writeByte(byte(i))
    check(outputCap(o) == 64)
    let s = take(o)
    check(s.len == 64)
    check(s[0] == '\x00' and s[63] == '\x3F')

  test "long-range repetition round trip":
    # 100KB with a 40KB period: matches at distance 40000 exceed the
    # 32KB window and must be ignored; output must still be exact.
    var s = newString(100 * 1024)
    for i in 0..<s.len: s[i] = chr(i div 40000)
    let enc = deflateFixed(s)
    check(inflateAll(enc) == s)

  test "one-shot multi-block round trip":
    # Inputs over 256 KB encode as several blocks (RFC 1951 3.2.3:
    # BFINAL=0 except on the last block); tables reset per block, so
    # matches never cross a boundary. Each block independently picks
    # fixed/dynamic/stored encoding.
    let small = "hello world. ".repeat(50)
    let smallEnc = deflateFixed(small)
    check((smallEnc[0].ord and 1) == 1) # BFINAL set: single block
    check(((smallEnc[0].ord shr 1) and 3) == 1) # BTYPE fixed
    check(inflateAll(smallEnc) == small)
    # Boundary sizes around the old 32 KB split: blocks are now up to
    # 256 KB and may be fixed, dynamic, or stored, so only BFINAL and
    # the round trip are asserted here.
    for n in [32767, 32768, 32769, 100 * 1024]:
      var s = newString(n)
      for i in 0 ..< n:
        s[i] = chr((i * 31 + i div 997) mod 256)
      let enc = deflateFixed(s)
      check((enc[0].ord and 1) == 1) # single final block
      check(inflateAll(enc) == s)
    # Repetitive data spanning several blocks still compresses; the
    # first block of a >256 KB stream is non-final (any BTYPE).
    let rep = "abcdefgh".repeat(9000) # 72 KB, single block now
    let repEnc = deflateFixed(rep)
    check(repEnc.len < rep.len div 2)
    check(inflateAll(repEnc) == rep)
    let big = "abcdefgh".repeat(40_000) # 320 KB -> two blocks
    let bigEnc = deflateFixed(big)
    check((bigEnc[0].ord and 1) == 0) # first block non-final
    check(((bigEnc[0].ord shr 1) and 3) in {1, 2})
    check(bigEnc.len < big.len div 4)
    check(inflateAll(bigEnc) == big)

suite "flate streaming (sync-flushed chunks)":
  proc hxb(s: string): seq[byte] =
    proc hv(c: char): int =
      if c in '0'..'9': ord(c) - ord('0')
      elif c in 'A'..'F': ord(c) - ord('A') + 10
      else: ord(c) - ord('a') + 10
    result = newSeq[byte](s.len div 2)
    for i in 0 ..< result.len:
      result[i] = byte(hv(s[2*i]) * 16 + hv(s[2*i+1]))

  test "inflateChunk decodes zlib sync-flush chunks with cross-chunk refs":
    # Fixture: CPython zlib raw streams flushed with Z_SYNC_FLUSH after
    # each chunk (the SSH packet-compression pattern), final chunk ends
    # the stream. Matches in chunks 2/3 reference the retained window.
    let c1 = "hello world ".repeat(100)
    var c2 = "hello ssh world ".repeat(80)
    for i in 0 ..< 256: c2.add(chr(i))
    for i in 0 ..< 256: c2.add(chr(i))
    for i in 0 ..< 256: c2.add(chr(i))
    for i in 0 ..< 256: c2.add(chr(i))
    let c3 = "hello world hello ssh world ".repeat(200)
    var s: InflateStream
    s.openInflateStream()
    check cast[string](s.inflateChunk(hxb("CA48CDC9C95728CF2FCA4951C818658FB247D9A3EC41CC06000000FFFF"))) == c1
    check cast[string](s.inflateChunk(hxb("82B08B8B3346F9A3FC51FE287F84F1191899985958D9D83938B9B87978F9F8050485844544C5C42524A5A46564E5E4151495945554D5D43534B5B47574F5F40D0C8D8C4D4CCDCC2D2CADAC6D6CEDEC1D1C9D9C5D5CDDDC3D3CBDBC7D7CFDFC030283824342C3C22322A3A26362E3E2131293925352D3D23332B3B27372F3F20B0A8B8A4B4ACBCA2B2AABAA6B6AEBEA1B1A9B9A5B5ADBDA3B3ABBBA7B7AFBFA274C9C3479CAD469D367CC9C357BCEDC79F3172C5CB478C9D265CB57AC5CB57ACDDA75EB376CDCB479CBD66DDB77ECDCB57BCFDE7DFB0F1C3C74F8C8D163C74F9C3C75FACCD973E72F5CBC74F9CAD56BD76FDCBC75FBCEDD7BF71F3C7CF4F8C9D367CF5FBC7CF5FACDDB77EF3F7CFCF4F9CBD76FDF7FFCFCF5FBCFDF7FFF47FD3FEAFF91EC7F00000000FFFF"))) == c2
    check cast[string](s.inflateChunk(hxb("ECD62101000000C3A0FEAD1F61F6024D01FA428C31C618638C31C618638C31C61E6D000000FFFF"))) == c3
    check s.inflateChunk(hxb("0300")).len == 0

  test "DeflateStream sync-flush round trips through InflateStream":
    let chunks = ["alpha beta gamma ".repeat(40), "alpha beta delta ".repeat(40),
                  "x".repeat(5000)]
    var comp: DeflateStream
    var dec: InflateStream
    dec.openInflateStream()
    let outBuf = newOutput(1 shl 16)
    comp.openDeflateStream(outBuf)
    for chunk in chunks:
      reset(outBuf)
      comp.writeDeflate(cast[seq[byte]](chunk))
      comp.flushDeflate()
      let wire = cast[seq[byte]](take(outBuf))
      check cast[string](dec.inflateChunk(wire)) == chunk
    reset(outBuf)
    comp.finishDeflate()
    check dec.inflateChunk(cast[seq[byte]](take(outBuf))).len == 0

  test "inflateChunk handles partial-flush chunks (OpenSSH pattern)":
    # Fixture: zlib level 1 Huffman-only stream (OpenSSH's parameters),
    # Z_PARTIAL_FLUSH per packet + Z_FINISH; chunks carry the 2-byte
    # zlib header on the first only in the full stream — here the raw
    # chunk0 header is included and skipped like SSH receivers do.
    let e1 = "hello world ".repeat(30)
    let e2 = "second packet data ".repeat(40)
    let e3 = "third!".repeat(100)
    let wire = hxb("780104C1C10900000C02B1551CAE853E0E043FAEDFE416AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E816AC3A8C6EC1AAC3E80520080E4E0080411800AE92D582C94BA882D99FDE9D6B9EB0AC76208638D73C6159ED400C71AE79C2B2DA8118E25CF38465B50331C4B9E609CB6A07628873CD1396D50EC410E79A272CAB1D8821CE354F58563B10439C6B9EB0AC76208638D73C6159ED400C71AE79C2B2DA8118E25CF38465B50331C4B9E609CB6A07628873CD1396D50EC410E79A272CAB1D8821CE354F58563B10439C6B9EB0AC76208638D73C6159ED400C71AE79C2B2DA8118E25CF38465B50331C4B9E609CB6A07628873CD1396D50EC410E79A272CAB1D8821CE354F58563B10439C6B9EB0AC76208638D73C6159ED400C71AE79C2B2DA8118E25CF38465B50331C4B9E609CB6A07628873CD1396D50EC410E79A272CAB1D8821CE354F58563B10439C6B9EB0AC76208638D73C6159ED400C71AE79C2B2DA8118E25CF38465B50331C4B9E609CB6A07628873CD1396D50EC410E79A272CAB1D8821CE354F58563B10437C010882631A00000084615AF0C6C15E82FFD02ED45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D642AD855A0BB5166A2DD45AA8B5506BA1D6051800F93E7B47")
    var s: InflateStream
    s.openInflateStream()
    var got = ""
    # feed 7-byte slices: arbitrary splits must reassemble exactly
    var i = 2 # skip zlib header (SSH layer does this)
    while i < wire.len:
      let j = min(i + 7, wire.len)
      got.add(cast[string](s.inflateChunk(wire.toOpenArray(i, j - 1))))
      i = j
    check got == e1 & e2 & e3
