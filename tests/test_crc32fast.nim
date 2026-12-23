## CRC32: hardware folding path (when present) vs an independent
## byte-wise reflected reference, plus golden vectors and incremental
## (chunked) equivalence. Runs the scalar path everywhere the folding
## path is unavailable, so it stays green on all targets.

import std/[unittest, random]
import archive/crc32
import archive/crc32fast

# ---- independent byte-wise oracle (reflected IEEE, inverted state) ----

proc makeTable(): array[256, uint32] =
  for i in 0 .. 255:
    var c = i.uint32
    for _ in 0 ..< 8:
      c = if (c and 1'u32) != 0: (c shr 1) xor 0xEDB88320'u32 else: c shr 1
    result[i] = c

const refTable = makeTable()

proc refUpdate(crc: uint32; data: openArray[byte]): uint32 =
  result = crc
  for b in data:
    result = refTable[(result xor b.uint32) and 0xFF'u32] xor (result shr 8)

proc refChecksum(data: openArray[byte]): uint32 =
  refUpdate(0xFFFFFFFF'u32, data) xor 0xFFFFFFFF'u32

proc randBytes(rng: var Rand; n: int): seq[byte] =
  result = newSeq[byte](n)
  for i in 0 ..< n:
    result[i] = byte(rng.rand(255))

suite "crc32":
  echo "crc32FastSupported=", crc32FastSupported, " pclmulReady=", pclmulReady

  test "golden vectors":
    check crc32Checksum("") == 0'u32
    check crc32Checksum("123456789") == 0xCBF43926'u32
    check refChecksum(cast[seq[byte]]("123456789")) == 0xCBF43926'u32

  test "differential vs byte-wise reference, lengths 0..300":
    var rng = initRand(42)
    for n in 0 .. 300:
      let data = rng.randBytes(n)
      check crc32Update(0xFFFFFFFF'u32, data) ==
        refUpdate(0xFFFFFFFF'u32, data)
      check crc32Checksum(data) == refChecksum(data)

  test "alignment sweep at many offsets and lengths":
    var rng = initRand(7)
    let buf = rng.randBytes(4096 + 64)
    for off in 0 .. 15:
      for n in [16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 100, 127, 128,
                129, 255, 256, 512, 1000]:
        let p = cast[pointer](cast[int](unsafeAddr buf[0]) + off)
        check crc32Update(0xFFFFFFFF'u32, p, n) ==
          refUpdate(0xFFFFFFFF'u32, buf.toOpenArray(off, off + n - 1))

  test "incremental equivalence across chunk splits":
    var rng = initRand(99)
    let data = rng.randBytes(4096)
    let whole = crc32Checksum(data)
    for split in [1, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 100, 1000, 4095]:
      var c = crc32Update(0xFFFFFFFF'u32,
        data.toOpenArray(0, split - 1))
      c = crc32Update(c, data.toOpenArray(split, data.len - 1))
      check (c xor 0xFFFFFFFF'u32) == whole
    # byte-at-a-time feeding (tiny chunks must never take the wide path
    # incorrectly)
    var c = 0xFFFFFFFF'u32
    for b in data:
      c = crc32Update(c, [b])
    check (c xor 0xFFFFFFFF'u32) == whole

  test "large buffer":
    var rng = initRand(1234)
    let data = rng.randBytes(1024 * 1024)
    check crc32Checksum(data) == refChecksum(data)
    check crc32Checksum(cast[string](data)) == refChecksum(data)

  when crc32FastSupported:
    test "direct folding feed matches reference (all lengths >= 16)":
      var rng = initRand(2024)
      let buf = rng.randBytes(8192)
      for n in [16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256,
                1000, 4096, 8192]:
        if pclmulReady:
          let got = crc32PclmulFeed(0xFFFFFFFF'u32, unsafeAddr buf[0], n)
          check got == refUpdate(0xFFFFFFFF'u32,
            buf.toOpenArray(0, n - 1))
