## Hardware CRC32 folding (IEEE polynomial) via PCLMULQDQ intrinsics.
##
## x86_64 with gcc/clang only, detected once at startup via CPUID
## (`nimsimd/runtimecheck`). Everywhere else `crc32FastSupported` is
## false and `crc32.nim` keeps its portable slicing-by-8 path.
##
## Algorithm: 128-bit PCLMULQDQ folding + Barrett reduction, the same
## structure as libdeflate's `crc32_pclmul_template.h` (Eric Biggers,
## BSD-2-Clause; permissive reuse with attribution). Constants are the
## standard x^(32k) mod G folding constants for the IEEE polynomial.
##
## NOTE: the `_mm_crc32_*` intrinsics (nimsimd/sse42) implement the
## Castagnoli polynomial, not IEEE, so they cannot be used here.

{.push checks: off, stacktrace: off, raises: [].}

const Crc32FastGate = defined(amd64) and (defined(gcc) or defined(clang))

when Crc32FastGate:
  # The intrinsics used below require the pclmul/sse4.1 target features.
  # Scoped to this module's translation unit only.
  {.passC: "-mpclmul -msse4.1".}
  import nimsimd/pclmulqdq
  import nimsimd/sse41
  import nimsimd/runtimecheck

  const crc32FastSupported* = true

  let pclmulReady* = checkInstructionSets({PCLMULQDQ, SSE41})
    ## True when this host can execute the folding path. Computed once
    ## at module init; read-only afterwards (thread-safe).

  const shiftTab: array[48, byte] = [
    0xff'u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0xff'u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]

  proc fold(src, dst, mults: M128i): M128i {.inline.} =
    ## dst xor src-folded-by-mults. Immediates must stay literal:
    ## the C intrinsic takes a compile-time imm8.
    result = mm_xor_si128(dst, mm_clmulepi64_si128(src, mults, 0x00))
    result = mm_xor_si128(result, mm_clmulepi64_si128(src, mults, 0x11))

  proc foldLessThan16(x: M128i; p: pointer; len: int; mults: M128i): M128i
      {.inline.} =
    ## Fold the final <16 bytes: realign x so the tail lands in the low
    ## bytes, then fold. Reads the last 16 bytes ending at p+len (which
    ## may overlap bytes already consumed; callers guarantee >=16
    ## bytes total precede p+len).
    let lshift = mm_loadu_si128(unsafeAddr shiftTab[len])
    let rshift = mm_loadu_si128(unsafeAddr shiftTab[len + 16])
    let x0 = mm_shuffle_epi8(x, lshift)
    let tail = cast[pointer](cast[int](p) + len - 16)
    let x1 = mm_blendv_epi8(mm_shuffle_epi8(x, rshift),
      mm_loadu_si128(tail), rshift)
    fold(x0, x1, mults)

  proc multsFor(nvec: int): M128i {.inline.} =
    ## Folding constants for a group of `nvec` 16-byte vectors.
    ## `_mm_set_epi64x(hi, lo)` argument order preserved.
    case nvec
    of 8: mm_set_epi64x(0x910eeec1'u64, 0x33fff533'u64)   # X991, X1055
    of 4: mm_set_epi64x(0x1d9513d7'u64, 0x8f352d95'u64)   # X479, X543
    of 2: mm_set_epi64x(0x81256527'u64, 0xf1da05aa'u64)   # X223, X287
    else: mm_set_epi64x(0xccaa009e'u64, 0xae689191'u64)   # X95, X159

  proc crc32PclmulFeed*(crc: uint32; p: pointer; length: int): uint32
      {.gcsafe.} =
    ## Continue a raw (inverted, unfinalized) CRC32 state over
    ## [p, p+length). Precondition: pclmulReady and length >= 16.
    ## Same state convention as `crc32Update` in crc32.nim.
    let mults128 = multsFor(1)
    let barrett = mm_set_epi64x(0x00000001db710641'u64, 0xb4e5b025f7011641'u64)
    var v: array[8, M128i]
    var q = p
    var rem = length
    let blocks = rem div 16
    var nvec = 1
    while nvec < 8 and nvec * 2 <= blocks:
      nvec *= 2
    for i in 0 ..< nvec:
      v[i] = mm_loadu_si128(cast[pointer](cast[int](q) + 16 * i))
    v[0] = mm_xor_si128(v[0], mm_cvtsi32_si128(crc))
    q = cast[pointer](cast[int](q) + 16 * nvec)
    rem -= 16 * nvec
    while true:
      let mults = multsFor(nvec)
      while rem >= 16 * nvec:
        for i in 0 ..< nvec:
          v[i] = fold(v[i],
            mm_loadu_si128(cast[pointer](cast[int](q) + 16 * i)), mults)
        q = cast[pointer](cast[int](q) + 16 * nvec)
        rem -= 16 * nvec
      if nvec == 1:
        break
      let half = nvec div 2
      let rmults = multsFor(half)
      for i in 0 ..< half:
        v[i] = fold(v[i], v[i + half], rmults)
      nvec = half
    var x0 = v[0]
    if rem > 0:
      x0 = foldLessThan16(x0, q, rem, mults128)
    # Multiply by x^32 and reduce modulo G(x) (Barrett reduction).
    x0 = mm_xor_si128(mm_clmulepi64_si128(x0, mults128, 0x10),
      mm_bsrli_si128(x0, 8))
    var x1 = mm_clmulepi64_si128(x0, barrett, 0x00)
    x1 = mm_clmulepi64_si128(x1, barrett, 0x10)
    x0 = mm_xor_si128(x0, x1)
    result = uint32(mm_extract_epi32(x0, 2))

else:
  const crc32FastSupported* = false
  let pclmulReady* = false
  ## Always false on this target; the scalar path is used instead.

  proc crc32PclmulFeed*(crc: uint32; p: pointer; length: int): uint32
      {.gcsafe.} =
    ## Unreachable on this target (guarded by `pclmulReady`); returns
    ## the state unchanged so the module always compiles.
    discard p
    discard length
    crc

{.pop.}
