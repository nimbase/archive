## Brotli compression format, ported from brotli.go.
##
## Backend is nbrotli (hard require, pure Nim, no C bindings).
## Decode coverage is full (q=0..11, large window 10..30).
## Encode is store-only in nbrotli v1, so compress buffers and uses
## compressStore; output is always decodable by the reference `brotli`
## CLI but larger than quality-compressed output.

import std/[strutils]
from std/os import splitFile
import nbrotli
import ../io
import ../types
import ./tar
import ./zip
import ./gz
import ./zlib
import ./lz4
import ./bz2
import ./zstd

type Brotli* = object
  quality*: int      ## 0..11, stored for future real encoder
  windowBits*: int   ## 10..24 for store encoder

proc defaultBrotli*(): Brotli = Brotli(quality: 11, windowBits: 16)

proc extension*(b: Brotli): CompressionFormat = cfBrotli
proc mediaType*(b: Brotli): MediaType = mtBrotli

proc isAsciiPrintable(data: openArray[byte]): bool =
  if data.len == 0:
    return false
  for c in data:
    if c >= 9 and c <= 13:
      continue
    if c >= 32 and c <= 126:
      continue
    return false
  true

const emptyBytes: array[0, byte] = []

template spanOpenArray(s: Span): openArray[byte] =
  ## Borrowed byte view over a span (zero copies; the span's parent
  ## Input/Output outlives the call). Template because Nim procs
  ## cannot return openArray; call sites pass it straight through.
  if s.len == 0:
    emptyBytes.toOpenArray(0, -1)
  else:
    toOpenArray(cast[ptr UncheckedArray[byte]](s.p), 0, s.len - 1)

proc isValidBrotliStream*(prefix: Span): bool =
  ## Port of Go isValidBrotliStream: trial-decode up to 1KB.
  if spanLen(prefix) == 0:
    return false
  let n = min(spanLen(prefix), 1024)
  var dec = initDecoder()
  dec.feed(spanOpenArray(Span(p: prefix.p, len: n)))
  var output: seq[byte] = @[]
  let res = dec.decodeSome(output, 1024)
  if res == Error:
    return false
  # Avoid stepping on other formats: if the raw prefix matches a
  # non-brotli format by stream, do not claim it, even when the first
  # byte alone looks like brotli. (identify() also probes brotli last,
  # but standalone matchBrotli needs this too.)
  var probe = newString(n)
  copyMem(addr probe[0], prefix.p, n)
  let probeInp = openInputString(probe)
  if matchTar("", probeInp).byStream or matchZip("", probeInp).byStream or
      matchGz("", probeInp).byStream or matchZlib("", probeInp).byStream or
      matchLz4("", probeInp).byStream or matchBz2("", probeInp).byStream or
      matchZstd("", probeInp).byStream:
    return false
  if res == NeedsMoreInput and output.len == 0:
    let b = cast[ptr UncheckedArray[byte]](prefix.p)
    if n >= 4:
      let first = b[0]
      return first == 0x1b or first == 0x0b or first == 0x8b
    return false
  let totalRead = output.len
  if n > 0 and float(totalRead) / float(n) > 1.0:
    return true
  if isAsciiPrintable(output):
    return true
  if n >= 1:
    let first = cast[ptr UncheckedArray[byte]](prefix.p)[0]
    if first == 0x1b or first == 0x0b or first == 0x8b:
      return true
  false

proc matchBrotli*(filename: string; inp: Input): MatchResult =
  if splitFile(filename.toLowerAscii()).ext == $cfBrotli:
    result.byName = true
  if inp != nil:
    if isValidBrotliStream(peek(inp, 1024)):
      result.byStream = true

proc brotliDecompressInto*(inp: Input; dst: Output) =
  ## One-shot decode into the reusable buffer. Input is borrowed
  ## zero-copy from the Input span (nbrotli's borrowed decoder);
  ## decoded bytes land in a scratch seq and transfer into `dst`'s
  ## reserve window with one copy -- no input copy, no intermediate
  ## string, no byte-loop conversions.
  let n = remaining(inp)
  if n == 0:
    return
  let s = readSpan(inp, n)
  var plain: seq[byte] = @[]
  try:
    discard nbrotli.decompressInto(spanOpenArray(s), plain)
  except BrotliError as e:
    raise newException(ArchiveError,
      "brotli decompress error " & $e.code & ": " & e.msg)
  except CatchableError as e:
    raise newException(ArchiveError, "brotli decompress: " & e.msg)
  if plain.len > 0:
    let w = reserve(dst, plain.len)
    copyMem(w, unsafeAddr plain[0], plain.len)
    advance(dst, plain.len)

proc brotliCompressInto*(inp: Input; dst: Output; wbits = 16) =
  ## Store-encode into the reusable buffer. Input borrowed zero-copy;
  ## encoded bytes transfer from the scratch seq into `dst` with one
  ## copy (no input seq copy, no intermediate string conversion).
  let n = remaining(inp)
  let s = readSpan(inp, n)
  var enc: seq[byte] = @[]
  try:
    discard nbrotli.compressStoreInto(spanOpenArray(s), enc, wbits)
  except CatchableError as e:
    raise newException(ArchiveError, "brotli compress: " & e.msg)
  if enc.len > 0:
    let w = reserve(dst, enc.len)
    copyMem(w, unsafeAddr enc[0], enc.len)
    advance(dst, enc.len)

proc openBrotliReader*(inp: Input): Input =
  ## One-shot decode into a fresh buffer.
  let dst = newOutput()
  brotliDecompressInto(inp, dst)
  toInput(dst)

