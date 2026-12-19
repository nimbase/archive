## Zstandard compression format, ported from zstd.go (extension ".zst").
##
## Backend is our own zstdf (pure Nim, no C bindings): frame/block
## parser, FSE and Huffman entropy codecs, xxHash64 checksums, own LZ
## match finder and sequence encoder. Magic 28 B5 2F FD (LE
## 0xFD2FB528); skippable frames 50 2A 4D 18 (shared with LZ4).
## Raw and formatted dictionaries are supported (decode and encode).

import std/[strutils]
from std/os import splitFile
import ../zstdf
import ../io
import ../types

export zstdf

type Zstd* = object
  compressionLevel*: int ## 0 means default (3); 1..22 select window/search effort
  dict*: string ## optional raw-content or formatted dictionary

proc extension*(z: Zstd): CompressionFormat = cfZstd
proc mediaType*(z: Zstd): MediaType = mtZstd

proc matchZstd*(filename: string; inp: Input): MatchResult =
  if splitFile(filename.toLowerAscii()).ext == $cfZstd:
    result.byName = true
  if inp != nil:
    let s = peek(inp, 4)
    if spanLen(s) == 4:
      let b = cast[ptr UncheckedArray[byte]](s.p)
      let magic = b[0].uint32 or (b[1].uint32 shl 8) or
        (b[2].uint32 shl 16) or (b[3].uint32 shl 24)
      if magic == zstdMagic:
        result.byStream = true
      elif magic >= zstdSkipLo and magic <= zstdSkipHi:
        result.byStream = true

proc openZstdReader*(inp: Input; dict = ""): Input =
  ## One-shot decompress into a fresh buffer (zero-copy input).
  let dst = newOutput()
  try:
    zstdDecompressInto(inp, dst, dict = dict)
  except CatchableError as e:
    raise newException(ArchiveError, "zstd decompress: " & e.msg)
  toInput(dst)
