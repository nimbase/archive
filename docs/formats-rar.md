# rar (src/archive/formats/rar.nim, rarcodec.nim, rarenc.nim, rarcrypt.nim, blake2sp.nim)

Clean-room RAR 5.0/7.0 container, codec, encoder and crypto. Reference material was the
[rar-research](https://github.com/bitplane/rar-research) documentation and the
[rars](https://github.com/bitplane/rars) Rust implementation. Interop fixtures copied
from `rars` live in `tests/testdata/rar/` (see its README for provenance).

## Options

```nim
Rar* = object
  continueOnError*: bool
  meth*: int            # 0 STORE (default), 1..5 = Unpack50/70 effort
  password*: string     # per-file AES on write, decryption on read; "" = none
  kdfLg2*: int          # write-side PBKDF2 log2 (0 = 15)
  encHeaders*: bool     # archive-wide header encryption (-hp equivalent)
  useFilters*: bool     # auto E8E9/DELTA/ARM filter trials on write (ratio only)
  solid*: bool          # group compressible files into shared LZ history
  comment*: string      # archive comment (CMT service header, max 256 KiB)
  dictSize*: int        # 0 = 1 MiB default; >= 128 KiB, power-of-two for v0
  algoVer*: int         # 0 = Unpack50 (auto v1 when dict needs it), 1 = Unpack70
```

`extension(r) = afRar`, `mediaType(r) = mtRar`. High-level calls (`archiveData(afRar, ...)`,
`extractFile`, vfs) use `Rar(password: ctx.password)` with default meth (STORE on write);
every other option needs the direct procs below. `ArchiveContext.password` carries the
password through the generic API. Caps: `maxRarDictBytes` (default 64 MiB) and
`maxRarUnpackedBytes` (default 4 GiB) in `types.nim`; 0 disables.

## Writing

- `archiveRar(r, ctx, dst, files)`: single volume. STORE fallback per file when packing
  gains nothing; solid mode batches runs up to 32 MiB raw (`rarSolidBatchCap`); dirs,
  symlinks and hardlinks flush the batch. Symlinks and hardlinks (redirection types 1
  and 4) carry no data area. Sub-second mtimes emit an HTIME extra record.
- `archiveRarVolumes(r, ctx, files, volumeSize)`: split set as `seq[string]` volume blobs
  (caller names them, e.g. `set.part1.rar`). Headers never cross a boundary; file data
  splits at byte granularity. Per-file AES shares salt/IV across a file's parts with
  HashMAC only on the last part. Header encryption uses one archive key; WinRAR writes
  a clear HEAD_CRYPT in every volume, this writer only in the first (readers accept both).

## Reading

- `extractRar(r, ctx, inp, handle)`: single volume. Regular entries open lazily: STORE is a
  zero-copy span, compressed entries decode on first open (solid groups decode forward in
  walk order, intermediates cached). Split parts are refused with a pointer to
  `extractRarVolumes`. Service headers (CMT excepted via `readRarComment`, QO, RR, ACL,
  STM) are skipped.
- `extractRarVolumes(r, ctx, volumes, handle)`: multivolume reassembly in order, including
  solid and header-encrypted sets. Renamed continuation headers are tolerated (extracted
  under the first fragment's name, matching UnRAR). A plaintext volume spliced into a
  header-encrypted set fails the rebuild CRC check.
- `extractRarToDirStreaming(r, path, outPath, ctx)`: bounded-memory extraction to disk
  (64 KiB stages, solid groups forward-only, filters patched in place). Wired into
  `extractFile(path, outPath)` for plain single-volume RAR. Multivolume sets go through
  the handler walk (`collectRarVolumes` discovers siblings from a first-volume path;
  `extractFile` overloads use it automatically).
- `readRarComment(ctx, inp, password = "")`: archive comment payload, or "" if none.
  Comments over `rarCommentMax` (256 KiB) fail on read.

### Entry kinds

Dirs, regular files, symlinks (types 1-3), hardlinks (type 4, `FileMeta.isHardlink`) and
file copies (type 5, delivered as regular files resolving to the target's content).
Link targets must precede their links (the WinRAR layout); a missing target fails on
open with `rar: link target not in archive: ...`, and in streaming extraction with
`rar: link target not extracted: ...`. VERSION extras suffix the name with `;N`.
HTIME extras refine mtime to nanoseconds; atime/ctime have no FileMeta home and drop.

### Integrity

Header CRCs are verified on every block. Per entry, a type-0 BLAKE2sp hash record of
exactly 32 bytes is authoritative and the CRC32 field is not evaluated (matching
RAR/UnRAR); other lengths fail, unknown hash types fall back to CRC32. Encrypted
entries verify through HashMAC (CRC folded, or HMAC-SHA256 over the BLAKE2sp digest
when the crypt record asks for hashing). Non-final split fragments with hash records
(`-htb` sets) verify the bytes each volume stores at walk time; the final fragment's
record covers the whole member and verifies on open.

Decoding stops at the declared size. A match crossing it keeps its tail in the window
for later solid members (final-match-overrun semantics) but out of the output; any
genuine symbols past the declared size then fail the member, while later blocks are
walked only to harvest tables for a solid successor.

### Walk protocol

`SkipAll` stops, `SkipDir` on a directory suppresses its subtree at delivery (walk
bookkeeping still runs, so solid decode order is preserved), handler errors wrap as
`ArchiveError("handling file: <name>: ...")`, and `continueOnError` skips the entry.
Header CRC failures under `continueOnError` resync by parsing the block lengths and
skipping the data area (best effort; structural failure re-raises).

## Codec (rarcodec.nim, rarenc.nim)

Unpack50/Unpack70 LZ+Huffman, methods m1-m5. Coding version comes from the header,
except that algorithm version 1 with the RAR5-compat bit decodes with RAR5's 64-symbol
distance alphabet; a solid stream may switch coding versions mid-stream without losing
history. DELTA/E8/E8E9/ARM filters decode (and encode on write with `useFilters`).
Out-of-window matches zero-fill. The encoder is clean-room (priced greedy+lazy parsing,
hash-chain match finder, optimal length-limited Huffman with Kraft repair), 64 KiB
blocks with fresh tables, 1 MiB default dictionary, matches tiled at the 4097
encoder-length cap.

## Crypto (rarcrypt.nim, blake2sp.nim)

AES-256-CBC per file and per header via PBKDF2-HMAC-SHA256 (keys tapped at Count,
Count+16, Count+32). Passwords truncate to 127 Unicode scalars; all-zero PswCheck
fields skip the explicit check (WinRAR 5.21 quirk) and fall through to the data
checksum. `blake2sp.nim` is a pure-Nim BLAKE2s tree hash (fanout 8, depth 2): leaves
take consecutive 64-byte blocks round-robin, the root hashes the leaf digests.

## Matching and legacy formats

`matchRar` matches `.rar` by name and the RAR5 signature by stream. RAR 1.3 (`RE~^`)
and RAR 1.5-4.0 signatures also match by stream so extraction fails explicitly with
"RAR 1.5-4.0 archives are not supported (RAR 5.0/7.0 only)" instead of identifying as
an unknown format. Recovery records are skipped on read; `.rev` repair volumes are not
archives and are not used for repair. Quick-open (QO) records are ignored (listing
walks file headers sequentially). SFX-prefixed archives (signature not at offset 0)
are not detected.

## Errors

All failures derive from `ArchiveError` (`RarError`, `RarCodecError`, `RarEncError`,
`RarCryptError` subclasses). Unknown compression methods and versions list normally
and fail on open. Oversized dictionaries and unpacked sizes fail against the
`ArchiveContext` caps before allocation.
