# Limitations and roadmap

Source of truth is `README.md` roadmap plus the notes below.

## Done

- tar (ustar/pax, symlinks, hardlinks, insert/append).
- zip (deflate/store, insert/replace).
- gzip (`.gz`), zlib (`.zz`), lz4 (`.lz4`), bzip2 (`.bz2`), zstd (`.zst`, own decoder plus LZ entropy encoder with dictionary support).
- Brotli (`.br`) via `nbrotli`: decode full, store-only encode (SIMD-accelerated internally).
- `identify` by name and magic bytes, `CompressedArchive` tar.gz-style composition.
- Virtual filesystem (`DirFS`, `ArchiveFS`, `DeepFS`, path helpers).
- Encrypted archives via `nimcypher` (XChaCha20-Poly1305 chunked AEAD, whole-blob envelope).
- rar 5.0/7.0 read + write (Unpack50/70, solid, filters, AES per-file and header, multivolume, comments; BLAKE2sp authoritative over CRC32). See `formats-rar.md`.
- 7z read + write (STORE/LZMA/LZMA2/Delta/BCJ-x86/7zAES; solid write, header encryption).

## Partial or missing

- xz (`.xz`, LZMA2 framing + range coder): not implemented.
- snappy/s2 (`.sz`/`.s2`): not implemented.
- lzip (`.lz`), minlz (`.mz`): not implemented.
- Brotli encode is store-only; output decodes correctly but is larger than quality-compressed output. File decode holds full contents (no true streaming).
- `extractAll` collects `(name, data)` pairs before yielding; not truly lazy.
- `EncryptedArchive` and `CompressedArchive` use temp buffers; they are not streaming compositions.
- RAR 1.3 and 1.5-4.0 containers are refused explicitly (no legacy codec). RAR recovery records are skipped on read (no `.rev` repair). QO quick-open records are ignored for listing.
- RAR hardlink/filecopy targets must precede their links in the archive; forward references fail on open. `filesFromDisk` does not detect on-disk hardlinks.
- 7z PPMd and BCJ2 coders are refused cleanly.
- Zip64, multi-disk archives, and encrypted zip entries are rejected explicitly.

## Interop

Tested both directions against system `gzip` / `unzip`, `bzip2`, `lz4`, and CPython `zlib` / `bz2`. See `tests/test_codecs.nim`, `tests/test_tar.nim`, `tests/test_zip.nim`, `tests/test_compressed.nim`, `tests/testdata/` fixtures.
