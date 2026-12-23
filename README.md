<p align="center">
  Unified Nim library for creating/extracting archives and compress/decompress files<br>
  Zero-copy I/O core, walk virtual file system, SIMD-accelerated brotli compression<br>
  Supporting <code>.tar</code>, <code>.zip</code>, <code>.rar</code> (5.0/7.0), <code>.gz</code>, <code>.zz</code>, <code>.lz4</code>, <code>.bz2</code>, <code>.br</code>, <code>.zst</code>
</p>

<p align="center">
  <code>nimble install archive</code> / <code>clue install archive</code>
</p>

<p align="center">
  <a href="https://nimbase.github.io/archive/">API reference</a><br>
  <img src="https://github.com/nimbase/archive/workflows/test/badge.svg" alt="Github Actions">  <img src="https://github.com/nimbase/archive/workflows/docs/badge.svg" alt="Github Actions">
</p>

> [!NOTE]
> This is an LLM-accelerated Nim package ported from
> [mholt/archives](https://github.com/mholt/archives) (Go). It has diverged
> substantially from the original: own DEFLATE/gzip/zip/tar codecs in pure
> Nim with no C bindings, split `CompressionFormat`/`ArchiveFormat` enums,
> no global registry, and a zero-copy I/O core. As elsewhere in nimbase, it
> is written with heavy LLM assistance — APIs may still change, and
> contributions (bug reports, test vectors, benchmarks) are welcome.

## Features
- Archive and compress across tar, zip, rar (5.0/7.0 read + write),
  gzip, zlib (.zz), lz4, bzip2, brotli and zstd with one uniform API
- Split `CompressionFormat`/`ArchiveFormat` string enums plus a `MediaType` enum: misuse fails at compile time, no runtime registry
- High-level one-shots: `compress`/`decompress` (strings, files, buffers), `archiveDir`/`archiveData`, auto-identifying `extractFile`/`extractAll`/`listEntries`
- Own DEFLATE/gzip/zip/tar/crc32/zstd, no C bindings (CRC32 folds with PCLMULQDQ intrinsics via `nimsimd` on x86_64 when available, scalar fallback elsewhere), brotli via [pkg/nbrotli](https://github.com/nimbase/nbrotli) (SIMD-accelerated internally)
- Encrypted archives via [pkg/nimcypher](https://github.com/nimbase/nimcypher): XChaCha20-Poly1305 envelope with Argon2id passwords or raw keys, streaming with fixed reused buffers
- Zero-copy I/O core powered by `std/memfiles`: memory-mapped inputs, caller-reused output buffers, borrowed spans, file-sink outputs streaming archives straight to disk — memory-efficient with bounded working sets, no `streams` anywhere
- Format detection by filename and magic bytes without consuming input, plus tar.gz-style two-layer composition
- Virtual filesystem with uniform reads over dirs, files, archives and compressed archives
- Per-entry progress callbacks plus a cancellable context, threaded through every operation
- Per-block CRCs and stream checksums verified on every decode; corrupt inputs raise descriptive errors
- Interop-tested both directions against system `gzip`/`unzip`, `bzip2`, `lz4`, `zstd` and CPython `zlib`/`bz2`

## Examples
Runnable versions live in [`examples/`](examples/) (`nim.cfg` points at
`../src`, so no install needed — just `nimble build`). Snippets below:
High-level API first (`import archive` covers types and dispatch too);
zero-copy `Input`/`Output` plumbing is still there when you need it:

```nim
import std/[options, strutils]
import archive

# one-shot compression with per-call level (0 = codec default)
let enc = compress(cfBz2, "hello ".repeat(100), level = 9)
assert decompress(cfBz2, enc) == "hello ".repeat(100)

# directory -> backup.tar.gz -> read back (files memory-mapped lazily,
# nothing is read up front; context is internal unless you pass one)
archiveDir(afTar, "my-docs", "backup.tar.gz", "docs",
  compression = some(cfGz))

# extractAll is an iterator of (archive path, content) pairs
for e in extractAll("backup.tar.gz"):
  if e.name.endsWith(".txt"):
    echo e.name, ": ", e.data.len, " bytes"
```

Archive scattered files by path (stored as given), or rename on the way
in with (disk path, archive path) pairs:

```nim
let blob = archivePaths(afTar, @["notes.txt", "src/main.nim"])
let renamed = archivePaths(afTar, @[("run.sh", "bin/run")],
  compression = some(cfGz))
```

Archive in-memory files straight to disk, as zip or compressed tar:

```nim
import archive/files   # filesFromEntries, FsEntry: describe files in code

# entries pair an on-disk path with its path inside the archive;
# here both live in memory via the data field
var ctx: ArchiveContext
let entries = filesFromEntries(ctx, FromFSOptions(), [
  FsEntry(path: "a.txt", meta: FileMeta(name: "a.txt", size: 5,
    isRegular: true), data: "hello"),
  FsEntry(path: "sub/b.txt", meta: FileMeta(name: "b.txt", size: 5,
    isRegular: true), data: "world"),
], ".", "")

# plain zip, then tar compressed with gzip (some(cfGz))
archiveFile(afZip, entries, "out.zip", ctx)
archiveFile(afTar, entries, "out.tar.gz", ctx,
  compression = some(cfGz))

# the one-shots above also work without ctx:
archiveFile(afZip, entries, "out.zip")
```

Inspect an archive, then extract only what you need:

```nim
import archive/io   # Input/Output plumbing for entry bodies

# peek at entry paths without decompressing file contents
for name in listEntries("out.tar.gz"):
  echo name

# auto-identifies the format; the callback runs once per entry,
# so filter inside it and read bodies lazily via info.open()
extractFile("out.tar.gz", proc(c: ArchiveContext; info: FileInfo) =
  if info.isRegular() and info.nameInArchive.endsWith(".txt"):
    echo(info.nameInArchive & ": " & $readAll(info.open()).len & " bytes"))
```

Or extract the whole tree to disk in one call (creates directories,
recreates symlinks, rejects entries escaping the destination):

```nim
extractFile("out.tar.gz", "restored")
```

Encrypt a file with a password (XChaCha20-Poly1305 chunked AEAD via
`pkg/nimcypher`; raw `Key32` keys work anywhere a password does):

```nim
import archive/crypt
encryptFile("backup.tar.gz", "backup.tar.gz.enc", "correct horse")
decryptFile("backup.tar.gz.enc", "backup.tar.gz", "correct horse")
```

Same work with reusable buffers instead of fresh strings:

```nim
import archive/io   # Input/Output: zero-copy cursors, reusable buffers

# caller-owned buffer reused across calls: no per-call allocation
let dst = newOutput()

# zero-copy in (shares the string), compressed bytes appended to dst
compressInto(cfGz, openInputString("hello ".repeat(100)), dst)
let back = newOutput()

# toInput borrows dst's bytes; decompressed output lands in back
decompressInto(cfGz, toInput(dst), back)

# take moves the bytes out as an exact-size string
assert take(back) == "hello ".repeat(100)
```

Browse an archive through the virtual filesystem:
```nim
import archive/vfs  

for path, e in walkFs("out.tar.gz"):
  echo (if e.isDir: "dir  " else: "file ") & path
```

## Roadmap
- [x] tar (ustar/pax, symlinks, hardlinks, insert/append)
- [x] zip (deflate/store, insert/replace)
- [x] gzip (.gz), zlib (.zz), lz4 (.lz4), bzip2 (.bz2), zstd (.zst, own decoder plus LZ entropy encoder with dictionary support)
- [x] brotli (.br) via `nbrotli` (decode full, store-only encode, SIMD-accelerated internally)
- [x] `Identify` by name and magic bytes, `CompressedArchive` composition (tar.gz, tar.bz2, ...)
- [x] Virtual filesystem (DirFS, ArchiveFS, DeepFS, path helpers)
- [x] Encrypted archives via `pkg/nimcypher` (XChaCha20-Poly1305 chunked
  AEAD, envelope around the whole blob): `EncryptedArchive` composition
  (archive → compress → encrypt on write, reverse on read), password keys
  via Argon2id plus raw-key API, streaming file paths with fixed reused
  buffers, own framing magic + salt + nonce header
- [ ] xz (.xz, LZMA2 framing + range coder)
- [ ] snappy/s2 (.sz/.s2, own port)
- [ ] lzip (.lz), minlz (.mz)
- [x] rar 5.0/7.0 read + write (Unpack50/70 LZ incl. solid groups and
  DELTA/E8/E8E9/ARM decode; own m1..m5 LZ encoder with STORE fallback and
  opt-in E8E9/DELTA/ARM filters; solid-group write; AES-256-CBC per-file +
  header encryption via PBKDF2-HMAC-SHA256; multivolume read/write incl.
  solid and header-encrypted sets; archive comments (CMT); Unpack70
  80-symbol distance path; BLAKE2sp integrity (authoritative over CRC32);
  hardlink/filecopy resolution; HTIME sub-second mtimes; recovery records
  skipped; RAR 1.3/1.5-4.0 refused explicitly)
- [x] 7z read + write (container + STORE/LZMA/LZMA2 + Delta/BCJ-x86 +
  7zAES read; STORE + LZMA2-solid fast-level write incl. AES-encrypted
  solid, header-encrypted (`-mhe`) write, Delta auto-filter
  (`useFilters`, BCJ-forward follow-up) with kdfLg2 control;
  plain + packed + header-encrypted headers; solid folder cache with
  lazy decode; per-substream CRC verify; SkipDir/SkipAll/
  continueOnError walk protocol; registry/vfs/high-level
  integration; PPMd/BCJ2 refuse cleanly)

## Credits

Thanks to [Gareth Davidson (bitplane)](https://github.com/bitplane) for the excellent [rar-research](https://github.com/bitplane/rar-research/tree/master/doc) documentation and the [rars](https://github.com/bitplane/rars) Rust implementation. Both were invaluable references for the RAR support in this library.

### ❤ Contributions & Support
- 🐛 Found a bug? [Create a new Issue](https://github.com/nimbase/archive/issues)
- 👋 Wanna help? [Fork it!](https://github.com/nimbase/archive/fork)

### 🎩 License
MIT license | Nim Community.
