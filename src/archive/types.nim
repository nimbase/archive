## Core types ported from mholt/archives (archives.go + interfaces.go).
##
## Go uses io/fs.FileInfo and io.Reader/Writer abstractions. In Nim we use
## our own io core (Input/Output over memfiles) and model file metadata
## explicitly.

import std/[times, strutils]
import ./io

export io

type
  ArchiveError* = object of CatchableError
  NoMatchError* = object of ArchiveError
  SkipDir* = object of ArchiveError
  SkipAll* = object of ArchiveError

  FileMode* = distinct int
    ## Minimal mode bits. We preserve Unix permission bits plus
    ## dir/symlink markers; mirrors the subset of fs.FileMode we need.

  FileMeta* = object
    ## Virtualized file metadata, replaces fs.FileInfo.
    name*: string       ## base name (not full archive path)
    size*: int64
    mode*: int          ## raw Unix mode bits (permissions + file type)
    modTime*: Time
    isDir*: bool
    isSymlink*: bool
    isHardlink*: bool ## hard link to `linkTarget` (archive path)
    isRegular*: bool

  FileInfo* = object
    ## A virtualized file abstraction for interacting with archives.
    ## Port of Go's archives.FileInfo.
    meta*: FileMeta
    ## The file header as used/provided by the archive format.
    ## Kept as a string dump or format-specific ref; nil when creating.
    header*: RootRef
    ## Path of the file as it appears in the archive (slash separated).
    nameInArchive*: string
    ## For symbolic and hard links, the target of the link.
    linkTarget*: string
    ## Opens the file content for reading. Zero-copy when the entry is
    ## backed by mapped memory: no read syscalls, no buffer copies.
    open*: proc(): Input {.closure.}

  MatchResult* = object
    byName*: bool
    byStream*: bool

  CompressionFormat* = enum
    ## Compression-only formats. The enum carries its own wire string:
    ## `$fmt` is the canonical extension. Compression and archival
    ## formats are distinct types, so mixing them up (e.g. passing an
    ## archive to `decompress`) fails at compile time, not at runtime.
    ## Append-only: new formats go at the end to keep ord values stable.
    cfGz = ".gz"
    cfZlib = ".zz"   ## zlib framing
    cfLz4 = ".lz4"
    cfBz2 = ".bz2"
    cfBrotli = ".br"
    cfZstd = ".zst"

  ArchiveFormat* = enum
    ## Archival formats (each also extracts): same string-enum pattern.
    afTar = ".tar"
    afZip = ".zip"
    afRar = ".rar"
    af7z = ".7z"

  MediaType* = enum
    ## Canonical MIME types, same string-enum pattern as the formats.
    mtTar = "application/x-tar"
    mtZip = "application/zip"
    mtRar = "application/x-rar"
    mt7z = "application/x-7z-compressed"
    mtGz = "application/gzip"
    mtZlib = "application/zlib"
    mtLz4 = "application/x-lz4"
    mtBz2 = "application/x-bzip2"
    mtBrotli = "application/x-br"
    mtZstd = "application/zstd"

proc mediaTypeOf*(fmt: CompressionFormat): MediaType =
  ## Exhaustive case (not a table): the compiler rejects a missing
  ## format, and there is no runtime state to share between threads.
  case fmt
  of cfGz: mtGz
  of cfZlib: mtZlib
  of cfLz4: mtLz4
  of cfBz2: mtBz2
  of cfBrotli: mtBrotli
  of cfZstd: mtZstd

proc mediaTypeOf*(fmt: ArchiveFormat): MediaType =
  ## Same, for archival formats (overload resolves on static type).
  case fmt
  of afTar: mtTar
  of afZip: mtZip
  of afRar: mtRar
  of af7z: mt7z

type
  ArchiveContext* = object
    ## Per-call configuration replacing Go's context.Context. Passed by
    ## value everywhere; no shared state, so every proc taking one is
    ## safe to call from any thread.
    cancelled*: ptr bool
      ## Optional abort flag, checked at loop heads. Set it from another
      ## thread or from inside `progress` to stop early.
    progress*: ProgressCallback
      ## Optional per-entry progress hook, nil by default (no overhead).
      ## Fires synchronously in the caller's thread as each entry starts;
      ## capturing locals is safe since it never escapes. Abort by
      ## setting `cancelled` from inside.
    password*: string
      ## Per-call password for password-protected archives: RAR per-file
      ## and header encryption, 7zAES content/header encryption. Empty
      ## (default) means no encryption on write and "password required"
      ## on read of protected entries. Flows by value with the context
      ## like every other per-call setting; never stored globally.
    maxRarDictBytes*: int = 64 * 1024 * 1024
      ## Cap on a RAR5/7.0 declared dictionary before any window is
      ## allocated. Archives above this fail with ArchiveError instead
      ## of allocating. Tunable per call; 0 means no cap (not recommended).
    maxRarUnpackedBytes*: int64 = 4 * 1024 * 1024 * 1024
      ## Cap on a single RAR entry's unpacked size. Bounds one-shot
      ## extraction; streaming to-disk paths enforce it while copying.
      ## 0 means no cap.
    max7zHeaderBytes*: int = 64 * 1024 * 1024
      ## Cap on the 7z header database size. Larger headers raise instead
      ## of allocating (likely corrupt/malicious). 0 means no cap.
    max7zUnpackedBytes*: int64 = 4 * 1024 * 1024 * 1024
      ## Cap on a single 7z substream's unpacked size. 0 means no cap.
    max7zDictBytes*: int = 64 * 1024 * 1024
      ## Cap on a 7z coder's declared dictionary before the LZMA phase
      ## allocates a window. Archives above this fail instead of
      ## allocating. Tunable per call; 0 means no cap (not recommended).
    maxZstdWindowBytes*: int = 8 * 1024 * 1024
      ## Cap on a zstd frame's declared window before any window is
      ## retained. Frames above this fail with ArchiveError instead of
      ## allocating. Tunable per call; 0 means no cap (not recommended).
    maxZstdUnpackedBytes*: int64 = 4 * 1024 * 1024 * 1024
      ## Cap on a single zstd frame's unpacked size. 0 means no cap.

  ProgressInfo* = object
    ## One progress tick: the entry about to be processed.
    path*: string  ## archive path of the entry
    index*: int    ## 0-based sequence number of this entry
    total*: int    ## total entries, or -1 when unknown upfront (extract)
    size*: int64   ## entry size in bytes, or -1 when unknown

  ProgressCallback* = proc(info: ProgressInfo) {.closure.}
    ## Receives one `ProgressInfo` per entry. See `ArchiveContext`.

  FileHandler* = proc(ctx: ArchiveContext; info: FileInfo) {.closure.}
    ## Called for each entry while extracting/walking. Raise SkipDir to
    ## skip a directory, SkipAll to stop the walk.

  FromDiskOptions* = object
    followSymlinks*: bool
    clearAttributes*: bool

  FromFSOptions* = object
    followSymlinks*: bool
    clearAttributes*: bool

  ArchiveAsyncJob* = object
    file*: FileInfo
    ## Result channel replacement: caller-supplied proc receiving the error
    ## (nil as empty string means success).
    result*: proc(err: string) {.closure.}

const
  ModeDir* = 0o040000
  ModeSymlink* = 0o120000
  ModePermMask* = 0o7777

proc matched*(mr: MatchResult): bool {.inline.} =
  mr.byName or mr.byStream

proc isDir*(f: FileInfo): bool {.inline.} = f.meta.isDir
proc isSymlink*(f: FileInfo): bool {.inline.} = f.meta.isSymlink
proc isHardlink*(f: FileInfo): bool {.inline.} = f.meta.isHardlink
proc isRegular*(f: FileInfo): bool {.inline.} = f.meta.isRegular
proc size*(f: FileInfo): int64 {.inline.} = f.meta.size
proc name*(f: FileInfo): string {.inline.} = f.meta.name
proc mode*(f: FileInfo): int {.inline.} = f.meta.mode
proc modTime*(f: FileInfo): Time {.inline.} = f.meta.modTime

proc cancelled*(ctx: ArchiveContext): bool {.inline.} =
  ctx.cancelled != nil and ctx.cancelled[]

proc checkCancelled*(ctx: ArchiveContext) =
  if ctx.cancelled():
    raise newException(ArchiveError, "context cancelled")

proc reportProgress*(ctx: ArchiveContext; path: string; index, total: int;
    size: int64) {.inline.} =
  ## Fires `ctx.progress` unless nil. The indirect call is confined to
  ## this statement (synchronous, never stored), which keeps the whole
  ## call chain gcsafe for threaded use — same pattern as the
  ## `handle(...)`/`open()` call sites.
  if ctx.progress != nil:
    {.gcsafe.}:
      ctx.progress(ProgressInfo(path: path, index: index, total: total,
        size: size))

proc stringOpener*(data: string): proc(): Input {.closure.} =
  ## Factory returning an opener closure over its own copy of data.
  ## Must be used instead of inline closures in loops: Nim closures
  ## created in a loop body share the captured variable slot, so an
  ## inline opener would serve the LAST file's data to every entry.
  ## A proc parameter is fresh per call. Zero-copy: the string is
  ## shared by reference, never copied.
  let d = data
  result = proc(): Input {.closure.} = openInputString(d)

proc fileOpener*(path: string): proc(): Input {.closure.} =
  ## Same as stringOpener but memory-maps the file from disk on each
  ## call: zero-copy reads, no read syscalls.
  let p = path
  result = proc(): Input {.closure.} = openInputFile(p)

proc viewOpener*(s: Span; keep: RootRef): proc(): Input {.closure.} =
  ## Opener over a borrowed span (e.g. an entry inside a mapped archive).
  ## `keep` retains the parent mapping/string.
  result = proc(): Input {.closure.} = openInputView(s, keep)

proc fileMetaFromStat*(path: string; info: FileInfo): FileMeta =
  ## Helper placeholder; real stat mapping lives in files.nim.
  info.meta

proc noAttrMeta*(m: FileMeta): FileMeta =
  ## Zero dst attributes except name/size/type/permissions (port of noAttrFileInfo).
  result = m
  result.modTime = fromUnix(0)
  result.mode = m.mode and (ModeDir or ModeSymlink or ModePermMask)

proc baseNameV*(path: string): string =
  ## Basename over `/`-separated virtual paths (archive entry names).
  ## Pure string op, identical on every platform — unlike `lastPathPart`,
  ## which is drive-aware on Windows (`lastPathPart("C:") == ""` there,
  ## `"C:"` everywhere else) and must only touch real disk paths.
  let i = path.rfind('/')
  if i < 0: path else: path[i + 1 .. ^1]
