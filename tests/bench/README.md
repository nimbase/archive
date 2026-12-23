# Benchmarks

Runnable bench for speed + memory across formats. Not part of `clue test`
(timing is not asserted); round trips are verified byte-identical, so a
mismatch fails the run.

```bash
clue build tests/bench/bench.nim --out:/tmp/bench && /tmp/bench [quick|full]
```

- `quick` (default): ~4 MB text, ~1 MB random, ~120 files, 2 reps.
- `full`: 8x corpora, 3 reps (bzip2/rar-m3 dominate runtime).

What it measures:

- One-shot `compress`/`decompress` per `CompressionFormat` (default level)
  on text-like, word-sequence, and incompressible input: ratio,
  encode/decode ms + MB/s.
- CRC32 throughput on the text corpus (hardware folding path on
  x86_64 when available; scalar slicing-by-8 elsewhere).
- `archiveTar`/`archiveZip`/`CompressedArchive(tar.gz)`/`archiveRar`/
  `archiveSz` plus matching extract walks over many small files and
  single text: container overhead, per-file codec cost, solid-group RAR
  (`m1`/`m3`), STORE + LZMA2-solid 7z (`meth 0`/`1`).
- File streaming (`compressFile`/`decompressFile`) on a temp file to show
  bounded memory vs the one-shot path.

Memory columns: `heapdKB` is the Nim-heap delta around one timed op
(`GC_fullCollect` before sampling); `rss=` lines are the process
`ru_maxrss` high-water mark (monotonic by definition — compare the
streaming section against the one-shot sections, not within a row).

## Baseline (Ryzen 5 5500, macOS x86_64, Nim 2.4.0, `-d:release --mm:orc`, quick)

Pre-optimization starting point for the optimization plan (reps=2, min):

| op | data | enc ms | dec ms | notes |
|---|---|---|---|---|
| crc32 | text 4 MiB | 1.4 | — | scalar slicing-by-8; folding path: 0.3 ms |
| gz | text 4 MiB | 15.5 | 8.6 | 255 KiB out |
| gz | words 4 MiB | 116.9 | 46.9 | 1890 KiB out (46.2%) |
| zstd | text 4 MiB | 55.1 | 6.7 | |
| zstd | words 4 MiB | 350.2 | 40.6 | |
| zip-deflate | 120 files | 20.4 | 22.1 | in-memory extract walk |
| tar.gz | 120 files | 16.4 | 22.5 | |
| stream-gz | text file | 14.7 | 64.4 | bounded-memory file path |

After Phase 1 (CRC32 folding) + Phase 2 (dynamic-Huffman DEFLATE
encoder, levels 1-9), same machine/corpora:

| op | data | out KiB | enc ms | dec ms |
|---|---|---|---|---|
| crc32 | text 4 MiB | — | 0.3 (was 1.4) | — |
| gz | text 4 MiB | 151 (was 255) | 12.3 | 5.5 |
| gz | words 4 MiB | 1226 (was 1890) | 182.0 | 38.1 |
| zip-deflate | 120 files | 781 (was 838) | 27.8 | 17.2 |
| tar.gz | 120 files | 780 (was 834) | 25.7 | 17.6 |

DEFLATE encode at level 6 trades ~1.5x time on word-like data for
packit-level ratios (packit: 160/1209 KiB at 89 ms words encode);
closing the remaining matcher-speed gap needs a libdeflate-style
hash4 matchfinder (tracked as future work).

After Phase 3 (decoder fast path: 64-bit bit accumulator, flat
9-bit Huffman tables in all four inflate variants, literal batching,
word-at-a-time overlap copies), same corpora, quiet-machine runs:

| op | data | dec ms (was) |
|---|---|---|
| gz | text 4 MiB | 5.2 (8.6 baseline) |
| gz | words 4 MiB | 22.8 (46.9 baseline, packit 11) |
| gz | random 1 MiB | 6.7 (26.6 baseline) |
| zip-deflate extract walk | 120 files | 6.3-7.0 (22.1 baseline) |
| tar.gz extract walk | 120 files | 6.6-7.2 (22.5 baseline) |

(File-streaming gzip decode is I/O-bound in these runs; one-shot
decode of the same stream measures ~4 ms against ~15 ms file path.)

Phase 3b experiments measured and reverted: 12-bit primary Huffman
tables (4096-entry fill + cache pressure regressed words decode
22.8 -> 27.7 ms) and direct-to-reserve literal writes (per-match
reserve/advance calls cost more than the staging memcpy they saved,
25.3 ms). Kept: `reserve`/`advance` inlined in io.nim. Closing the
remaining words-decode gap vs packit (11 ms) needs secondary tables
with bit state held in locals across the symbol loop; not done.

After Phase 4 (zstd tuning: word-at-a-time match extension, candidate
pruning, insert-thinning in long matches, int32 hash heads, reused
match/plan/literal/body buffers across blocks, O(1) ll/ml code
tables, binary-search FSE encoding, 32-bit-flush bit writer,
accumulator-based reverse bit reader), ratios unchanged everywhere:

| op | data | enc ms (was) | dec ms (was) |
|---|---|---|---|
| zstd | text 4 MiB | 27.5 (55.1) | 7.0 (6.5) |
| zstd | words 4 MiB | 221.9 (350.2) | 39.8 (40.6) |
| zstd | words L6 | 432.6 (1144) | 38.7 |

Level 6-9 depth tuned 128 -> 64 with shrunk lazy lookahead (words
L6 size +4% but still ~2% better than packit L3; 807 -> 433 ms).
Remaining zstd gap vs packit (18 ms words encode) is structural:
single-pass match+encode with direct output vs our
tokenize/plan/gather/encode passes and temp block body. System-zstd
cross-decode verified both directions at levels 1/3/6/9/19.

After Phase 5 (streaming write/composition path): file-sink and
pipe-sink `Output` variants stage through a fixed 64KB buffer, so
`archiveFile`/`compressFile` write straight to disk with bounded
memory regardless of archive size (previously the whole archive was
materialized, copied by `take()`, then written); gzip/zlib
`CompressedArchive` compositions stream archive -> compressor ->
sink with no intermediate buffer; `takeOwned` moves the backing
string with zero copies in one-shot APIs; decompressors pre-size
outputs from declared sizes (gzip ISIZE hint, zstd frame content
size); `extractFile` to a directory spills >16MiB compressed
archives through a temp file instead of holding the decompressed
archive in RAM. Speeds on the quick corpora are unchanged within
noise (stream-gz enc 13.4 ms); the wins are memory bounds and
eliminated whole-output copies, verified by heap/RSS columns and
the sink/spill tests in test_api.

After Phase 6 (brotli copy elimination via nbrotli `*Into` APIs:
borrowed-span input, scratch-seq encode/decode with reused
capacity, no intermediate string conversion):

| op | data | enc ms (was) | dec ms (was) |
|---|---|---|---|
| brotli (store) | text 4 MiB | 3.0 (6.7) | 3.1 (3.3) |
| brotli (store) | random 1 MiB | 0.6 (1.5) | 0.7 (0.8) |

(Clue `--release` builds use `--opt:size`; treat as conservative.
Encode remains store-only -- a real nbrotli encoder is upstream
future work.)

Parallel zip writes (`Zip(workers > 1)`, requires `--threads:on`):
600-file corpus (3.9 MB compressed), sequential 161 ms vs 4 workers
43 ms vs 8 workers 34 ms, output byte-identical to sequential
(compression parallelized per entry, write phase sequential).

DEFLATE hash4 matchfinder (dual h3/h4 tables, fused single-load
hashes): gzip words 189.8 -> 160.6 ms and 1226 -> 1179 KiB (now
matches packit size); periodic-counter text 12.4 -> 16.1 ms at the
same size (documented tradeoff: 4-byte chains find shorter matches
there). zstd encoder now interleaves tokenize/encode per block via
a yielding iterator (no whole-frame token retention; time neutral
within variance, memory bounded by one block of sequences).
zstd direct-output decode restructure remains future work
(per-sequence overhead dominates; see Phase 4 profile).
