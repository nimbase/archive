# RAR interop fixtures

Copied from upstream `rars` v0.13.5 (`crates/rars/tests/fixtures/rar50/` and
`rar50/wild/`, Apache-2.0, Jennifer / bitplane). Most files were made with RAR 7.x /
WinRAR; each upstream `README-*.md` pins the reference verdict (RAR 7.12 / UnRAR 7.20+
measured where noted) and the generating command. Passwords in use: `password`,
`Password`, `secret`, `rars` (per fixture, see the tests).

Covered by `tests/test_rar.nim` suite "rar5 interop fixtures":

| fixture(s) | verdict pinned |
|---|---|
| `stored.rar`, `algorithm_version_2_stored.rar` | extract `Hello, RAR 5.0 fixture world.\n` |
| `algorithm_version_2.rar`, `first_block_without_tables.rar` | list, fail on open |
| `m1_fastest.rar`, `m3_default.rar`, `m5_max.rar`, `multifile.rar`, `solid.rar` | contents + CRC32s |
| `filter_e8.rar`, `filter_e8e9.rar`, `filter_arm.rar`, `filter_delta.rar` | contents + CRC32s |
| `stored_blake2.rar`, `crc32_wrong_beside_blake2sp.rar` | BLAKE2sp verified; supersedes wrong CRC32 |
| `zero_fill_out_of_window.rar`, `final_match_overrun.rar` | zero-fill; overrun tail kept in window |
| `password_aes.rar`, `password_crc32.rar` | `password` extracts, wrong/missing fails |
| `header_encrypted*.rar`, `winrar721_header_encrypted_quickopen.rar` | header decryption (`password` / `Password`) |
| `rar723_unix_*.rar` | `-qo -rr` services, comments, header encryption (`rars`) |
| `zeroed_password_check.rar` | `secret` extracts despite zeroed check field |
| `rar723_rar5_compat_solid.rar` | compat-bit coding version; dict cap refusal at defaults |
| `flat_links.rar`, `wild/rarfile_hlink.rar` | hardlink/filecopy/symlink resolution |
| `with_comment.rar`, `with_quickopen.rar`, `with_recovery.rar`, `with_all_services.rar`, `subdata_size_underflow.rar` | services skipped, comments readable |
| `ams_archive_name_rar721.rar` | MAIN archive-metadata extra tolerated |
| `multivol*`, `solid_multivol*`, `stored_multivol*`, `encrypted_multivol*`, `encrypted_members_multivol*` | split reassembly incl. solid/encrypted |
| `header_encrypted_stored_multivol*` + `plaintext_stored_multivol.part2.rar` | header-encrypted set extracts; spliced plaintext volume refused |
| `htb_multivol*` (`-p`, `-hp` variants) | per-fragment BLAKE2sp over stored bytes |
| `renamed_continuation.*` | renamed continuation tolerated, first name wins |

Not exercised here: `multivol_rev.*.rev` recovery volumes (repair is not implemented;
the `.rar` parts extract normally), `wild/libarchive_*` (libarchive-generated solid
variants, available for future pins), and the RAR 1.5-4.0 corpus under upstream
`rar15_40/` (legacy containers are refused explicitly, see `checkRarSignature`).

Reverse direction (our writer, external readers): verified manually against 7z 26.03
and bsdtar (libarchive): STORE, m1-m5, solid with filters, per-file and header
encryption, multivolume, hardlinks all extract byte-identical outside round-trips.
