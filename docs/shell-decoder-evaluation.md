# Prefetch, LNK, jump list and Recycle Bin decoder evaluation

WLP reads these four artifacts with public Rust crates. This records which crates were
considered, how they were checked, and why the `sootmark-*` crates were chosen. Evaluation code:
[`eval/shell-decoder/`](../eval/shell-decoder/) (not part of WLP). Date: 2026-12-10.

## Requirements

Every Prefetch version from Windows XP to 11, including the MAM (LZXPRESS Huffman) compressed
files of Windows 8.1 and later, decoded on Linux as well as Windows; every FILETIME at full 100 ns
precision with zero and out-of-range values recognisable as not real; LNK header, link info,
string data, tracker block and target shell items; automatic jump lists (compound file, DestList
versions 1 and 3) and custom jump lists; `$I` versions 1 and 2 and `INFO2`; damage reported as an
error, never a panic or a hang.

## Candidates (crates.io, 2026-12-10)

| Crate | Version, published | Licence | Verdict |
|---|---|---|---|
| `sootmark-prefetch` | 0.1.1, 2026-10-03 | MIT OR Apache-2.0 | **Chosen.** All 63 Prefetch samples decoded (versions 17, 23, 26, 30, 31; MAM decompressed in the crate); the two that are not Prefetch files refused with a reason |
| `prefetch-core` | 0.1.1, 2026-07-25 | Apache-2.0 | Rejected: refuses versions 17, 23 and 26 (`UnsupportedVersion`), so 52 of 65 samples fail |
| `frnsc-prefetch` | 0.13.4, 2026-10-17 | MIT | Rejected on reading the source: `utf16_at_offset` reinterprets `&[u8]` as `&[u16]` with an unchecked length (an out-of-bounds read on a damaged file) and slices panic on short input |
| `sootmark-shell` | 0.3.0, 2026-10-08 | MIT OR Apache-2.0 | **Chosen** for LNK and both jump list kinds. Vendored with fixes for an endless loop and for impossible FAT dates, both found on damaged input, and WLP corrects one field group of its output ([shell-artifacts.md](shell-artifacts.md#two-fixes-in-the-vendored-decoder)) |
| `lnk-core` | 0.4.1, 2026-07-25 | Apache-2.0 | Rejected: link times as Unix seconds, so 100 ns precision is lost (603 of the sample links' times differ from Plaso's); a DestList pin is only a boolean |
| `lnk_parser` | 0.4.3, 2026-02-17 | MIT | Rejected: 7 of 1,005 sample files fail (3 short reads, 3 UTF-8 errors, 1 UTF-16 error) that the others read, and it exposes less (no tracker time) |
| `lnk` | 0.6.4, 2026-03-30 | MIT | Not evaluated further: a general read/write crate without the forensic fields (tracker, shell item extension blocks) |
| `parselnk` | 0.1.1, 2022-01-28 | MIT | Not evaluated: unmaintained since 2022 |
| `jumplist_parser` | 0.1.0, 2025-07-12 | MIT OR Apache-2.0 | Rejected: panics on 18 of 840 mutated jump lists |
| `sootmark-recyclebin` | 0.1.0, 2026-10-04 | MIT OR Apache-2.0 | **Chosen.** Matched Plaso on all 16 `$I` and `INFO2` samples it was given |

Choosing three crates from one publisher (Sootmark, which also publishes `sootmark-usn`, already
WLP's USN decoder) concentrates maintenance risk. The crates are pinned exactly (`=x.y.z`), forbid
`unsafe`, and every field WLP takes from them is compared with two independent references in CI,
so a regression or an abandoned crate shows up as a failing comparison rather than silently.

## Method

1. Each candidate dumps every sample file in one JSON schema (`shell-decoder-eval <kind> <files>`).
2. The dumps were compared with Plaso 20261027 on the same files: times to the 100 ns, paths,
   sizes, tracker fields, DestList entries.
3. Each candidate was given 60 deterministic mutations of every sample (truncation, four random
   byte flips, a four-byte `0xFF` run) under `catch_unwind`, timing each call.
4. After the choice, WLP's own output was compared with Plaso and with Eric Zimmerman's tools on
   all 1,101 samples ([shell-artifacts.md](shell-artifacts.md#how-it-is-checked)).

## Results

- **Prefetch:** `sootmark-prefetch` agrees with Plaso on every run time, run count, volume and
  file name. `plaso/prefetch/mam_compressed.bin` is a raw compressed stream without the `MAM`
  header, and both Plaso and the crate refuse it.
- **LNK:** `sootmark-shell` against Plaso over the 1,003 links differed only in representation:
  Plaso joins the local or network path with the common path suffix (WLP does the same, per
  [MS-SHLLINK] 2.3); drive type and serial number are absent rather than 0 when a link has no volume
  information; and a lone UTF-16 surrogate becomes U+FFFD where Plaso writes `\U0000d800`. The shell
  item extension block problem was found later, by WLP's row-by-row comparison with Plaso.
- **Jump lists:** `sootmark-shell` matches Plaso's DestList entries on all 14 jump lists, except
  that an all-zero droid is an empty string where Plaso writes the zero GUID.
- **Recycle Bin:** `sootmark-recyclebin` matched Plaso on every `$I` (versions 1 and 2) and `INFO2`
  record.
- **Mutations:** deterministic damage, every sample, under `catch_unwind` and timed (the
  `SHELL_EVAL_PER_FILE` setting gives the number per file; 60 unless stated):

  | Crate | Mutated inputs | Panics | Slowest |
  |---|---:|---:|---:|
  | `sootmark-prefetch` | 38,400 (600 per file) | 0 | 1 ms |
  | `prefetch-core` | 3,840 | 0 | 2 ms |
  | `sootmark-shell`, LNK | 60,180 | 0 | under 1 ms |
  | `lnk-core` | 60,180 | 0 | under 1 ms |
  | `lnk_parser` | 60,180 | 0 | 1 ms |
  | `sootmark-shell`, jump lists | 42,000 (3,000 per file) | 0 | 4 ms |
  | `lnk-core`, jump lists | 840 | 0 | under 1 ms |
  | `jumplist_parser` | 840 | 18 | 1 ms |
  | `sootmark-recyclebin` | 10,200 (600 per file) | 0 | under 1 ms |

  The `sootmark-shell` rows are for the vendored copy. The published 0.3.0 never returned on one
  mutated automatic jump list (`plaso/jumplist/1b4dd67f29cb1962.automaticDestinations-ms` with four
  bytes changed, at offsets 5,916, 6,419, 8,033 and 12,498). A debugger put it in `display_name`,
  in the property store loop now fixed by `vendor/sootmark-shell.patch`. The impossible-date fault
  in the same patch was found when `tools/verify_output.py`, which reads FAT dates with Python's
  calendar, disagreed with WLP on two of 13,212 damaged files.
