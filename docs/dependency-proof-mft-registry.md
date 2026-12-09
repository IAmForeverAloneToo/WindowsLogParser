# Dependency proof: $MFT parsing and registry transaction-log replay

Status: evaluation, 2026-12-09. Not product code. The harnesses, scripts and the one committed
synthetic sample are in `eval/dependency-proof/`. The decision this informs is whether WLP can
stay in Go or needs Rust, before the language is locked in.

## Result

**Decision (Brenda, 2026-12-09): WLP is written in Rust**, covering EVTX, `$MFT` and registry. She made it after the EVTX evaluation, where the Go decoder also failed.

| Need | Go candidate | Rust candidate | Verdict |
|---|---|---|---|
| Standalone `$MFT` | `go-ntfs`: correct on ordinary records, but wrong on 3 kinds of input (below) | `mft`: matched every reference we had | Go usable only with workarounds; Rust passes as is |
| Hive + `.LOG1/.LOG2` replay (Windows 8.1+ format) | `regparser`: **wrong on all 6 dirty-hive cases**, also mis-decodes UTF-16 key names and short values | `notatin`: **identical to yarp on all 6, and to Windows' own recovered hive** | Go fails; Rust passes |
| Old-format logs (Windows XP to 8.0) | not supported (skipped, reports success) | not supported (applies nothing, reports "Applied") | No candidate in either language |

**Recommendation: use Rust for these parsers.** No maintained Go library replays registry
transaction logs correctly. The only Go candidate, Velocidex `regparser`, produced trees that differ
from yarp and from the Windows-recovered hive on every dirty-hive sample. That includes 2,472 missing
keys on a real SYSTEM hive. Keeping Go would mean writing and owning a new log-replay
implementation, which the brief rules out as a way to force a language choice. Rust's `notatin`
passed every new-format case. Rust's `mft` passed every `$MFT` check without workarounds.

The Rust stack still has gaps that WLP must handle itself (see "Gaps"). The largest are:
- old-format logs are not replayed by any candidate, and `notatin` reports them as applied;
- the `notatin` crates.io release does not build today, so the code has to be pinned to a git revision.

## Candidates, pinned revisions and licences

| Lang | Purpose | Library | Pinned revision | Licence | Maintenance | Exercised |
|---|---|---|---|---|---|---|
| Go | $MFT | `www.velocidex.com/golang/go-ntfs` | `v0.2.2-0.20261103162018-5a41b3a7eccf` (commit 5a41b3a, 2026-11-03) | Apache-2.0 | Active (Velociraptor) | Yes |
| Go | registry + logs | `www.velocidex.com/golang/regparser` | `v0.0.0-20250203141505-31e704a67ef7` (last commit 2025-02-04) | Apache-2.0 | Low activity | Yes |
| Go | $MFT | `github.com/t9t/gomft` | v0.0.1 (2020) | (not reviewed) | Stale | No: stale and needs a mounted volume for its tool path |
| Go | registry | `github.com/mandiant/gopacket/pkg/registry` | 627c8b4 (2026-07-19) | Apache-2.0 | Active | No: a secretsdump-style hive reader with no transaction-log support |
| Rust | $MFT | `mft` crate | 0.11.0 (crates.io, 2026-12-05) | MIT OR Apache-2.0 | Active | Yes |
| Rust | registry + logs | `notatin` | git `ae3a70611bc37b2ca04637671ceb14ccab9d5a87` (2025-10-29) | Apache-2.0 | Last crates.io release 1.0.1 in 2023 | Yes |
| Rust | registry | `regf` 0.3.0 | not pinned | MIT | New (2026) | No: its docs say it "parses logs but does not perform recovery" |
| Rust | registry | `nt_hive2` 4.2.4 | not pinned | GPL-3.0 | Active | No: GPL-3.0, and new-format logs only (no `DIRT` support in source) |
| Rust | registry | `nt-hive` 0.3.0 | not pinned | GPL-2.0-or-later | Active | No: GPL, and no log replay |

Every crate and module linked into the four harness binaries has a permissive licence.
- Rust `mft` harness: 42 crates, all MIT, Apache-2.0, Unlicense, Zlib, BSL-1.0 or Unicode-3.0, alone or in combination.
- Rust `notatin` harness: 79 crates under the same licences plus CC0-1.0.
- Go linked modules (`go version -m`): `go-ntfs`, `Velocidex/ordereddict`, `Velocidex/yaml/v2` (Apache-2.0), `Velocidex/json` (BSD-3-Clause, Go authors) and `go-spew` (ISC).

**Test-only references, never linked:**
- yarp 1.0.33, git 125729d (GPL-3.0), by the author of the registry format specification.
- The Sleuth Kit 4.12.1 `istat` (Ubuntu package).
- fiwalk DFXML that ships with the NPS sample.
- Windows' own recovered hives in the yarp test set.

## Samples and SHA-256

Only the synthetic `$MFT` and its truth file are committed. The project generated them, so
their terms are clear. Every public sample is fetched from a pinned commit and checked by hash
(`eval/dependency-proof/tools/fetch_samples.py`), and none is committed.

| Sample | SHA-256 | Source and terms | Committed |
|---|---|---|---|
| `synth.MFT` (405 records) | `d3e1522ddad88d1f845ea064439ac5ada5f29cf4be49718434e5334baa0d3c6a` | Generated here with mkntfs/ntfs-3g 2022.10.3 by `tools/mk_ntfs_synth.py`; synthetic content only | Yes |
| `synth-truth.json` | `cc80295ba4594cba006171082278a47e784d9c29aae5566f6dd35c870ebd1498` | Ground truth written by the generator | Yes |
| `synth-ntfs.img` (64 MiB source volume) | `57de8cbf8af7c83532e827604cedff2827978f82ae1e3015d9e5ecec60e2b41b` | Generated here; used for the TSK `istat` comparison; regenerable but not byte-identical ($FN times are wall clock) | No (size) |
| omerbenamram/mft@45ec1a8 `samples/MFT` (13,088 records) | `c78f4968345b70783fbf6573d86c4bf300295ae26ddde4033dd1037b802e13c1` | Provenance not documented; data terms unclear | No |
| omerbenamram/mft@45ec1a8 `samples/ntfs1-gen2.MFT` | `e9be4a7634de8c453b16542f11e9de671c23497a0d7459e13d10564f462a6384` | NPS 2009 NTFS1 (Digital Corpora/CFReDS); Digital Corpora terms not verified here, so treated as unclear | No |
| omerbenamram/mft@45ec1a8 `testdata/ntfs/ntfs1-gen2.xml` (fiwalk DFXML) | `efe48e07ed327d3b80f6b208c6dace55e17a0c23636d4cdf831b17a260daaab8` | Same dataset | No |
| omerbenamram/mft@45ec1a8 `testdata/win11/system.MFT` | `c2cff41973b12243fe63900cdc2b02bbd0479350b44fc652437e1fcb17ead403` | "Bart" Windows 11 image, Zenodo 10070982, CC-BY-4.0 (redistributable with attribution) | No (not needed) |
| msuhanov/yarp@125729d `hives_for_tests/*` (37 files; hashes in `eval/dependency-proof/SAMPLES.sha256`) | see file | In a GPL-3.0 repository with no separate data licence; unclear for an unlicensed repo | No |
| mkorman90/regipy@c6de929 `regipy_tests/data/*.xz` (11 files) | see file | Real hives in an MIT repository; provenance unclear | No |
| strozfriedberg/notatin@ae3a706 `test_data/system{,.log1,.log2}` | see file | Real SYSTEM hive in an Apache-2.0 repository; provenance unclear | No |

## What was run (Linux host)

Host: Linux 6.18 x86_64. Toolchains: Go 1.24.7 (go-ntfs pulls toolchain go1.25.0), Rust 1.97.0,
MinGW-w64 GCC 13, Python 3.13.18.

```
python3 -I tools/mk_ntfs_synth.py <work>      # build the synthetic NTFS volume + truth
icat <work>/synth-ntfs.img 0 > synth.MFT       # raw $MFT (byte-identical to the on-disk run; ntfscat applies fixups, so not used)
gomft <MFT> > go.jsonl ; rsmft <MFT> > rs.jsonl
python3 -I tools/compare_mft.py go.jsonl rs.jsonl synth-truth.json synth-ntfs.img   # go vs rs, vs truth, vs TSK istat
python3 -I tools/compare_dfxml.py <dump> ntfs1-gen2.xml                            # vs fiwalk DFXML
python3 -I tools/damage_mft.py synth.MFT dmg && python3 -I tools/run_damage.py dmg gomft rsmft go.jsonl rs.jsonl
python3 -I tools/run_reg.py <work>             # 37 registry cases: regparser, notatin, yarp
python3 -I tools/damage_reg.py <work> dmgreg && python3 -I tools/run_reg_damage.py <work> dmgreg
python3 -I tools/fetch_samples.py <samples> && python3 -I tools/ci_cases.py <samples> gomft rsmft goreg rsreg
```

Every harness writes one canonical JSON line per MFT record or registry key. For MFT records this
holds the raw 64-bit FILETIMEs, every `$FILE_NAME`, every `$DATA` stream and the attribute types.
For registry keys it holds the raw last-write FILETIME and every value's name, type, size and
bytes. The comparators diff these field by field, so the checks go beyond record counts.

## $MFT results

**Synthetic volume (322 known files and directories).** The volume covers resident and
non-resident data, a fragmented pair, a sparse file and an ADS. It also has a file with 121 hard
links (which forces an `$ATTRIBUTE_LIST`), a 300-entry directory and a deleted file. Names include
Unicode (with an emoji) and a 204-character name. Times are set to 100 ns precision, and edge
times are 0, 1950, 2500 and `0x7FFFFFFFFFFFFFFF`.

| Check | Go `go-ntfs` | Rust `mft` |
|---|---|---|
| Paths, sizes, `$SI` C/M/A to 100 ns vs truth | 319 of 322 correct (the 3 edge-time files are wrong) | 321 of 322 correct (only the `0x7FFF…` sentinel differs) |
| FILETIME 0 (missing) | Wrong: 2185-07-21 (unsigned underflow) | Raw 0 kept (1601-01-01), so it can be told apart from a real time |
| Year 2500 | **Wrong: silently wraps to 1915-06-14** | Correct |
| `0x7FFF…FFFF` | Wrong: 2185 | Clamped to 9999-12-30 sentinel (lossy but detectable) |
| 121 hard links via non-resident `$ATTRIBUTE_LIST` | **6 of 121 names**: a standalone `$MFT` has no volume to read the list from, and the library does not fall back | 121 of 121 (`get_extension_entries` scans base references) |
| ADS `Zone.Identifier`, deleted record | Correct | Correct |
| vs TSK `istat` on the source image (342 in-use base records) | n/a (its times differ only where noted above) | 0 mismatches. TSK itself mis-renders 0, the Unix epoch and the year 2500 (2091), so 83 such values were not compared |

**Public samples, Go and Rust compared on every record and field:**
- `samples/MFT`, 13,088 records: identical except record 9 (`$Secure`, zero `$FN` times, the Go FILETIME bug above). Both libraries report the same 20 never-written (zeroed) records as unreadable.
- `ntfs1-gen2.MFT`, 96 records: identical except record 48. Go loses all 25 `$DATA` extents of `Compressed/logfile1.txt`, the same `$ATTRIBUTE_LIST` problem.
- `win11/system.MFT`, 34 records: identical.
- **fiwalk DFXML ground truth (19 files):** Rust matched 19 of 19 on path, size, 4 times and link count. Go matched 18 of 19 and reported the wrong size for `Compressed/logfile1.txt` (missing `$DATA`).
- Peak memory: 13 MB `$MFT` streamed in 8.8 MB (Go) and 2.7 MB (Rust) RSS.

**Damaged input (13 variants).** Variants include truncation mid-record, a torn fixup, zero, huge
and out-of-range attribute lengths and offsets, a huge fixup count, a `$FILE_NAME` length past its
attribute, a huge `$ATTRIBUTE_LIST` length, 500 random byte flips, all zeros, random bytes, an
empty file and 100 bytes.

| Behaviour | Go | Rust |
|---|---|---|
| Crashes, panics, hangs | None | None |
| Records outside the damaged ones changed | None | None |
| Torn fixup | Error for that record | Parses it and sets `valid_fixup=false` |
| Bad attribute length or offset | **Silently returns a record with no attributes** | Returns the record with an attribute error |
| `$FILE_NAME` length past the attribute | Accepts it silently | Drops the name and reports an error |
| Zeros, random or empty input | Emits one error per record, or no records | Refuses to open with an error |
| Trailing partial record | Ignored (the harness reports it) | Ignored silently (WLP must report it) |

## Registry results

37 cases, each run through `regparser` (Go), `notatin` (Rust) and yarp. The NewDirtyHive1 and
OldDirtyHive cases were also compared with the hive that Windows itself recovered
(`RecoveredHive_Windows10` / `_Windows7` in the yarp test set). Counts are keys missing or extra,
keys whose last-write time differs, and keys whose values differ.

| Case | yarp reference | Go regparser vs yarp | Rust notatin vs yarp |
|---|---|---|---|
| NewDirtyHive1 + LOG1/LOG2 | 5 keys, recovered; identical to Windows-recovered | 4 missing, 4 extra, 1 time (same vs Windows) | **identical; identical to Windows-recovered** |
| NewDirtyHive2 + logs | 5 keys, recovered | 4 missing, 4 extra, 1 time | identical |
| regipy transactions_NTUSER + logs | 3,105 keys | 522 missing, 7 extra, 171 times, 297 values | identical |
| regipy SYSTEM_B + logs | 35,595 keys | 2,472 missing, 89 times, 2,013 values | identical |
| regipy UsrClass + logs | 6,238 keys | 33 missing, 21 times, 736 values | identical |
| notatin system + logs | 45,587 keys | 61 missing, 1 extra, 255 times, 3,596 values | identical |
| OldDirtyHive + old-format log | 5,003 keys, recovered; identical to Windows 7-recovered | log skipped: 1 missing, 1 extra, 3 times, 1 value | nothing applied: same differences |
| BadBaseBlockHive + old-format log | recovered | same as above | same as above |
| BadLogHive1/2 (bad old-format logs) | refuses recovery | identical (skips the log) | identical |
| BadLogHive3 (both logs' base-block checksums corrupted) | refuses recovery | identical (unrecovered) | applies the logs anyway; result equals the Windows-recovered NewDirtyHive1 |
| UnicodeHive, ExtendedASCIIHive, CompHive, UpcaseHive | | **UTF-16 key names returned as raw bytes** (wrong names) | identical |
| MultiSzHive, ValuesOrderHive, regipy NTUSER.DAT (245 values) | | **values of 0 to 3 bytes returned as 4 bytes** | identical |
| BigData, ManySubkeys, StringValues, Empty, NewFlags, Slack, EffectiveSize, BogusKeyNames, Garbage, TruncatedDirty | | identical | identical |
| DuplicateSubkeys, InvalidParent, WrongOrder, BadList, BadSubkey, TruncatedName | yarp stops walking at the structural error | more keys than yarp; no warning | more keys than yarp; no warning |
| TruncatedHive, regipy corrupted_system_hive | yarp cannot open | opens, partial tree, no warning | opens, partial tree, no warning |

Other library behaviour:
- `regparser` returns key last-write times truncated to whole seconds. The harness reads the raw FILETIME instead.
- `regparser` prints `[info]`/`[warn]` lines to **stdout**, which corrupts a JSON stream.
- `regparser` writes the recovered copy to `os.TempDir()`.
- `regparser` returns success when it skipped every log.

**Damaged registry input (67 variants)** built from public hives:
- a subkey-list cycle (child points back at the root's list);
- 40 hives with 20 random byte flips each;
- 20 LOG1 files with 10 random byte flips each;
- a LOG1 truncated in half, a hive truncated in half with its logs, random logs, and a zero, random and empty hive.

Results:
- No crashes, panics or hangs (60 s limit) in either library. yarp exits with an exception on the zero, random and empty hives.
- `notatin` walks the cycle without looping. `regparser` has no tree walker, so the caller has to guard against cycles; the harness guard fired 11 times.
- On the half-truncated LOG1, `notatin` and yarp both apply the valid prefix and agree on 2,613 keys. `regparser` applies nothing.
- `notatin` skips random logs with a warning in its log list. `regparser` reports a recovery error.
- On a hive truncated in half, `notatin` refuses to open it. `regparser` returns 1,224 keys with no warning.
- Peak memory on the 16 MiB SYSTEM hive with 6 MiB of logs: `notatin` 161 MB RSS (it loads hive and logs in memory). `regparser` 71 MB (it copies to a temp file). Both figures include the harness, which buffers every key to sort it.

## Windows x64 cross-build

All four harnesses cross-build on Linux to PE32+ x86-64 console executables. Go uses
`CGO_ENABLED=0`; Rust uses `x86_64-pc-windows-gnu` with `+crt-static`. Their import tables
contain Windows system DLLs only (checked by `tools/check_pe_imports.py`), so there is no
MinGW, GCC or VC++ runtime to ship:

- Go: `kernel32.dll`.
- Rust: `kernel32`, `ntdll`, `msvcrt`, `userenv`, `ws2_32`, `bcryptprimitives` and `api-ms-win-core-synch-l1-2-0`; `notatin` adds `user32`.

**Native Windows run (GitHub Actions, `windows-2022` runner, Windows Server 2022 Datacenter
10.0.20348, x64).** The workflow `.github/workflows/dependency-proof.yml` builds the four
harnesses natively there (Go, and Rust on the MSVC target with `+crt-static`). It runs 10 cases,
each through both languages, so 20 outputs:
- 4 `$MFT` samples;
- NewDirtyHive1 with its logs, and the Windows-recovered hive;
- the Unicode, MULTI_SZ and big-data hives;
- the regipy NTUSER hive with its logs.

It then runs the **Linux cross-built** `.exe` files on the same runner. In run 48254034727 (PR #1,
commit 6f1fe6f) all 20 data digests matched the Linux results, for both the native builds and the
cross-built binaries. The digests cover every record and field except run metadata. So the
libraries behave the same on Windows, including the Go defects. Scope of that claim:
- Windows Server 2022 only. Windows 10 and 11 client editions were not run.
- The damaged-input and 37-case registry suites ran on Linux only.

Note: `actions/checkout` cannot fetch this SHA-256 repository, so the workflow checks out with
plain git (`git init --object-format=sha256`).

## Gaps and what remains unverified

1. **Old-format transaction logs (XP to Windows 8.0): no candidate replays them.** `notatin`
   reports "Applied transaction log(s)" and resets the sequence numbers while applying nothing.
   WLP must detect the old format (log base block, `DIRT` vector) itself and mark the hive
   "replay not run: old-format log". Replaying them would need new code, which is a separate
   decision.
2. **`notatin` 1.0.1 on crates.io does not compile today.** Its loose `nom` requirement now
   resolves to nom 8. The git head builds but has no release since 2023, so WLP would pin a git
   revision or vendor or fork it.
3. `notatin` does not reject logs whose base-block checksum is bad (BadLogHive3). It does verify
   entry hashes. WLP should check log base blocks itself and report what it applied.
4. Structural inconsistencies are not reported by either registry library: duplicate subkeys,
   invalid parent pointers, wrong order, truncated cells and truncated hives. WLP would need its
   own consistency checks to put these in `errors.jsonl`.
5. `notatin` memory is about 7 times the hive plus log size. That should be bounded or measured
   on large SOFTWARE hives (100 MB or more) before release. No such hive was tested.
6. The `mft` crate returns sentinels instead of errors for FILETIME 0 and out-of-range values.
   WLP must keep the raw value to distinguish "missing" from "real".
7. Not tested:
   - deleted-key recovery (`recover_deleted`);
   - registry big data over about 1 MB;
   - `$MFT` with 4 KiB records;
   - `$LogFile`, `$UsnJrnl` and `$I30` (the `mft` crate has parsers for these; not evaluated);
   - regipy as a second registry reference (its test data was used, its library was not);
   - `gomft`, `nt_hive2` and `regf` (reasons in the candidate table).
8. Synthetic dirty hives: there is no way to make real `.LOG1/.LOG2` files on Linux. The
   log-replay verdict rests on public samples whose terms are unclear (fetched, not committed) and
   on two Windows-recovered reference hives.

## Reproduce

See `eval/dependency-proof/README.md`.
