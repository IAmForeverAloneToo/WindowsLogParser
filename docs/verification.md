# Verification of the first slice (`wlp timeline`, EVTX)

Registry hives, transaction-log replay and the evidence time zone are verified in
[registry.md](registry.md#verification).

This records what was checked, the commands, the results, and what is not verified. Everything
under "Run on Linux" was run on Linux x86_64 with Rust 1.97.0 during development. The CI workflow
(`.github/workflows/ci.yml`) repeats it on every pull request, and adds the native Windows run.

## Run on Linux

| Check | Command | Result |
|---|---|---|
| Format, lint | `cargo fmt --check`, `cargo clippy --all-targets --release` | clean, no warnings (CI uses `-D warnings`) |
| Unit and CLI tests | `cargo test --release` | 15 unit and 7 CLI tests pass |
| Samples fetched and pinned | `scripts/fetch-samples.sh .samples` | 45 files, every SHA-256 matches `tests/fixtures/samples.lock` |
| Sample tests | `WLP_SAMPLES=.samples cargo test --release -- --include-ignored` | 3 sample tests pass |
| Full run | `wlp timeline .samples --out out --evidence-instance public-samples` | exit 3; 45 files, 109,151 events, 18 error lines, 17 warning lines |
| Independent output check | `python3 -I tools/verify_output.py out .samples` | ok, 0 problems |
| Record-by-record comparison with python-evtx | `python3 -I tools/decoder-eval/fixture_check.py .samples out refcache tests/fixtures/expected-differences.json` | 0 unexplained differences; counts equal the expected file |
| Comparison with Windows' own rendering | `python3 -I tools/decoder-eval/windows_check.py out .samples tests/fixtures/windows-rendering-expected.json` | 0 unexplained differences in 785 records |
| Bounded memory | `python3 -I tools/peak_rss.py 64 -- wlp timeline big --out o --sort-memory-mb 8` | 186,093 events, 577 MB timeline, peak RSS 15.8 MiB; 184.7 MiB with the default 256 MiB budget; both outputs identical |
| Windows x64 cross-build | `cargo build --release --target x86_64-pc-windows-gnu` | 1.9 MB PE32+ console executable; imports only KERNEL32, ntdll, msvcrt, bcryptprimitives and api-ms-win-core-synch-l1-2-0; `tools/check_pe_imports.py` fails CI on any other DLL, for this binary and the native MSVC `wlp.exe` |

### What the sample tests check

`tests/samples.rs`:

- **Mixed tree.** Three healthy logs, three damaged logs made from one of them (truncated in the
  middle of a chunk, a chunk magic overwritten, record bytes overwritten), the public
  `sample_with_a_bad_chunk_magic.evtx` and an unsupported text file, in one input tree. Every healthy file is `parsed_with_events` with its
  exact event count (2,261, 1,601 and 6,419), and its events are byte-identical to a run on that
  file alone. Every damaged file is `partial` or `failed` with located errors (chunk number and
  file offset). The unsupported file is `unsupported`. The input tree's hashes and modification
  times are unchanged afterwards.
- **Determinism.** Outputs are identical with 1, 3, 4 and 8 workers, with a 1 MiB sort budget
  (forcing many spill files and a multi-pass merge), from a different working directory, and
  with relative and absolute paths, except for the manifest's documented `run` key.
- **Write failure.** A file-size limit (`ulimit -f`) makes writing `timeline.jsonl` fail: the
  exit status is 2, stderr says FAILED and never "complete", and no `timeline.jsonl` appears.

`tests/cli.rs` covers unsupported, empty, garbage and wrong-magic inputs, an empty input
directory, refusing a non-empty output directory and overlapping input and output, an output path
under a regular file (exit 2), usage errors (exit 64, nothing written), symbolic links (excluded,
not followed), and a write failure of `errors.jsonl`.

### Reconciled counts against python-evtx

43 EVTX files (the other 2 pinned files are not EVTX and are `unsupported`).

| | Records |
|---|---:|
| python-evtx reference records (`--include-inactive`) | 107,497 |
| WLP events | 109,151 |
| Reference records matched by WLP | 107,497 |
| Reference records WLP does not have | 0 |
| WLP events python-evtx does not have | 1,654 |

The 1,654 WLP-only events:

- **1,488 records that python-evtx fails on**: its error output names each one. 1,454 of them
  are every record of 5 files it cannot read at all (`Archive-ForwardedEvents-test.evtx` 653, the
  two CAPI2 logs 459 and 340, `MSExchange_Management_wec.evtx` 1, `issue_201.evtx` 1; the Go
  decoder produced the same record counts). 28 are records of `types.evtx` with non-ASCII or
  unpaired-surrogate strings, which the Windows comparison covers instead. The other 6 are single
  records in `dns_log_malformed.evtx` (4), `issue_43.evtx` (1) and
  `Microsoft-Windows-LanguagePackSetup%4Operational.evtx` (1).
- **166 records python-evtx does not list at all**: 21 in
  `2-vss_0-...-TerminalServices-RemoteConnectionManager%4Operational.evtx`, 114 in
  `sample-with-zero-data-size-event.evtx` and 31 in `sample_with_a_bad_chunk_magic.evtx`. No
  second decoder confirms their content. `verify_output.py` confirms that each one's locator
  points at a whole record in the file (record magic, size copy, record number and header
  FILETIME equal the event's).

Every field difference in matched records is in a named category in
`tests/fixtures/expected-differences.json`, and every category is either the same value printed
differently or a python-evtx defect proven against the raw bytes or against Windows. The largest
are hex width (78,733 values), CRLF turned into LF by the reference's XML parser (7,182),
python-evtx's string-array rendering (3,585 records, every raw array found intact in WLP), BOOL
case (3,591), time printed at microsecond precision (1,794) and base64 versus hex (1,669). The
check fails on any change in these counts, in either direction.

### Errors and warnings in the full run

| Code | Severity | Files | Lines | Cause |
|---|---|---|---:|---|
| `evtx.chunk_unreadable` | error | `sysmon.evtx`, `sample_with_a_bad_chunk_magic.evtx` | 10 | 64 KiB chunk slots without a chunk header: 8 slots of non-chunk data at the end of `sysmon.evtx` (python-evtx also fails on them), and the 2 deliberately broken chunks |
| `evtx.record_unreadable` | error | 4 files | 8 | records whose BinXML the decoder rejects; each with chunk and record number |
| `evtx.chunk_checksum_mismatch` | warning | 8 files | 12 | records are still decoded and carry a note |
| `evtx.record_size_copy_mismatch` | warning | 3 files | 5 | the trailing size copy of a record is not its size (0 in these samples); the event carries a note |

## Not verified, or verified only in CI

- **Windows execution: verified in CI, not on a real incident machine.** CI run
  [48255410966](https://github.com/IAmForeverAloneToo/WindowsLogParser/actions/runs/48255410966)
  ran natively on GitHub's `windows-2025` image (Rust 1.97.0, x86_64-pc-windows-msvc):
  - 14 unit, 5 CLI and 2 sample tests passed. The 3 Unix-only tests (symbolic links and the two
    `ulimit` write-failure tests) do not run on Windows, so **write-failure handling is tested on
    Linux only**.
  - `wlp.exe` (MSVC, static CRT) on all 45 samples: exit 3, 109,151 events, 18 error and 17
    warning lines; the independent output check and the Windows-rendering comparison passed.
  - Its `timeline.jsonl`, `errors.jsonl` and `report.md` are byte-identical to the Linux run's, and
    `manifest.json` is equal apart from the `run` key.
  - The Linux-cross-built `wlp-gnu.exe` ran natively and produced byte-identical outputs.
  - `wlp.exe timeline C:\Windows\System32\winevt\Logs` was refused with exit 64 and wrote nothing.
- **The 166 records no second decoder reads** are checked for location and header only.
- **Very large inputs.** Memory was measured on 3 × 30 MB logs. Sorting spills to disk, so
  memory should not grow with input size, but nothing over about 100 MB of input was run.
- **Long paths and non-Unicode names on Windows.** Discovery records non-Unicode names with
  replacement characters (`path_not_unicode` in the manifest); this was not exercised on Windows.
- **Private or customer evidence.** None was used, by design.
