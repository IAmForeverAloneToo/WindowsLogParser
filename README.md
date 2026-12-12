# Windows Log Parser (WLP)

A portable, offline Windows x64 command-line tool for incident responders. It reads a directory of
already-collected Windows artifacts and produces one forensic timeline, structured errors and a
coverage report. WLP never collects evidence and never reads live host logs, hives, profiles,
disks or shadow copies. It is one `wlp.exe` file: no installation, admin rights, Python, Docker or
WSL.

This release decodes Windows event logs (`.evtx`), collected `$MFT` files
([docs/mft.md](docs/mft.md)), NTFS USN change journals (`$Extend\$UsnJrnl:$J`, collected as a
file; a journal's records get full paths from the `$MFT` collected with it), and registry hives
(`regf` files such as SYSTEM, SOFTWARE, NTUSER.DAT) with their `.LOG1`/`.LOG2` transaction logs,
which are replayed in memory only ([docs/registry.md](docs/registry.md)), and Prefetch files
(Windows XP to 11, compressed ones included), shortcuts (LNK), automatic and custom jump lists and
the Recycle Bin's `$I` and `INFO2` files ([docs/shell-artifacts.md](docs/shell-artifacts.md)),
and the Program Compatibility Assistant's databases, SetupAPI logs, the Windows Firewall log,
PowerShell transcripts and Defender's DetectionHistory files ([docs/text-logs.md](docs/text-logs.md)),
and the browser databases of Chromium-family browsers (Chrome, Edge, Brave, Vivaldi, Opera) and
Firefox: history, downloads, cookies, autofill, bookmarks and extension activity, read from the file
alone and, when the `-wal` or a hot `-journal` was collected beside it, also as the browser would
see it, with every event saying which ([docs/browser.md](docs/browser.md)), and the System Resource
Usage Monitor database (`SRUDB.dat`): per-application network, CPU, disk, energy and push
notification records and network connections, with application names and users from the database's
own id map and user names from the collected SOFTWARE hive ([docs/srum.md](docs/srum.md)),
the Windows Timeline (`ActivitiesCache.db`: activities, their applications, payloads and clipboard
text, and the upload queue, with a Windows 11 database whose schema is only in its WAL read too) and
the push notification database (`wpndatabase.db`: toasts and tiles with their text, and the
applications that send them) ([docs/windows-sqlite.md](docs/windows-sqlite.md)), the WebCache
database (`WebCacheV01.dat`: every cache, history, download and DOM storage container, cookies,
HSTS entries, app cache and leak files, with damaged pages named on the events read from them)
([docs/webcache.md](docs/webcache.md)),
ETW trace logs (`*.etl`): one event per record at its own time, with self-describing (TraceLogging)
events and the kernel's process and image-load events decoded field by field, and every other
provider's events kept with their header and the reason their payload is not decoded
([docs/etl.md](docs/etl.md)), and
Outlook PST and OST files (ANSI and Unicode PSTs, OSTs with 4 KiB pages): every mail message,
appointment, contact and other item with its folder, sender, recipients, attachment names and its
submit, delivery, creation, modification and appointment times, never bodies or attachment data
([docs/pst.md](docs/pst.md)).
It records the time zone that the collected SYSTEM hive was set to, and uses it for one thing
only: converting the times that SetupAPI, the firewall log and transcripts write in local time,
which keep the time as written beside the UTC value. The analysis host's zone is never used.
Other artifacts are discovered and reported as `unsupported`.

The input can be the collection directory or the collector's ZIP of it, read in place without
extracting it: every file gets the same relative path and source ID as in the extracted directory,
so the outputs are the same ([docs/zip-input.md](docs/zip-input.md)). The DFIR collector's own
`collection_metadata.json` and `collection.log` (host, collection time, options, whether it
finished, its warnings and errors) are read into `manifest.json` and `report.md`.

It also reads an acquired disk image in place: E01, raw and split raw, VHD, VHDX and VMDK, with
GPT or MBR partitions and NTFS, FAT and exFAT volumes. Each NTFS volume's Volume Shadow Copies are
read as separate evidence instances (`p2/...` is partition 2, `p2-vss1/...` its oldest snapshot).
By default only the files WLP decodes are taken from each volume, chosen by path; nothing is
written to the image ([docs/disk-images.md](docs/disk-images.md)).

## Download

Each CI run builds the portable release, `wlp-<version>-windows-x64.zip` (one `wlp.exe`, the docs,
third-party licenses and SHA-256 sums), as the workflow artifact `wlp-windows-x64-release`, and
smoke-tests it on Windows. What is in it, how it is built and checked, what is not verified, and
how to check it on your own PC: [docs/release.md](docs/release.md).

## Usage

```
wlp timeline <input-directory | collection.zip | disk image> --out <output-directory> [options]

  --out <dir>                  output directory (required; must not exist yet or be empty)
  --workers <n>                files decoded in parallel (default: CPU count, max 16)
  --evidence-instance <label>  label stored on every event and error
                               (default: the input directory's name, or the ZIP's or
                               image's name without its extension)
  --sort-memory-mb <n>         memory for sorting before spilling to disk (default 256)
  --no-l2tcsv                  do not write timeline.l2t.csv
  --bodyfile                   also write timeline.body (TSK body file, UTC)
  --image-files <artifacts|all> from a disk image, read the files WLP decodes (default)
                               or every allocated file
  --no-vss                     from a disk image, do not read Volume Shadow Copies
  --sigma <file-or-directory>  run the Sigma rules there over the event log records
                               (repeatable); writes sigma/hits.jsonl and sigma/rules.jsonl
  -h, --help / -V, --version
```

WLP refuses (exit 64, nothing written) when the output directory is inside the input or the
other way round, when the output directory is not empty, and when the input is a live system
location: the Windows directory (`%SystemRoot%`, which holds the live logs and hives), a drive
root, a shadow-copy or device path, or the user profile root. On Linux and macOS it refuses `/`,
`/proc`, `/sys` and `/dev`. Symbolic links and other special files are recorded as `excluded` and
never followed.

### Exit status

| Status | Meaning |
|---:|---|
| 0 | Complete. Every file was decoded or classified without errors. |
| 3 | Complete, and the outputs are valid, but at least one input file failed or was only partly decoded, a directory could not be read, or a ZIP input had members that could not be read or were refused (unsafe or duplicate names), or could not be read at all, or a `--sigma` rule document is not valid Sigma. See `errors.jsonl`, `report.md` and `sigma/rules.jsonl`. |
| 2 | Failed. The outputs are not usable; `manifest.json` says `"status": "failed"` when it could be written. |
| 64 | Usage error or refused location. Nothing was written. |

## Outputs

Every file is written to a temporary name, flushed to disk and then renamed, and
`manifest.json` is written last. Before the manifest is written, WLP reads `timeline.jsonl`,
`errors.jsonl` and the exports back from disk and reconciles every file's counts; a mismatch fails
the run.

- **`timeline.jsonl`**: one event per line (schema `wlp.timeline.event/1`), sorted by time, with
  events whose time is missing or invalid last, then by file and record offset.
- **`errors.jsonl`**: one problem per line (schema `wlp.error/1`), with `severity` `error` or
  `warning`, a stable `code` such as `evtx.chunk_unreadable`, a message, and where it happened.
- **`timeline.l2t.csv`** (default; `--no-l2tcsv` turns it off): the timeline in Plaso's 17-field
  `l2tcsv` CSV, in UTC, for CSV timeline viewers. **`timeline.body`** (with `--bodyfile`): a
  Sleuth Kit body file for `mactime`, in UTC seconds. Both are derived from `timeline.jsonl`, keep
  each event's source ID, relative path and locator, and hold whole seconds only (the full time is
  kept in each row). Events without a valid time are never written as dates. See
  [docs/exports.md](docs/exports.md) for the formats, what they force, and how they were checked
  against Plaso and `mactime`.
- **`report.md`**: coverage by disposition, every file with its counts and time range, every
  error, and the scope and limits of the run.
- **`manifest.json`**: tool and decoder versions, totals, and every input file with its source ID,
  size, SHA-256, disposition, counts and first and last event times (for registry files also the
  base block, dirty state and log replay). `time_zone` holds the evidence instance's time-zone
  settings derived from collected SYSTEM hives (`derived`, `conflicting`, `incomplete` or
  `not_found`), with the hive, control set and raw values each came from. Everything that changes from
  one run to another (start and finish time, worker count, arguments, working directory, host)
  is under the `run` key; the rest is identical across runs, machines, working directories and
  worker counts.

### Analyst pivots

Each run also writes `pivots/execution.jsonl`, `logon.jsonl`, `persistence.jsonl`,
`lateral_movement.jsonl`, `powershell.jsonl` and `network.jsonl`: filtered views of the timeline,
one row per matching event, each with the timeline line it came from (number and SHA-256), its
source ID, path and locator, the rules that matched and their chosen fields. `report.md` gets a
summary and `manifest.json` the counts per rule and source. The rows are leads for an analyst,
not detections. Every rule, its public sources and the evidence it was tested on are in
[docs/pivots.md](docs/pivots.md).

### Sigma rules

With `--sigma <rules>` (a rule file or directory, repeatable), WLP runs the user's Sigma rules over
the event log records of the timeline, offline. `sigma/hits.jsonl` has one row per rule and
matching event, with the timeline line it came from (number and SHA-256), its source and locator;
`sigma/rules.jsonl` lists every rule document as `evaluated`, `unsupported` (with the reason),
`invalid` or `not_applicable`, with its hits and candidate events. Log sources and field names
follow SigmaHQ's pySigma pipelines (Sysmon, and Security 4688 and 4689 for process rules). The
hits were compared with Zircolite, Chainsaw and Hayabusa on SigmaHQ's rules and 278 public attack
logs; every difference is explained in [docs/sigma.md](docs/sigma.md).

### Identity and location of every event and error

Every event and error carries `source.source_id`, `source.relative_path` (with `/` separators),
`source.evidence_instance` and `source.artifact` (`evtx`, `mft`, `usn`, `registry_hive`, `prefetch`, `lnk`, `jump_list`, `recycle_bin`, `pca`, `setupapi`, `firewall_log`, `powershell_transcript` or `defender_detection`). The source ID is `wlp-src-` followed by 16 hex
digits of SHA-256 over the relative path and the file's SHA-256, so it is stable across runs and
machines and changes when the content does. EVTX events carry `locator.chunk_number`,
`locator.file_offset` (the byte offset of the record in the file) and `locator.record_number`;
`$MFT` events carry `locator.file_offset`, `locator.mft_entry` and `locator.mft_sequence` (the
file's base record reference). USN events carry `locator.file_offset` and `locator.usn` (the
record's USN). Registry events carry `locator.file_offset` and `cell_offset` of the key and
`image` (`primary`, or `recovered` after log replay). Prefetch, LNK, jump list and Recycle Bin
events carry `locator.item` (the event's position in its file) and, where the record has one,
`file_offset`, a DestList entry number or a custom jump list category and link index. The text logs
carry `locator.line` and the line's `file_offset`, Defender events the offset, set and value
number of the value the time came from. Errors carry whatever part of that is known.

### Times

For EVTX, `time` comes from `System/TimeCreated/@SystemTime` and `written_time` from the record
header. For `$MFT`, each event is one distinct time of a `$STANDARD_INFORMATION` or `$FILE_NAME`
attribute, with MACB flags ([docs/mft.md](docs/mft.md)).
Both keep the full 100 ns FILETIME precision, as text (`2019-03-08T20:26:17.2354058Z`, always
UTC) and as the raw FILETIME integer. `status` is `valid`, `missing` (no such field) or `invalid`
(present but not a usable time; a zero FILETIME counts as invalid, with `reason: "unset"`), so a
missing time is never shown as a real one. For USN records, `time` is the record's
TimeStamp, with the same statuses (V4 range records have no time and are `missing`); FILETIMEs
that are zero, negative or past the year 9999 are `invalid` and keep the raw value. A time a log
wrote in local time is converted to UTC with the collection's SYSTEM hive zone and keeps `raw` and
`local` (wall clock, UTC offset, daylight saving, zone name); with no zone to use it has status
`local` and is left out of the UTC exports ([docs/text-logs.md](docs/text-logs.md#local-times)).
The analysis host's time zone is never used.

### File dispositions

| Disposition | Meaning |
|---|---|
| `parsed_with_events` | Decoded without errors, events written. |
| `parsed_no_events` | Decoded without errors, no records in it (for `$MFT`: no `$SI` or `$FN` attribute; registry transaction logs add no events of their own). |
| `partial` | Decoded, events written, but some chunks or records could not be read (see errors). |
| `failed` | Recognised as one of the decoded artifact types, but nothing could be decoded (for a registry transaction log: its base block is invalid). In a ZIP input also a member that is encrypted, uses a compression method other than Stored, Deflate or Deflate64, or cannot be decompressed. |
| `unsupported` | Not an artifact type this version decodes; an old-format (Windows XP to 8.0) or orphan registry transaction log; or a file named like a Prefetch, jump list, Recycle Bin or PCA file whose content is not that format (the reason says which). |
| `excluded` | Symbolic link or special file; not read. Also a file whose name ends `.PARTIAL-DO-NOT-USE`, the mark a collector gives a copy that failed part-way: it is hashed but not decoded, because its signature may be intact while its contents are cut short, and a warning `input.partial_copy_excluded` in `errors.jsonl` names it. In a ZIP input also a member whose name is not a safe relative path (`..`, absolute, drive letter) or repeats another member's path. |
| `not_run` | Not processed because the run stopped early. |

### Event fields (EVTX)

`event` holds the `System` fields (`provider`, `event_id`, `level`, `channel`, `computer`,
`event_record_id`, ...), `payload` (every `EventData`/`UserData` value in order, as
`{path, name, value}`, so repeated and unnamed values are kept), and `elements`, the whole event
XML as `[path, {attributes}, text]` triples. `notes` lists anything WLP noticed about the record,
such as a chunk checksum mismatch.

### USN journal input

A file is read as a USN journal when its name is `$J`, a bare `$UsnJrnl` (how some collectors
name a raw copy of the `$J` stream), or `$UsnJrnl` or `UsnJrnl` followed by `:`, `_`, `.` or `-`
and `$J` or `J` (also with `%3A` and `%24` as collection tools write them; case is ignored). The
`$Max` stream under the same spellings (`$UsnJrnl_$Max`, `$UsnJrnl:$Max`, `$Max`) holds the
journal's ID and size limits and no records, so it is reported as `unsupported` by name. The leading sparse zeros are skipped and counted. V2 and V3 records become
events; V4 range records become events with their extents and no time. Damage is reported with
its offset (`usn.unreadable_bytes`, `usn.truncated_record`) and the records around it are still
decoded.

Each event's `usn` object holds `record_version`, `usn`, `reasons` (names) and `reason_flags`,
`source_info`, `file_name`, `file_reference` and `parent_reference` (`entry`, `sequence` and
`raw`), `file_attributes`, `security_id` and `path`. `notes` says when a journal's USNs are not
equal to the file offsets (a collector trimmed the sparse start; the difference is constant).

Paths: a journal is paired with the one `$MFT` (by name: `$MFT` or `%24MFT`, or `MFT` or `*.mft` with a `FILE` record header in its first 64 KiB, the same rule as [$MFT detection](docs/mft.md#which-files-are-decoded)) in the
nearest directory at or above it, skipping a final `$Extend`, within the same input. Each
record's parent reference is followed through that `$MFT` to the volume root, and
`path.full_path` is the parent's path joined with the record's name, such as
`\Windows\WindowsUpdate.log`. `path.status` says how far that went:

| Status | Meaning |
|---|---|
| `resolved` | Every directory up to the root matched the reference, sequence number included. |
| `parent_reused` | A directory's MFT record now holds something else (sequence number differs). |
| `parent_unreadable` | A directory's MFT record is missing, zeroed or damaged. |
| `parent_not_directory` | A reference points at a record that is not a directory. |
| `parent_name_unavailable` | A directory has no usable file name. |
| `loop`, `too_deep` | The parent chain loops or is deeper than 1,024 levels. |
| `no_mft` | No `$MFT` was collected with the journal. |
| `mft_ambiguous` | More than one `$MFT` is equally near; none is guessed (warning `usn.mft_ambiguous`). |
| `mft_unreadable` | The paired `$MFT` could not be read (warning `usn.mft_unreadable`). |
| `not_ntfs_reference` | A V3 reference too large for NTFS (for example ReFS); not looked up. |

An unresolved path keeps what is known: `<unresolved:ENTRY-SEQ>\rest`. A path is where the parent
directory was when the `$MFT` was collected, not necessarily when the record was written. Paths
come from the same resolver as the `$MFT`'s own events, so a directory has the same path in both.
The paired `$MFT` is also decoded as an artifact of its own.

## Building

Rust 1.97.0 (pinned in `rust-toolchain.toml`).

```
cargo build --release                                       # host
cargo build --release --target x86_64-pc-windows-msvc       # on Windows
cargo build --release --target x86_64-pc-windows-gnu        # cross-build from Linux (MinGW-w64)
```

Windows builds link the C runtime statically, so `wlp.exe` imports only Windows system DLLs.

## Testing

```
cargo test                                        # unit tests and synthetic CLI tests
scripts/fetch-samples.sh .samples                 # pinned public samples, SHA-256 checked
WLP_SAMPLES=.samples cargo test -- --include-ignored
scripts/fetch-samples.sh .usn-samples/fetched tests/fixtures/usn-samples.lock
scripts/prepare-usn-samples.sh .usn-samples/fetched .usn-samples/tree   # needs qemu-img and icat
WLP_USN_SAMPLES=.usn-samples/tree cargo test --test usn_samples -- --include-ignored
scripts/fetch-samples.sh .samples-registry tests/fixtures/registry-samples.lock
WLP_SAMPLES=.samples WLP_REGISTRY_SAMPLES=.samples-registry cargo test --test registry_samples -- --include-ignored
scripts/fetch-samples.sh .samples-shell tests/fixtures/shell-samples.lock
WLP_SHELL_SAMPLES=.samples-shell cargo test --test shell_samples -- --include-ignored
scripts/fetch-samples.sh .samples-logs tests/fixtures/logs-samples.lock
WLP_LOGS_SAMPLES=.samples-logs cargo test --test logs_samples -- --include-ignored
scripts/fetch-samples.sh .samples-browser tests/fixtures/browser-samples.lock
WLP_BROWSER_SAMPLES=.samples-browser cargo test --test browser_samples -- --include-ignored
scripts/fetch-samples.sh .samples-srum tests/fixtures/srum-samples.lock   # needs 7z
WLP_SRUM_SAMPLES=.samples-srum cargo test --test srum_samples -- --include-ignored
scripts/fetch-samples.sh .samples-winact tests/fixtures/winact-samples.lock
WLP_WINACT_SAMPLES=.samples-winact cargo test --test winact_samples -- --include-ignored
scripts/fetch-samples.sh .samples-etl tests/fixtures/etl-samples.lock
WLP_ETL_SAMPLES=.samples-etl cargo test --test etl_samples -- --include-ignored
scripts/fetch-samples.sh .samples-image tests/fixtures/image-samples.lock
WLP_IMAGE_SAMPLES=.samples-image cargo test --test image_samples -- --include-ignored
tools/sigma-eval/run-references.sh target/release/wlp .sigma-eval   # Sigma vs Zircolite, Chainsaw, Hayabusa (Linux x64)
scripts/fetch-samples.sh .samples-pst tests/fixtures/pst-samples.lock
python3 -I tools/pst-eval/mutate.py .samples-pst .samples-pst-mutated 12
WLP_PST_SAMPLES=.samples-pst WLP_PST_MUTATED=.samples-pst-mutated cargo test --test pst_samples -- --include-ignored
```

`.github/workflows/disk-image.yml` builds disk images from the pinned samples and checks image
runs against the Sleuth Kit, libvshadow, Plaso's `image_export` and, on a Windows runner, a VHDX and
shadow copy Windows made itself ([docs/disk-images.md](docs/disk-images.md#how-it-is-verified)).

Write and finalization failures are tested by running out of disk space for real: the output goes
to a dedicated small volume (a 64 MiB NTFS VHD on Windows, a 64 MiB tmpfs on Linux), and the test
finds a run that fails in each write phase (see [docs/verification.md](docs/verification.md#disk-full)):

```
WLP_SMALL_VOLUME=/mnt/wlp-small WLP_PIVOT_SAMPLES=.samples-pivots cargo test --test disk_full -- --include-ignored --nocapture
```

`.github/workflows/ci.yml` runs these on Linux and natively on Windows, plus the comparisons in
[docs/verification.md](docs/verification.md), and builds and smoke-tests the release zip.

## Documents

- [docs/decoder-evaluation.md](docs/decoder-evaluation.md): why the EVTX decoder is the Rust `evtx` crate.
- [docs/mft.md](docs/mft.md): `$MFT` input: detection, events, times, paths, damage handling, memory.
- [docs/usn-decoder-evaluation.md](docs/usn-decoder-evaluation.md): why the USN decoder is `sootmark-usn`.
- [docs/registry.md](docs/registry.md): registry hives, log replay, the evidence time zone, and their verification.
- [docs/exports.md](docs/exports.md): the l2tcsv and body file exports, their references and their verification.
- [docs/shell-artifacts.md](docs/shell-artifacts.md): Prefetch, LNK, jump lists and the Recycle Bin: detection, events, the decoder fixes, and their verification against Plaso and Eric Zimmerman's tools.
- [docs/shell-decoder-evaluation.md](docs/shell-decoder-evaluation.md): why those decoders are the `sootmark-*` crates.
- [docs/text-logs.md](docs/text-logs.md): PCA, SetupAPI, the Windows Firewall log, PowerShell transcripts and Defender detection history: why WLP reads them itself, local time conversion, and their verification against Plaso and a second reference.
- [docs/browser.md](docs/browser.md): Chromium-family and Firefox databases: what is read, time encodings, write-ahead logs and hot journals, and their verification against Plaso and Hindsight.
- [docs/srum.md](docs/srum.md): the SRUM database: why the ESE reader is `sootmark-ese`, what is read, times, names from the SOFTWARE hive, ESE logs, and the verification against Plaso, dissect.esedb and SrumECmd.
- [docs/windows-sqlite.md](docs/windows-sqlite.md): the Windows Timeline and push notification databases: what is read, times (handler times are UTC), write-ahead logs, Plaso's quirks, and the verification against Plaso and dissect.
- [docs/webcache.md](docs/webcache.md): `WebCacheV01.dat`: tables and times, dirty and damaged databases, and the verification against Plaso, dissect.esedb and libesedb.
- [docs/etl.md](docs/etl.md): ETL trace logs: why WLP has its own reader, the source of every structure, times, what is decoded and what is not and why, damage, and the verification against dissect.etl, etl-parser and Windows' tracerpt.
- [docs/sigma.md](docs/sigma.md): Sigma rules: outputs, field names, matching, log sources, and the comparison with Zircolite, Chainsaw and Hayabusa.
- [docs/pst.md](docs/pst.md): Outlook PST and OST files: the decoder and its patch, what is read, events, damaged and encrypted stores, and the verification against libpff and libpst.
- [docs/zip-input.md](docs/zip-input.md): reading a collection's ZIP in place, and the collector's metadata and log.
- [docs/disk-images.md](docs/disk-images.md): disk images and Volume Shadow Copies: formats, names and evidence instances, which files are read, limits, and the verification against the Sleuth Kit, libvshadow, Plaso and Windows.
- [docs/samples.md](docs/samples.md): sample provenance, hashes and redistribution terms.
- [docs/verification.md](docs/verification.md): what was checked, how, the results, and what is not verified.
- [docs/release.md](docs/release.md): the portable Windows x64 release zip: contents, build, checks, and a check to run on your own PC.
