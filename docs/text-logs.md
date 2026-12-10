# PCA, SetupAPI, Windows Firewall log, PowerShell transcripts and Defender detection history

WLP reads five more Windows sources: the Program Compatibility Assistant's text databases,
SetupAPI's device installation logs, the Windows Firewall log, PowerShell transcripts and
Microsoft Defender's DetectionHistory files. Three of them record local time with no zone; WLP
converts those times with the collection's own time zone (below). The samples are listed in
[samples.md](samples.md#pca-setupapi-firewall-log-transcript-and-defender-samples).

## Why WLP has its own readers

Two public Rust crates cover these formats, and both were tested before any reader was written:

| Crate | Covers | Why it is not the decoder |
|---|---|---|
| sootmark-winlogs 0.4.1 | PCA, SetupAPI, W3C logs (the firewall log), PowerShell transcripts | It turns an impossible date into a real one: `2023-02-30` becomes 2 March (pinned by `sootmark_winlogs_rolls_an_impossible_date_over` in `tests/logs_samples.rs`), so a damaged or forged time would look genuine. It also reads none of the museum's PcaGeneralDb lines (UTF-16LE with no byte order mark; below). |
| sootmark-defender 0.2.0 | Defender DetectionHistory | It reads a threat tracking value of type 7 as 5 bytes (as dtformats documents it), which is wrong for at least one public file (below), and loses that file's tracking data. |

So the readers are WLP's own (`src/artifacts/pca.rs`, `setupapi.rs`, `firewall.rs`,
`transcript.rs`, `defender.rs`, with shared text handling in `text.rs`), and both crates are kept
as a test-only second reference (`[dev-dependencies]`, pinned with `=`); they are not in
`wlp.exe`.

## What WLP recognises

| Artifact | Recognised by | Time |
|---|---|---|
| `pca` | the name `PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt` or `PcaGeneralDb1.txt` (any case) and a first line of that file's shape (`path\|YYYY-MM-DD HH:MM:SS.mmm`, or eight `\|`-separated columns starting with a time). A file with that name and other content is `unsupported`, with the reason | UTC ([Andrea Fortuna](https://andreafortuna.org/2026/03/19/windows11-pca-artifact/); Plaso's `winpca` parser reads it as UTC too) |
| `setupapi` | a first line `[Device Install Log]` ([Microsoft: Format of a Text Log Header](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/format-of-a-text-log-header)), whatever the file is called | local |
| `firewall_log` | only `#` lines before `#Software: Microsoft Windows Firewall` within the first six lines | local, or UTC when the log says `#Time Format: UTC` |
| `powershell_transcript` | a line of 22 asterisks, then a line containing `PowerShell`, then a line ending `: ` and 14 digits (`Start time: yyyyMMddHHmmss` in any language) | local |
| `defender_detection` | the UTF-16LE string `Magic.Version:1.2` at offset 0x30 ([libyal dtformats](https://github.com/libyal/dtformats/blob/main/documentation/Windows%20Defender%20scan%20DetectionHistory%20file%20format.asciidoc)) | UTC (FILETIME) |

Text files are read as UTF-8 (a byte order mark is skipped) or UTF-16LE: with the `FF FE` mark,
or without one when the first 32 code units are ASCII characters each followed by a zero byte.
The DFIR Artifact Museum's `PcaGeneralDb0.txt` and `PcaGeneralDb1.txt` are written that way.
Bytes that are not valid in the encoding become U+FFFD, and a warning `text.invalid_encoding` says
how many.

## Events

Every event carries a body under the artifact's name with a `kind`, and `locator.line` and
`locator.file_offset` (the line's first byte) for the text logs, or the file offset, set and value
number of the Defender value the time came from. `locator.item` numbers the file's events and is
the sort tiebreak.

| Artifact | `kind` | Time | Body |
|---|---|---|---|
| `pca` | `app_launch` | the launch time in `PcaAppLaunchDic.txt` | path, the time as written |
| `pca` | `general_db` | the record time in `PcaGeneralDb0/1.txt` | run status, path, description, vendor, version, program ID, exit code (Plaso's column names); a line with more than eight columns keeps the rest in the exit code, with a note; fewer is an error `pca.malformed_line` |
| `setupapi` | `section_start`, `section_end` | a section's start and end time | title, exit status, both times as written, first and last line, number of body lines, the log header |
| `setupapi` | `boot_session` | `[Boot Session: <time>]` | the log header |
| `firewall_log` | `connection` | the `date` and `time` columns | every column the `#Fields` line names (the 17 of version 1.5 when there is none), `-` as null, and the action |
| `powershell_transcript` | `transcript_start` | `Start time:` | user, RunAs user, configuration name, machine, host application, process ID, the version table, and a summary of the text up to the next block: its line count and the lines that begin with a PowerShell prompt (`PS <path>> `), at most 200 |
| `powershell_transcript` | `command_start` | `Command start time:` (written with `-IncludeInvocationHeader`) | the session's header fields and the summary of the command's text |
| `powershell_transcript` | `transcript_end` | `End time:` | the session's header fields |
| `defender_detection` | `initial_detection`, `last_status_change`, `remediation` | resource-set values 18, 6 and 20 (a zero remediation time gives no event) | the threat name, identifier and category, the detection GUID, every resource (type, location, tracking data, the three user and process values), every value of the threat set by index, and a note that dtformats marks these three meanings unconfirmed (named as Plaso names them) |
| `defender_detection` | `tracking_start` | each resource's `ThreatTrackingStartTime` | as above |

A time that is not a real date or time of day (30 February, a 60th second) is `invalid`, with the
text kept; it is never rolled over. The SetupAPI layout Microsoft documents on
["Format of a Text Log Section"](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/format-of-a-text-log-section)
(`>>>  <time>: Section start`, `<<<  [<time>: Section end]`, `<<<  [Exit Status(0x00000000)]`,
with an OS version 6.0 example header) differs from the one in every public sample
(`>>>  Section start <time>`, `<<<  Section end <time>`, `<<<  [Exit status: SUCCESS]`); WLP reads
both. A section with neither time gives a warning, not an event.

The PowerShell transcript layout is PowerShell's own:
[MshHostUserInterface.cs](https://github.com/PowerShell/PowerShell/blob/master/src/System.Management.Automation/engine/hostifaces/MshHostUserInterface.cs)
writes the prologue, the command header and the epilogue with `DateTime.Now` (local time), and
[InternalHostUserInterfaceStrings.resx](https://github.com/PowerShell/PowerShell/blob/master/src/System.Management.Automation/resources/InternalHostUserInterfaceStrings.resx)
holds the labels. Windows PowerShell 5.1 translates them (Plaso's German sample has `Startzeit`,
`Benutzername`), so WLP reads the header by position, not by label.

## Local times

SetupAPI logs, the firewall log (`#Time Format: Local`, which is what Windows writes) and
PowerShell transcripts record wall-clock time with no zone. As Brenda decided, WLP converts them
with the time zone in the same collection's SYSTEM hive (`src/localtime.rs`, using Microsoft's
`TIME_ZONE_INFORMATION` rule: UTC = local time + bias), and keeps on each event the time as
written, the wall clock, the UTC offset used, whether daylight saving time applied, and the zone
name. Registry hives are read first, so the zone is known before the logs are.

With no SYSTEM hive in the input, or one whose zone cannot be derived, the time keeps
`status: "local"` with the reason; it is in `timeline.jsonl` but in neither UTC export (counted as
`local_time_not_converted` in `manifest.json`). The analysis host's zone is never used and no zone
is guessed. A firewall log with no `#Time Format` line is treated the same way: it does not say
what its times are. The conversion uses the rule the hive holds when collected; the
`Dynamic DST` history in SOFTWARE is not read, so a year in which the zone followed another rule
(US zones before 2007, for example) is converted with the collected rule. The hour skipped when
daylight saving time starts and the hour repeated when it ends are converted and carry a note.

## Analyst pivots

Three of these feed the pivots ([pivots.md](pivots.md)): `execution.pca_app_launch` (every
`PcaAppLaunchDic.txt` entry), `powershell.transcript_command` (transcript and command starts, with
the prompt lines) and `network.firewall_log_connection` (every firewall log line). PcaGeneralDb
lines, SetupAPI sections and Defender detections stay in the timeline only: no public source gives
the meaning of the PcaGeneralDb columns, and the six pivots have no place for device installs or
antivirus detections.

## How it is checked

| Check | Where | Result on the pinned samples |
|---|---|---|
| Inputs written here: impossible dates in all four text logs, a firewall log with a `pid` column, `#Time Format: UTC` and none, PowerShell 7 and minimal transcripts, Microsoft's documented SetupAPI form, a DetectionHistory file built value by value and a copy cut short, files named like PCA databases with other content | `tests/text_logs.rs` | events, times, dispositions and error codes as written |
| Exact counts on the 30 public samples, times converted with the SYSTEM hive's zone (US Eastern), identical output on a second run, inputs unchanged | `tests/logs_samples.rs` (needs `WLP_LOGS_SAMPLES`) | 877 log events (238 PCA, 542 SetupAPI, 15 firewall, 5 transcript, 77 Defender), 0 errors, 0 warnings |
| The same samples without the SYSTEM hive | `tests/logs_samples.rs`, and in CI with `tools/verify_output.py` and `verify_exports.py` | 562 local times stay local and are in neither export; PCA and Defender (UTC) are unchanged |
| Independent re-read (Python, no WLP code): each text event's line starts at its byte offset and holds the time as written, whose digits give the wall clock, which minus the stated UTC offset is the event's FILETIME; each Defender time is the FILETIME in its value | `tools/verify_output.py` | 0 problems; a time shifted by one second or a locator moved by one line is reported |
| Plaso 20261027's l2tcsv, every row on both sides accounted for | `tools/export-eval/plaso_compare.py` (`logs`), expectations in `tests/fixtures/plaso-l2tcsv-expected.json` | 618 rows equal; 259 rows only in WLP, all in the explained categories below; none only in Plaso |
| The sootmark crates, item by item | `second_reference_sootmark_crates_agree` in `tests/logs_samples.rs`, expectations in `tests/fixtures/logs-reference-expected.json` | 667 items equal; 190 only in WLP, explained below; none only in the crates (SetupAPI boot sessions are not compared: the crate has no such item) |
| Exports read back, and the body file by TSK `mactime` and Plaso's bodyfile parser | `tools/verify_exports.py`, `tools/export-eval/mactime_check.py`, `plaso_bodyfile_check.py` | every row and line accounted for |
| Native Windows (MSVC and the Linux cross-build) equals Linux | `tools/compare_runs.py` in the Windows CI job | equal outputs, run metadata excluded |

Plaso runs once per parser with `--timezone America/New_York` (the zone of the SYSTEM hive in the
samples) and `psort -a`, so no row is deduplicated away.

### Differences from Plaso, all explained

- **Plaso reads nothing from its own firewall test log.** Its firewall plugin checks for the
  literal `#Software: Microsoft Windows Firewall ` with a trailing space (`VERIFICATION_LITERALS`
  in `plaso/parsers/text_plugins/winfirewall.py`), and `test_data/windows_firewall.log` has no
  space there. CI runs Plaso on the file and requires no row, then on a copy with the space added,
  whose 15 rows all equal WLP's.
- **Plaso skips the museum's PcaGeneralDb files** (176 lines): they are UTF-16LE with no byte
  order mark, and Plaso's DSV parser picks UTF-16 only from a mark (`_CheckForByteOrderMark` in
  `dsv_parser.py`), without a warning.
- **Plaso stops early in one Defender file.** In `FDC89D27-...` a tracking value of type 7 holds a
  32-bit size and 375 bytes of `TTData={...}` text. Plaso, like dtformats and sootmark-defender,
  reads type 7 as 5 bytes, misreads the next key size as 1,952,531,544 and stops ("Unable to map
  threat_tracking_value data at offset: 0x000002a7"), so it writes no row for the file.
- **Plaso 20261027 writes one Defender time per detection**, `Recorded Time`, from the threat
  tracking data, merging every resource's data so the last resource wins. WLP also writes the
  three resource times (47 rows; Plaso's main branch, commit `34d63daa`, has added them) and the
  tracking start of every earlier resource (13 rows).
- **Transcript end times** (1 row): Plaso's source says `TODO: handle footer with end time`.
- **The last block of the German transcript** (1 row): it has no closing separator line, and
  Plaso writes a block only when it reads the separator after it.
- **SetupAPI boot sessions** (20 rows): Plaso's grammar reads `[Boot Session: <time>]` lines and
  writes no event for them.

### Differences from the second reference, all explained

- The 176 museum PcaGeneralDb lines: sootmark-winlogs does not detect UTF-16LE without a mark
  either, and reports every line as malformed.
- `FDC89D27-...`: sootmark-defender stops at the type 7 value ("tracking data: a key past the
  end"), so it has no tracking start time for that file (1 item).
- 13 Defender times of earlier resources: like Plaso, the crate keeps one value per time, from the
  last resource that has it.

## Not verified

- **A firewall log with a `pid` column**: no public sample was found, so it rests on the synthetic
  test only.
- **PowerShell 7 transcripts and languages other than English and German**: synthetic tests only.
  Plaso 20261027 wrote no row for the synthetic PowerShell 7 transcript, nor for a copy whose first
  line was changed to `Windows PowerShell transcript start`; the cause was not investigated.
- **SetupAPI logs in Microsoft's documented form**: synthetic test only (no public sample).
- **The meaning of Defender resource values 6, 18 and 20**: dtformats marks it unconfirmed; WLP
  names them as Plaso does and says so on each event. Severity, status and the other threat-set
  integers are kept by index, not named.
- **PCA**: the UTC reading rests on Plaso and one write-up; the PcaGeneralDb column names are
  Plaso's, not a specification's. Fortuna's write-up says the launch dictionary records programs
  launched through Explorer only.
- **Time zones that changed rules**: converted with the rule the SYSTEM hive holds; `Dynamic DST`
  is not read.
- **No Eric Zimmerman tool was run on these formats**; the second reference is the sootmark crates.
  They come from the same publisher as the Prefetch, LNK and Recycle Bin decoders, so they are a
  second implementation, not an independent project.
