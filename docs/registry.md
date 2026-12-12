# Registry hives, transaction-log replay and the evidence time zone

`wlp timeline` decodes collected registry hives (SYSTEM, SOFTWARE, SAM, SECURITY, NTUSER.DAT,
UsrClass.dat, Amcache.hve and any other file in the `regf` format) together with the `.LOG`,
`.LOG1` and `.LOG2` transaction logs collected beside them. It writes one `key_last_write` event
per key, reports what the logs did, and records the time zone that the collected SYSTEM hive
says the machine was set to. This page covers the design, the checks, the results and what is
not verified.

Decoder: [notatin](https://github.com/strozfriedberg/notatin) 1.0.1 (vendored with one change, see Events), pinned to git commit
`ae3a70611bc37b2ca04637671ceb14ccab9d5a87` (the crates.io release 1.0.1 does not build; see
[dependency-proof-mft-registry.md](dependency-proof-mft-registry.md) for why notatin and not a Go
library). Neither notatin nor any other candidate flags structural corruption on its own, so
WLP adds its own checks (below).

## Inputs and dispositions

A file is a hive or log when it starts with the `regf` signature; the file name does not
matter. Its base block (file type at offset 28) says what it is:

| Kind | How WLP treats it | Disposition |
|---|---|---|
| Primary file (type 0) | Decoded; logs in the same directory whose names are the hive's name plus `.LOG`, `.LOG1` or `.LOG2` (any letter case) are paired with it | `parsed_with_events`, or `partial` with errors |
| New-format log (type 6, Windows 8.1 and later) paired with a hive | Replayed into the hive in memory when the hive is dirty | `parsed_no_events` (applied, not needed, or empty); `failed` when its base block checksum is wrong |
| Old-format log (types 1 and 2, Windows XP to 8.0) | **Not replayed**: no candidate decoder replays this format. If the hive is dirty, a warning `registry.log_old_format_not_applied` on the log and an error `registry.dirty_hive_not_recovered` on the hive | `unsupported` |
| Log with no hive beside it | Not decoded | `unsupported` |
| Too short for a base block, or unknown file type | Error `registry.base_block_unreadable` | `failed` / `unsupported` |

A file without the signature (for example yarp's `TruncatedHiveBin`, a lone 1 KiB hive bin) is
`unsupported`. A dirty hive is never reported as a clean success: if nothing could be applied it
gets the error `registry.dirty_hive_not_recovered` and the disposition `partial`.

The input is never modified. The logs are read into memory and handed to the decoder, which
applies them to its in-memory copy of the hive; the input tree's hashes and modification times
are compared before and after every test run.

## Log replay

WLP builds its own replay plan from the files before the decoder runs, following the rules of
the format specification (Suhanov) as notatin implements them:

- The hive is dirty when its primary and secondary sequence numbers differ or its base block
  checksum is wrong.
- Logs are taken in order of their base block sequence number. A log is used when its sequence
  number is at least the hive's secondary sequence number and continues the previous log.
- Every `HvLE` entry is checked: both Marvin32 hashes (seed `0x82EF4D887A4E55C5`), its size,
  the hive-bins size being a multiple of 4096 and the sequence numbers being consecutive.
  Entries older than the hive are skipped. Replay stops at the first bad entry, as Windows does.
- A log also holds old entries that were already applied (the specification's log entry note 4),
  so an entry whose sequence number is not above the last one applied marks the end of the
  log's new entries. Replay stops there with no warning, and the log's `detail` in the manifest
  says so. A jump forward (entries missing) is still `registry.log_entry_sequence_gap`.
- A log whose base block checksum is wrong, an old-format log, and an inconsistent log are never
  passed to the decoder. Only the bytes up to the last usable entry are passed.

The decoder reports the sequence number it reached; WLP compares it with its own plan and
reports `registry.replay_accounting_mismatch` if they differ. In the manifest each hive has
`log_replay`:

| `log_replay` | Meaning |
|---|---|
| `applied` | Every usable entry was applied. |
| `partly_applied` | Replay stopped at a bad entry (hash mismatch, gap, bad size). Each bad entry is a warning on its log with the entry's file offset. A torn last entry is normal after a crash, and the hive is then in the state Windows itself would load, so this is a warning, not an error. |
| `not_applied` | The hive is dirty and nothing could be applied (error `registry.dirty_hive_not_recovered`). |
| `not_needed` | The hive is not dirty; logs were present but not used. |
| `none` | No logs and not dirty. |

Events from a replayed hive have `locator.image: "recovered"`; their `file_offset` is the offset
the key would have in the recovered hive. Events from a hive read as collected have
`image: "primary"`, and their `file_offset` points at the key's `nk` cell in the input file.

## Events

One event per key, `registry.event_type: "key_last_write"`, with `time` the key's last-write
FILETIME (UTC, full 100 ns precision; a zero or out-of-range value is `status: "invalid"` with
the raw value, and the event is placed after all timed events). Every event carries
`source.source_id`, `source.relative_path`, `source.evidence_instance`, `source.artifact`
(`registry_hive`) and `locator` (`file_offset`, `cell_offset`, `image`). The `registry` object
holds `key_path` (full path below the root key, `""` for the root), `key_name`, `name_status`
(`valid`, or `past_cell` when the name runs past the end of the key's cell: the bytes shown are
not a reliable name, and the error `registry.key_name_past_cell` has the same offset),
`path_status` (`valid`, `name_past_cell` for that key, or `ancestor_name_past_cell` for every key
below it, whose `key_path` contains the unreliable name), `root_key_name`,
`hive_file_name` (from the base block), `subkey_count`, `value_count`, `flags`, and every value
with `name`, `type`, `type_code`, `size`, `data_length`, `data_sha256`, `data_hex` (the first
4,096 bytes) and `data` (interpreted: number, text or list of text).

`data_length`, `data_sha256` and `data_hex` cover every byte the value's declared size gives, for
every type. A REG_DWORD, REG_DWORD_BIG_ENDIAN or REG_QWORD whose declared size is not the 4 or 8
bytes its type needs gets no `data` number and a note saying what was declared; its bytes are all
kept. The pinned notatin commit cut such a value to the size of its type (an 8-byte REG_DWORD lost
its last 4 bytes), so WLP builds from `vendor/notatin`, the commit's source with
`vendor/notatin.patch`, which returns the data whole. `scripts/check-vendor.sh` (run in CI) fetches
the commit, applies the patch and requires the result to equal the vendored copy. yarp returns the
whole data too (`data_raw`), and `yarp_check.py` compares every value's length and SHA-256 with it.
yarp's `data()` gives no number for such a value either; regipy (c6de929) gives the number in its
first 4 bytes. Plaso's `NTUSER-WIN7.DAT` sample has three such values (`lParam` under
`Software\Microsoft\Windows\CurrentVersion\Group Policy\History\<GUID>\0`, 8 zero bytes each),
and `tests/registry_samples.rs` checks that all 8 bytes of each are kept.

The values of the keys analysts look at most (ShimCache, Amcache, BAM and DAM, UserAssist,
autostarts, shellbags, services, USB devices) are also decoded into their own events, one per time
they hold, with a `registry.event_type` other than `key_last_write`. Those events, their sources
and their checks against Plaso and regipy are in [registry-artifacts.md](registry-artifacts.md).

Out of scope in this release: deleted keys and values (not recovered), security descriptors and
class names (not output), and value last-write times (the format has none).

## Structural checks WLP adds

| Code | Severity | What |
|---|---|---|
| `registry.base_block_checksum_mismatch` | warning | XOR-32 checksum of the base block is wrong (the hive is then treated as dirty) |
| `registry.unexpected_version`, `registry.header_inconsistent` | warning | Version or header fields outside what Windows writes |
| `registry.hive_bins_size_invalid`, `registry.hive_truncated` | error | Hive-bins size not a multiple of 4096, or the file shorter than the base block says |
| `registry.hive_bin_invalid`, `registry.cell_invalid` | error | A hive bin without its signature or with a wrong offset or size; a cell that runs past its bin |
| `registry.root_unreadable`, `registry.hive_unreadable` | error | The decoder cannot read the root key or the hive |
| `registry.subkeys_unreadable`, `registry.values_unreadable` | error | A key declares more subkeys or values than can be read; what is missing is not in the timeline |
| `registry.key_name_past_cell` | error | A key name runs past the end of its cell (the decoder returns a garbled name); the key's event has `name_status: "past_cell"` and the keys below it `path_status: "ancestor_name_past_cell"` |
| `registry.subkey_count_mismatch`, `registry.duplicate_subkey`, `registry.subkey_order`, `registry.parent_mismatch` | warning | Subkey lists that disagree with the key, list a name twice, are out of order, or keys whose parent pointer is wrong |
| `registry.decoder_warning` | warning | Anything else the decoder logged about a key or value |
| `registry.log_invalid` | error | A log's base block checksum is wrong |
| `registry.log_entry_hash_mismatch`, `registry.log_entry_invalid`, `registry.log_entry_sequence_gap` | warning | Why replay stopped in a log |
| `registry.log_old_format_not_applied` | warning | Old-format log of a dirty hive, not replayed |
| `registry.dirty_hive_not_recovered` | error | Dirty hive read as collected |
| `registry.log_name_mismatch` | warning | A paired log's base block names a different hive file |
| `registry.replay_accounting_mismatch` | error | The decoder's replay result differs from WLP's plan |
| `registry.time_zone_not_derived` | warning | A SYSTEM hive whose time-zone settings could not be derived |
| `wlp.decoder_panic` | error | The decoder panicked; caught, the hive is `failed` or `partial` |
| `registry.artifact_unparsed` | warning | Value data a value parser could not read; see [registry-artifacts.md](registry-artifacts.md) |
| `registry.artifact_missing_value` | warning | A `BagMRU` key's `MRUListEx` names a number with no value |

## The evidence time zone

All WLP times are UTC. The time zone is recorded, and applied only to convert the times that
SetupAPI logs, the Windows Firewall log and PowerShell transcripts write in local time
([text-logs.md](text-logs.md#local-times)); it is never taken from the analysis host. For every hive that has a `Select` key or `ControlSetNNN\Control\TimeZoneInformation`
keys (a SYSTEM hive), WLP takes the control set named by `Select\Current`, reads its
`TimeZoneInformation` and writes the result to `manifest.json` under `time_zone` and to the
report's "Evidence time zone" section:

```json
"time_zone": {
  "evidence_instance": "case-9",
  "status": "derived",
  "note": "Derived only from collected SYSTEM hive(s) in the input. ...",
  "settings": {
    "time_zone_key_name": "Eastern Standard Time",
    "bias_minutes": 300, "standard_bias_minutes": 0, "daylight_bias_minutes": -60,
    "utc_offset_standard": "-05:00", "utc_offset_daylight": "-04:00",
    "standard_start": {"kind": "annual", "month": 11, "week_of_month": 1, "day_of_week": "Sunday",
                       "local_time": "02:00:00.000", "raw_hex": "00000b00010002000000000000000000", ...},
    "daylight_start": {...},
    "dynamic_daylight_time_disabled": 0,
    "active_time_bias_minutes": 240, "active_utc_offset": "-04:00"
  },
  "sources": [ {"source_id": "...", "relative_path": "...", "status": "derived",
                "control_set": "ControlSet001", "control_set_basis": "Select\\Current = 1",
                "key_path": "ControlSet001\\Control\\TimeZoneInformation",
                "key_last_write": {...}, "key_file_offset": 4400,
                "raw_values": [ every value's name, type, size and bytes ], ...} ]
}
```

`status` is `derived` (one or more SYSTEM hives agree; `ActiveTimeBias` is dropped from the
summary when copies taken at different times disagree on it), `conflicting` (hives in the same
evidence instance disagree; no zone is chosen and every source is listed), `incomplete` (a SYSTEM
hive was found but no offset could be derived) or `not_found`. Each source also lists other
control sets whose settings differ, and notes such as bytes after a string's terminator.

Offsets follow Microsoft's `TIME_ZONE_INFORMATION` documentation: UTC = local time + bias, so the
standard offset is −(Bias + StandardBias) and the daylight offset −(Bias + DaylightBias).
`ActiveTimeBias` is the bias in effect when the key was last written.

**`StandardStart` and `DaylightStart` are `TIME_FIELDS`, not `SYSTEMTIME`.** The 16-byte values
in `TimeZoneInformation` are the kernel's `RTL_TIME_ZONE_INFORMATION` layout, whose transition
dates are `TIME_FIELDS` (Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday), unlike
the Win32 `TIME_ZONE_INFORMATION` and the `Time Zones\*\TZI` values, which use `SYSTEMTIME`
(Year, Month, DayOfWeek, Day, ...). Decoding them as `SYSTEMTIME` gave impossible rules on every
public SYSTEM hive (for regipy's sample, "Sunday, day 11 of month 0"); decoding them as
`TIME_FIELDS` gives each zone's real rule (US Eastern: first Sunday of November and second
Sunday of March at 02:00). With Year 0 the rule is annual and Day 1 to 5 is the occurrence of
Weekday in the month, 5 meaning the last. Sources:
[TIME_FIELDS (wdm.h)](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/ns-wdm-time_fields),
[RTL_TIME_ZONE_INFORMATION (Geoff Chappell)](https://geoffchappell.com/studies/windows/km/ntoskrnl/api/ex/systime/rtl_time_zone_information.htm),
[TIME_ZONE_INFORMATION](https://learn.microsoft.com/windows/win32/api/timezoneapi/ns-timezoneapi-time_zone_information),
[winreg-kb: Time zones](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Time-zones.html),
and the decoded values regipy publishes for its SYSTEM sample.

Not read: the `Time Zones` database in SOFTWARE (including `Dynamic DST` year-specific rules), so
a year whose rule differed from the current annual rule is not described.

## Memory

notatin holds a whole hive, plus the logs passed to it, in memory, about 1.5 times its size
(measured: 36 MiB SOFTWARE decoded in 62 MiB peak RSS with an 8 MiB sort budget). A gate in
`src/registry/mod.rs` keeps the hive and log bytes being decoded at the same time across all
workers under 1 GiB; a single hive larger than that is decoded alone. Events go through the same
bounded spill sorter as EVTX. Measured with `tools/peak_rss.py`, `--sort-memory-mb 8`:

| Input | Workers | Peak RSS |
|---|---:|---:|
| 1 × SOFTWARE (36 MiB, 117,488 keys) | 1 | 61.6 MiB |
| 2 × SOFTWARE | 2 | 112.6 MiB |
| 4 × SOFTWARE | 4 | 216.4 MiB |
| All 63 registry sample files, default settings (256 MiB sort budget) | 4 | 285.7 MiB |

The gate itself is unit-tested (`load_gate_keeps_concurrent_bytes_under_budget`).

## Verification

### Samples

65 public files (63 input files: 40 hives, 22 logs and one lone hive bin; plus 2 hives that
Windows itself recovered, as references) from three repositories, pinned by commit and SHA-256 in
`tests/fixtures/registry-samples.lock` and not committed (terms in [samples.md](samples.md)):

```
scripts/fetch-samples.sh .samples-registry tests/fixtures/registry-samples.lock
```

### Commands and results (Linux x86_64, Rust 1.97.0)

| Check | Command | Result |
|---|---|---|
| Full run | `wlp timeline .samples-registry/input --out out --evidence-instance registry-samples` | exit 3; 63 files (40 hives, 22 logs, 1 non-regf file), 350,593 events, 96 error lines, 181 warning lines |
| Dispositions | | hives: 25 `parsed_with_events`, 15 `partial`; logs: 16 `parsed_no_events`, 4 `unsupported` (old format), 2 `failed` (bad checksum); 1 `unsupported` non-regf file |
| Independent output check | `python3 -I tools/verify_output.py out .samples-registry/input` | ok, 0 problems. Each of the 260,058 events read from a primary file was checked against the file: an allocated `nk` cell at `file_offset`, with the event's name and raw last-write FILETIME. The 90,535 events from recovered images are checked by the yarp comparison instead. |
| Key-by-key comparison with yarp | `python -I tools/registry-eval/yarp_check.py .samples-registry out tests/fixtures/registry-expected-differences.json` | ok: 40 hives compared, every difference equals an explained entry |
| Windows' own recovery | (same tool) | NewDirtyHive1 after WLP's in-memory replay is identical, key by key, to the hive Windows 10 recovered |
| Time zone | (same tool) | 5 SYSTEM hives: key name, bias and both offsets equal yarp's reading of the same values; regipy's SYSTEM also equals the values regipy publishes. `corrupted_system_hive` could not be checked (yarp cannot open it) |
| Synthetic tests | `cargo test --test registry` | 10 tests (below) |
| Sample tests | `WLP_SAMPLES=.samples WLP_REGISTRY_SAMPLES=.samples-registry cargo test -- --include-ignored` | 3 registry sample tests (below) |

yarp ([msuhanov/yarp](https://github.com/msuhanov/yarp) at `125729d`, GPL-3.0, by the author of
the format specification) is a test reference only; WLP never runs or links it. The comparison
covers every key's full path, raw last-write FILETIME, and every value's name, type, data length
and SHA-256.

### Reconciled key counts

| | Keys |
|---|---:|
| yarp, all 40 hives (recovering dirty hives from their logs) | 347,126 |
| WLP events | 350,593 |
| WLP keys that yarp does not have | 3,471 |
| yarp keys that WLP does not have | 4 |
| 347,126 + 3,471 − 4 | 350,593 |

Every difference, by hive (from `tests/fixtures/registry-expected-differences.json`):

| Hive | Difference | Why |
|---|---|---|
| `regipy/single/corrupted_system_hive` | +1,687 keys | yarp refuses the file (an hbin signature is zero). WLP reads what it can and reports `registry.hive_bin_invalid`, 38 `subkeys_unreadable` and 38 `values_unreadable` errors |
| `yarp/single/DuplicateSubkeysHive` | +1,108 | yarp stops at the first duplicate subkey; WLP reads on and reports `registry.duplicate_subkey` |
| `yarp/single/InvalidParentHive` | +665 | yarp stops at the key with the wrong parent; WLP reports `registry.parent_mismatch` |
| `yarp/single/WrongOrderHive` | +4 | yarp stops at out-of-order lists; WLP reports `registry.subkey_order` |
| `yarp/single/TruncatedHive` | +2 | yarp cannot open it; WLP reads the root and one key, reports `registry.hive_truncated` |
| `yarp/single/TruncatedNameHive` | +1 | yarp refuses the key whose name runs past its cell; WLP outputs it and reports `registry.key_name_past_cell` |
| `yarp/single/BadListHive`, `BadSubkeyHive` | +1 −1 each | A corrupted list puts key 3's subkey under key 2. WLP reports `parent_mismatch` and `subkeys_unreadable` |
| `yarp/OldDirtyHive`, `yarp/BadBaseBlockHive` | +1 −1 keys, 3 last-write times, 1 value, each | Old-format logs: yarp replays them, WLP does not, and says so (`dirty_hive_not_recovered`). These are exactly the changes held only in the log; against the hive Windows 7 recovered, the same 6 differences |

Every other hive (31) is identical to yarp key by key, including the 6 dirty hives that WLP
recovered from new-format logs (`notatin/system` 10 entries, regipy's `SYSTEM_B` 24,
`UsrClass.dat` 14 and `transactions_NTUSER.DAT` 23, yarp's `NewDirtyHive1` 4 and `NewDirtyHive2`
3). Ten hives stay dirty and `partial` with `dirty_hive_not_recovered`: regipy's `SYSTEM_2` and
`SYSTEM_WIN_10_1709` were published without their logs, yarp's `EffectiveSizeHive`,
`GarbageHive` and `TruncatedDirtyHive` have none, `BadLogHive3`'s logs have bad checksums, and
the other four have old-format logs.

### What the tests check

`tests/registry.rs` (synthetic hives and logs built by `tests/common/hive.rs` to the format
specification; no samples needed):

- A clean SYSTEM hive: every key an event in time order with full paths, the zero last-write key
  last and marked invalid, locators equal to the `nk` cell, the time zone (Eastern) with both
  rules, report sections, inputs unchanged.
- `Select\Current = 2` picks ControlSet002 (Tokyo) and lists ControlSet001 as differing; a second
  SYSTEM hive with another zone makes the status `conflicting` with no zone chosen; no SYSTEM hive
  gives `not_found`.
- A dirty hive and a new-format log: replayed in memory, the hive and both logs byte-identical
  afterwards, and the keys, times and values equal to a clean hive of the newer state.
- Two logs with consecutive entries: both applied in order; with the second entry's hash broken,
  replay stops after the first (`partly_applied`, a located warning), equal to the middle state.
- A bad entry hash in the only log, and a bad log base-block checksum: not applied, the hive
  `partial` with `dirty_hive_not_recovered`.
- An old-format log beside a dirty hive (`unsupported`, warning, hive `partial`) and beside a
  clean hive (`unsupported`, no warning).
- A truncated hive, a 9-byte `regf` file, a bad base-block checksum, a subkey list pointing past
  the hive bins, and a log with no hive: each with its code and disposition.
- Byte-identical outputs with 1 and 8 workers from different working directories.
- A key whose name runs past its cell: `name_status` `past_cell` on its event,
  `path_status` `ancestor_name_past_cell` on the three keys below it, `valid` on every other.
- A hive named `$MFT`, `copy.mft`, `$J` or `$UsnJrnl_$J` is still decoded as a hive: the `regf`
  signature is checked before the name rules of the `$MFT` and USN inputs.

`tests/registry_samples.rs` (pinned samples): WLP's replay of NewDirtyHive1 equals the hive
Windows 10 recovered, and differs from the hive read without its logs; a mixed tree of EVTX,
healthy and dirty hives, old-format logs, a truncated and a damaged SYSTEM copy, an orphan log
and a text file, with every disposition, every event's and error's source, UTC order across
artifacts, the time zone from all three SYSTEM copies, and inputs unchanged; and identical
outputs with 1 and 8 workers, a 1 MiB sort budget and another working directory.

CI (`.github/workflows/ci.yml`) runs all of this on Linux, runs the tests and a smoke run on the
registry samples natively on Windows, and checks that the Windows outputs (MSVC build and the
Linux-cross-built MinGW build) are byte-identical to the Linux outputs.

## Not verified

- **Old-format log replay** (Windows XP to 8.0): not implemented. Such logs are reported as not
  applied, never as success.
- **Time zone against Windows itself**: the derived settings were checked against yarp's reading
  of the same values and regipy's published decoding, not against a live Windows machine's
  `GetTimeZoneInformation`. The `TIME_FIELDS` layout rests on Microsoft's and Geoff Chappell's
  documentation and on every sample decoding to its real rule.
- **Hives larger than the 1 GiB decode budget**: the largest tested is 36 MiB.
- **Deleted keys and values, slack space**: not recovered, so not compared.
- Native Windows results come from CI only; locally only the MinGW cross-build was made (it
  imports only KERNEL32, ntdll, msvcrt, bcryptprimitives and api-ms-win-core-synch-l1-2-0).
