# Registry values in the timeline

Every key of every hive WLP reads is one `key_last_write` event ([registry.md](registry.md)).
On top of that, WLP decodes the values of the keys analysts look at most and writes one event per
time those values hold. These events have the same `source`, the same `registry` block (key path,
`path_status`, root key name, hive file name, the key's last-write time) and a `locator` that
points at the bytes the time came from, so every one of them can be checked against the hive.

| `registry.event_type` | Hive and keys | One event per | Time fields |
|---|---|---|---|
| `appcompatcache_entry` | SYSTEM `ControlSetNNN\Control\Session Manager\AppCompatCache` (`AppCompatCache` value) and `...\AppCompatibility` (Windows XP) | cache entry | `appcompatcache file modification time`, `appcompatcache last update time` (XP) |
| `amcache_file` | Amcache.hve `Root\InventoryApplicationFile\<id>` (Windows 10, 11) and `Root\File\<volume>\<file reference>` (Windows 8, early 10) | file | key last-write; `amcache link time` (`LinkDate`), `amcache file modification time` (11), `amcache file creation time` (12), `amcache value 17 time` (17) |
| `amcache_program` | Amcache.hve `Root\InventoryApplication\<id>` and `Root\Programs\<id>` | program | key last-write; `amcache program installation time` (`a`) |
| `bam_entry` | SYSTEM `ControlSetNNN\Services\bam` and `dam`, `[State\]UserSettings\<SID>` | executable per user | `bam last execution time` |
| `userassist_entry` | NTUSER.DAT `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count` | value | `userassist last execution time` |
| `autostart_entry` | the locations below | value | key last-write |
| `shellbag_entry` | NTUSER.DAT `Software\Microsoft\Windows\Shell\BagMRU`, `ShellNoRoam\BagMRU`; UsrClass.dat `Local Settings\Software\Microsoft\Windows\Shell\BagMRU` | numbered value (one folder) | `shell item modification time`, `shell item creation time`, `shell item access time` |
| `service` | SYSTEM `ControlSetNNN\Services\<name>` with both `Type` and `Start` values | service or driver | key last-write |
| `usb_device` | SYSTEM `ControlSetNNN\Enum\USBSTOR\<device>\<instance>`, `Enum\USB\<device>\<instance>` | device instance | key last-write; `device install date`, `device first install date`, `device last arrival date`, `device last removal date`, `device firmware date` |

An entry that holds no valid time is still one event, with `time.status` `missing` and the reason,
so nothing a parser read is left out of the timeline. A parser never fails a hive: data it cannot
read is a warning in `errors.jsonl` at the value's offset, and the key is still in the timeline
with every value as its `key_last_write` event.

| Code | Severity | Meaning |
|---|---|---|
| `registry.artifact_unparsed` | warning | Value data a parser could not read (unknown ShimCache header, a shell item list that runs past its data, a property of an unexpected type). The message says what and where; events read before the problem are kept |
| `registry.artifact_missing_value` | warning | A `BagMRU` key's `MRUListEx` names a number with no value |

## Fields every value event carries

- `registry.event_type`, `key_path`, `path_status`, `root_key_name`, `hive_file_name`,
  `key_last_write` (a time field), and `value_name` when the event comes from one value.
- `registry.parsed`: the decoded entry. Every time in it is a time field (`status`, `value`,
  `filetime`, `field`, and `raw` and `reason` when it is not valid). A time read from another value
  of the same key also names that value (`value_name`, `value_file_offset`).
- `locator.file_offset`: the value's `vk` cell (or the key's `nk` cell for a time taken from the
  key), `cell_offset`, `image` (`primary` or `recovered`), `key_file_offset`, and for a list inside
  one value `data_offset` and `entry_index`.

`tools/verify_output.py` reads every value event back from the primary hive file: the key's `nk`
cell at `key_file_offset` must carry the key's last-write time and name, the `vk` cell at
`file_offset` must have the value name, and the event's time must be in that value's data (as a
FILETIME, a FAT date and time, a POSIX time or text). Events from hives read after log replay
(`image: recovered`) cannot be checked against the file and are counted separately.

## The parsers

### ShimCache (AppCompatCache)

Formats by the header's first 4 bytes: `0xdeadbeef` Windows XP (a 400 byte header with the entry count at
offset 4, then entries of 552 bytes with a last update time), `0xbadc0ffe` Windows 2003, Vista and 2008, `0xbadc0fee` Windows 7 and
2008 R2 (32 and 64 bit entries), `0x80` Windows 8.0 and 8.1 (entries `00ts` or `10ts` from offset
128), `0x30` Windows 10 before 1703 and `0x34` Windows 10 1703 and later and Windows 11 (entries
`10ts`). Sources: [winreg-kb, Application compatibility cache][wkb-acc]; Plaso's
`appcompatcache` plugin; regipy's `ShimCacheParser` (from Mandiant's ShimCacheParser).

Two things the sources disagree on, and what WLP does:

- **The Windows 8.0 and 8.1 entry layout.** winreg-kb and Plaso put insertion flags and shim flags
  straight after the path, then (8.1 only) 2 unknown bytes. Mandiant's ShimCacheParser (in regipy)
  and Eric Zimmerman's [AppCompatCacheParser `Windows8x.cs`][ez-acc] put a 2 byte package data
  size and the package data straight after the path, then the flags. The public Windows 8.1 sample
  (regipy `SYSTEM_2`) has a packaged-app entry with an empty path and 196 bytes of package text,
  which only the second layout reads. WLP tries the package layout first and takes a layout only
  when the data size it finds ends exactly at the end of the entry; `parsed.entry_layout` says which
  (`package_size_after_path` or `flags_after_path`) and `parsed.package` holds the package text.
  No public Windows 8.0 sample was found, so the 8.0 case is checked only by a unit test.
- **The header of that same sample** has `0` as its first field instead of `0x80`. Plaso detects the
  format by that field and reads nothing; regipy detects it by the entry signature at offset 128.
  WLP does the same when the first field is not one it knows, and records
  `header_first_field` and `format_detected_by`. All 112 entries then equal regipy's.
- **The Windows 10 entry count.** winreg-kb documents a number of cached entries at offset 36
  (`0x30` header) or 40 (`0x34` header). On all four public Windows 10 samples the field at 40
  (338, 45, 125 and 48) is smaller than the entries the value holds (1,024, 406, 612 and 535), and
  the data ends exactly after the last entry. WLP reads entries to the end of the data and records
  the field as `header_field_offset` and `header_field_value` without interpreting it. Plaso reads
  offset 36 (zero on these samples, so no limit); regipy ignores the field.

A ShimCache entry is not on its own evidence that the file ran, so ShimCache is not in the
execution pivot. Mandiant ([Caching Out][mandiant-shim], Timothy Parisi, 2015) found that on
Windows Vista, 7, Server 2008 and Server 2012 entries may be written for files in a directory a
user browses, and that only those versions carry a process execution flag; Alex Detmering
([ShimCache and Amcache forensic analysis][ct-shim], Cyber Triage) says entries are added for
files that ran or were visible in File Explorer, and that ShimCache "Doesn't prove execution in
Windows 10+".

### Amcache

Windows 10 and 11: `Root\InventoryApplicationFile` (one key per file: `LowerCaseLongPath`,
`FileId` (SHA-1 with 4 leading zeros), `LinkDate`, `ProductName`, ...) and
`Root\InventoryApplication` (installed programs). Windows 8 and early Windows 10: `Root\File` with
numbered values (`15` full path, `101` SHA-1, `11` file modification time, `12` file creation time,
`17` a time Plaso calls the key's last-written time, `f` link time) and `Root\Programs` (`0` name,
`a` installation time as POSIX seconds). Value meanings from Plaso's and regipy's `amcache`
plugins, which agree on them. `LinkDate` is text (`MM/DD/YYYY HH:MM:SS`) and is read as UTC, as
Plaso does; no source says which time zone Windows writes it in. Every entry is also placed at its
key's last-write time, the only time every entry has.

### BAM and DAM

`Services\bam\State\UserSettings\<SID>` (and without `State`, and the same under `dam`): one value
per executable, a FILETIME at offset 0 ([winreg-kb, Background activity moderator][wkb-bam]).
Maxim Suhanov's tests ([BAM internals][dfir-bam]) found the time is written when a process is
created and again when it ends, so it may be the end of the last run. Values that are not
executables (`Version`, `SequenceNumber`) are skipped.

### UserAssist

`UserAssist\{GUID}\Count`: value names are ROT-13, data is version 3 (16 bytes, Windows 2000 to
Vista) or version 5 (72 bytes, Windows 7 and later) ([winreg-kb, User Assist key][wkb-ua]). WLP
writes the decoded name, the number of executions, for version 5 the two counters at offsets 8 and
12 (`focus_count`, `focus_time_ms`: the names the community uses; winreg-kb marks both unknown),
and the last execution FILETIME. A name that starts with a known folder GUID also gets
`known_folder` and `name_with_known_folder_path`, the GUID replaced by the folder's default path
from [winshl-kb][winshl] (Joachim Metz, Apache-2.0), generated into
`src/registry/artifacts/folders.rs` by `tools/gen_folder_tables.py` at a pinned commit; CI
regenerates it from that commit and fails on a difference.

Version 3 counts: Plaso subtracts 5 when the stored count is above 5 and regipy always subtracts 5.
No Microsoft documentation exists for this data (Didier Stevens, [UserAssist][ds-ua]: "Microsoft
doesn't publish official documentation for UserAssist data"), so WLP writes the stored value as
`run_count_raw` and `run_count` as the stored value less 5, floored at 0.

### Autostarts

One `autostart_entry` per value at the key's last-write time (the time the key last changed, not
the time this value was written), with `location`, `name` and `command` (the value's data).
Locations, relative to the SOFTWARE hive root or NTUSER.DAT's `Software` (both also under
`Wow6432Node`):

| `location` | Key | Values |
|---|---|---|
| `run`, `runonce`, `runonce_setup`, `runservices`, `runservicesonce`, `policies_explorer_run`, `windows_nt_run`, `terminal_server_install_run`, `terminal_server_install_runonce` | `Microsoft\Windows\CurrentVersion\Run` and the others named | all |
| `runonceex` | `...\RunOnceEx\<entry>` | all, per entry subkey |
| `winlogon` | `Microsoft\Windows NT\CurrentVersion\Winlogon` | `Shell`, `Userinit`, `Taskman`, `AppSetup`, `GinaDLL`, `System`, `VmApplet`, `UIHost` |
| `winlogon_notify` | `...\Winlogon\Notify\<entry>` | all, per entry subkey |
| `appinit_dlls` | `Microsoft\Windows NT\CurrentVersion\Windows` | `AppInit_DLLs` when not empty |
| `image_file_execution_options` | `...\Image File Execution Options\<program>` | `Debugger` |
| `silent_process_exit` | `...\SilentProcessExit\<program>` | `MonitorProcess` |
| `boot_execute` | SYSTEM `ControlSetNNN\Control\Session Manager` | `BootExecute` |

Sources: MITRE ATT&CK [T1547.001][t1547-001] (Run keys, RunOnceEx, Policies\Explorer\Run,
BootExecute), [T1547.004][t1547-004] (Winlogon), [T1546.012][t1546-012] (IFEO Debugger,
SilentProcessExit), [T1546.010][t1546-010] (AppInit_DLLs).

### Shellbags

Each numbered value of a `BagMRU` key holds a shell item list that adds one folder to the path of
the key it is in, and the subkey of the same number holds the folders below it; `MRUListEx` orders
the numbers ([winreg-kb, Most recently used][wkb-mru]; Plaso `bagmru`). One `shellbag_entry` per
numbered value with the full path, the decoded items, `mru_position`, and one event per valid
time in the value's own shell items (FAT date and time of a file entry item and its extension
block). Shell items decoded ([libfwsi, Windows Shell Item format][fwsi]): root folder (`0x1f`),
volume (`0x2*`), file entry (`0x3*`) with its `0xbeef0004` extension, network location (`0x4*`),
URI (`0x61`), control panel category (`0x01`) and item (`0x71`), users property view (any other class
type whose data signature at offset 6 is one libfwsi lists),
and delegate items (`0x74` with `CFSF`) that wrap a file entry. Anything else is kept as its class
type and hex. The key's own last-write time is its `key_last_write` event; WLP does not say what it
means for any one entry.

### Services

`ControlSetNNN\Services\<name>` with both `Type` and `Start`: one `service` event at the key's
last-write time with the type and start values and their names from Microsoft's
[CreateServiceW][createservice] (`dwServiceType`, `dwStartType`), `ImagePath`, `DisplayName`,
`ObjectName`, `Description`, `Group`, `ErrorControl`, every other value, and `Parameters\ServiceDll`.
Source for why: MITRE ATT&CK [T1543.003][t1543-003].

### USB devices

Each `Enum\USBSTOR` and `Enum\USB` instance key: one event at its last-write time, plus one per
device property date. Properties are stored two ways: Windows 7 uses an 8 hex digit property key
with a `00000000` subkey holding `Type` and `Data` (the layout Plaso reads); Windows 8 and later use
a 4 hex digit key whose default value has registry type `0xFFFF0000` plus the DEVPROPTYPE (the
layout regipy reads; seen as `0xFFFF0010` on regipy's SYSTEM_WIN_10_1709). WLP reads both.
Property ids: `{83da6326-97a6-4088-9453-a1923f573b29}` 100 `InstallDate`, 101
`FirstInstallDate`, 102 `LastArrivalDate`, 103 `LastRemovalDate`; `{540b947e-...}` 4
`BusReportedDeviceDesc`, 17 `FirmwareDate` ([Wine devpkey.h][wine-devpkey]; Microsoft documents
[DEVPKEY_Device_InstallDate][ms-installdate] as the last install, which changes with each driver
update, and [DEVPKEY_Device_FirstInstallDate][ms-firstinstall] as the first;
[DEVPROP_TYPE_FILETIME][ms-filetime] is `0x10` in Wine's devpropdef.h). Plaso labels 100 "first
installation" and 101 "last installation", the other way round from Microsoft's definitions; WLP
follows Microsoft. A date property that is not a FILETIME is a warning.

## Verification

Samples: `tests/fixtures/registry-artifact-samples.lock` (10 public hives from Plaso's and regipy's
test data, [samples.md](samples.md)) and `tests/fixtures/registry-samples.lock` (65 files, the
registry samples). Each value event was compared with two public tools, Plaso 20261027 (its
`winreg` plugins) and regipy 6.5.2 at commit `c6de929` (its plugins, run in process), on the same
hives. Both comparisons put every event on either side into one named category, every category is
explained in a fixture, and CI fails on any count that changes. Log replay is turned off for the
comparison (the registry samples are compared as a copy without their `.LOG` files), because
neither tool replays logs.

| Check | Command | Result |
|---|---|---|
| Unit tests | `cargo test --release` (`src/registry/artifacts/*`) | every format above from synthetic bytes, both Windows 8 ShimCache layouts, both USB property layouts, delegate shell items |
| Every time is in the hive's bytes | `python3 -I tools/verify_output.py <out> <input>` | 0 problems. Artifact samples: 3,683 value events checked against the primary file. Registry samples: 1,952 checked; 3,546 from replayed hives counted, not checked |
| Against Plaso | `tools/registry-eval/plaso_artifacts.py <timeline.jsonl> <psort -a json_line> <input> --expect tests/fixtures/registry-artifacts-plaso-expected.json` | see below |
| Against regipy | `tools/registry-eval/regipy_artifacts.py <timeline.jsonl> <input> --expect tests/fixtures/registry-artifacts-regipy-expected.json` | see below |
| l2tcsv rows against Plaso's | `tools/export-eval/plaso_compare.py` ([exports.md](exports.md)) | 6,704 value rows equal to a Plaso plugin row |

### Against Plaso

| Family | Equal | Differences (all explained in the fixture) |
|---|---|---|
| ShimCache | 3,575 entries (path, position, modification time to the 100 ns) | WLP only: 112 Windows 8.1 entries Plaso does not recognise; 322 Windows 10 packaged-app entries with a zero time, which Plaso drops. Plaso's per-entry key-time rows equal WLP's key event (3,897) |
| Amcache | 2,388 file and program times | WLP also places 3,039 entries at their key's last-write time, which Plaso does not |
| BAM | 97 | none |
| UserAssist | 327 entries (GUID, position, count, time); 174 of them also have the same name text | name text: Plaso's known-folder table has a stray `{` for CommonPrograms, `\Program Files` for ProgramFilesX64 and `%PROGRAMFILES% (%SYSTEMDRIVE%\Program Files)` for ProgramFilesX86, and different letter case elsewhere (WLP uses winshl-kb); 1 version 3 count of 2 that Plaso prints raw |
| Autostarts | 34 | WLP only: 1 BootExecute in a hive Plaso reads nothing from |
| Services | 4,467 | WLP only: 181 in that same hive |
| Shellbags | 333 shell item times; 154 BagMRU key rows equal WLP's key events | 34 entries whose items carry no time (root folders, volumes, control panel, network, users property view) are WLP events without a time |
| USB | 55 instance key times; 8 USBSTOR dates (4 install, 4 first install) | WLP only: property dates on the USB bus and the Windows 8 layout, USBSTOR key times. Plaso only: 3 USBSTOR "Not a time" events where the device uses the Windows 8 layout it does not read |

### Against regipy

| Family | Equal | Differences (all explained in the fixture) |
|---|---|---|
| ShimCache | 3,687 (path, time to the second: regipy prints whole seconds) | WLP only: 322 zero-time entries regipy skips. regipy's plugin fails on `corrupted_system_hive` (1 error); WLP reads that value |
| Amcache | 2,764 (path, key time, values 11, 12, 17, SHA-1) | none |
| BAM | 97 | none |
| UserAssist | 326 of 327, plus 327 second readings (regipy's GUID list names the XP and Windows 7 keys twice) | 1 version 3 count: regipy prints 2 less 5 as -3 |
| Autostarts | 22 | Winlogon `Shell`, `Userinit`, `VmApplet` (3): regipy has no plugin for them; Plaso agrees with WLP |
| Services | 4,648 | regipy lists every Services subkey (506 without `Type` and `Start`); 25 subkeys with binary or empty names that regipy reads from cells WLP rejects in `corrupted_system_hive` (WLP reports them as `registry.subkeys_unreadable`) |
| Shellbags | 140 (key, value, three times) | 5 `ShellNoRoam\BagMRU` entries regipy does not read; Plaso agrees with WLP |
| USB | 55 instance keys; 3 USBSTOR instances with dates | 4 USBSTOR instances in the Windows 7 layout, whose dates regipy returns as null |
| IFEO | n/a | regipy lists every IFEO subkey (32); WLP takes only `Debugger` values, and none has one |

## Not verified

- No public Windows 8.0 SYSTEM hive was found, so the 8.0 ShimCache layout choice is tested only
  on synthetic data.
- Whether Windows writes Amcache `LinkDate` in UTC is not documented; WLP reads it as UTC, as Plaso
  does.
- The parsers were checked on public test hives, not on hives collected from current Windows 11
  builds. The collector's own output will be checked when the ZIP input lands.

[mandiant-shim]: https://cloud.google.com/blog/topics/threat-intelligence/caching-out-the-val/
[ct-shim]: https://www.cybertriage.com/blog/shimcache-and-amcache-forensic-analysis-2026/
[wkb-acc]: https://github.com/libyal/winreg-kb/blob/main/docs/sources/system-keys/Application-compatibility-cache.md
[ez-acc]: https://github.com/EricZimmerman/AppCompatCacheParser/blob/master/AppCompatCache/Windows8x.cs
[wkb-bam]: https://github.com/libyal/winreg-kb/blob/main/docs/sources/system-keys/Background-activity-moderator.md
[dfir-bam]: https://dfir.ru/2020/04/08/bam-internals/
[wkb-ua]: https://github.com/libyal/winreg-kb/blob/main/docs/sources/explorer-keys/User-assist.md
[ds-ua]: https://blog.didierstevens.com/programs/userassist/
[winshl]: https://github.com/libyal/winshl-kb
[wkb-mru]: https://github.com/libyal/winreg-kb/blob/main/docs/sources/explorer-keys/Most-recently-used.md
[fwsi]: https://github.com/libyal/libfwsi/blob/main/documentation/Windows%20Shell%20Item%20format.asciidoc
[createservice]: https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew
[t1547-001]: https://attack.mitre.org/techniques/T1547/001/
[t1547-004]: https://attack.mitre.org/techniques/T1547/004/
[t1546-012]: https://attack.mitre.org/techniques/T1546/012/
[t1546-010]: https://attack.mitre.org/techniques/T1546/010/
[t1543-003]: https://attack.mitre.org/techniques/T1543/003/
[wine-devpkey]: https://gitlab.winehq.org/wine/wine/-/blob/master/include/devpkey.h
[ms-installdate]: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/devpkey-device-installdate
[ms-firstinstall]: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/devpkey-device-firstinstalldate
[ms-filetime]: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/devprop-type-filetime
