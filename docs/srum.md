# SRUM: the System Resource Usage Monitor database

Windows' System Resource Usage Monitor keeps `Windows\System32\sru\SRUDB.dat`, an Extensible
Storage Engine (ESE, "JET Blue") database. Its provider tables hold, per application and user and
per interval, network bytes sent and received, CPU cycle times, bytes read and written, energy use
and push notifications, and the network connections the machine made. WLP reads the database as
collected and puts every row of every provider table on the timeline. The samples are listed in
[samples.md](samples.md#srum-samples); the verification is below and in
[verification.md](verification.md#srum).

## The decoder

The ESE reader is the `sootmark-ese` crate (`=0.1.1`, library name `ese`, MIT OR Apache-2.0, no
dependencies of its own), written from the format in Rust. WLP's own code (`src/srum.rs`) is the
SRUM layer on top of it: which tables are providers, the id map, times, the SOFTWARE hive, events.
No ESE decoding is written in WLP.

Every Rust ESE crate on crates.io on 2026-12-10 was tried on the samples:

| Crate | Licence | Verdict |
|---|---|---|
| `sootmark-ese` 0.1.1 | MIT OR Apache-2.0 | **Used.** Every value of every table of the 8 sample databases equal to dissect.esedb's ([below](#verification)); 5,600 damaged copies (700 of each Windows 10, 11 and Plaso database: truncations, random bytes, `0xFF` runs, zeroed pages, pages copied over others, scrambled page headers) opened in at most 0.022 s each with no panic, and no copy lost or gained a row without a problem being reported |
| `ese-core` 0.2.2 | Apache-2.0 | Rejected: on Plaso's `SRUDB.dat` its `table_records` finds every row (16,183 in the application resource usage table), but `decode_ese_record` gives 0 non-NULL values in every table |
| `srum-parser` 0.4.0 | Apache-2.0 | Rejected with `ese-core`, which it reads through |
| `ese-parser` 0.1.0 | MIT | Rejected: by its own README a v0.1 "skeleton" that validates the header and reads pages; no B-tree walk, catalog or rows |
| `libesedb` 0.2.7 | LGPL-3.0-or-later | Not taken: a binding to libyal's C libesedb (`libesedb-sys`), which would link C code under the LGPL into `wlp.exe` |
| `sootmark-srum` 0.1.0 | MIT OR Apache-2.0 | Not taken: a SRUM layer on `sootmark-ese`, but its `Entry` has no record location (the leaf page `sootmark-ese`'s `Row` gives), drops the id map's `IdType`, and converts OLE dates in a range of ±10,000,000 days where .NET (and so SrumECmd) refuses anything outside -657,435 to 2,958,466 |

## What WLP recognises

- **The database.** A file whose header carries the ESE database signature (`EF CD AB 89` at
  offset 4, file type 0), or any file named `SRUDB.dat`, is opened with `sootmark-ese`. It is SRUM
  when it has a `SruDbIdMapTable` table. An ESE database without one is `unsupported` with its
  tables listed (WLP reads no other ESE database); a `SRUDB.dat` that is not an ESE database is
  `unsupported` too. A `SRUDB.dat` that starts with the ESE header but cannot be opened, or whose
  catalog is too damaged to find `SruDbIdMapTable`, is `failed` with `srum.unreadable`. The whole
  file is read into memory under the same budget as registry hives; one over 4 GiB is not read
  (`read.too_large`).
- **ESE files beside it.** Microsoft's
  [Extensible Storage Engine Files](https://learn.microsoft.com/en-us/windows/win32/extensible-storage-engine/extensible-storage-engine-files)
  names them after the instance's three-letter base name, `SRU` here: transaction logs `SRU.log` and
  `SRUXXXXX.log` (five hexadecimal digits, then eight after the 1,048,576th log; `.jtx` with the
  modern names), `SRUtmp.log`, reserved logs `SRUresXXXXX.jrs`, the checkpoint `SRU.chk` (`.jcp`)
  and the flush map `SRUDB.jfm`. Each gets its own manifest entry, `unsupported`, with the database
  it belongs to and the reason: WLP reads the database as collected and does not replay ESE logs.
  One with no `SRUDB.dat` beside it says that instead.
- **Copies.** The DFIR collector copies `SRUDB.dat` twice: into `04_Execution` and, with the rest of
  the `sru` directory, into `04_Execution/SRU_Dir`. When two databases in the input are
  byte-identical (same SHA-256), the first by path is read and the other is `excluded` with the
  reason, so the same rows are not on the timeline twice. The ESE files beside either copy count as
  beside the database read.

## Events

A *provider table* is any table with `AutoIncId`, `TimeStamp`, `AppId` and `UserId` columns, known
or not. Each of its rows gives one event at its `TimeStamp` (`event: "recorded"`), and one more for
each FILETIME column below that is not zero:

| Table | `kind` | Provider (SOFTWARE hive name) | FILETIME events |
|---|---|---|---|
| `{973F5D5C-1D90-4944-BE8E-24B94231A174}` | `network_usage` | Windows Network Data Usage Monitor | |
| `{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}` | `app_resource_usage` | Application Resource Usage Provider | |
| `{DD6636C4-8929-4683-974E-22C046A43763}` | `network_connectivity` | Windows Network Connectivity Usage Monitor | `ConnectStartTime` |
| `{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}` | `push_notification` | WPN SRUM Provider | |
| `{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}` | `energy_usage` | Energy Usage Provider | `EventTimestamp` |
| `{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT` | `energy_usage_long_term` | Energy Usage Provider (long term) | `EventTimestamp` |
| `{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}` | `energy_estimation` | Energy Estimation Provider | |
| `{5C8CF1C7-7257-4F13-B223-970EF5939312}` | `app_timeline` | App Timeline Provider | `EndTime` |
| `{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}` | `vfu` | vfuprov | `StartTime`, `EndTime` |
| `{B6D82AF1-F780-4E17-8077-6CB9AD8A6FC4}` | `tagged_energy` | Tagged Energy Provider | |
| any other provider table (Server 2022 has four) | `other_provider` | from the SOFTWARE hive, if paired | |

The provider names are the ones the sample machines' SOFTWARE hives record under
`Microsoft\Windows NT\CurrentVersion\SRUM\Extensions\{GUID}` (the default value); when a paired
hive has the key, its name and `DllName` are used and the table's `provider_name_source` in the
manifest says `software_hive`, otherwise `wlp_known_table` or `unknown`. Other tables
(`SruDbCheckpointTable`, `MSys*`) give no events; their rows are counted in the manifest.

The event body (`srum`) has `kind`, `event` (`recorded` or the FILETIME column's name), `table`,
`provider`, `auto_inc_id`, `recorded` (the UTC time and the OLE date as stored), `app_id`, `app`,
`app_id_type`, `user_id`, `user_sid`, `user_profile_path`, `user_name`, `interface_type` (when the
row has an `InterfaceLuid`) and `columns`: every other column by name, with `<column>_utc` beside
each non-zero FILETIME. The locator is `table`, `row` (the row's position in the table's B-tree
order), `page` (its leaf page) and `item`.

### Times

- `TimeStamp` is an OLE Automation date (days since 1899-12-30, a double). WLP converts it as .NET's
  `DateTime.FromOADate` does
  ([`DoubleDateToTicks`](https://github.com/dotnet/runtime/blob/main/src/libraries/System.Private.CoreLib/src/System/DateTime.cs),
  [FromOADate](https://learn.microsoft.com/en-us/dotnet/api/system.datetime.fromoadate)): rounded to
  the millisecond, valid only strictly between -657,435 and 2,958,466, with .NET's adjustment for
  negative dates. That is what SrumECmd gets through ManagedEsent. A NULL `TimeStamp` is a `missing`
  time; a value of 0 is an `invalid` time
  ("OLE date is zero (unset)"); one outside the range is `invalid` too, with the double kept as
  written. Every `TimeStamp` Plaso reads on the samples falls on a whole millisecond, so Plaso, which
  keeps microseconds, gives the same instant.
- `ConnectStartTime`, `EventTimestamp`, `StartTime` and `EndTime` are FILETIMEs (`LongLong`
  columns), UTC.
- Plaso labels `TimeStamp` "Recorded Time" and `ConnectStartTime` "Last Connection Time"; the l2tcsv
  export uses those, `Start Time` and `End Time` for the other two, and the field name for
  `EventTimestamp` ([exports.md](exports.md)).

### Applications and users

`AppId` and `UserId` are resolved through `SruDbIdMapTable`. An `IdType` of 3 is a SID (binary);
any other type is UTF-16LE text, written without trailing NULs (a path such as
`\Device\HarddiskVolume3\...\svchost.exe`, a service name, a packaged app's id, or a
`!!name!time!x!description` entry, kept whole). An id the map does not have leaves `app` or
`user_sid` null with the number kept, counted per table in the manifest and in a
`srum.unresolved_id` warning. A map entry with no `IdBlob` (1,024 of the events Plaso writes for the samples point at one)
also leaves the name null; that is the map's own content, so it is not warned about. A duplicated
`IdIndex` keeps its first entry, as Plaso does (`srum.duplicate_id`); a value that is not what its
`IdType` says is kept in hex (`srum.id_undecoded`).

The user's profile path and name come from the SOFTWARE hive's
`Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>\ProfileImagePath`, the hive WLP decoded in
the same run (with its transaction logs replayed in memory). Which SOFTWARE hive goes with which
database is decided by location only, and the manifest says why (`software_hive.basis`):

1. the same Windows installation: `.../Windows/System32/sru/SRUDB.dat` and
   `.../Windows/System32/config/SOFTWARE`;
2. the DFIR collector's layout: `04_Execution/SRUDB.dat` or `04_Execution/SRU_Dir/SRUDB.dat` with
   `02_Registry/SOFTWARE`, and `10_WindowsOld/SRUM/SRUDB.dat` with `10_WindowsOld/Registry/SOFTWARE`;
3. a SOFTWARE hive in the same directory;
4. the only SOFTWARE hive in the input.

When none of these holds (several hives, none tied to the database), no user names are given and
the manifest says so. Wireless profile names (`L2ProfileId`) are not resolved.

### Dirty databases

A database whose header says it was not shut down cleanly gets one `srum.dirty_database` warning:
what is only in its transaction logs is missing, and the ESE files collected beside it (or beside
its identical copy) are listed, or it says none was collected. Its rows are read as they are. Other
problems `sootmark-ese` reports (a bad page, a record it cannot read) are `srum.damaged` errors, at
most 100 per table plus a count of the rest; the rows read stay on the timeline and the file is
`partial`.

## Pivots

Two network rules ([pivots.md](pivots.md)): `network.srum_network_usage` (every network usage
record) and `network.srum_network_connectivity` (every connection, at its `ConnectStartTime`).
Both are cited to Plaso's SRUM plugin and Magnet Forensics' SRUM write-up, the first also to Mark
Baggett's SANS ISC diary on srum-dump.

There is no execution rule. Magnet Forensics writes, under "SRUM Application Resource Usage", that
it is "tracking every exe that's executed on the system"; the SANS ISC diary calls srum-dump's
"Application Timeline" tab (the `{5C8CF1C7-...}` table, by srum-dump's `configuration_file.md`)
"application executions". That is one public source for each table, not two for either, and
Plaso's plugin documents the application resource usage table only as resource usage ("the
interpretation of some of these values is undocumented as far as currently known"). A row also
records when SRUM wrote it (hourly and at shutdown, per Magnet), not when the program ran.

## Verification

All on the 9 pinned databases (Windows 10 builds 16299 to 19044, Windows 11 22000, Server 2022
20348; clean and dirty), with the 3 paired SOFTWARE hives and the ESE files beside two of them:

- **dissect.esedb 3.18** (Fox-IT, an independent ESE reader in Python;
  `tools/srum-eval/dissect_srum.py`): every row of every provider table, 42,900 rows, every column
  equal to the event, with the id map resolved and the OLE dates converted independently; the
  FILETIME events equal (ConnectStartTime 390, EndTime 14,935, EventTimestamp 26, StartTime 302);
  the 9 other tables' row counts equal; all 58,553 SRUM events checked. dissect keeps a dropped
  table's deleted catalog entry beside the live one of the same name; deleted catalog and leaf
  entries are skipped, as ESE does (4 on the samples).
- **Plaso 20261027** (`log2timeline --parsers esedb/srum`, `psort -a -o json_line`;
  `tools/srum-eval/plaso_srum.py`): all 27,433 of Plaso's events joined to WLP's, every value equal;
  none on either side unmatched. Plaso reads three tables (network usage, application resource
  usage, network connectivity). Two differences, both counted: for the 1,024 events whose id map
  entry has no `IdBlob`, Plaso writes the number as the application or user and WLP leaves the name
  null with the number in `app_id` or `user_id`; and Plaso reads the byte-identical copy WLP
  excluded (823 events, joined through the copy WLP read). The recorded time is the same
  microsecond for all 27,034 rows.
- **SrumECmd** (Eric Zimmerman, zip pinned by SHA-256; `tools/srum-eval/srumecmd_compare.py`, in
  the `ez-reference` CI job on Windows): every row of every CSV it writes, joined on database,
  table and `Id`, every column compared, including its `!!` application split, interface type
  names, durations and the user names it reads from the same SOFTWARE hive. SrumECmd reads the
  database with Windows' own ESE through ManagedEsent, after replaying the logs beside a copy (or
  repairing the copy with `esentutl /p` when it stays dirty), so differences on the two dirty
  databases would be counted apart. SrumECmd 2026.11.0 on the 9 databases: all 41,239 of its rows
  joined to WLP events, every compared value equal, and no WLP event of a table it writes without
  its row. That includes the Belkasoft "Dirty" database, which SrumECmd repaired with
  `esentutl /p` ("its transaction logs could not bring it up to date"): the repaired copy gave the
  same rows as WLP's read of the database as collected. The other "Dirty" copy (Rathbun's Windows
  10) has a clean header and was read without repair. The categories, all counted:
  - SrumECmd writes `-1` for the columns one of the two energy tables lacks (the 8 long-term
    columns on the 26 rows of the other table, `ChargeLevel` and `StateTransition` on the 8
    long-term rows) and leaves `EventTimestamp` empty on the long-term rows; SrumData's
    `GetEnergyUsages` passes `-1` for them. WLP writes only the columns the table has.
  - Where a long-term row and a row of the other energy table share an `AutoIncId`, SrumECmd
    renumbers the second (`pu.Id += lastSeen` in `GetEnergyUsages`; 2 rows). The comparison
    simulates that numbering to join them.
  - SrumECmd splits a `!!name!time!x!description` application entry into `ExeInfo`,
    `ExeInfoDescription` and `ExeTimestamp`; WLP keeps the text whole (13,189 rows, equal after
    the same split).
  - `SidType` is SrumECmd's classification of the SID; WLP writes the SID only.
  - SrumECmd writes the four Server 2022 tables only when they have rows (8 databases without
    them).
  - WLP also reads the energy estimation table (1,661 events), which SrumECmd does not.

  The counts are pinned in `tests/fixtures/srumecmd-expected.json`.
- `tests/srum_samples.rs`: dispositions, event counts per database and kind, the excluded copy, the
  ESE files beside it, which hive pairs with which database, user names, the dirty-database
  warnings, pivot rows; the collector's ZIP equal to the extracted folder; 11 damaged copies of
  Plaso's database (truncations, mutations, zeroed catalog pages) each `partial` or `failed`, with
  no panic. `tests/srum.rs`: files named like SRUM that are not readable.
- `tools/verify_output.py`: for every SRUM event, the locator's page is a leaf page of the file and
  the event time is the OLE `TimeStamp` converted independently, or the FILETIME column it names.
- Linux, native Windows (MSVC and the Linux cross-build) and the ZIP give the same outputs.

## Not read

- ESE transaction logs are not replayed, so a dirty database lacks what only its logs hold.
- Wireless network names (`L2ProfileId` against the WLAN profiles) and interface names.
- What SRUM keeps in the registry between database writes (Magnet: "information not yet captured
  to the database is stored in the registry"): WLP reads only `ProfileList` and the provider names
  from the SOFTWARE hive.
- Other ESE databases (`Windows.edb`, `ntds.dit`); `WebCacheV01.dat` is read as its own artifact ([webcache.md](webcache.md)).
