# Windows Timeline and push notifications

WLP reads two databases Windows keeps in SQLite, with the same reader, views and record locators as
the browser databases ([browser.md](browser.md)):

- the **Windows Timeline**, `ActivitiesCache.db` under
  `AppData\Local\ConnectedDevicesPlatform\<account>\`: what the user did in which application
  (the `Activity` table), the operations queued for upload to the account (`ActivityOperation`),
  and the package names of each activity (`Activity_PackageId`);
- the **push notification database**, `wpndatabase.db` under
  `AppData\Local\Microsoft\Windows\Notifications\`: toast and tile notifications (`Notification`,
  with `NotificationData`) and the applications that may send them (`NotificationHandler`).

The samples are listed in [samples.md](samples.md#windows-timeline-notification-and-webcache-samples).
The code is `src/browser/windows.rs` (identification, queries, parsed values) on top of
`src/browser/mod.rs`.

## What WLP recognises

A SQLite file is identified by its tables and columns, whatever it is called, as Plaso's plugins
check their `REQUIRED_STRUCTURE`:

| Artifact | Identified by |
|---|---|
| `windows_timeline` | `Activity` with `Id`, `AppId`, `ActivityType`, `StartTime`, `Payload`, and `Activity_PackageId` with `ActivityId`, `PackageName` |
| `windows_push_notifications` | `Notification` with `Id`, `HandlerId`, `Type`, `Payload`, `PayloadType`, `ArrivalTime`, `ExpiryTime`, and `NotificationHandler` with `RecordId`, `PrimaryId`, `CreatedTime`, `ModifiedTime` |

Plaso's `windows_push_notification` plugin also requires `NotificationHandler.ContainerSid`, which
older databases do not have (dissect.target's test database among them), so Plaso reads nothing from
those; WLP does not need it.

The `-wal` and `-shm` files are read as for the browsers: the database alone (view `file`), and with
the committed WAL frames applied on a copy (`file_and_wal`, `wal`). A Windows 11 Timeline database
can hold its whole schema in the WAL and nothing in the main file (the DFIR Artifact Museum's
Win11 RathbunVM copy is 4,096 bytes). WLP then identifies it from the WAL-applied copy and writes
every row in view `wal`; the database alone has no table to read.

## Events

Each row gives one event per time column that is set; 0 and NULL are not times and give no event.
A value a FILETIME cannot hold is an `invalid` event with the raw value kept. A row with no time set
at all gives one event with a missing time and the note `the record has no time set`. The body
carries every column (text in BLOB columns as UTF-8, other BLOBs in hex), the parsed values below,
`kind` and `sqlite_view`; the locator carries `table`, `rowid` and `view`.

| Artifact | Table | `kind` | Column | Encoding |
|---|---|---|---|---|
| `windows_timeline` | `Activity` | `activity_started`, `activity_ended`, `activity_last_modified`, `activity_last_modified_on_client`, `activity_original_last_modified_on_client`, `activity_created_in_cloud`, `activity_expires`, `activity_local_expiration` | `StartTime`, `EndTime`, `LastModifiedTime`, `LastModifiedOnClient`, `OriginalLastModifiedOnClient`, `CreatedInCloud`, `ExpirationTime`, `LocalExpirationTime` | seconds since 1970 (Plaso: POSIX time; dissect: `from_unix`; WxTCmd: `FromUnixTimeSeconds`) |
| `windows_timeline` | `ActivityOperation` | the same with `operation_activity_` in front, and `operation_created`, `operation_expires`, `operation_throttle_release` | the same, and `CreatedTime`, `OperationExpirationTime`, `ThrottleReleaseTime` | seconds since 1970 |
| `windows_push_notifications` | `Notification` | `notification_arrived`, `notification_expires` | `ArrivalTime`, `ExpiryTime` | FILETIME |
| `windows_push_notifications` | `NotificationHandler` | `handler_created`, `handler_modified` | `CreatedTime`, `ModifiedTime` | SQLite date and time text, read as UTC (`raw` keeps the text) |

Parsed values in the body:

- Timeline: `application`, chosen from the `AppId` JSON as WxTCmd chooses it (the `windows_win32` or
  `x_exe_path` entry, else `windows_universal`, else the first; `ActivitiesCache.Executable`),
  `app_id_entries`, `activity_type_name` (the five types WxTCmd's `ActivityTypes` and kacos2000's
  README name the same way: 2 ToastNotification, 5 ExecuteOpen, 6 InFocus, 10 CloudClipboard,
  16 CopyPaste), `payload_json` (and `original_payload_json`) when the payload is a JSON object,
  `Payload_not_json` when it is not, `clipboard_text` (the base64 text entries of
  `ClipboardPayload`), and `PackageIds` (the `Activity_PackageId` rows, expiry with its UTC time).
- Notifications: `payload_texts` (the `<text>` elements of an XML payload, in order; absent when the
  XML does not parse or ends inside an element), `NotificationData` (key and value pairs),
  `HandlerPrimaryId` and `HandlerType` of the sending application.
- Both: `<column>_not_utf8` when a text column's bytes are not UTF-8 (the column is then in hex),
  and `profile` (the account, from the collector's `05_UserData/<user>/` or a `Users/<user>/AppData`
  path; a hint only).

### Handler times are UTC

`NotificationHandler.CreatedTime` and `ModifiedTime` are text such as `2020-12-11 19:09:13`. Plaso
reads them as UTC; dissect.target labels them with the target's local time zone
(`.replace(tzinfo=target_tz)` in `notifications.py`). The samples say UTC: in the museum's
databases a handler's `ModifiedTime` is within two seconds before its newest notification's
`ArrivalTime`, which is a FILETIME and so UTC (Win11: `2022-02-05 21:03:52` and
`2022-02-05T21:03:53.53Z`; Win10: `2022-02-07 05:25:16` and `05:25:17.42Z`, `05:21:09` and
`05:21:09.82Z`). WLP reads them as UTC.

## l2tcsv

| Artifact | `source` | `sourcetype` | `type` (MACB) |
|---|---|---|---|
| `windows_timeline` | `Windows Timeline` | `User Engaged Windows Timeline` when the payload is a `UserEngaged` one, else `Windows Timeline` (Plaso's two data types) | `Start Time` (`.A..`), `End Time`, `Expiration Time`; `Creation Time` (`...B`) for `ActivityOperation.CreatedTime`; the other columns, which Plaso does not place, keep WLP's field name (`Timeline Activity LastModifiedTime`) and no letter |
| `windows_push_notifications` | `Windows Push Notification Database` | the same | `Arrival Time`, `Expiration Time`, `Modification Time` (no letter), `Creation Time` (`...B`) |

`short` and `desc` follow Plaso's formatters (`plaso/data/formatters/windows.yaml`): the package or
application and the activity's fields for the Timeline; the notification's texts (else its payload),
the handler and the type for a notification; identifier, type and service identifier for a handler.

## Verification

- **Plaso**, event by event (`tools/winact-eval/plaso_winact.py`, Plaso 20261027, counts pinned in
  `tests/fixtures/winact-plaso-expected.json`): every Plaso Timeline and notification event is joined
  to a WLP event with every value equal (34 notification and 792 handler events; 66 and 33 generic
  and 184 and 104 UserEngaged Timeline events, file alone and with WAL). No Plaso event is missing
  from WLP and no value differs. WLP-only events each have a named reason:
  - Plaso places an Activity only at `StartTime`; WLP also writes its other times.
  - **Plaso stops a whole query at the first row its callback fails on.**
    `plaso/parsers/sqlite_plugins/interface.py` logs `unable to parse row` and `return`s (with the
    comment `TODO: consider removing return`). A generic activity whose `Payload` is not JSON makes
    `json.loads` raise, so Plaso drops that row and every later row of the query: 25 generic
    activities (file alone) and 44 (with WAL) in the samples. WLP keeps the row and flags
    `Payload_not_json`.
  - The UserEngaged query inner-joins `Activity_PackageId` with `Platform = "packageid"`, so an
    activity with no such row is not reported by Plaso.
  - dissect.target's `wpndatabase.db` has no `ContainerSid` column, so Plaso reads none of its 250
    events.
  - Plaso writes an `ExpiryTime` of 0 as a `Not set` event (10 here). WLP writes no event for an
    unset time.
- **dissect**, every value (`tools/winact-eval/dissect_winact.py`, dissect.database 1.1, counts in
  `tests/fixtures/winact-dissect-expected.json`): dissect.database, a pure-Python SQLite reader, reads
  each database alone; all 279 Timeline and 543 notification rows equal WLP's events in every
  column, and every WLP event of the file alone is one of them. The WAL-applied state is read with
  Python's `sqlite3` on a copy (44 rows equal). That is the same SQLite engine as WLP's, so it checks
  WLP's reading of the rows, not SQLite's WAL replay.
- **l2tcsv** against Plaso's own l2tcsv (`tools/export-eval/plaso_compare.py`, name `winact` in
  `tests/fixtures/plaso-l2tcsv-expected.json`): the MACB letters of every Plaso time description are
  equal; 66 Timeline, 197 UserEngaged and 826 notification rows have the same key on both sides.
- **Synthetic** (`tools/winact-eval/make_synthetic.py`): databases made by Python's `sqlite3` with
  the museum samples' own schemas, holding what the samples lack: every Timeline time column,
  `ActivityOperation` rows, a payload that is not JSON and one that is not UTF-8, clipboard text,
  `NotificationData`, a time past a FILETIME's range, a handler time that is not a date, a malformed
  XML payload and a row with no time. All 30 expected events are written with the expected times
  and values, and no other.
- `tools/verify_output.py` reads every event's row back with Python's `sqlite3` and recomputes the
  time from the column the event names. `tests/winact_samples.rs` pins the counts per database and
  kind and checks a ZIP of the samples gives the same output. Linux and native Windows (MSVC and the
  Linux cross-build) give the same outputs.

## Not read

- `ActivityOperation` rows are written, but WLP does not join them to their `Activity` row.
- `HandlerSettings`, `HandlerAssets`, `WNSPushChannel`, `TransientTable` and `TimedNotification`.
- The `AppSettings`, `Metadata` and `ManualSequence` Timeline tables.
- Deleted rows in free pages or the freelist (as for the browsers, nothing is carved).

## References

- Plaso `windows_timeline` plugin (required structure, the two queries, POSIX times):
  https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/parsers/sqlite_plugins/windows_timeline.py
- Plaso `windows_push_notification` plugin (required structure with `ContainerSid`):
  https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/parsers/sqlite_plugins/windows_push_notification.py
- Plaso's SQLite plugin interface (the `return` after a failed row, lines 261 to 270):
  https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/parsers/sqlite_plugins/interface.py
- Plaso's SQLite parser (the database read alone and again with its WAL):
  https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/parsers/sqlite.py
- dissect.target `notifications.py` (handler times given the target's time zone) and
  `activitiescache.py`:
  https://github.com/fox-it/dissect.target/blob/4d44e6467d944e280073478ca1bdcf0565a63202/dissect/target/plugins/os/windows/notifications.py
  https://github.com/fox-it/dissect.target/blob/4d44e6467d944e280073478ca1bdcf0565a63202/dissect/target/plugins/os/windows/activitiescache.py
- WxTCmd `ActivitiesCache.cs` (`Executable`, Unix seconds) and `ActivityEntry.cs` (`ActivityTypes`):
  https://github.com/EricZimmerman/WxTCmd/blob/56c5157553cc289bc19515971f1a0209f458c860/WxTCmd/Classes/ActivitiesCache.cs
  https://github.com/EricZimmerman/WxTCmd/blob/56c5157553cc289bc19515971f1a0209f458c860/WxTCmd/Classes/ActivityEntry.cs
- kacos2000, WindowsTimeline (the activity types observed): https://github.com/kacos2000/WindowsTimeline
