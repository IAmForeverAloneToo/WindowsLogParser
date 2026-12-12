# WebCache: WebCacheV01.dat

`WebCacheV01.dat`, under `AppData\Local\Microsoft\Windows\WebCache\`, is the ESE (Extensible Storage
Engine) database where Internet Explorer, the legacy Edge, Explorer and other WinINet clients keep
their cache, history, cookies, downloads and DOM storage indexes. WLP reads it as artifact
`webcache`. The samples are listed in
[samples.md](samples.md#windows-timeline-notification-and-webcache-samples). The code is
`src/webcache.rs`; files reach it through the SRUM path in `src/run.rs` and `src/srum.rs`.

## The decoder

The ESE reader is `sootmark-ese` 0.1.1 (crate `ese`), the reader the SRUM decoder uses; why it was
chosen is in [srum.md](srum.md#the-decoder). A file is an ESE database when it carries the ESE
header signature (`0x89ABCDEF` at offset 4); it is a WebCache database when its catalog has a
`Containers` table with `ContainerId`, `Name` and `Directory`, whatever the file is called. A file
named `WebCacheV01.dat` that is not an ESE database is `unsupported` with that reason; an ESE
database that is neither SRUM nor WebCache is `unsupported` and the reason lists its tables.

ESE transaction logs are not replayed. The files the collector copies beside the database
(`V01.log`, `V01XXXXX.log`, `V01tmp.log`, `V01res*.jrs`, `V01.chk`, `WebCacheV01.jfm`) are listed in
the manifest as `unsupported`, each named for the database it belongs to, and the database's
statistics record them. A database whose header state is not `CleanShutdown` gets a
`webcache.dirty_database` warning: what only its logs hold is missing. A log file with no database
beside it is `unsupported` with that reason.

## Events

Each row of a table WLP knows gives one event per FILETIME column that is set. 0 means unset and
`0x7FFFFFFFFFFFFFFF` means never (an expiry that never comes); neither gives an event, and the body
keeps both (`<column>_utc` is `unset` or `never`). A row with no time set gives one event with a
missing time. The locator carries `table`, `row` (the row's place in the table, from 0) and `page`
(the leaf page that holds it), so a reader can find the record in the file.

| `record` | Tables | Time columns (event `event`) |
|---|---|---|
| `containers` | `Containers` | `LastAccessTime`, `LastScavengeTime` |
| `container_entry` | `Container_N` (every container, by its `Name` and `Directory` from `Containers`) | `SyncTime`, `CreationTime`, `ExpiryTime`, `ModifiedTime`, `AccessedTime`, `PostCheckTime` |
| `cookie` | `CookieEntryEx_N` | `Expires`, `LastModified` |
| `leak_file` | `LeakFiles` | `CreationTime` |
| `partition` | `Partitions`, `PartitionsEx` | `LastScavengeTime` |
| `blob_entry` | `BlobEntry` | `ModifiedTime` |
| `app_cache_entry` | `AppCacheEntry`, `AppCacheEntry_N` (and `Ex`) | `ExpiryTime`, `ModifiedTime`, `PostCheckTime` |
| `app_cache` | `AppCache`, `AppCache_N` (and `Ex`) | `AccessTime` |
| `dependency_entry` | `DependencyEntry`, `DependencyEntry_N` (and `Ex`) | `ModifiedTime` |
| `hsts_entry` | `HstsEntryEx_N` | `Expires`, `LastTimeUsed` |

Other tables (`MSys*` and anything WLP does not know) are counted in the statistics, not timelined.

The body has `record`, `event` (the column), `table`, for container and cookie rows
`container_id`, `container_name` and `container_directory`, and `columns`: every column of the row.
HTTP request and response headers and a cookie's name and value are UTF-8 text with a trailing NUL
removed (hex and `<column>_not_utf8` when they are not UTF-8); other binary columns are hex.

The column names and the FILETIME columns are those of Joachim Metz's esedb-kb description of the
WebCache tables. esedb-kb does not mark `CookieEntryEx.Expires`, `CookieEntryEx.LastModified` or
`HstsEntryEx.Expires` as FILETIMEs; the samples show they are: across the sample cookies,
`Expires` minus `LastModified` is a whole number of days (390 days 55 times, 365 days 37, 731 days
15, 730 days 14, 90 days 13, 30 days 12), and an HSTS entry's `Expires` minus `LastTimeUsed` is 365
days 43 times and 180 days 13, the common HSTS `max-age` values.

### Damaged databases

A page whose checksum fails, a record that cannot be fully read, or a page past the end of a cut
file is a `webcache.damaged` error naming the table and page (at most 100 per table), and the file
is `partial`. Rows still read from a damaged page are written, and every event from such a page
carries the note `page N of this table is damaged (see errors.jsonl); values read from it may be
wrong`. A database whose catalog cannot be read is `failed` with `webcache.unreadable`.

### Statistics

`files[].details.webcache` in the manifest: the ESE header (format version and revision, page size,
state), the ESE files beside it, that logs were not replayed, the containers (id, name, directory),
and per table its kind, rows, events, `never` values, damage reports and any time column it lacks.

## l2tcsv

`source` is `WEBHIST` and `sourcetype` `MSIE WebCache <kind> record`, Plaso's names for the five
kinds it reads (`container`, `containers`, `cookies`, `leak file`, `partitions`) and the same form
for the others (`blob`, `app cache entry`, `app cache`, `dependency`, `HSTS`). `type` is Plaso's
description where it has one: `Last Access Time` (`.A..`) for `AccessedTime`, `LastAccessTime` and
`AccessTime`; `Creation Time` (`...B`); `Content Modification Time` (`M...`) for `ModifiedTime`;
`Modification Time` (no letter) for a cookie's `LastModified`; `Expiration Time`, `Post Check
Time`, `Synchronization Time`, `Last Scavenge Time` and `Last Used Time` with no letter. `short`
and `desc` follow Plaso's formatters (`plaso/data/formatters/browser.yaml`): URL, access count,
synchronization count, file name, cached file size, request and response headers as `[line;
line]`, entry, container and cache identifiers and the container's name for a container entry,
and the equivalents for the other kinds.

## Verification

- **Plaso**, event by event (`tools/winact-eval/plaso_winact.py`, Plaso 20261027's `msie_webcache`,
  counts in `tests/fixtures/winact-plaso-expected.json`): Plaso's events are joined by their ids
  (container and entry ids, cookie hash, leak id, table id) and time column. All 8,126 container
  entry, 81 containers, 416 cookie, 71 leak file and 15 partition events are equal in every value.
  No Plaso event is missing from WLP and no value differs. What else there is has a named reason:
  - Plaso reads `Container_N` only for `BackgroundTransferApi`, `Content`, `Cookies`, `DOMStore`,
    `History`, `iedownload` and `MSHist*` (`_SUPPORTED_CONTAINER_NAMES`), and skips the
    `MicrosoftEdge_DNTException`, `MicrosoftEdge_EmieSiteList` and `MicrosoftEdge_EmieUserList`
    containers with a warning. WLP reads every container (20,643 events in containers of other
    names, 10 cookies of `MicrosoftEdge_EmieUserList`).
  - Plaso finds cookie tables only through `Containers` (34 events of cookie tables with no
    `Containers` row) and does not read the app cache, blob, dependency or HSTS tables.
  - Plaso writes a never-expiring `ExpiryTime` (`0x7FFFFFFFFFFFFFFF`) as an `Infinite` event dated
    0 (50 here); WLP writes no event and keeps `never` in the body.
  - **Plaso's headers for a long value are wrong.** Plaso converts request and response headers with
    a value callback, and `_GetRecordValues` passes the callback `record.get_value_data()`, the
    bytes stored in the record. For a long value those are its reference into the long value
    tree, not the headers (154 events here, compared as a note). `get_value_data_as_long_value()`,
    which pyesedb has and Plaso's `_GetRecordValue` uses for other columns, gives the headers, and
    they equal WLP's.
- **dissect.esedb**, every value (`tools/winact-eval/dissect_winact.py`, dissect.esedb 3.18, counts
  in `tests/fixtures/winact-dissect-expected.json`): every table of the five databases is walked;
  row N must be WLP's row N, every column equal, every FILETIME column give its event, and tables
  WLP does not timeline have the manifest's row count. 13,013 rows and 30,055 events are equal. One
  value differs: `ResponseHeaders` of `Container_13` row 3556 (EntryId 4181) in Plaso's
  `WebCacheV01_cookies.dat`, a long value in a dirty database with 32 KiB pages. WLP reads 23,926
  bytes, and so does libesedb (pyesedb 20260704,
  `get_value_data_as_long_value(...).get_data()`); dissect.esedb returns 25,014 bytes that equal
  WLP's for the first 16,300 and differ from there, at a long value chunk boundary. Two readers
  agree with WLP, so the fixture records it as dissect's reading of that value.
- **l2tcsv** against Plaso's own l2tcsv (name `winact` in `tests/fixtures/plaso-l2tcsv-expected.json`):
  every time description's MACB letters are equal, and 8,747 WebCache rows have the same key on both
  sides.
- **Damage** (`tools/winact-eval/make_synthetic.py` and `tests/winact_samples.rs`): a copy of Plaso's
  `WebCacheV01.dat` with 64 bytes of leaf page 379 overwritten is `partial` with a `webcache.damaged`
  error naming page 379; its events equal the unchanged copy's one for one, and exactly the 287
  events from page 379 carry the damage note. A copy cut to 200 pages is `partial`; every event it
  keeps equals the unchanged copy's, and every event it loses was on a page past the cut or in a
  table with a damage error. Eleven more truncated, mutated and zeroed copies each end `partial` or `failed`, or read every
  row as before where the change missed every row (a cut past the last used page, a byte change in
  free space), with no panic. A file named `WebCacheV01.dat` that is not ESE and a lone
  `V01.log` are `unsupported`.
- `tools/verify_output.py` checks every WebCache event's locator page is a leaf page of the file and
  that the event time is the FILETIME the body gives for the column the event names. Linux and
  native Windows (MSVC and the Linux cross-build) give the same outputs, and a ZIP of the samples
  the same as the folder.

## Not read

- ESE transaction logs (a dirty database lacks what only its logs hold).
- The cached files themselves (`INetCache`).
- Deleted records in free space.

## References

- esedb-kb, "MSIE web cache" (Joachim Metz; tables, columns and FILETIME columns):
  https://github.com/libyal/esedb-kb/blob/main/documentation/MSIE%20web%20cache.asciidoc
- Plaso `msie_webcache` plugin (supported and ignored container names, header conversion):
  https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/parsers/esedb_plugins/msie_webcache.py
- Plaso's ESE plugin interface (`_GetRecordValue` reads long values; `_GetRecordValues` passes the
  callback `record.get_value_data()`):
  https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/parsers/esedb_plugins/interface.py
- Plaso's WebCache formatters and time descriptions:
  https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/data/formatters/browser.yaml
  https://github.com/log2timeline/plaso/blob/34d63daad1beee52006f93de75ff17934700e3af/plaso/data/timeliner.yaml
- dissect.target `iexplore.py` (its WebCache reader, whose test database is a sample here):
  https://github.com/fox-it/dissect.target/blob/4d44e6467d944e280073478ca1bdcf0565a63202/dissect/target/plugins/apps/browser/iexplore.py
