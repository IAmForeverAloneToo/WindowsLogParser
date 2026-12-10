# Browser history: Chromium-family browsers and Firefox

WLP reads the SQLite databases that Chromium-family browsers (Chrome, Edge, Brave, Vivaldi, Opera,
Chromium) and Firefox keep in a profile: browsing history, downloads, cookies, form autofill entries,
bookmarks and extension activity. A database is read as the file alone and, when its `-wal` or hot
`-journal` was collected beside it, also as the browser would see it now, and every event says which
of the two it came from. The samples are listed in [samples.md](samples.md#browser-samples).

## The decoder

The reader is SQLite itself: the `rusqlite` crate (`=0.43.0`) with its `bundled` feature, which
compiles SQLite 3.54.1 (the amalgamation in `libsqlite3-sys` 0.40.0) into `wlp.exe`, so there is no
`sqlite3.dll` to ship or find (CI checks the PE imports). SQLite's own library is the only reader
that applies a write-ahead log or rolls back a hot journal exactly as the browser's SQLite would,
which is what the second view below depends on, and Plaso and Hindsight both read these databases
through it too (Python's `sqlite3`). The code is `src/browser/mod.rs` (identification, queries, time
conversion, events) and `src/browser/sqlite.rs` (opening, WAL and journal inspection, work copies).

## What WLP recognises

A file is a candidate when it starts with `SQLite format 3\0`, whatever it is called. It is then
identified by its tables and the columns WLP's queries need, the way Plaso's plugins check their
`REQUIRED_STRUCTURE`:

| Artifact | Database | Identified by |
|---|---|---|
| `chromium_history` | `History` | `urls` (id, url, title, visit_count, typed_count, last_visit_time, hidden) and `visits` (id, url, visit_time, from_visit, transition) |
| `chromium_cookies` | `Cookies`, `Network\Cookies` | `cookies` with creation_utc, host_key, name, value, path, expires_utc, last_access_utc |
| `chromium_autofill` | `Web Data` | `autofill` with name, value, count, date_created, date_last_used |
| `chromium_extension_activity` | `Extension Activity` | `activitylog_compressed`, `string_ids` and `url_ids` |
| `firefox_places` | `places.sqlite` | `moz_places` and `moz_historyvisits` |
| `firefox_cookies` | `cookies.sqlite` | `moz_cookies` with name, value, host, path, expiry, lastAccessed, creationTime |
| `firefox_downloads` | `downloads.sqlite` (Firefox 25 and earlier) | `moz_downloads` |

A SQLite database that matches none of these (Firefox `formhistory.sqlite` and `permissions.sqlite`,
Chromium `Login Data`, `Top Sites`, `Favicons` and the others the collector copies) is
`unsupported`, and the reason lists its tables. A database whose file cannot be opened or whose
schema cannot be read is `failed` with `sqlite.unreadable`; a query that stops part way (a damaged
page) is `sqlite.query_failed`, the rows read before it stay on the timeline and the file is
`partial`.

The profile is read from the path when it follows the DFIR collector's layout
(`06_Browser/<user>/<browser>/<profile>/...`) or the browser's own (`Users/<user>/AppData/Local/
Google/Chrome/User Data/<profile>/...`, `.../Mozilla/Firefox/Profiles/<profile>/...` and the
equivalents for Edge, Brave, Vivaldi, Chromium and Opera). It is the event body's `profile`
(`browser`, `user`, `profile`, and `from`, which layout it came from), and the l2tcsv `user` column.

## Events

Each row gives one event per time it holds that is set. A time column of 0 or NULL is not a time
and gives no event; a value outside the range of a FILETIME is an `invalid` event with the raw value
kept. The body carries every column read (with the joined values below), and `kind`; `locator`
carries `table`, `rowid` and `view`.

| Artifact | `kind` | Time column and encoding | Joined or decoded |
|---|---|---|---|
| `chromium_history` | `page_visited` | `visits.visit_time`, microseconds since 1601 (`base::Time`, [time.h](https://chromium.googlesource.com/chromium/src/+/b57da4e8340358ba364a0c8623a6e81b977dceb2/base/time/time.h)) | the URL and title, the referring visit's URL and title (`from_visit`), `visit_source` ([history_types.h](https://chromium.googlesource.com/chromium/src/+/b57da4e8340358ba364a0c8623a6e81b977dceb2/components/history/core/browser/history_types.h)), the core transition and its qualifiers ([page_transition_types.h](https://chromium.googlesource.com/chromium/src/+/b57da4e8340358ba364a0c8623a6e81b977dceb2/ui/base/page_transition_types.h)), keyword search terms |
| `chromium_history` | `download_started`, `download_finished`, `download_last_accessed` | `downloads.start_time`, `end_time`, `last_access_time`; microseconds since 1601, or seconds since 1970 before History schema 27 | the redirect chain from `downloads_url_chains` in `chain_index` order; state, danger type and interrupt reason names |
| `chromium_cookies` | `cookie_created`, `cookie_last_accessed`, `cookie_expires`, `cookie_last_updated` | `creation_utc`, `last_access_utc`, `expires_utc`, `last_update_utc` (schema 24), microseconds since 1601 | the size of `encrypted_value` (the value itself is encrypted with a key WLP does not have) |
| `chromium_autofill` | `autofill_created`, `autofill_last_used` | `date_created`, `date_last_used`, seconds since 1970 (`base::Time::FromTimeT` in [autocomplete_table.cc](https://chromium.googlesource.com/chromium/src/+/b57da4e8340358ba364a0c8623a6e81b977dceb2/components/autofill/core/browser/webdata/autocomplete/autocomplete_table.cc)) | |
| `chromium_extension_activity` | `extension_activity` | `activitylog_compressed.time`, microseconds since 1601 | the strings and URLs of Chromium's own `activitylog_uncompressed` view, joined from `string_ids` and `url_ids` |
| `firefox_places` | `page_visited` | `moz_historyvisits.visit_date`, microseconds since 1970 (PRTime) | URL, title, host, referring visit's URL, visit type name ([nsINavHistoryService.idl](https://hg.mozilla.org/mozilla-central/file/f0f8ee76aec083407118a7b6daf6ebe4bc926544/toolkit/components/places/nsINavHistoryService.idl)) |
| `firefox_places` | `bookmark_added`, `bookmark_modified` | `moz_bookmarks.dateAdded`, `lastModified` | type name ([nsINavBookmarksService.idl](https://hg.mozilla.org/mozilla-central/file/f0f8ee76aec083407118a7b6daf6ebe4bc926544/toolkit/components/places/nsINavBookmarksService.idl): 1 bookmark, 2 folder, 3 separator), parent folder's title, the URL |
| `firefox_places` | `bookmark_removed` | `moz_bookmarks_deleted.dateRemoved` | the GUID only: Firefox writes this tombstone only for a bookmark Sync had uploaded, and the title and URL went with the bookmark ([nsPlacesTables.h](https://hg.mozilla.org/mozilla-central/file/f0f8ee76aec083407118a7b6daf6ebe4bc926544/toolkit/components/places/nsPlacesTables.h)) |
| `firefox_places` | `bookmark_annotation_added`, `bookmark_annotation_modified` | `moz_items_annos.dateAdded`, `lastModified` | the annotation's name and content, the bookmark's title and URL (left joins, so an annotation on a folder is kept) |
| `firefox_places` | `download_started`, `download_finished` | the `downloads/destinationFileURI` annotation's `dateAdded`; the `endTime` (milliseconds since 1970) inside the `downloads/metaData` annotation's JSON | URL, title, destination, the parsed metaData (state name, size). Firefox 26 and later store downloads this way ([DownloadHistory.sys.mjs](https://hg.mozilla.org/mozilla-central/file/f0f8ee76aec083407118a7b6daf6ebe4bc926544/toolkit/components/downloads/DownloadHistory.sys.mjs)) |
| `firefox_cookies` | `cookie_created`, `cookie_last_accessed`, `cookie_expires`, `cookie_last_updated` | `creationTime`, `lastAccessed`, `updateTime` (schema 17) in microseconds; `expiry` in seconds before cookies schema 16 and milliseconds from 16 | |
| `firefox_downloads` | `download_started`, `download_finished` | `moz_downloads.startTime`, `endTime`, microseconds since 1970 | |

Two of these encodings are easy to get wrong and both public references do:

- **Firefox cookie expiry is in milliseconds from cookies schema 16.** The schema 15 to 16 upgrade is
  `UPDATE moz_cookies SET expiry = expiry * 1000` and the cookie is written with `ExpiryInMSec()`
  ([CookiePersistentStorage.cpp](https://hg.mozilla.org/mozilla-central/file/f0f8ee76aec083407118a7b6daf6ebe4bc926544/netwerk/cookie/CookiePersistentStorage.cpp),
  `COOKIES_SCHEMA_VERSION` 17). WLP chooses by the database's `PRAGMA user_version`. Plaso reads it
  as seconds and dates such an expiry in the year 59300; Hindsight reads it as seconds, overflows
  and leaves it empty. The same upgrade, schema 16 to 17, sets every existing cookie's `updateTime`
  to the moment of the upgrade, so on a migrated profile many cookies share one last update time
  that says when Firefox was updated, not when the cookie was.
- **Chromium download times were `time_t` seconds before History schema 27**
  (`MigrateDownloadsReasonPathsAndDangerType` in
  [download_database.cc](https://chromium.googlesource.com/chromium/src/+/b57da4e8340358ba364a0c8623a6e81b977dceb2/components/history/core/browser/download_database.cc)
  converts them). WLP reads the old `downloads` table (`full_path`, `url`) with seconds, and the
  event's `time.field` says so.

The download pivot rules (`network.browser_download_chromium`, `network.browser_download_firefox`,
`network.browser_download_firefox_legacy`) list one row per download, at its start; see
[pivots.md](pivots.md).

## Write-ahead logs and hot journals

A browser that is running, or was not shut down cleanly, leaves committed changes in the
database's `-wal` file that are not yet in the database file. SQLite's documentation says the WAL
"is part of the persistent state of the database and should be kept with the database if the
database is copied or moved" ([sqlite.org/wal.html](https://www.sqlite.org/wal.html)). A rollback
journal is "hot" when a transaction did not finish, and SQLite rolls it back before reading
([sqlite.org/lockingv3.html](https://www.sqlite.org/lockingv3.html), section 4); until then the
database file can hold that transaction's uncommitted pages.

WLP pairs a `-wal`, `-journal` or `-shm` with the database of the same name in the same folder and
reads two views:

1. **The file alone**, opened read-only with `immutable=1` ("SQLite always opens immutable database
   files read-only and it skips all file locking and change detection",
   [sqlite.org/uri.html](https://www.sqlite.org/uri.html)). The input is never opened for writing
   and no sidecar is created beside it.
2. **The current state**: a copy of the database and its `-wal` or `-journal` in
   `<out>/.wlp-work/sqlite/`, opened read-write so that SQLite applies the WAL or rolls back the
   journal, then set to `query_only`. The `-shm` is never copied: the wal-index "is transient" and
   is "reconstructed from the original WAL file"
   ([sqlite.org/fileformat2.html](https://www.sqlite.org/fileformat2.html), section 4.5). The copy is
   deleted when the file is done.

Each row is compared between the views by table and rowid on the query's output (so a changed
joined value, such as a renamed URL title, counts as a change), and every event carries
`sqlite_view`:

| `sqlite_view` | Meaning |
|---|---|
| `file` | no sidecar applies; the file alone |
| `file_and_wal` | identical in the file alone and with the WAL applied |
| `wal` | only with the WAL applied: added, or changed, by a committed WAL transaction |
| `file_superseded_by_wal` | in the file alone, but deleted or changed by a committed WAL transaction |
| `file_and_journal` | identical in the file alone and after the hot journal is rolled back |
| `journal_rollback` | only after the rollback: the file alone holds an uncommitted change to it |
| `file_uncommitted` | in the file alone, written by a transaction that never committed |

A changed row appears once from each side, both marked `changed_between_views: true`. The
manifest's `details.sqlite` counts records per record type and view and names the sidecar applied
with its header facts (committed transactions and frames, and frames not read). A WAL with a bad
header, or one SQLite refuses, is not applied: the file alone is read and the sidecar's entry says
why (`sqlite.sidecar_not_applied`). Each sidecar has its own manifest entry, `parsed_no_events`,
whose reason says what was done with it (applied, rolled back, or for a `-shm` not read, since
SQLite rebuilds it). A `-wal`, `-journal` or `-shm` with no database beside it is `unsupported`,
because a WAL holds pages, not records.

What this does not do: it does not carve deleted records from free pages, from the WAL's
uncommitted or superseded frames, or from a journal's other pages.

## Verification

All of this runs in CI on Linux. On native Windows the Rust tests run too, and `wlp.exe` (MSVC) and
the cross-built `wlp-gnu.exe` read the public samples and the synthetic tree, with the same
independent checks and outputs equal to the Linux run (`.github/workflows/ci.yml`).

- **Read-back.** `tools/verify_output.py` opens every database again with Python's own `sqlite3`
  (immutable for the file view; a copy with the sidecar for the current view) and checks that each
  event's row exists in the view it names, that the time column converted independently gives the
  event's FILETIME (the Firefox download end from the metaData JSON), and that the view claims hold.
  On the public samples all 2,908 events are read back.
- **Plaso 20261027**, event by event: `tools/browser-eval/plaso_browser.py` compares WLP's timeline
  with `psort -a -o json_line` for the same files. Every difference is a named category in
  `tests/fixtures/browser-plaso-expected.json`, traced to Plaso's source or its extraction warnings.
  Public samples: 2,830 WLP events equal field by field; 270 more Plaso events are a second copy of
  one WLP event (Plaso's `firefox_2_cookies` and `firefox_10_cookies` plugins both read the same
  table); 2 differ on a download's `opened` field, which Plaso's `chrome_8_history` query does not
  select. Plaso alone: 125 Google Analytics cookie events (below), 3 times that are not set and 1
  expiry of 0. WLP alone: files or tables Plaso stops on (`hindsight/chrome/01/History` has no
  `visit_source` table; `firefox_history` needs `moz_items_annos`, which Hindsight's synthetic
  profile lacks; `firefox_118_downloads` pairs an annotation with the attribute ID one higher and
  fails on `firefox_25_places.sqlite`), bookmark separators and folder annotations Plaso's queries
  drop, and pre-schema-27 download end times Plaso's query does not select.
- **Plaso's l2tcsv**: `tools/export-eval/plaso_compare.py` compares WLP's `timeline.l2t.csv` with
  `psort -o l2tcsv` (names `browser` and `browser_synthetic` in
  `tests/fixtures/plaso-l2tcsv-expected.json`). Public samples: 2,848 rows have an equal key (file,
  sourcetype, time meaning, date, time), and the MACB letters are equal for all 17 time meanings
  the two share. The rest are the differences above, seen at whole seconds.
- **Hindsight 2026.11** (Apache-2.0, `obsidianforensics/hindsight` at `36beb3b9`), a second public
  reference: `tools/browser-eval/hindsight_browser.py` joins every Hindsight row to a WLP event and
  compares every value both carry (`tests/fixtures/browser-hindsight-expected.json`). Public samples:
  all 1,365 Hindsight rows equal a WLP event field for field. WLP's other events are each named:
  Hindsight writes an expiry or a download end as a field rather than a row (compared there), skips
  separators and root folders, writes no accessed row when it equals creation, does not read
  Extension Activity, `downloads.sqlite` or `moz_items_annos`, and stops on two old schemas
  (`no such column: sameSite`, `no such column: b.guid`).
- **Synthetic WAL and journal samples.** No public sample has a `-wal` or hot journal, so
  `tools/browser-eval/make_synthetic.py` builds them from Chromium's own schema dumps
  (`history.70.sql`, `version_163.sql`, pinned in `tests/fixtures/browser-schema.lock`) with
  Python's `sqlite3`, in the collector's layout: a Chrome History with a WAL that adds a visit,
  renames a URL and deletes a download; an Edge History with a hot journal whose uncommitted visit
  reached the file (the generator checks that premise and refuses to write the case otherwise);
  current-schema Chrome Cookies and Web Data; a Firefox places.sqlite whose WAL deletes a bookmark
  and writes its tombstone; and Firefox cookies at schemas 15 and 17. `make_synthetic.py check`
  compares WLP's events with the 44 the generator wrote down, view by view. Plaso and Hindsight run
  on the same tree. Hindsight reads only the current state (it copies the database with its
  sidecars and opens the copy, so the WAL is applied and the hot journal rolled back); Plaso reads
  the file alone and then again with the WAL applied, naming that pass after the `-wal`, and does
  not roll the journal back, so it reads the uncommitted visit as an ordinary one. That accounts for
  every view difference in the two expected files.
- **Rust tests**: `tests/browser.rs` builds WAL, hot journal, damaged and lone-sidecar databases at
  test time with the bundled SQLite and checks the views, that the input is unchanged (SHA-256 and
  modification time) and the work copies are gone, ZIP input equal to the folder, one worker equal
  to four, and that a damaged page gives `partial` with the rows before it.
  `tests/browser_samples.rs` checks exact counts per artifact, kind and time status on the public
  samples, values Plaso's own tests assert for the same files, and the pivots.

## Not read yet

- Google Analytics cookie values (`__utma`, `__utmb`, `__utmz`): Plaso splits them into visit
  counts and times; WLP keeps the raw cookie.
- Chromium `Preferences` (JSON; Plaso has a `chrome_preferences` parser), the Chromium and Firefox
  disk caches (Plaso has cache parsers), `Login Data` (saved sign-ins: URL and times), `Top Sites`,
  `Shortcuts`, `Favicons`, `Media History`, `Network Action Predictor`, `DownloadMetadata`, Edge
  `Collections`, Firefox `formhistory.sqlite`, `permissions.sqlite`, `favicons.sqlite`, session
  store files and the add-on inventory. The collector copies all of these; WLP reports them as
  `unsupported`.
- Records deleted from free pages or left in WAL frames that are not the current state.
- Encrypted cookie values: WLP records the size of `encrypted_value` only.
