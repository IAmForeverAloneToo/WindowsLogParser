# Exports: Plaso l2tcsv and TSK body file

`wlp timeline` writes two export formats next to `timeline.jsonl`:

| File | Format | When |
|---|---|---|
| `timeline.l2t.csv` | Plaso `l2tcsv`, the 17-field legacy log2timeline CSV | by default; `--no-l2tcsv` turns it off |
| `timeline.body` | The Sleuth Kit body file 3.x, times in UTC | only with `--bodyfile` |

Both formats are derived from `timeline.jsonl` and cannot hold everything it holds. `timeline.jsonl` stays the authoritative output. Every export row carries the event's source ID, relative path, evidence instance, artifact and locator, so it can be traced back to the exact `timeline.jsonl` event and the bytes in the evidence.

## References

The formats are defined only from public material:

- **l2tcsv.** Plaso's output module, `plaso/output/l2t_csv.py` and `plaso/output/shared_dsv.py`, in the PyPI release `plaso==20261027`, which is also the version the checks below run. Both files are identical at commit [`34d63daad1beee52006f93de75ff17934700e3af`](https://github.com/log2timeline/plaso/tree/34d63daad1beee52006f93de75ff17934700e3af), which the sample pins use; that commit is later than the release (its `plaso/__init__.py` says `20261121`). The user documentation is [Output format l2tcsv](https://plaso.readthedocs.io/en/latest/sources/user/Output-format-l2tcsv.html). The source, source type and timestamp descriptions come from the release's `plaso/data/timeliner.yaml`, `plaso/data/formatters/*.yaml` and `plaso/lib/definitions.py`; the first two have changed since (the Defender history parser's times among them), so the release, which the comparison runs, is what WLP matches.
- **Body file.** The Sleuth Kit's [body file format 3.x](https://wiki.sleuthkit.org/index.php?title=Body_file) and the readers that use it: TSK's `mactime` (`tools/timeline/mactime.base`) and Plaso's `bodyfile` parser (`plaso/parsers/bodyfile.py`, same commit).

WLP claims only what the checks below show: the l2tcsv file has Plaso's layout and agrees with Plaso's own output for the same evidence, and the body file reads correctly in `mactime` and in Plaso. Timeline Explorer, or any other viewer, was not run and is not claimed.

## Times

- **UTC only.** Both files are UTC. The `timezone` column of l2tcsv is always `UTC`. The evidence-derived time zone (`manifest.json` `time_zone`) is never applied, and the analysis host's zone is never used. The manifest says `"evidence_time_zone_applied": false` for each export.
- **Truncated to the second.** l2tcsv has a `date` (`MM/DD/YYYY`) and a `time` (`HH:MM:SS`) column. The body file has whole seconds since 1970. Both formats force whole seconds, so WLP writes the second the instant falls in, truncating toward the past as Plaso does. 1969-12-31T23:59:59.5Z is therefore second −1. The full 100 ns value stays on the row: in l2tcsv as `time_utc` and `time_filetime` in `extra`, and in the body file as `time_utc=` in the name. The manifest records this as `time_precision` or `time_base`.
- **Local times.** A source that wrote local time (SetupAPI, the firewall log, PowerShell transcripts) was converted to UTC in `timeline.jsonl` with the collection's own time zone ([text-logs.md](text-logs.md#local-times)), and is exported like any other UTC time. An event whose local time could not be converted (no SYSTEM hive, or a firewall log that does not say its time format) has `status: "local"` and is in neither export: it is counted as `local_time_not_converted`, per export and per source, like the skips below.
- **No valid time.** An event whose time is `missing` or `invalid` is never written as a date.
  - In l2tcsv it is written the way Plaso writes such an event: date `00/00/0000`, time `'--:--:--` (Plaso's own sanitizer adds the apostrophe), timezone `-`, MACB `....` and type `Not a time`. `notes` says why, for example `no valid time: invalid (FILETIME out of supported range)`. `extra` keeps `time_status`, `time_reason`, `time_raw` and the descriptions the time would have had (`time_descriptions`).
  - In the body file it has no line. It is counted under `no_valid_time`.
- **Body file only, skipped and counted.** The body file leaves out two more kinds of event:
  - `unix_second_zero`: a time in the first second of 1970-01-01 UTC. A body file time of 0 means "not set".
  - `before_1970`: a time before 1970. `mactime` silently drops negative times, so a line for one would be lost in the format's main reader.

  The counts appear per export and per source in `manifest.json` (`skipped`, `skipped_by_source`) and in the report's Exports table. The events stay in `timeline.jsonl` and `timeline.l2t.csv`.
- **`mactime` sorts by text.** `mactime` sorts by the time as a string, so times after 2286-11-20 (11 digits) sort before earlier ones. WLP writes them correctly; reading them in order is up to the reader.

## l2tcsv

The header is Plaso's:

`date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra`

There is one row per `timeline.jsonl` event, in the same order.

- **Values.** Fields are not quoted, as in Plaso. A comma, carriage return or line feed in a value becomes a space. A value longer than one character that starts with `=`, `+`, `-` or `@` gets a leading apostrophe, so a spreadsheet does not treat it as a formula. WLP also turns the other control characters (U+0000 to U+001F and U+007F) into spaces, which Plaso does not. The exact values are in `timeline.jsonl`.
- **`short`** is cut at 80 characters, as Plaso does: the first 77 characters plus `...`. `desc` is not cut.
- **`type`** holds the timestamp descriptions of the row, sorted and joined with `; `, as Plaso groups events that share a time.
- **`version`** is `2`.
- **`filename`** is the relative path in the input, with `/` separators.
- **`inode`** is the MFT entry for `$MFT` and USN rows, and `-` otherwise.
- **`format`** is `wlp/<artifact>`.
- **`extra`** is `key: value` items joined with `; `. It always starts with `source_id`, `relative_path`, `evidence_instance`, `artifact`, `locator`, `time_field`, `time_status` and `time_utc` (or `time_reason` and `time_raw`), followed by the event's own fields.

### Mapping onto Plaso's vocabulary

| WLP artifact | source | sourcetype | type (MACB) | Plaso equivalent |
|---|---|---|---|---|
| `evtx` | `EVT` | `WinEVTX` | `Creation Time` (`...B`) | `windows:evtx:record`. Plaso writes the record header's written time as a separate `Content Modification Time` row. WLP keeps it on the record's row as `written_time`, and adds `Content Modification Time` (`M..B`) only when the two times are equal to the 100 ns. That is also what Plaso's grouping shows in that case. |
| `mft` | `FILE` | `NTFS file stat` | from the event's MACB: `Content Modification Time`, `Last Access Time`, `Metadata Modification Time`, `Creation Time` | `fs:stat:ntfs`; WLP's `$MFT` events already group an attribute's equal times |
| `usn` | `FILE` | `NTFS USN change` | `Metadata Modification Time` (`..C.`) | `fs:ntfs:usn_change` |
| `registry` | `REG` | `Registry Key` | `Content Modification Time` (`M...`) | `windows:registry:key_value`. `short` is `[key path]`; `desc` adds the values, or `(empty)` when the key has none |
| `registry` value events (`registry.event_type` other than `key_last_write`, see [registry-artifacts.md](registry-artifacts.md)) | `REG`; `AMCACHE` and `AMCACHEPROGRAM` for Amcache; `FILE` for a shellbag entry's shell item time | Plaso's for the same data: `AppCompatCache Registry Key`, `Amcache Registry Entry`, `Amcache Programs Registry Entry`, `Background Activity Moderator Registry Key`, `UserAssist Registry Key`, `Run/Run Once Registry Key`, `Winlogon Registry Key`, `Registry Key` (other autostarts), `Service/Driver Configuration Registry Key`, `File entry shell item`, `BagMRU Registry Key`, `USBStor Registry Key`, `USB Registry Key` | Plaso's description of the time: `File Last Modification Time`, `Last Time Executed` (`.A..`), `Link Time`, `Installation Time`, `Last Connection Time` (`.A..`, the device's last arrival date), `Last Disconnect Time`; a time taken from the key's last-write is `Content Modification Time` (`M...`) | the matching Plaso `windows:registry:*` plugin event. `desc` is `[key path]` and the entry. One difference on purpose: Plaso calls a USB instance key's last-write time `Last Connection Time`; WLP writes it as the key's `Content Modification Time` and keeps `Last Connection Time` for the property Microsoft documents as the last arrival |
| `prefetch` | `LOG` | `WinPrefetch` for a run time, `System` for a volume's creation | `Last Time Executed` (`.A..`) for run slot 0, `Previous Last Time Executed` (`....`) for the others; `Creation Time` (`...B`) for a volume | `windows:prefetch:execution` and `windows:volume:creation` |
| `lnk` | `LNK`, `LOG` or `FILE` | `Windows Shortcut` for the header's target times; `System` for the time inside a version 1 tracker UUID; `File entry shell item` for a target shell item's FAT times | the times the event groups (`Creation Time; Last Access Time`, ...) | `windows:lnk:link`, `windows:distributed_link_tracking:creation`, `windows:shell_item:file_entry`. A link whose header records no time is one `Not a time` row |
| `jump_list` | as `lnk` for each link inside; `OLECF` for a DestList entry | `OLECF Dest list entry` | `Content Modification Time` (`M...`) for the entry's last-used time | `olecf:dest_list:entry` and the link types above |
| `recycle_bin` | `RECBIN` | `Recycle Bin` | `Content Deletion Time` (`M...`) | `windows:metadata:deleted_item` |
| `pca` | `LOG` | `Program Compatibility Assistant (PCA) Log` | `Last Time Executed` (`.A..`) | `windows:pca_log:entry`; `short` is `<path> was run` |
| `setupapi` | `LOG` | `Setup API Log` | `Added Time` (`...B`) for a section's start, `End Time` (`....`) for its end; a boot session `Boot Session Time` (`....`) | `windows:setupapi:log:line`; `desc` is `<title> - <exit status>`, `short` the reverse. Plaso writes no boot session event |
| `firewall_log` | `LOG` | `Windows Firewall Log` | `Content Modification Time` (`M...`) | `windows:firewall_log:entry`; `short` is `ACTION [PROTO] src : sport > dst : dport` |
| `powershell_transcript` | `LOG` | `PowerShell Transcript Event` | `Start Time` (`.A..`) for a session or command start, `End Time` (`....`) for the end | `powershell:transcript_log:entry`; `user` is the RunAs user. Plaso 20261027 writes no end time |
| `defender_detection` | `LOG` | `Windows Defender Detection History Log` | `Recorded Time` (`....`) for the tracking start; `Initial Detection Time`, `Last Threat Status Change Time`, `Remediation Time` (`....`) | `av:defender:detection_history`. Plaso 20261027 writes only the tracking start, one per detection |
| browser databases (`chromium_history`, `chromium_cookies`, `chromium_autofill`, `chromium_extension_activity`, `firefox_places`, `firefox_cookies`, `firefox_downloads`; see [browser.md](browser.md)) | `WEBHIST` | `Chrome History`, `Chrome Cookies`, `Chrome Autofill`, `Chrome Extension Activity`, `Firefox History` (places and downloads), `Firefox Cookies` | `Last Visited Time` (`.A..`); a download's `Start Time` (`.A..`) and `End Time` (`....`); `Creation Time` (`...B`), `Last Access Time` (`.A..`), `Expiration Time` (`....`) and `Last Update Time` (`....`) for cookies; `Last Used Time` (`....`) for autofill; `Recorded Time` (`....`) for extension activity; `Added Time` (`...B`), `Content Modification Time` (`M...`) and `Content Deletion Time` (`M...`) for bookmarks and annotations | `chrome:history:page_visited`, `chrome:history:file_downloaded`, `chrome:cookie:entry`, `chrome:autofill:entry`, `chrome:extension_activity:activity_log`, `firefox:places:page_visited`, `firefox:places:bookmark*`, `firefox:downloads:download`, `firefox:cookie:entry`. Plaso calls its Firefox cookie rows `Firefox Cache`; WLP writes `Firefox Cookies`. `user` is the profile's user from the path. psort puts a record's times that fall in the same second on one row (`Creation Time; Last Access Time`); WLP writes one row per time. A row read from a database's write-ahead log or hot journal view ends its `desc` with `[SQLite view: ...]` |
| `srum` (see [srum.md](srum.md)) | `LOG` | `System Resource Usage Monitor` | `Recorded Time` (`....`) for a row's TimeStamp; `Last Connection Time` (`.A..`) for the network connectivity table's ConnectStartTime; `Start Time` (`.A..`) and `End Time` (`....`) for the StartTime and EndTime columns (App Timeline, vfuprov); the field name `SRUM EventTimestamp` (`....`) for the energy usage tables' EventTimestamp, which no Plaso description fits | `windows:srum:application_usage`, `windows:srum:network_connectivity`, `windows:srum:network_usage`. Plaso reads only those three tables; the other tables' rows use the same source and sourcetype. `short` is the application (Plaso's short message), or `AppId <n>` when the id map has no name; `user` is the profile's user name from the SOFTWARE hive, else the SID; `desc` names the provider, the application, the user and every other column |
| `windows_timeline` (see [windows-sqlite.md](windows-sqlite.md)) | `Windows Timeline` | `User Engaged Windows Timeline` for a `UserEngaged` payload, else `Windows Timeline` | `Start Time` (`.A..`), `End Time` (`....`), `Expiration Time` (`....`); `Creation Time` (`...B`) for an operation's CreatedTime; the field name (`Timeline Activity LastModifiedTime`, ...) with no letter for the times Plaso does not place | `windows:timeline:user_engaged`, `windows:timeline:generic`. Plaso writes an Activity only at its StartTime. `short` is the package or application, `desc` Plaso's fields plus the activity type, clipboard text and operation type |
| `windows_push_notifications` (see [windows-sqlite.md](windows-sqlite.md)) | `Windows Push Notification Database` | the same | `Arrival Time`, `Expiration Time`, `Modification Time` (`....`); `Creation Time` (`...B`) | `windows:push_notification:notification`, `windows:push_notification:notification_handler`. `short` is the notification's texts (else its payload) or the handler's identifier. Plaso writes an expiry of 0 as a `Not set` row dated `00/00/0000`; WLP writes none |
| `webcache` (see [webcache.md](webcache.md)) | `WEBHIST` | `MSIE WebCache container record`, `... containers record`, `... cookies record`, `... leak file record`, `... partitions record`, and the same form for `blob`, `app cache entry`, `app cache`, `dependency`, `HSTS` | `Last Access Time` (`.A..`); `Creation Time` (`...B`); `Content Modification Time` (`M...`) for ModifiedTime; `Modification Time` (`....`) for a cookie's LastModified; `Expiration Time`, `Post Check Time`, `Synchronization Time`, `Last Scavenge Time`, `Last Used Time` (`....`) | `msie:webcache:container`, `:containers`, `:cookie`, `:leak_file`, `:partitions`. Plaso writes a never-expiring time as an `Infinite` row dated `00/00/0000`; WLP writes none |
| `etl` (see [etl.md](etl.md)) | `LOG` | `ETW Trace Log` | `Start Time` (`.A..`) for the trace start (the log file header's StartTime); `End Time` (`....`) for its EndTime; `Recorded Time` (`....`) for every record | none: Plaso has no ETL parser. `short` is `Trace started` or `Trace ended`, or the provider (its name, else its GUID) and the event name (else `event <id>`, else `opcode <n>`); `user` is the record's SID when it carries one; `desc` adds the provider GUID, process and thread id, and the decoded fields, the string-only message, or `(payload not decoded: <reason>)`; `label` is `ETL <logger>`. The payload hex stays in the timeline only |
| `outlook_pst` (see [pst.md](pst.md)) | `EMAIL` | `Outlook PST/OST` | `Sent Time` (`....`) for PidTagClientSubmitTime; `Creation Time` (`...B`); `Content Modification Time` (`M...`); `Scheduled to start` and `Scheduled to end` (`....`) for an appointment; the field name `PidTagMessageDeliveryTime` (`....`) for the delivery time, which no Plaso description fits | none: Plaso has no PST or OST parser. `short` is the message class and subject; `desc` names the folder, subject, sender, recipients, location, message ID and attachment names |
| anything newer | `WLP` | the artifact name | from the event | none. Written generically so every event is still exported and the counts still reconcile |

## Body file

Each line is `MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime`, one line per event with a usable time:

- **MD5, mode, UID and GID** are `0`.
- **inode** is the MFT entry for `$MFT` and USN events, and `0` otherwise.
- **size** is the event's `logical_size` where it has one (`$MFT` `$FILE_NAME` events), and `0` otherwise.
- **Time columns.** The time goes in the columns named by the event's MACB letters: A to atime, M to mtime, C to ctime, B to crtime. The other columns are `0`. An event with no MACB letter puts its time in mtime.
- **name** is a label followed by the provenance:
  - The label is the path for `$MFT`, plus ` ($FILE_NAME)` for `$FILE_NAME` times, as TSK's `fls -m` writes it. For USN it is `path (USN: reasons)`, for registry `REG key path`, and for EVTX `EVTX channel event-id provider record N`.
  - The provenance is ` (wlp: relative_path=…; evidence_instance=…; artifact=…; locator=…; time_field=…; time_utc=…; source_id=wlp-src-…)`. It always ends with the source ID.
- **Escaping of the name:**
  - `%` is written as `%25` and `|` as `%7C`. `mactime` splits every line on `|` and decodes `%XX` in every field, so this round-trips.
  - Control characters (U+0000 to U+001F and U+007F to U+009F) become `^`, as `fls` writes them. `mactime` drops an entry whose name holds a line break.
  - `\` is written as `/`, as `fls` writes NTFS paths. Plaso's bodyfile parser decodes `\\`, `\|` and `\xNN`, so a Windows path such as `\Windows\WinSxS\x86_...` would otherwise reach it mangled.

  The exact name is in `timeline.jsonl` at the same locator.

## How it is written and checked

- **Streaming.** Both files are written in one streaming pass over `timeline.jsonl` as it is on disk, after it has been finalized. One row is in memory at a time, so memory does not grow with the timeline. Each file is written under a temporary name, flushed and renamed, like the other outputs. Before renaming, WLP checks that `timeline.jsonl`'s SHA-256 and line count are still the ones it recorded.
- **Readback.** Both files are read back from disk before `manifest.json` is written, in lockstep with `timeline.jsonl`. For every row, WLP checks:
  - the source ID;
  - the relative path;
  - the date, time and zone against `time.value`'s own text, or the no-time placeholders. For the body file, every non-zero time column is checked against the event's Unix second.

  The readback also checks:
  - the header;
  - that no line is extra or missing;
  - the file's SHA-256;
  - that, for every input file, rows plus skipped equal that file's `events` in the manifest.

  Any mismatch is a verification problem: the run fails with exit status 2.
- **Failures.** A write or finalization failure of either export fails the run with exit status 2 and leaves no partial file under the final name.
- **Manifest and report.** `manifest.json` has an `exports` section: file, format, reference, rows, skipped counts, SHA-256, time base and zone. The files are also listed under `outputs`. `report.md` has an Exports table.

## Verification

Run on Linux x86_64 during development, and repeated by CI (`.github/workflows/ci.yml`) on every pull request.

| Check | Command | Result |
|---|---|---|
| Unit and CLI tests | `cargo test --release` (`src/export/*`, `tests/exports.rs`) | pass. They cover rows, MACB, escaping, readback catching a wrong date, a missing row, an extra row and a moved body time, and failures (leftover temp file, `timeline.jsonl` changed underneath, missing timeline). The CLI tests cover the default and optional exports, turning them off, identical output with 1 and 4 workers, a 1 MiB sort budget and another working directory, and an empty input. |
| Independent readback (Python, no WLP code) | `python3 -I tools/verify_exports.py <out> --require l2tcsv,bodyfile` | 0 problems on all four sample trees: EVTX and `$MFT` samples (166,444 rows; body 166,441, 3 `no_valid_time`); synthetic `$MFT` (2,970; body 2,922, with 41 `unix_second_zero`, 2 `before_1970`, 5 `no_valid_time`); registry (358,279 rows; body 357,904, 375 `no_valid_time`: value events without a time, such as ShimCache entries with a zero FILETIME); USN (188,264; body 188,263, 1 `no_valid_time`) |
| TSK `mactime` reads every body line | `python3 -I tools/export-eval/mactime_check.py <out>/timeline.body` (runs `mactime -b … -z UTC -d -y`) | every line on all four trees appears with the same name, inode, MACB and second; no negative times |
| Plaso's bodyfile parser reads every body line | `log2timeline --parsers bodyfile`, `psort -o l2tcsv`, then `tools/export-eval/plaso_bodyfile_check.py` | every line on all four trees gives exactly one Plaso row with the same name, inode, date, time and MACB |
| l2tcsv against Plaso's own l2tcsv | `log2timeline --parsers winevtx,mft` (samples), `usnjrnl,mft` (Plaso's own `usnjrnl.qcow2`), `winreg` (registry samples); `psort -o l2tcsv`; then `tools/export-eval/plaso_compare.py … --expect tests/fixtures/plaso-l2tcsv-expected.json` | Every row on either side is in a named, explained category, and the counts are exact. A change fails CI. Summary in the next section. |
| Windows | CI only: the native Windows job runs `verify_exports.py` on its own runs and `compare_runs.py`, which now also compares `timeline.l2t.csv` and `timeline.body` byte for byte, against the Linux outputs and the MinGW cross-built exe | not yet run at the time of writing; see the pull request's CI |

### Agreement with Plaso 20261027

| Input | Equal rows | Differences, all explained in the fixture |
|---|---|---|
| EVTX samples | 108,455 record rows (date, time, zone, MACB, source, sourcetype, host, event ID); 1,737 written-time rows equal WLP's `written_time` | Plaso only: 338 records libevtx carves from chunk slack ("recovered"); WLP does not carve. WLP only: 696 records Plaso cannot parse, each with a Plaso extraction warning. 2 written times of 0, which Plaso shows as 01/01/1601 and WLP marks invalid. |
| `$MFT` samples | 57,245 rows (file reference, attribute, date, time, MACB) | Plaso only: 76 `$OBJECT_ID` UUID times, which WLP does not decode. WLP only: 48 rows in single-record extracts that Plaso cannot open. |
| USN, Plaso's own test image | 19 of 19 USN rows; 53 `$MFT` rows | Plaso only: 8 rows from `$MFTMirr` and 2 `$OBJECT_ID` times |
| Registry samples | 246,401 key last-write rows and 85,227 more in hives WLP replayed from their logs; 6,704 value-parser rows (ShimCache, UserAssist, BAM, services, autostarts, shellbags, USB) equal to a Plaso plugin row on hive, second, key, time meaning, source and sourcetype | WLP only: 3,587 keys changed by log replay (Plaso reads the primary file without the logs); 11,712 keys in hives Plaso cannot open or decodes differently, or that a Plaso plugin writes without the key in brackets; 3,666 keys Plaso hands to a plugin instead of writing the key's own row; 982 value rows Plaso has no row for (a Windows 8.1 ShimCache Plaso does not recognise, a hive Plaso reads nothing from, USB property dates, entries with no time, replayed hives). Plaso only: 4,152 rows from plugins WLP has no parser for yet (task cache, shutdown, MRU lists, MSIE zones, networks, ...), its per-entry AppCompatCache key-time rows, keys written twice, and the pre-replay state. The value events are compared field by field in [registry-artifacts.md](registry-artifacts.md). |
| Browser samples | 2,848 rows with an equal (file, sourcetype, time meaning, date, time) key; MACB equal for all 17 time meanings both write | Plaso only: 63 Google Analytics cookie rows (Plaso decodes `__utma`, `__utmb`, `__utmz`) and 2 unset times. WLP only: 60 rows in files or tables Plaso stops on or does not select (a History without `visit_source`, pre-schema-27 download end times, a places.sqlite without `moz_items_annos`, Firefox 25 download annotations). The synthetic WAL and journal tree is compared too (`browser_synthetic`); the event-by-event comparison is in [browser.md](browser.md#verification). |

### Not verified

- Timeline Explorer and other viewers were not run.
- The native Windows run of the exports is only in CI. Its result is on the pull request, not in this document.
- Plaso's `dynamic` CSV and other output formats are not produced.
