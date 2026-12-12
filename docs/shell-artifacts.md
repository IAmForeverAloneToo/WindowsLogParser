# Prefetch, LNK, jump lists and the Recycle Bin

WLP reads four Windows artifacts that record program execution, file and folder use, and
deletion. How the decoders were chosen is in [shell-decoder-evaluation.md](shell-decoder-evaluation.md);
the samples they are tested on are in [samples.md](samples.md#prefetch-lnk-jump-list-and-recycle-bin-samples).

## What WLP recognises

| Artifact | Recognised by | Decoder |
|---|---|---|
| `prefetch` | `SCCA` at offset 4 with format version 17, 23, 26, 30 or 31; or a name ending `.pf` with the `MAM\x04`/`MAM\x84` compressed header (Windows 8.1 and later) | sootmark-prefetch 0.1.1, which decompresses MAM (LZXPRESS Huffman) itself, so compressed files are read on Linux too |
| `lnk` | the 20-byte shell link header: size `0x4C` and CLSID `00021401-0000-0000-C000-000000000046` ([MS-SHLLINK] 2.1), whatever the file is called | sootmark-shell 0.3.0, vendored with two fixes, and with one correction WLP makes on top (below) |
| `jump_list` | a name ending `.automaticDestinations-ms` with the compound file signature, or `.customDestinations-ms` with format version 2; or, under any name, format version 2 in the first 4 bytes and the footer signature `0xbabffbab` in the last 4 (the signature Plaso's `custom_destinations` parser matches). The last rule finds the temporary copies Explorer writes before renaming a custom jump list (`*.temp`, `*.customDestinations-ms~RF*.TMP`) | sootmark-shell 0.3.0, as above |
| `recycle_bin` | a name starting `$I` whose header is version 1 (544 bytes) or version 2 (28 bytes plus the path); a name starting `INFO2` with 800-byte records | sootmark-recyclebin 0.1.0 |

A file named like one of these that fails its check is reported `unsupported` with the reason
(for example "named like a Prefetch file (*.pf) but has neither the SCCA signature of a known
version nor the MAM compressed header"), never silently skipped. A file that is recognised but
cannot be decoded is `failed`, with the decoder's reason in `errors.jsonl`.

### The same jump list held twice

A collection can hold one jump list in two files, and reading both would put every one of its
events in the timeline twice. WLP reads each such file once and lists the other as `excluded`, with
its SHA-256 and a reason that names the file read (`byte-identical copy of <path> (same SHA-256),
...`). Only a byte-identical file is excluded: a copy that differs in any byte is read in full.
Two cases are recognised (`pair_jump_list_copies` and `jump_list_copy_of` in
`src/artifacts/mod.rs`):

- **The same folder collected twice.** A collection that copies a profile's whole `Recent` folder
  and its `AutomaticDestinations` and `CustomDestinations` folders again on their own holds every
  jump list at two paths that differ only in the folder above the jump list folder
  (`<user>/RecentItems/AutomaticDestinations/x` and `<user>/JumpLists/AutomaticDestinations/x`).
  The first in path order is read.
- **A temporary file beside the finished list.** A temporary file in a `CustomDestinations` folder
  (any name not ending `.customDestinations-ms`) that is byte-identical to a jump list already read
  from the same folder is excluded. Finished lists are read first, so the excluded file is always
  the temporary one. Two finished lists in one folder are never treated as copies of each other,
  even with the same bytes: the name is the application's AppID, so they are two applications'
  lists.

The two combine: a temporary file in the second copy of a folder is excluded naming the file that
was read for both. `tests/shell_samples.rs` builds both cases from public samples, including a
temporary file holding another application's list, which is read.

## Events

Every event carries `source.artifact` and a body under the artifact's name with a `kind`.
`locator.item` numbers the file's events in the order they were written; it is the sort tiebreak,
so output is identical whatever the number of workers.

| Artifact | `kind` | Time | Notes |
|---|---|---|---|
| `prefetch` | `run` | each recorded last-run time: slot 0 is the latest, 1 to 7 the earlier ones (Windows 8 and later keep eight) | executable, Prefetch hash, run count, the volumes with their directories |
| `prefetch` | `volume_created` | a volume's creation time | device path, serial number |
| `lnk` | `target_times` | the header's target creation, access and modification times, one event per distinct time with its MACB letters | size, attributes, flags, paths, arguments, tracker; a link whose three times are all zero gives one event with an invalid time, so the link is still in the timeline |
| `lnk` | `tracker_created` | the time in each distinct version 1 UUID of the tracker block (droid and birth droid), naming every role it holds | other UUID versions hold no time and give no event |
| `lnk` | `shell_item_times` | a target shell item's FAT times (created, accessed and, in the item itself, modified), UTC, two-second resolution | the item's name, path and NTFS file reference |
| `jump_list` | `destlist_entry` | a DestList entry's last-used time | entry number, list position, pin state, access count (DestList version 3; version 1 has none), host name, path |
| `jump_list` | `destlist_tracker_created` | the times in the entry's version 1 UUIDs | as `tracker_created` |
| `jump_list` | `target_times`, `tracker_created`, `shell_item_times` | as for `lnk`, for each link stored in the jump list | the link under `jump_list.link`, with its DestList entry number or its category and position |
| `recycle_bin` | `deleted` | the deletion time | original path, size, `$I` version or the `INFO2` record and drive |

The l2tcsv mapping of each kind (Plaso's source, sourcetype and timestamp descriptions) is in
[exports.md](exports.md). The analyst pivots use two of them: `execution.prefetch_run` lists every
Prefetch run time and `persistence.startup_folder_lnk` every shortcut in a Startup folder
([pivots.md](pivots.md)).

## Two fixes in the vendored decoder

Running WLP and the candidate decoders on damaged copies of the samples found two faults in
sootmark-shell 0.3.0 that no published release fixes:

- **An endless loop on a damaged property store.** When a storage's size is invalid, the decoder
  searches forward for the next `1SPS` signature and steps back four bytes to where that storage
  starts. With the signature within three bytes of where it already was, it did not move. A
  four-byte change to a public jump list sample was enough, and WLP then never finished.
- **Impossible FAT dates rolled over.** A shell item date of 30 February, or 31 April, became
  1 March or 1 May, a real-looking time, where it should be no time at all (as the day-of-month
  check in Plaso's dfdatetime treats it).

WLP builds from `vendor/sootmark-shell`: the published crate with `vendor/sootmark-shell.patch`,
which makes every step of that search move forward and checks the day against the month's length.
`scripts/check-vendor.sh` (run in CI) downloads the published crate, checks its SHA-256 against the
one Cargo recorded for it, applies the patch and requires the result to equal the vendored copy,
so nothing else can change unnoticed. `tests/artifacts.rs` builds both cases byte by byte; without
the patch, the first test times out after 60 seconds and the second finds a 1 March time. On the
1,101 undamaged samples the patch changes no output at all.

## The one correction WLP makes to the decoder's output

A file entry shell item ends with extension blocks, and the item's last two bytes give the offset
of the first of them from the start of the item (libyal libfwsi, "Windows Shell Item format",
section on extension blocks). sootmark-shell 0.3.0 instead looks for the `0xbeef0004` block right
after the 8.3 name. That goes wrong when the name holds bytes of 0x80 or more (it measures the name
by its UTF-8 length) or is written without an end-of-string byte. Both happen in the Windows XP
samples `ez-lnk/Misc/native.xp.15.test` and `.16.test`, whose folder is "Échantillons d'images", and
the decoder then returns wrong creation and access times and a wrong long name.

WLP re-reads every file entry item's `0xbeef0004` block from the offset the item records: creation
and access times at 8 and 12, the NTFS file reference at 20 from version 7, and the long name at
20, 38, 42 or 46 depending on the version (same source). Where that differs from the decoder, WLP
uses its own reading and says so in the event's `notes`. On the 1,101 samples that is 6 events, all
in those two files, and with the correction every shell item row equals Plaso's. No newer
sootmark-shell than 0.3.0 was published when this was written.

## How it is checked

| Check | Where | Result on the pinned samples |
|---|---|---|
| Synthetic files written byte by byte (header-only links with known times, a link with no times, a truncated link, a `$I` version 2 file, mis-named files) | `tests/artifacts.rs` | events, dispositions, reasons, l2tcsv rows and bodyfile lines as the specifications give them |
| Exact counts on the 1,101 public samples, identical output with 1 and 4 workers, inputs unchanged | `tests/shell_samples.rs` (needs `WLP_SHELL_SAMPLES`) | 6,169 events, 1,096 files with events, 2 decoded with none, 3 unsupported, 0 errors |
| Independent re-read of the bytes (Python, no WLP code): uncompressed Prefetch run and volume times, LNK header and tracker times, `$I` and `INFO2` | `tools/verify_output.py` | 0 problems. It counts but does not re-read MAM-compressed Prefetch (56 events) and the links inside automatic jump lists (195 events, in a compound file); those rest on the two comparisons below |
| Plaso 20261027's own l2tcsv, every row on both sides accounted for | `tools/export-eval/plaso_compare.py`, expectations in `tests/fixtures/plaso-l2tcsv-expected.json` (`shell`) | 5,962 rows equal; every other row is in an explained category (below) |
| Eric Zimmerman's PECmd, LECmd, JLECmd and RBCmd 2026.11.0, every compared field of every file accounted for | `tools/shell-eval/ez_compare.py` in the `ez-reference` CI job (native Windows), expectations in `tests/fixtures/ez-expected.json` | no field differs; 9 cases are explained (below) |
| Exports read back, by TSK `mactime` and by Plaso's bodyfile parser | `tools/verify_exports.py`, `tools/export-eval/mactime_check.py`, `plaso_bodyfile_check.py` | 6,169 l2tcsv rows; 5,764 body lines (405 events have no valid time); Plaso's bodyfile parser reads all 5,764 |
| 13,212 damaged copies of the samples (12 per file: truncated, four bytes replaced, or four `0xFF` bytes) | `tools/shell-eval/mutate.py`, then WLP and `tools/verify_output.py`, in the Linux CI job | finishes in seconds with every file accounted for (failed, partial, unsupported or decoded); every event still matches the bytes |
| Native Windows (MSVC and the Linux cross-build) equals Linux | `tools/compare_runs.py` in the Windows CI job | equal outputs, run metadata excluded |

### Differences from Plaso, all explained

- **Plaso skips a Prefetch file when run with every parser at once.** With `prefetch`, `lnk`,
  `olecf`, `custom_destinations`, `recycle_bin` and `recycle_bin_info2` together over the whole tree,
  Plaso writes nothing, and no warning, for `ez-prefetch/Win10/DEVENV.EXE-854D7862.pf`, which
  `--parsers prefetch` alone reads in full. CI therefore runs Plaso once per parser group and joins
  the four outputs.
- **Compound file root times** (10 rows): Plaso's `olecf_default` plugin also writes the root entry
  time of each automatic jump list's compound file. WLP does not report compound file directory
  times.
- **An unpaired UTF-16 surrogate** (6 rows, `plaso/lnk/unpaired_surrogate.lnk`): Plaso writes the
  Python escape `\U0000d800`; WLP writes U+FFFD. The rows agree in everything else.
- **psort merges identical events** (1 row): two links of one jump list point at `C:\Temp`, whose
  shell item has the same name, file reference and creation second in both, so Plaso writes one row
  where WLP writes two.
- **Repeated rows** (200 on WLP's side, 72 on Plaso's): rows that are equal under the comparison
  key, such as two run times in the same second or a link stored twice in a custom jump list. WLP
  writes one event per occurrence; psort without `-a` drops only events identical in every
  attribute.

### The Eric Zimmerman tools

The tools are downloaded from `download.ericzimmermanstools.com/net/<tool>.zip`, which is not
versioned, so each zip is pinned by SHA-256 in `.github/workflows/ci.yml`; a new release fails the
job until the pin is updated and the differences are accounted for again. The tools pick files by
name, and many public samples are not named that way, so `ez_compare.py stage` copies each file
WLP decoded (or that is named like one) into a folder per tool, adding the extension the tool
expects, and records the mapping. The tools ran only in CI: they are .NET programs and were not
run on the machine where this was written.

What is compared, per file: PECmd's run times (last and previous), executable name, hash, run
count and the creation times of `Volume0` and `Volume1`; LECmd's three target times, tracker
creation time, machine ID, MAC address, file size, local path, network path, relative path,
working directory, arguments, description and icon location; JLECmd's last-used time, pin state,
host name, tracker time and target times for each DestList entry, and the links of each custom
jump list as a multiset (its CSV gives no link index); RBCmd's file name, size and deletion time.
A field both sides leave empty is counted apart (`both_empty`), so a column neither side fills
can't pass as a match. On the 1,101 samples every compared field with a value is equal: 63
Prefetch files, 1,003 links, 40 DestList entries, 21 custom jump list links and 24 Recycle Bin
entries. Shell item times inside links are not in LECmd's CSV and rest on the Plaso comparison.

### Differences from Eric Zimmerman's tools, all explained

- **Prefetch volumes past the second** (6 events): `WUAUCLT.EXE-830BCC14.pf` (in both sample sets)
  records 5 volumes. PECmd's CSV, and its `--json`, which writes the same row, has columns for two
  and sets `Note` to "File contains > 2 volumes!". The other 3 per file are checked against Plaso.
- **Files the tools refuse or find empty** (3 files): PECmd fails `notAPrefetch.pf` ("Invalid
  signature! Should be 'SCCA'"), which WLP leaves unsupported. JLECmd writes no row for an
  automatic jump list whose only stream is a 0-byte DestList, nor for a 12-byte custom jump list
  that declares 0 categories ("Empty custom destinations jump list"); WLP decodes both and finds no
  events.

Two staging and comparison mistakes surfaced on the first run and were fixed in
`ez_compare.py`, not explained away: RBCmd's directory mode reads only files named `$I*` or
exactly `INFO2`, so `INFO2_MultiFiles` is staged as `INFO2`; and LECmd puts a network link's
common path suffix in `CommonPath` with an empty `LocalPath`, so it is compared with WLP's
`network_path` (LECmd's `NetworkPath` is the share name alone).

The first run also showed that sootmark-shell reports DestList version 0, no entries and no
problem when the DestList stream is empty, missing, or shorter than its 32-byte header. WLP now
looks at the stream itself: `automatic, empty DestList` for an empty one, a warning
(`jump_list.no_destlist`) when there is none, and an error (`jump_list.damaged`) for a short one;
`tests/shell_samples.rs` checks all three on copies of a sample.
