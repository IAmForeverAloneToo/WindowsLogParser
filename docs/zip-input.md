# ZIP input and the collector's own metadata

`wlp timeline` takes either a collection directory or a ZIP of one:

```
wlp timeline DFIR_HOST_20260820_010101.zip --out case-out
wlp timeline DFIR_HOST_20260820_010101     --out case-out
```

Both runs give the same `timeline.jsonl`, `errors.jsonl`, `report.md`, exports and pivots, byte
for byte, and the same `manifest.json` apart from two documented parts: `run` (run metadata, as for
any two runs) and `input`, which says what the input was. `tools/compare_runs.py
--input-may-differ` compares a ZIP run with a directory run on exactly those terms.

## How a ZIP is read

- **Same identity as the extracted directory.** A member's relative path is its name in the
  archive, `/`-separated, relative to the archive root; its source ID is computed from that path
  and the SHA-256 of its decompressed bytes, exactly as for a file in a directory. The DFIR
  collector writes its archive with members relative to the collection directory (7-Zip with
  `<dir>\*`, or .NET `ZipArchive` entries named by their path below the directory), so the paths
  equal those of the directory the collector kept, or of `Expand-Archive` into a directory. An
  archive of a directory *including* its top folder gives every path that folder as a prefix;
  WLP does not strip it.
- **Default evidence instance**: the archive's name without `.zip`. The collector names its
  archive after its directory (`DFIR_<host>_<timestamp>`), so this equals the directory run's
  default.
- **Nothing is extracted by name.** A member is decompressed only when a worker is about to decode
  it, into a spool file under the output's work directory whose name WLP chooses (`w<worker>-<n>`),
  and the file is deleted as soon as that job is done. A job is one file, or a hive with its
  transaction logs, or a USN journal with the `$MFT` paired with it. So at most one job per worker
  is on disk at a time, and a member name can never decide where anything is written.
  `manifest.json` `run.zip_spool` records the members spooled, the bytes, and the peak bytes on
  disk at once (run metadata: it depends on the worker count).
- **Memory** is the central directory's entry list plus one 64 KiB read buffer per worker; the
  decoders and the sort are unchanged. CI runs the 3 x 186,000-record EVTX memory test from a ZIP
  under the same 64 MiB limit as from the directory (measured locally: 18.1 MiB from the ZIP, 17.3
  MiB from the directory).
- **The archive is never written.** It is opened read-only and its SHA-256 is computed before
  discovery and again after every member has been read; a difference fails the run's verification
  like any changed input. `input.sha256` and `input.size` are in the manifest.
- **Every member's bytes are checked**: the reader verifies each member's CRC-32 when it reaches
  the end of the data, and WLP checks the byte count equals the size the central directory
  declares.

## What an archive can do wrong, and what WLP does

Each problem is reported where it belongs: on the member's own file entry when it concerns one
member (so `report.md` lists it with its reason), as a run-level line in `errors.jsonl` when it
concerns the whole archive. Any of them makes the exit status 3. The rest of the archive is still
read.

| Code | Disposition | What |
|---|---|---|
| `zip.unreadable` | (run level) | No usable central directory (truncated, not a ZIP). Nothing is read; the run completes with no files and exit 3. |
| `zip.unsafe_path` | `excluded` | The name is absolute, has a drive letter, an empty, `.` or `..` component, or a NUL. An extraction would not put it inside the collection, so it is not part of it. |
| `zip.duplicate_name` | `excluded` | Two members name the same path (for example `a\b` and `a/b`). The first is read. |
| `zip.duplicate_entries` | (run level) | Two central directory entries have byte-identical names. The reader keeps only the last of each such name and does not say which others it dropped. |
| `zip.member_encrypted` | `failed` | Encryption flag set (APPNOTE 4.4.4 bit 0). WLP takes no password. |
| `zip.member_method_unsupported` | `failed` | A compression method other than Stored (0), Deflate (8) and Deflate64 (9). |
| `zip.member_unreadable` | `failed` | The data cannot be decompressed, fails its CRC-32, or is shorter than declared. If it was the `$MFT` paired with a journal, the journal is still decoded and its `usn.mft_unreadable` warning says why paths are missing. |
| `zip.overlapping_entries` | (run level, warning) | Entries share bytes (a crafted archive). Each is still read on its own. |
| `zip.name_case_collision` | warning on both files | Two paths differ only in letter case. Both are read; extracted on Windows they would be one file. |
| `zip.name_codepage_assumed` | warning on the file | A non-ASCII name without the UTF-8 flag, read as code page 437 (see below). |
| `zip.name_not_utf8` | warning on the file | Flagged UTF-8 but not valid UTF-8; invalid bytes become U+FFFD and `path_not_unicode` is set. |

Symbolic links stored in an archive (a Unix mode of `S_IFLNK`) are `excluded` and not followed, as
in a directory. A name using `\` as its separator, which the specification forbids but older Windows
tools wrote, is read as `/`, as Windows extracts it; this is not a problem with the evidence, so it
is only counted (`input.summary.backslash_separators`) and the outputs stay those of the
directory.

An input file whose name ends `.PARTIAL-DO-NOT-USE` is refused (exit 64): it is the name the
collector gives an archive whose writing failed, and it says to use the directory it kept instead.

### Member names and code pages

The ZIP specification says a name is UTF-8 when general purpose bit 11 is set and IBM code page 437
otherwise. Windows archivers do not all follow the second half. .NET's `ZipArchive`, which the
collector uses when 7-Zip is absent, writes UTF-8 and sets the flag for any name with a non-ASCII
character, and writes pure-ASCII names without it, so it is always read correctly. 7-Zip by default
writes a name in the machine's local code page without the flag when every character fits it, and
in UTF-8 with the flag otherwise. On a machine whose OEM code page is not 437 such a name is read
differently from how that machine would extract it. WLP cannot know the code page, so it decodes
as the specification says and puts `zip.name_codepage_assumed`, with the raw bytes, on the file.
CI records what happens with 7-Zip's default on the Windows runner for a name that fits the code
page and one that does not.

## The collector's metadata and log

`collection_metadata.json` and `collection.log` are recognised by name in any directory, and that
directory is the collection they describe (`manifest.json` `collections[].root`). They hold no
timeline events, so they are `parsed_no_events` with artifact `collector_metadata` or
`collector_log`. A JSON file of that name without the collector's `ScriptVersion` and `Hostname`,
or a `collection.log` whose first line is not a collector entry, is treated like any other file.

- **Metadata**: every field is kept as written in `collections[].metadata.content`. `report.md`
  shows the host, domain, OS, collection time, collector version, system and fixed volumes, shadow
  copy use, the `Options` table (the switches the collector ran with, so a tier that was off, such
  as `CredentialHives` False, is visible) and `OtherVolumes`, then any other field. `CollectionTime`
  is a local time with its UTC offset; WLP converts it to UTC and records the offset, and assumes no
  zone when there is none (`collector.time_unreadable`). `CollectionComplete` False gives the
  warning `collector.incomplete`; absent or unrecognised gives `collector.completeness_unknown`.
- **Log**: entries `[yyyy-MM-dd HH:mm:ss] [LEVEL  ] message` are counted by level, lines that do
  not start an entry are added to the entry above (a multi-line message). The WARN and ERROR
  entries are kept in order in the manifest (up to 5,000; later ones are counted) and the first 50
  of each level are shown in `report.md`. The log's times are the collecting machine's local clock
  with no offset; WLP reports them as written and does not convert them. Any ERROR entry gives one
  warning `collector.log_errors` on the log file.
- **Failed copies**: files under the collection whose name ends `.PARTIAL-DO-NOT-USE` are listed
  in `collections[].partial_copies` and in the report.
- **Encoding**: Windows PowerShell 5.1 writes `-Encoding UTF8` with a byte order mark and
  PowerShell 7 without one; both are read.

## Reader

The ZIP reader is the `zip` crate 9.9.0 (zip-rs/zip2, MIT), pinned exactly, with default features
off and only `deflate-flate2-zlib-rs` (Deflate through the pure-Rust zlib-rs) and `deflate64`
enabled: no decryption, no C libraries, nothing linked for the other methods. It reads ZIP64
fields, checks each member's CRC-32, and stops a member's output at its declared size (WLP checks
the output is not shorter). Only
this crate was evaluated; the choice rests on the checks below, not on a comparison with other
readers. Two things learned from its source that shaped WLP's handling: it keys entries by their
raw name, so a repeated name hides the earlier entries (hence `zip.duplicate_entries`), and it does
not check names, so WLP does (`zip.unsafe_path`). Its `rust-version` is 1.89, so WLP's declared
`rust-version` moved from 1.85 to 1.89 (the pinned toolchain is 1.97).

## Verification

- `tests/zip.rs` (no downloads): a synthetic collection with an `$MFT`, a USN journal paired with
  it, a hive with a transaction log that replays, a damaged EVTX, an unsupported and an empty file,
  a failed copy, a non-ASCII path and the collector's metadata and log, run as a directory and as
  four ZIPs (Deflate with 1 and 4 workers, Stored, Deflate with ZIP64 fields): every output equal.
  A hand-built hostile archive (zip-slip names, absolute and drive paths, `\` and `/` duplicates,
  case collision, raw duplicates, encryption flag, bzip2 method, bad CRC, a code page 437 name, a
  symlink): each reported as in the table, nothing written outside the output, the archive
  unchanged. Deflate data corrupted inside the `$MFT` member: that member fails, the journal paired
  with it decodes without paths, everything else decodes. A truncated archive, a file that is not a
  ZIP, a `.PARTIAL-DO-NOT-USE` archive, an empty archive.
- CI, Linux: the EVTX, registry and USN sample trees zipped by Info-ZIP `zip`, and the EVTX tree by
  Python's `zipfile` with ZIP64 fields (`tools/zip_tree.py`), each compared with the directory run
  by `compare_runs.py --input-may-differ`; the EVTX ZIP runs also pass `tools/verify_output.py`,
  which re-reads every record locator from the extracted directory. The bounded-memory EVTX test
  is repeated from a ZIP.
- CI, native Windows: the EVTX sample tree zipped by 7-Zip (`a -tzip -mx=5 <dir>\*`, the
  collector's command), by .NET `ZipArchive` one entry per file, and by `Compress-Archive`, each
  compared with the Windows directory run and checked by `verify_output.py`; and 7-Zip's default
  name encoding on that runner.

Not verified: an archive over 4 GiB, or with more than 65,535 entries (ZIP64 end records); 7-Zip
archives made on a machine whose OEM code page is not 437 (expected to be flagged, as above, not
tested); a disk filling up while a member is being spooled (it is an output write like the sort's
spill files and fails the run the same way, but no test fills the disk during a spool yet); archives
from Windows Explorer's "Send to, Compressed folder".

## References

- PKWARE, *APPNOTE.TXT .ZIP File Format Specification*, version 6.3.11. Section 4.4.4 (general
  purpose bit 0, encrypted; bit 11, UTF-8 names), 4.4.5 (compression methods: 0 stored, 8
  deflate, 9 Deflate64), 4.4.17.1 (names: no drive letter or leading slash, forward slashes only),
  4.6.9 (Info-ZIP Unicode Path field), Appendix D (names are code page 437 without bit 11).
  https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT
- Microsoft, `ZipArchive` constructor, remarks on `entryNameEncoding` (written with null: UTF-8 and
  the language encoding flag for non-ASCII names, the default code page otherwise).
  https://learn.microsoft.com/en-us/dotnet/api/system.io.compression.ziparchive.-ctor
- 7-Zip help, `-m` switch, ZIP parameters `cl`, `cu` and `cp` ("By default (if cl and cu switches
  are not specified), 7-Zip uses UTF-8 encoding only for file names that contain symbols
  unsupported by local code page"). Read from a mirror of 7-Zip's help file:
  https://7-zip.opensource.jp/chm/cmdline/switches/method.htm
- Microsoft, *about_Character_Encoding* (Windows PowerShell 5.1): `UTF8` "Uses UTF-8 (with BOM)";
  "In Windows PowerShell, any Unicode encoding, except UTF7, always creates a BOM".
  https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1
- Microsoft, *Out-File* (PowerShell 7.4): the default encoding is `utf8NoBOM`.
  https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/out-file?view=powershell-7.4
- `zip` crate 9.9.0: https://docs.rs/zip/9.9.0 and its source `src/read/zip_archive.rs`
  (`ZipArchiveMetadata::has_duplicate_names`, entries held in an `IndexMap` keyed by raw name).
- The collector's output format: `Invoke-DFIRCollector.ps1` in the private DFIR repository
  (`Compress-Collection`, `Write-Log`, `Write-CollectionMetadata`), read to learn the layout; none
  of its code is in WLP.
