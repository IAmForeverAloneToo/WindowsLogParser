# Collected `$MFT` input

`wlp timeline` decodes collected `$MFT` files alongside EVTX logs. They go into the same
`timeline.jsonl`, `errors.jsonl`, `report.md` and `manifest.json`, with the same source IDs,
dispositions, read-back reconciliation and exit codes. WLP reads a copy of the `$MFT` that a
collector already wrote to disk; it never opens a volume.

Decoder: the Rust [`mft`](https://crates.io/crates/mft) crate, version 0.11.0 exactly (MIT OR
Apache-2.0), chosen in [dependency-proof-mft-registry.md](dependency-proof-mft-registry.md).

## Which files are decoded

A regular file is treated as an `$MFT` when it is not EVTX (EVTX signature or `.evtx` extension
wins) and either:

- it starts with a `FILE` record header whose allocated record size (offset `0x1C`) is a power of
  two from 256 to 65,536 and whose update sequence array offset is even, at least `0x28` and inside
  the record, so a text file that merely begins with "FILE" is not taken for an MFT; or
- its name, ignoring case, is `$MFT` or `%24MFT` (as some collectors URL-encode it). Such a file
  is decoded even without a valid header, so a damaged collected `$MFT` is reported as `failed`
  with an error instead of silently as `unsupported`; or
- its name is `MFT` or ends in `.mft` (names other tools give exports) and a `FILE` record header
  as above starts at some 1 KiB boundary in its first 64 KiB. An export whose first records were
  wiped is still decoded; a file that only shares the name is `unsupported`, with the reason
  "named like an $MFT export (MFT or *.mft) but no FILE record header in its first 64 KiB".

`$MFTMirr` (and `%24MFTMirr`) is reported `unsupported` with that reason: it holds copies of the
first records of `$MFT` and decoding it would duplicate their events.

## Events

Every record with a `FILE` signature is read, whether in use or not (deleted files' records keep
their attributes until reused). Every `$STANDARD_INFORMATION` (`$SI`) and `$FILE_NAME` (`$FN`)
attribute in it gives **one event per distinct time value**. Its `event.macb` says which of the
attribute's four times have that value, in Plaso/bodyfile order: **M**odified, **A**ccessed,
**C**hanged (MFT entry modified), **B**orn (created), with `.` for the others; `event.timestamps`
names them. So an attribute whose four times are equal gives one event (`MACB`), and one with four
different times gives four.

An attribute held in an extension record (moved out of a full base record, for example the names
of a file with many hard links) is emitted from the record that holds it and attributed to the
file's base record. So every attribute is emitted exactly once without walking `$ATTRIBUTE_LIST`,
which in a standalone `$MFT` cannot always be read (a non-resident list lives in clusters outside
the MFT).

```json
{"wlp_schema":"wlp.timeline.event/1",
 "time":{"status":"valid","value":"2024-03-15T10:21:30.1234568Z","filetime":133550004901234568,"field":"$STANDARD_INFORMATION"},
 "source":{"source_id":"wlp-src-…","relative_path":"C/$MFT","evidence_instance":"case-7","artifact":"mft"},
 "locator":{"file_offset":72704,"mft_entry":71,"mft_sequence":1},
 "event":{"attribute":"$STANDARD_INFORMATION","attribute_instance":0,"macb":"M...",
          "timestamps":["modified"],"path":"\\Users\\alice\\Documents\\resident.txt",
          "path_status":"resolved","in_use":true,"is_directory":false,
          "record":{"entry":71,"sequence":1,"is_base":true},"file_attributes":32,
          "usn":0,"security_id":0,"link_count":1,"lsn":0}}
```

| Field | Meaning |
|---|---|
| `locator.mft_entry`, `locator.mft_sequence` | The file's base record number and sequence number: the file reference other artifacts (USN, `$I30`, LNK) use. |
| `locator.file_offset` | Byte offset of the record that holds the attribute (`record.entry` × record size). |
| `event.record` | The record that holds the attribute: `entry`, `sequence`, and `is_base` (false for an extension record). |
| `event.attribute`, `event.attribute_instance` | `$STANDARD_INFORMATION` or `$FILE_NAME`, and the attribute's instance number in its record. |
| `event.path`, `event.path_status` | See "Paths". |
| `event.name`, `event.namespace`, `event.parent` | `$FN` only: the name, its namespace (`Win32`, `DOS`, `Win32AndDos`, `POSIX`) and the parent directory reference (`entry`, `sequence`). |
| `event.in_use`, `event.is_directory` | Record header flags. `in_use: false` means the file was deleted (the record is free). |
| `event.file_attributes` | `FILE_ATTRIBUTE_*` flags as stored in this attribute. |
| `event.logical_size`, `event.allocated_size` | `$FN` only, as of the last time the name was updated. |
| `event.usn`, `event.security_id` | `$SI` only. |
| `event.link_count`, `event.lsn` | Record header: hard link count and `$LogFile` sequence number. |
| `notes` | Anything WLP noticed: a fixup mismatch, an extension record, an unresolved path, unpaired UTF-16 surrogates in a name (with the stored name in hex). |

### Times

`time.filetime` is the raw FILETIME, read from the attribute value that the crate located and
bounds-checked, and `time.value` is its UTC text at full 100 ns precision. The crate itself turns
0 into 1601-01-01 and clamps values past year 9999 to a sentinel, so WLP does not use its
timestamps; it checks instead that the crate's decoding equals the raw value wherever the value
is a valid time (`mft.decoder_disagreement` otherwise).

- **0** has `status: "invalid"`, `raw: "0"`, `reason: "FILETIME is zero (unset)"`.
- A value above `0x7FFFFFFFFFFFFFFF` (Windows rejects these) or past 9999-12-30 is `invalid`, with
  the raw value as a decimal string. Nothing is clamped.
- Any other value is `valid`, including years before 1970 and after 2038 (the synthetic volume has
  1950 and 2500).
- Events with an invalid time sort after every timed event. No time zone is applied.

### Paths

Paths are rebuilt from the `$MFT` alone, volume-rooted with `\` (`\Users\alice\x.txt`; the root
directory is `\`). For `$FN` events the path is under that name, so each hard link has its own
path; `$SI` events use the file's primary name: the first `Win32` or `Win32AndDos` name, else the
first `POSIX`, else the `DOS` one, looking into extension records when the base record holds only
a short name.

A parent reference is followed when its sequence number is 0, equals the parent record's, or the
parent record is not in use and its sequence is exactly one higher (Windows increments a record's
sequence number when it frees it; this is the `mft` crate's rule too). Otherwise the walk stops and
the path starts with `<unresolved:ENTRY-SEQUENCE>` for the reference that could not be followed:

| `path_status` | Meaning |
|---|---|
| `resolved` | Every directory up to the root was found. |
| `parent_reused` | A parent's record now belongs to another file (its sequence number moved on). |
| `parent_unreadable` | A parent's record is missing (past the end of a partial `$MFT`) or unreadable. |
| `parent_not_directory` | A parent's record is not a directory. |
| `parent_name_unavailable` | A parent directory has no readable `$FILE_NAME`. |
| `loop` | The parent references form a cycle. |
| `too_deep` | More than 16,384 levels. |
| `no_name` | The file itself has no `$FILE_NAME` (NTFS's reserved records 12 to 23); the path is `<no name:ENTRY-SEQUENCE>`. |

Paths are cached for directories, in two generations bounded at 32,768 entries and 8 MiB each, so
memory does not grow with the MFT. Each directory's parent reference and name are cached the same
way, so a walk whose result cannot be cached (`loop`, `too_deep`) does not parse the same records
again. A test runs the decoder with a one-entry cache and gets byte-identical output.

A crafted MFT can still make output large: paths are written in full, so a chain or cycle of
*n* directories gives paths of up to *n* components on each of their events, which is quadratic
in *n*. A crafted 4.4 MB `$MFT` holding a 4,000-directory cycle gives an 882 MB timeline in about
15 s. No real NTFS volume has this, because a path is at most 32,767 characters long. A crafted
chain deeper than 16,384 directories can also be reported as resolved or `too_deep` depending on
the cache size, because the depth limit counts only the levels walked, not those cached. No real
path is that deep.

## Damage and dispositions

| Code | Severity | When | Effect |
|---|---|---|---|
| `mft.unreadable` | error | No record size can be determined (empty, all zeros, random bytes, shorter than a record) | `failed` |
| `mft.record_bad_signature` | error | A record's signature is neither `FILE` nor `BAAD`, or is zero while the record holds data | Record skipped; located |
| `mft.record_marked_bad` | error | `BAAD`: NTFS found a multi-sector transfer error in the record | Record skipped; located |
| `mft.record_unreadable` | error | The decoder cannot read the record | Record skipped; located |
| `mft.attribute_unreadable` | error | An attribute header, length, offset or value is inconsistent (for example a `$FN` name running past its value) | That attribute is skipped; others in the record still give events. A bad attribute length stops the walk of that record, as its later attributes cannot be found |
| `mft.trailing_partial_record` | error | The file ends inside a record (truncated copy) | Located at the partial record |
| `mft.fixup_mismatch` | warning | The update sequence values do not match: a torn write | The record is still decoded; its events carry a note |
| `mft.decoder_disagreement` | error | The crate's time differs from the raw FILETIME | Never seen; a guard |

Two kinds of records are counted but are not errors: all-zero records (never used, such as
reserved records 16 to 23), and records whose only non-zero bytes are update sequence stamps (the
first word and the last word of each 512-byte sector), which hold no attribute data. Both are in
the manifest's `mft` statistics.

A file with errors and events is `partial`; one with errors and no events is `failed`; one with
records but no `$SI` or `$FN` (for example a single extension record holding only `$DATA`) is
`parsed_no_events`. The manifest's per-file `mft` object counts records (in use, not in use,
extension, never used, blank, bad, unreadable, fixup mismatches), attributes, invalid times,
unresolved paths and trailing bytes.

## Memory

Records are read one at a time and events go through the same bounded spill sort as EVTX. The
path cache is bounded (above). The one structure that grows with the input is the `mft` crate's
index of extension records, built only when a base record whose primary name is needed has a
non-resident `$ATTRIBUTE_LIST`: one entry per extension record. Measured on Linux with an 8 MiB
sort budget:

| Input | Events | Peak RSS |
|---|---:|---:|
| 3 × the 13 MB public `samples/MFT` | 171,060 | 15.2 MiB |
| One 128 MB `$MFT` (130,880 records: the public sample 10 times end to end) | 570,200 | 14.4 MiB |
| The same with the default 256 MiB budget | 570,200 | 172.5 MiB; identical `timeline.jsonl` |

## Verification

See [verification.md](verification.md#mft) for what was run and the results.

## Not decoded

`$DATA` runs and resident data, `$ATTRIBUTE_LIST` content (not needed, see "Events"), `$I30`
index entries (slack included), `$LogFile`, `$UsnJrnl`, `$Secure`, object IDs, reparse points and
extended attributes. Volume-relative cluster data cannot be read from a standalone `$MFT`.
`$MFT` files with 4 KiB records (4Kn disks) were not tested: no public sample has them and the
synthetic generator cannot make them, though the decoder takes the record size from the header.
