# Outlook PST and OST files

Outlook keeps mail, calendar items, contacts and tasks in a Personal Storage Table (`.pst`) or,
for a mailbox it caches from Exchange or outlook.com, an Offline Storage Table (`.ost`). Both are
the format of [MS-PST]. WLP reads a collected store and puts every message on the timeline once
for each time it records: when it was submitted, delivered, created and last modified, and when
an appointment starts and ends. It reads the message's properties, its recipient and attachment
tables, and the folder tree. It never reads a message body or attachment data. The samples are
in [samples.md](samples.md#outlook-pst-and-ost-samples); the verification is below and in
[verification.md](verification.md#outlook-pst-and-ost).

The DFIR collector does not collect PST or OST files today, so this input is for stores copied
by other means (an analyst's copy of `%LOCALAPPDATA%\Microsoft\Outlook`, a mail export, a disk
image's files).

## The decoder

The reader is the `outlook-pst-ost` crate 1.3.0 (library name `outlook_pst`, MIT), vendored in
`vendor/outlook-pst-ost` with three fixes of WLP's own in `vendor/outlook-pst-ost.patch`.
`scripts/check-vendor.sh` (run in CI) downloads the published crate, checks its SHA-256
(`83722b79…75ab`), applies the patch and requires the result to equal the vendored tree, so the
only code in WLP's build that is not the published crate is the patch. `outlook-pst-ost` is an
unofficial copy of Microsoft's `outlook-pst` 1.2.0 (microsoft/outlook-pst-rs) with fixes for real
stores and the OST layout with 4 KiB pages; it is not maintained by Microsoft. WLP's own code
(`src/pst.rs`) is the layer on top: header checks, the node B-tree walk, folders, which properties
to read, times and events. No block, heap or table decoding is written in WLP.

| Crate | Licence | Verdict |
|---|---|---|
| `outlook-pst-ost` 1.3.0 | MIT | **Used**, patched (below). All 10 samples read; every value equal to libpff's ([Verification](#verification)) |
| `outlook-pst` 1.2.0 | MIT | Not taken: Microsoft's original. It does not read the OST layout with 4 KiB pages (wVer 36), which three of the samples are |
| `outlook-pst-fixed` 1.2.0 | MIT | Not taken: the earlier name of `outlook-pst-ost`, no longer updated |
| `outlook-pst-rw` 1.2.14 | MIT | Not taken: by its description a reader and writer of Unicode PST archives; WLP also needs ANSI PST and OST |
| `pstsmith` 0.1.0 | MIT | Not taken: no reader for the 4 KiB-page OST layout |
| `pst-markdown` 0.2.0 | MIT OR Apache-2.0 | Not taken: a Markdown export on top of `outlook-pst-ost`, with no record locations |
| libpff (`pypff`) | LGPL-3.0 | Not linked (C, LGPL); used as the test reference |

### The patch

Each change is marked `// wlp:` in the source.

1. **`PtypObject` (`0x000D`) was not a known property type** (`ltp/prop_type.rs`). A property
   context reader stops at the first record it cannot read, so every attachment property sorted
   after `PidTagAttachDataObject` was lost (the attachment's file name, size and times on the
   `jl-dist-list.pst` and Tika samples). Now a known type; its value is never read.
2. **A heap B-tree leaf stopped at its first unreadable record** (`ltp/tree.rs`). It now walks
   the leaf in whole records and skips only the bad one.
3. **Attachments ignored the list of properties asked for** (`messaging/attachment.rs`): they read
   every property, including the attachment data, and failed when `PidTagAttachMethod` was
   missing even when no data was asked for. They now read only the properties asked for, and need
   the method only to read data, which WLP never asks for.
4. **A damaged block size panicked** (`ndb/block.rs`, `ndb/read_write.rs`): a block B-tree entry
   with a size over 8,192 bytes reached `assert!(size <= MAX_BLOCK_SIZE)`, and a 16-bit size
   calculation could overflow, so one damaged entry abandoned the whole file. Found by the
   CRC-valid damaged copies ([below](#damaged-and-unusual-stores)). Both now return
   `InvalidBlockSize`.

### How WLP uses it

- **Read only.** The crate's `open` and `open_store` also open the file for writing; WLP never
  calls them. It opens the file read-only and hands the handle to `read_from`, so the crate has no
  way to write. CI checks every input file is unchanged after a run.
- **Bounded memory.** The crate caches every page and block it reads, in private maps with no
  limit, and a contents table reads all its rows at once. WLP does not read contents tables: it
  walks the node B-tree itself, once, keeping 12 bytes per message (its node ID and parent),
  and reads messages one at a time with only the properties it
  needs. It opens the store afresh every 512 messages (`MESSAGES_PER_OPEN`), which drops the
  caches. A message lists at most 500 recipients and 500 attachments (the counts are always the
  table's full count) and text values are cut at 32,768 characters, with `truncated` naming each.
  Peak memory on the largest sample, the 28 MiB `go-enron.pst` with 2,178 messages, was 30 MiB
  (Linux, `tools/peak_rss.py`), and the same with reopening turned off, so on stores of this size
  the caches stay small either way; none of the public samples is larger, so the bound has not
  been measured on a store of several gigabytes.
- **CRCs.** The crate checks the header CRCs and every page and block CRC ([MS-PST] 2.2.2.6,
  2.2.2.7.1, 2.2.2.8.1). A failed check is an error for the page, message or table that needed it.

## What WLP recognises

A file that starts with the PST signature `!BDN` ([MS-PST] 2.2.2.6 `dwMagic`), whatever its name,
or any file named `*.pst` or `*.ost`. Then, from the header WLP reads itself:

| Header | Result |
|---|---|
| `wMagicClient` `SM` (PST) or `SO` (OST), `wVer` 14 or 15 (ANSI), 23 (Unicode) or 36 (Unicode with 4 KiB pages) | Read |
| `bCryptMethod` 0x10, `NDB_CRYPT_EDPCRYPTED` | `failed`, `pst.encrypted`: the blocks are encrypted with Windows Information Protection, which needs the key of the account and device that wrote it |
| `wVer` 37 | `failed`, `pst.unreadable`: [MS-PST] 2.2.2.6 says 37 marks a file written by an Outlook that supports Windows Information Protection; the decoder does not read it, and no public wVer 37 store exists to test a reader against |
| `bCryptMethod` other than 0, 1, 2 or 0x10 | `failed`, `pst.unreadable` |
| `wMagicClient` `AB` (Personal Address Book) or another client | `unsupported`, with the reason |
| `!BDN` and a header too short or a `wVer` [MS-PST] does not define | `failed`, `pst.unreadable` |
| No `!BDN` but named `*.pst` or `*.ost` | `unsupported`: "named like an Outlook data file (*.pst, *.ost) but does not start with the PST header signature !BDN; not decoded" |

`bCryptMethod` 1 (permute) and 2 (cyclic) are encodings with fixed tables, not encryption
([MS-PST] 5.1, 5.2); the crate decodes them. A PST password is not encryption either: [MS-PST]
2.4.3.3 says Outlook stores the CRC-32 of the password in `PidTagPstPassword` and asks for it in
its user interface only, and the data is not protected by it. WLP reads password-protected stores
like any other and reports the property in the manifest (`password_protected`, and the raw value
as `password_property`). That page describes PST files; the three OST samples carry `0xFFFFFFFF`
there and open with no password, so for an OST `password_protected` is null and only the value is
given.

A store shorter than the size its header records (`ROOT.ibFileEof`, [MS-PST] 2.2.2.5; libpff's
format notes call it the total file size) was cut short: WLP says so, with both sizes, in a
`pst.truncated` error or in the reason the store could not be opened.

## Events

One event per message per time property it has. The event's `kind`, its time field, and the
description it gets in the l2tcsv export:

| `kind` | Time field ([MS-OXPROPS]) | l2tcsv `type` | MACB |
|---|---|---|---|
| `submitted` | `PidTagClientSubmitTime` (0x0039, 2.636): when the message was submitted | Sent Time | `....` |
| `delivered` | `PidTagMessageDeliveryTime` (0x0E06, 2.791): when the server received it | PidTagMessageDeliveryTime | `....` |
| `created` | `PidTagCreationTime` (0x3007, 2.655) | Creation Time | `...B` |
| `modified` | `PidTagLastModificationTime` (0x3008, 2.766) | Content Modification Time | `M...` |
| `appointment_start` | `PidLidAppointmentStartWhole` (LID 0x820D, 2.29) | Scheduled to start | `....` |
| `appointment_end` | `PidLidAppointmentEndWhole` (LID 0x820E, 2.14) | Scheduled to end | `....` |
| `no_time` | none of the first four | Not a time | `....` |

Plaso has no PST or OST parser (its 20261027 release has only the registry's Outlook search MRU),
so there is no Plaso event to match: the descriptions are Plaso's own words where one fits
(`plaso/lib/definitions.py`), with MACB letters by Plaso's output rules, and the property name for
the delivery time, which has no Plaso description. The export's source is `EMAIL` /
`Outlook PST/OST`.

The appointment times are named properties of `PSETID_Appointment`
`{00062002-0000-0000-C000-000000000046}`, found through the store's name-to-ID map ([MS-PST]
2.4.7); they are read for a message whose class starts with `IPM.Appointment`, as is
`PidLidLocation` (LID 0x8208, 2.159). Every event of a message carries the same body:

- `node_id`, `folder_node_id`, `folder` (the path below the root folder, from the hierarchy
  tables; a folder whose name cannot be read is `(folder 0x…)`; null when the message's parent is
  not a folder WLP found), `message_class`, `subject`, `sender_name`, `sender_email_address`,
  `sent_representing_name`, `display_to`, `display_cc`, `display_bcc`, `internet_message_id`,
  `location` (appointments), `message_flags` with `read` (`mfRead`, 0x01) and `unsent`
  (`mfUnsent`, 0x08) from [MS-OXCMSG] 2.2.1.6, `message_size`, `has_attachments`, and `times`, every
  time property above that the message has.
- `attachments`: index, long file name, file name, display name, size, method, MIME type and the
  attachment's own creation and modification times; `attachment_count` from the attachment table.
- `recipients`: type (`to`, `cc`, `bcc`), name, address and SMTP address; `recipient_count`.

The subject drops the two-character prefix marker [MS-PST] 2.5.3.1.1.1 describes (a first
character of 1, then the prefix length plus one), as libpff and libpst do. 8-bit strings of an
ANSI store are read as Windows-1252, libpff's default (`LIBPFF_CODEPAGE_WINDOWS_1252` in
`libpff_io_handle.c`). The locator is the message's `node_id` and its event index.

The manifest's `details.pst` for each store: client, `wVer`, encoding, display name, password
fields, node counts by NID type, folders named, messages read and failed, messages without a
folder, attachments, recipients, and how many times the store was opened.

## Damaged and unusual stores

Problems are errors in `errors.jsonl`, each with the node it concerns, at most 100 per code per
file (then `pst.more_problems` with the count):

| Code | Meaning |
|---|---|
| `pst.node_btree` | A node B-tree page cannot be read; the nodes under it are not read |
| `pst.hierarchy_table` | A folder's hierarchy table cannot be read; its subfolders are named `(folder 0x…)` |
| `pst.named_properties` | The name-to-ID map cannot be read; appointment times and locations are not read |
| `pst.message` / `pst.message_table` / `pst.attachment` | A message, its recipient or attachment table, or an attachment cannot be read |
| `pst.truncated` | The file is shorter than its header says |
| `pst.reopen` | The store could not be opened again after 512 messages; the rest is not read |

`tools/pst-eval/mutate.py` writes three sets of damaged copies, run in CI and by
`tests/pst_samples.rs`: the header cases above (WIP, wVer 37, an unknown encoding, a PAB, bad CRCs
in a Unicode and an ANSI header, truncations, a non-store and an empty file named like stores);
120 copies of the samples with truncations, random bytes and `0xFF` runs past the header; and 72
copies of the Unicode PSTs whose B-tree pages and data blocks were changed and then given valid
CRCs again, so the damage gets past the CRC checks and reaches the B-tree, heap and table code.
The last set found the panic fixed in patch item 4. With the patch, all 202 copies end in a
disposition with the reason in `errors.jsonl`, with no panic in release or debug builds (debug
builds check integer overflow), in 15 s for the whole tree, peak memory 202 MiB, and every event they give passes
`tools/verify_output.py`.

## Verification

All on the 10 pinned stores from six projects: 7 PSTs (6 Unicode, 1 ANSI; one of them
password-protected, one empty) and 3 OSTs with 4 KiB pages; 2,612 messages, 10,758 events.

- **libpff 20261030** (`pypff`, built from the pinned sdist; `tools/pst-eval/pypff_pst.py` and
  `compare.py`): the same 2,612 messages by node ID, none on either side alone; and, message by
  message, the folder path, class, subject, sender, recipients' display strings, message ID,
  flags, size, `has_attachments`, every time (raw FILETIME), appointment start, end and location
  (resolved through the name-to-ID map by the reference script itself), every attachment's name,
  size, method, MIME type and times, and every recipient. 42,938 values compared, 0 differences.
  Empty values: a property whose heap reference is 0 is present with no data; libpff reports the
  entry with no value and WLP writes an empty string.
- **libpst 0.6.76** (`lspst` from Ubuntu's `pst-utils`; `tools/pst-eval/lspst_compare.py`): the
  same subjects, as a multiset, for every message of the four stores lspst lists completely
  (`go-32-bit.pst`, `go-enron.pst`, `pe-enron.pst`, `tika-testPST.pst`; 2,257 messages). libpst
  stops with "A second message_store has been found" on the three wVer 36 OSTs and on
  `passworded.pst`, and lists `dist-list.pst`'s contact by name and skips its distribution list,
  so those are not compared.
- **java-libpst's own tests**: `Version36Test` says folder 8578 of `example-2013.ost` holds 2
  messages, one of them node 2097284; WLP puts exactly those two (0x200084, 0x2000E4) in folder
  0x2182. `PasswordTest` says `passworded.pst` is password-protected and `dist-list.pst` is not;
  so does WLP.
- `tools/verify_output.py` checks every event: the file is a store, the node is a normal message
  (NID type 0x04, [MS-PST] 2.2.2.1), the kind names the property the time came from and the time
  is the one the body lists, and the attachment and recipient counts add up.
- `tests/pst_samples.rs` pins the counts per store; `tests/pst.rs` the refusals that need no
  sample; CI runs the samples on Linux and natively on Windows (MSVC and MinGW builds), as a
  folder and as a ZIP, and requires the same output everywhere.

## Not read

- Message bodies (plain, HTML, RTF) and attachment data. The attachment's name, size and times
  are on the timeline; its content is not extracted.
- Embedded messages (attachment method 5) are listed as attachments; the message inside is not
  read as a message.
- Folder associated information (FAI) messages (NID type 0x08, `NID_TYPE_ASSOC_MESSAGE`)
  is not put on the timeline.
- Deleted items still in the file's free space are not recovered: only messages the node B-tree
  lists are read.
- Contacts, tasks and notes are messages too and are read as such (class, subject, times); their
  own properties (addresses, due dates) are not.
- Windows Information Protection and wVer 37 stores (above).

[MS-PST]: https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/
[MS-OXPROPS]: https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/
[MS-OXCMSG]: https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/
