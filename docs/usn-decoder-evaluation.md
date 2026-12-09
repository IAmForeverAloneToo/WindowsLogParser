# USN journal decoder evaluation

WLP reads collected USN change journals (`$Extend\$UsnJrnl:$J`, normally extracted as a file)
with a public Rust crate. This records which crates were considered, how they were checked, and
why `sootmark-usn` was chosen. Evaluation code: [`eval/usn-decoder/`](../eval/usn-decoder/)
(not part of WLP). Date: 2026-12-09.

## Requirements

V2 records at least (V3 if feasible); the sparse zeros a collected `$J` starts with; every
record's time at full FILETIME precision, with zero and out-of-range times recognisable as not
real; reasons, name, file and parent references; streaming in bounded memory; damage reported
with its location and never fatal to the records around it; no panics; reads a file, never a
live volume.

## Candidates (crates.io, 2026-12-09)

| Crate | Version | Verdict |
|---|---|---|
| `usn-journal-rs`, `ntfs-reader`, `ntfs-usn`, `usn-parser`, `usn-journal-watcher` | | Out of scope: they read the live journal of a mounted volume through Windows APIs. WLP never reads live sources. |
| `usnjrnl` (dfir-dd) | 0.4.5, 2023-05 | Rejected: GPL-3.0; V2 only; `assert_eq!` panics on a short read inside the journal (reachable with a damaged file). |
| `usnrs` (Airbus CERT) | 0.2.1, 2025-03 | Rejected: V2 only; panics on the first record it cannot parse (`unwrap_or_else(panic!)`); `find_first_record` loops forever on an all-zero file; times truncated to whole seconds. |
| `ntfs-core` (SecurityRonin; `usnjrnl-forensic` is a CLI over it) | 0.10.0, 2026-11 | Rejected: a zero, negative or pre-1970 FILETIME becomes 1970-01-01T00:00:00Z, a real-looking time, and the raw value is not kept. |
| `mft` (omerbenamram), module `usn` | 0.11.0, 2026-12-05 | Finalist. Well maintained (same author as WLP's EVTX decoder, 758k downloads) and already needed for `$MFT`. |
| `sootmark-usn` (+ `sootmark-common`) | 0.1.0, 2026-10-03 | Finalist; **chosen**. MIT/Apache-2.0, `unsafe` forbidden, no other dependencies. |

## Method

1. Both finalists dump every record of four public journals in one JSON schema
   (`eval/usn-decoder`, `usn-decoder-eval mft|sootmark <$J>`), compared field by field with each
   other and with an independent reference, dissect.ntfs 3.16 (Fox-IT, Python;
   [`tools/usn_reference.py`](../tools/usn_reference.py)).
2. Damage: `usn-decoder-eval fuzz <$J> <n>` overwrites 1 to 64 random bytes of one random page,
   and truncates the file in a quarter of the runs, `n` times. For each decoder it counts panics,
   and whether every healthy record whose bytes were untouched comes back identical ("kept") or
   not ("lost"). Fixed seed, so the numbers below are reproducible.
3. Code review of time handling, record validation and memory use.

Samples: see [samples.md](samples.md) (StolenSzechuan, Narcos, plaso, USN-Journal-Parser).

## Results

Healthy journals: both crates and dissect.ntfs agree on every field of every record they share
(82,424 records). dissect.ntfs lacks 38 StolenSzechuan records: it jumps to the next page as soon
as it reads four zero bytes, so it misses records that follow zeros inside a page (the records
are genuine: each USN equals its offset).

Damage (records whose own bytes were not touched):

| Journal, runs | `mft` 0.11.0 lost | `sootmark-usn` 0.1.0 lost | panics |
|---|---:|---:|---:|
| Narcos (248 records), 3000 | 106 of 598,663 | 8 | 0 / 0 |
| plaso (19), 3000 | 146 of 28,223 | 15 | 0 / 0 |
| USN-Journal-Parser (6), 3000 | 10 of 5,816 | 8 | 0 / 0 |
| StolenSzechuan (82,151), 300 | 36 of 21,765,373 | 0 | 0 / 0 |

The losses are healthy records swallowed by a damaged record before them whose length field
grew and still parsed. `mft` accepts any length that holds the name; `sootmark-usn` also requires
the length to be the name's end padded to 8 bytes, so it rejects most such records and resyncs.
Neither invented records at offsets where there were none.

Times: `mft` saturates FILETIMEs past its range to the maximum timestamp and turns 0 into
1601-01-01 (recoverable only by reversing the conversion). `sootmark-usn` returns zero as "not
set", `0x7FFF...` and `u64::MAX` as sentinels and anything past `i64` as invalid, without a
real-looking time; WLP re-reads the raw 8 bytes for those so the exact value is reported.

Damage reports: `sootmark-usn` reports each unreadable run once with its offset and length, and a
record cut short by the end of the file as such. `mft` reports the first offset of a run only.

## Decision

`sootmark-usn` =0.1.0, pinned exactly in `Cargo.toml` and by checksum in `Cargo.lock`. It met
every requirement and lost far fewer healthy records next to damage. Its risk is maturity: one
release, a new project and few users. That is mitigated by the pin, its small size (954 lines,
reviewed), its licence (a fork is possible), and WLP's own checks, which do not trust it: every
event is re-read from the journal bytes by `tools/verify_output.py` and compared with dissect.ntfs
and libfsntfs in CI.

`mft` 0.11.0 is still used, for what it is the stronger choice: reading `$MFT` records to
resolve paths (see the $MFT findings in [dependency-proof-mft-registry.md](dependency-proof-mft-registry.md)).

No new USN parser was written.
