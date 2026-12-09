# EVTX decoder evaluation

**Decision: WLP uses the Rust `evtx` crate (omerbenamram/evtx, commit
`b8f839c0e655d7b8235c846ca2e442c48e346abe`, version 0.16.1), and WLP itself is written in Rust.**
The Go decoder that the plan started with, Velocidex/evtx, failed both the correctness check and
the damaged-input check. The plan says to compare the public Rust decoder in that case, and not to
write a new one. WLP does not decode BinXML itself: all decoding is the crate's.

## Candidates and pins

| Role | Project | Pinned revision |
|---|---|---|
| Go candidate | [Velocidex/evtx](https://github.com/Velocidex/evtx) | `6bf21c30f7fe11fbfed7dc2e2f6dda4d1216c4bb` |
| Rust candidate | [omerbenamram/evtx](https://github.com/omerbenamram/evtx) | `b8f839c0e655d7b8235c846ca2e442c48e346abe` (crate 0.16.1) |
| Test reference only, never run by WLP | [williballenthin/python-evtx](https://github.com/williballenthin/python-evtx) | `5427ea2321a452bae7ec51bd9eeb5de1e276ed3c` |
| Authoritative reference | Windows' own wevtapi `EvtRender` XML, published in omerbenamram/evtx `samples/windows/` | same commit as the Rust candidate |

The harness is in `tools/decoder-eval/`. `velocidex/main.go` dumps every record with the Go
library. The Rust candidate was run as its own `evtx_dump -o xml`. `ref_pyevtx.py` dumps python-evtx
with `--include-inactive` (otherwise python-evtx reads only the number of chunks the file header
claims, and misses chunks that are on disk). It also records the raw FILETIME values, raw string
arrays and raw BOOL values of each record, decoded straight from the substitution bytes, so that
python-evtx's own rendering defects can be told apart from candidate errors.

## Method

`compare.py` matches records by record number and then compares, for every matched record:
provider, event ID, channel, computer, EventRecordID, the record header FILETIME, the
`TimeCreated` SystemTime (against the raw FILETIME, to 100 ns), every payload value positionally
(names included, so repeated and unnamed `Data` values count), and every `System` element and
attribute. Each difference is put in a named category. A category marked `equiv:` is the same
datum printed differently (hex width, `True`/`true`, base64 vs hex, a time printed at
microsecond vs 100 ns precision and so on). A category marked `ref-defect:` or `ref-loss:` is a
python-evtx defect that was proven against the raw bytes or against Windows' rendering. Anything
else is a real difference. Unmatched records on either side are listed by record number.

The samples are the 34 EVTX files of the two upstream sample folders (106,653 reference records).

## Results

| | Rust `evtx` | Velocidex/evtx (Go) |
|---|---|---|
| Reference records matched | 106,653 of 106,653 | 106,653 of 106,653 |
| `TimeCreated` exact to 100 ns against the raw FILETIME | all | none; 86,770 agree only to about 1 µs and 7,236 are off by more than 1.5 µs |
| Payload values that really differ | 6, all the XML writer's `_` for control characters (see below) | 8,132 values, plus 1,999 records with a different number of values and 6,853 with different names |
| Damaged files: errors reported | per chunk and per record, with chunk number and offset | none: exit 0 and empty stderr on every damaged sample |
| Records python-evtx cannot read (5 files, 1,454 records) | decoded | decoded, and agrees with the Rust candidate on the record count of each |

Velocidex fails for reasons in its design, not in a corner case:

- It converts FILETIME to float seconds, so 100 ns precision is lost everywhere. Its SYSTEMTIME
  conversion also treats milliseconds as nanoseconds.
- It skips unreadable chunks and records silently. On `sample_with_a_bad_chunk_magic.evtx` it
  returns 270 records and no error; the Rust decoder returns 301 records and reports the bad chunk.
- It turns `EventData` into a map, which drops repeated names, unnamed values and empty values.
- Its `go.mod` pulls in `go-sqlite3` (cgo), which conflicts with a static, single-file Windows
  build.

The Rust crate's remaining differences from Windows are known and are handled or reported by WLP:

- Its XML writer replaces C0 control characters (other than tab, LF, CR) and U+FFFE/U+FFFF with
  `_`, as Windows' XML also has to. Its JSON rendering keeps them. WLP repairs a value from the
  record's JSON rendering only when exactly one JSON string explains it and no JSON string holds a
  literal `_`; otherwise the value is left as it is. The repair count is in the manifest per file.
- It renders BOOL values other than 0 and 1 as the stored integer; Windows prints `true`.
- It decodes ANSI strings as Windows-1252; Windows' XML shows bytes 0x80 to 0x9F as U+0080 to
  U+009F.

## Check against Windows' own rendering

`windows_check.py` compares WLP's events with the XML that Windows itself rendered for 785
records (645 records from 27 of the sample logs, and all 140 of `types.evtx`, a log written by
Windows with every input type, edge-case strings, out-of-range times and arrays). Result:

| Outcome | Records |
|---|---:|
| identical | 717 |
| equivalent (float digits, XML parser normalisation, an empty vs absent attribute) | 48 |
| explained difference (below) | 18 |
| Windows could not render the record | 2 |
| unexplained difference | 0 |

The explained differences are: BOOL printed as an integer (10 values), ANSI bytes 0x80 to 0x9F
(7 values), trailing whitespace after a CDATA section (1 value), and control characters that WLP
keeps where Windows' XML writes `_` (6 values). WLP's choice keeps more of the evidence.

On `types.evtx`, Windows also settles the values where python-evtx and WLP disagree: in 13 values
Windows agrees with WLP (out-of-range FILETIMEs, SYSTEMTIME milliseconds, lone CR), and in 1
(a BOOL stored as -1) Windows contradicts python-evtx and WLP's difference is the BOOL-as-integer
one above.

## Why the whole tool is Rust, not Go calling Rust

The plan preferred Go. Once the decoder is Rust, calling it from Go needs cgo, a C toolchain on
every build machine and two runtimes in one binary, and every record would cross the language
boundary. A Rust binary is one static file (`+crt-static` on Windows) with only Windows system DLL
imports, which is what a portable, no-install tool needs.

## Later phases ($MFT, registry)

Not part of this slice and not verified here. A separate evaluation in this project found that a
Go registry library replays transaction logs wrongly and that go-ntfs mishandles timestamps, and it
recommends Rust parsers for $MFT and the registry; that choice is still open. Choosing Rust for
EVTX keeps WLP in one language either way.
