# ETL: Event Trace Log files

Event Tracing for Windows (ETW) sessions write their events to Event Trace Log files (`*.etl`).
A collection picks them up beside other artifacts: the WDI boot and shutdown performance traces,
ReadyBoot's trace beside Prefetch, traces kept by Windows Error Reporting, and traces an
administrator or a tool recorded. WLP reads every record of every buffer of an ETL file and puts
one event per record on the timeline, at the record's own time. What the event carries depends on
what the file itself says about the record: self-describing (TraceLogging) events and the kernel's
Process and Image events are decoded field by field; every other record keeps its header and its
payload as hex, with the reason it is not decoded. The samples are listed in
[samples.md](samples.md#etl-samples); the verification is [below](#verification) and in
[verification.md](verification.md#etl).

## The decoder

No existing reader could be used:

| Candidate | Verdict |
|---|---|
| Plaso 20261027 | No ETL parser (none in `plaso/parsers`), so there is no Plaso output to match |
| `etw-reader` 0.1.0, `ferrisetw` 1.2.0, `ferrisetw2` 2.0.0, `etw-rs` 0.1.0 (crates.io, 2026-12-11) | Not usable: all of them consume traces through Windows' own consumer API and TDH, so they run only on Windows, read a file through the event schemas installed on the machine running WLP rather than the one that wrote it, and cannot report damage per buffer. The other crates found for "ETW" write events rather than read files |
| [dissect.etl](https://github.com/fox-it/dissect.etl) 3.14 (Python, AGPL-3.0-or-later) | Test reference only: Python, and its licence is not one WLP can ship in `wlp.exe` |
| [etl-parser](https://github.com/airbus-cert/etl-parser) 1.0.1 (Python, Apache-2.0, Airbus CERT) | Test reference only: Python |

So the reader is WLP's own (`src/etl/`), written from Microsoft's documentation where a structure
has a public form and from the two Python readers, which agree, where it does not. Both readers and
Windows' own `tracerpt` are then used to check it ([below](#verification)). Compressed buffers use
[MS-XCA] Plain LZ77; the one crate found for it, `lzxpress` 0.7.1, was not taken because its input
reads are not bounds-checked (`load32le` can panic on a truncated buffer) and it has no output
limit, so `src/etl/xpress.rs` implements the decompression pseudocode of
[MS-XCA section 2.4.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/34cb9ab9-5ce6-42d7-a518-107c1c7c65e7)
with every read checked and the output capped at the buffer's declared size.

## What WLP recognises

A file is read as ETL when its first buffer looks like one: at least 0x68 bytes, a buffer size of
0x48 to 64 MiB, and a first record whose header is a system header (marker byte `0xC0`, header
type 1 or 2) with hook 0, the log file header. A file named `*.etl` that does not start that way is
still opened: an empty or all-zero file is `parsed_no_events` ("the logger never wrote a buffer"),
and anything else is `failed` with `etl.not_etl`. The file is streamed buffer by buffer, so its size
is not limited; one buffer is at most 64 MiB.

## The container

Sources for every structure, and where each layout comes from:

| Structure | WLP reads | Source |
|---|---|---|
| Buffer header (0x48 bytes): BufferSize, SavedOffset, ProcessorIndex, FilledBytes, Flags, BufferType | the buffer's size and filled length, its processor, and the flags for compressed (`0x40`), events lost (`0x02`) and buffer lost (`0x04`) | not documented by Microsoft; dissect.etl (`c_etl.WMI_BUFFER_HEADER`) and etl-parser (`etl/wmi.py`) agree on every offset |
| Compressed buffer | the bytes after the header decompress (MS-XCA Plain LZ77) to FilledBytes minus the header | MS-XCA 2.4.4 (above); dissect.etl decompresses the same way |
| Record headers: system (`0x01`/`0x02`, 0x20 bytes), compact system (`0x03`/`0x04`, 0x18), perfinfo (`0x10`/`0x11`, 0x10), classic full header (`0x0A`/`0x14`, 0x30), instance (`0x0B`/`0x15`, 0x48), EVENT_HEADER (`0x12`/`0x13`, 0x50), and WPP messages (top nibble `0x9`) | size, header type, kernel group and type (opcode), version, process and thread id, raw timestamp, provider GUID, and the event descriptor | [EVENT_TRACE_HEADER](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-event_trace_header), [EVENT_HEADER](https://learn.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_header) and [EVENT_DESCRIPTOR](https://learn.microsoft.com/en-us/windows/win32/api/evntprov/ns-evntprov-event_descriptor) for the documented headers; the marker byte, the compact and perfinfo headers and the 8-byte alignment from dissect.etl and etl-parser, which agree |
| Extended data items | type, size and data; the SID, terminal session id, related activity id, event key, process start key and container id are shown by name, every other type by number | [EVENT_HEADER_EXTENDED_DATA_ITEM](https://learn.microsoft.com/en-us/windows/win32/api/evntcons/ns-evntcons-event_header_extended_data_item) names the types but gives no numbers (and omits `CONTAINER_ID`); the numbers are `EVENT_HEADER_EXT_TYPE_*` in [windows-sys 0.59.0](https://docs.rs/windows-sys/0.59.0/windows_sys/Win32/System/Diagnostics/Etw/constant.EVENT_HEADER_EXT_TYPE_CONTAINER_ID.html), generated from Microsoft's Windows metadata |
| Log file header (the first record's payload) | logger and file name, OS version and build, processors, pointer size, clock type, PerfFreq, CPU MHz, StartTime, EndTime, boot time, time zone, log file mode, buffer size, buffers written, events and buffers lost | [TRACE_LOGFILE_HEADER](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/ns-evntrace-trace_logfile_header); the clock type is the header's ReservedFlags, whose values are [WNODE_HEADER](https://learn.microsoft.com/en-us/windows/win32/etw/wnode-header) ClientContext's (1 QueryPerformanceCounter, 2 system time, 3 CPU cycle counter) |

A buffer's records end at FilledBytes (capped at BufferSize) or at the first `0xFFFFFFFF`, whichever
comes first. Zero-filled space after the last buffer (a file pre-allocated by the
logger) is counted in the manifest as `zero_tail_bytes` and is not a problem.

## Times

The log file header's StartTime (a FILETIME) is the time of the header record's own clock value.
Every other record's raw timestamp is placed relative to it:
`StartTime + floor((raw - header_raw) * 10^7 / frequency)`, where the frequency is PerfFreq for the
QueryPerformanceCounter clock, 10 MHz for system time, and CpuSpeedInMHz for the CPU cycle counter.
dissect.etl (`get_filetime_for_event`) converts the same way, and tracerpt agrees in CI. The CPU
cycle counter's frequency is recorded only to the MHz, so its times carry a note that they are
approximate. A file whose header gives no usable clock (an unknown clock type, a zero PerfFreq or
StartTime) keeps every raw timestamp in the event with the time `invalid` and one `etl.no_clock`
error. The trace start (StartTime) and, when the logger recorded it, the trace end (EndTime) are
events of their own.

## What is decoded

- **TraceLogging** (`provider_event`, decoder `tracelogging`). The provider name, event name and
  every field name and type are in the record (extended items 11 and 12), so every field is
  decoded: integers, floats, booleans, GUIDs, FILETIME and SYSTEMTIME, SIDs, strings (UTF-8,
  UTF-16, counted and NUL-terminated), binary, arrays and nested structs. The encoding is the one
  Microsoft's own implementations write and document, the
  [`tracelogging`](https://docs.rs/tracelogging/1.2.4/tracelogging/) and
  [`tracelogging_dynamic`](https://docs.rs/tracelogging_dynamic/1.2.4/tracelogging_dynamic/)
  crates 1.2.4 (InType and OutType values, the metadata layout).
- **Kernel Process events** (`kernel_event`, group 3, types 1 start, 2 end, 3 and 4 rundown, 39
  defunct; versions 2 to 5): UniqueProcessKey, ProcessId, ParentId, SessionId, ExitStatus,
  DirectoryTableBase, the user SID, ImageFileName and CommandLine, from Microsoft's
  [Process_TypeGroup1](https://learn.microsoft.com/en-us/windows/win32/etw/process-typegroup1)
  class; PerfView's [KernelTraceEventParser](https://github.com/microsoft/perfview/blob/60db56b23ebf8995fcd202012c5ff070f1fb52ef/src/TraceEvent/Parsers/KernelTraceEventParser.cs)
  reads the same offsets. Version 5 adds 8 bytes, which only etl-parser names (`ExitTime`, a
  FILETIME); TraceEvent only allows for them. The schema Windows itself installs, as tracerpt
  renders it, also names them `ExitTime`. WLP writes them as a time, and both comparisons confirm
  the values.
- **Kernel Image events** (group 10, types 10 load, 2 unload, 3 and 4 rundown; versions 2 and 3):
  ImageBase, ImageSize, ProcessId, ImageChecksum, TimeDateStamp, Reserved0, DefaultBase,
  Reserved1 to Reserved4 and FileName, from Microsoft's
  [Image_Load](https://learn.microsoft.com/en-us/windows/win32/etw/image-load) class. That page
  calls the 32 bits after TimeDateStamp one uint32 Reserved0. The schema Windows installs (what
  tracerpt renders through TDH on Windows Server 2025, build 26100) splits them into
  SignatureLevel (byte), SignatureType (byte) and a 16-bit Reserved0, and etl-parser reads them the
  same way. So WLP writes the three fields for version 3, the version every sample and fresh trace
  carries, and the documented uint32 for version 2.
- **String-only events** (the `EVENT_HEADER_FLAG_STRING_ONLY` flag, written by `EventWriteString`):
  the payload is a UTF-16 string and becomes the event's `message`.

The kernel groups are named with the GUID of the MOF class Windows documents for each (for example
`{3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c}` on the [Process](https://learn.microsoft.com/en-us/windows/win32/etw/process)
class page and `{2cb15d1d-5fc1-11d2-abe1-00a0c911f518}` on the [Image](https://learn.microsoft.com/en-us/windows/win32/etw/image)
page; dissect.etl has the same table), so a Thread or DiskIo event carries its class GUID and name
as its provider.

## What is not decoded, and why

Every other record needs a description that is not in the ETL file: a manifest installed on the
machine that recorded it (manifest-based providers such as Microsoft-Windows-PowerShell), a MOF
class (classic providers and the other kernel groups: Thread, DiskIo, FileIo, Registry, TcpIp and
the rest), or a TMF file built from a driver's symbols (WPP messages). Decoding them from WLP's own
tables would mean shipping a copy of Windows' schemas, and getting them wrong silently when a
provider changes its layout between builds. So such an event keeps:

- the header: time, provider GUID, kernel group, event id, version, opcode, task, level, channel,
  keywords, process and thread id, processor, activity ids, and every extended data item WLP
  names;
- `payload_size` and up to 1,024 bytes of the payload as `payload_hex` (`payload_hex_truncated`
  when longer; the locator gives the record's place for the rest);
- `not_decoded`, the reason.

The manifest lists every provider of a file with its record count, how many were decoded and the
reason the rest were not, and errors.jsonl has one `etl.provider_not_decoded` warning per provider
per file. Provider names come only from the file (TraceLogging provider traits) or from the kernel
group table; a manifest provider's GUID is left unnamed.

The manifest-based providers in the samples are Microsoft-Windows-PowerShell
(`{A0C1853B-5C40-4B15-8766-3CF1C58F985A}`) and Microsoft-Windows-NDIS-PacketCapture
(`{2ED6006E-4729-4609-B423-3EE7BCD678EF}`); etl-parser ships decoders generated from both manifests
(`etl/parsers/etw/Microsoft_Windows_PowerShell.py`, `..._NDIS_PacketCapture.py`). Decoding chosen
manifest providers from generated tables, and the kernel Thread, FileIo, DiskIo and Registry
groups, are possible follow-ups. The three classic GUIDs in the Relogger samples
(`{9B79EE91-B5FD-41C0-A243-4248E266E9D0}`, `{ED54DFF8-C409-4CF6-BF83-05E1E61A09C4}`,
`{BBCCF6C1-6CD1-48C4-80FF-839482E37671}`) were not identified from a source WLP could cite, so they
are left unnamed.

## Events

Each record is one event with `source.artifact` `etl` and an `etl` body:

| Kind | When | Time field |
|---|---|---|
| `trace_start` | the log file header | `ETL log file header StartTime` |
| `trace_end` | the header's EndTime, when it is not zero | `ETL log file header EndTime` |
| `kernel_event` | a system, compact system or perfinfo header | `ETL record timestamp` |
| `provider_event` | an EVENT_HEADER record | `ETL record timestamp` |
| `classic_event` | a classic full or instance header | `ETL record timestamp` |
| `trace_message` | a WPP TraceMessage record | `ETL record timestamp` |

The body carries `record_type`, `logger`, `provider_guid`, `provider`, `kernel_group`, `event_id`,
`version`, `opcode`, `task`, `level`, `channel`, `keywords` (hex), `process_id`, `thread_id`,
`processor`, `activity_id`, `related_activity_id`, `user_sid`, `session_id`, `event_key`,
`process_start_key`, `container_id`, `message_sequence`, `header_flags`, `extended_data_types` and
`raw_timestamp` when the record has them, then `event_name` and `fields` (`name`, `type`, `value`)
for a decoded record, `message` for a string-only one, or `payload_hex` and `not_decoded`. The
locator is `buffer`, `buffer_offset`, `record_offset` and `file_offset` (or `compressed: true`, as
a compressed buffer's offsets are into its decompressed bytes) and `item`, the record's number in
the file. The trace start event also carries the logger's file name and OS version and build.

The l2tcsv and bodyfile exports describe them as [exports.md](exports.md) lists: source `LOG`,
sourcetype `ETW Trace Log`, Plaso has no ETL parser to follow.

## Damage

| Problem | Code | Effect |
|---|---|---|
| A buffer whose size does not fit the file, or whose header is impossible | `etl.bad_buffer` (error) | reading stops there; the events before it stay; `partial` |
| A compressed buffer that does not decompress to its declared size | `etl.bad_buffer` (error) | that buffer is skipped, the next one read; `partial` |
| A record whose header is impossible or overruns its buffer | `etl.bad_record` (error) | the rest of that buffer is skipped; `partial` |
| A decodable payload that does not decode (TraceLogging schema or Process/Image layout) | `etl.decode_failed` (warning) | the event keeps its header and hex payload |
| A file named `*.etl` that does not start with a buffer and a log file header | `etl.not_etl` (error) | `failed` |
| A log file header record too short or damaged to read | `etl.bad_logfile_header` (error) | the other records are still read, with raw times only |
| No readable log file header in the file at all | `etl.no_logfile_header` (error) | as above |
| A header with no usable clock | `etl.no_clock` (error) | as above |
| More than 200 such reports in one file | `etl.reports_capped` (warning) | the rest are counted |

The header's own counters (`events_lost`, `buffers_lost`) and the buffers flagged as having lost
events are in the manifest: they say the logger dropped events while recording, which no reader can
recover. The tests in `tests/etl.rs` build synthetic files with each kind of damage.

## Verification

On the 8 pinned samples (204,402 records; 204,410 events with the 8 trace end events), run on
Linux and in the `etl` workflow:

- **dissect.etl 3.14** (`tools/etl-eval/compare_dissect.py`): every record in file order, same
  count in every file; raw timestamp, the exact FILETIME from dissect's `get_filetime_for_event`
  (100 ns), process and thread id, provider GUID, kernel group, type and version, and the event
  descriptor fields. All 204,402 equal. dissect.etl 3.14 reads the provider GUID of EVENT_HEADER
  records with `UUID(bytes=...)`
  ([`dissect/etl/headers/event.py` line 220](https://github.com/fox-it/dissect.etl/blob/3.14/dissect/etl/headers/event.py#L220))
  where Windows stores a GUID with its first three fields little-endian, so its GUIDs for those
  records come out byte-swapped; the script re-reads dissect's 16 bytes as `bytes_le` for them and
  says how many it re-read (43,429). Its other header classes read GUIDs correctly.
- **etl-parser 1.0.1** (`tools/etl-eval/compare_etlparser.py`): every TraceLogging field and every
  Process and Image field both readers decode. AMSITrace: 19 TraceLogging events, 57 values;
  BootPerfDiagLogger: 24,106 Process and Image events, 336,693 values; ShutdownPerfDiagLogger:
  13,949 events, 194,899 values; lxcore_kernel: 2 events, 18 values; all 531,667 equal. etl-parser
  yields no event for the two PerfView files, so their values are checked by tracerpt and by
  `tests/etl_samples.rs`.
- **Output read-back** (`tools/verify_output.py`): every ETL event is re-read from the file in
  Python, from its locator (buffer, record offset, decompressing compressed buffers with a second
  MS-XCA implementation written in the script), and its record type, raw timestamp, process and thread id, provider GUID, event descriptor or
  kernel type and version, and its time (recomputed from the header's clock) compared.
- **tracerpt** (Windows CI only, `tools/etl-eval/compare_tracerpt.py`): Windows' own consumer
  reads each pinned sample and three traces recorded fresh on the runner with logman
  (`tools/etl-eval/make_windows_traces.ps1`: the kernel logger with Process and Image events, a
  .NET EventSource writing TraceLogging, and the PowerShell manifest provider). Events are matched
  on provider, event id, opcode, version, process, thread and time to the 100 ns tick; every
  decoded field tracerpt also renders is compared. Kernel events are matched on their MOF class
  GUID, which tracerpt gives in `ExtendedTracingInfo/EventGuid` (its provider GUID for them is
  SystemTraceControlGuid, and a header without ids gets `0xFFFFFFFF`). Three renderings differ by
  form only and are normalised: tracerpt writes a SID as the runner's account name (compared for
  the well-known service SIDs S-1-5-18, -19 and -20, listed as not comparable otherwise), a kernel
  FILETIME as its integer, and a TraceLogging character array as one element per character; its
  XML also cannot carry a CR (XML 1.0 end-of-line handling).

Result of the first full run (Windows Server 2025, build 26100): tracerpt reads the same number of
events as WLP from all 11 files and every one matches, 218,916 in all (204,402 from the samples,
14,514 from the fresh traces). Of the decoded values tracerpt also renders, all 531,707 from the
samples and all 196,543 from the fresh traces are equal; the only values not compared are user
SIDs that tracerpt shows as an account name other than the three service accounts (105 in that
run's fresh kernel trace, 16 in the boot trace and 6 in the shutdown trace). The fresh traces are
recorded again on every run, so their counts change from run to run.

What tracerpt can check that the Python readers cannot: the clock conversion on a trace this
Windows build wrote, and the payloads as Microsoft's TDH renders them.
