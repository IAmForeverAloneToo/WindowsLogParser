//! Event Trace Log files (`*.etl`): the files Event Tracing for Windows
//! (ETW) loggers write, such as the WDI boot and shutdown diagnostics,
//! ReadyBoot's trace beside Prefetch, and traces saved by Windows Error
//! Reporting. See docs/etl.md for the format, the sources of every field,
//! what is decoded and what is not, and how the output was checked against
//! dissect.etl, Airbus CERT's etl-parser and Windows' own tracerpt.
//!
//! An ETL file is a sequence of buffers; each holds records written by one
//! processor. WLP reads every buffer in file order (decompressing a
//! compressed one) and writes one timeline event per record, at the
//! record's own time, converted to UTC with the log file header's clock
//! (`format::Clock`). The log file header (the first record) also gives one
//! event for the start of the trace and, when the logger recorded it, one for
//! its end.
//!
//! What an event carries depends on what the file itself says about the
//! record:
//!
//! - TraceLogging events describe themselves: their provider name, event
//!   name, field names and types are in the record, and WLP decodes every
//!   field (`tracelogging`).
//! - Kernel events of the Process and Image groups are decoded from their
//!   documented layouts (`kernel`).
//! - Every other record (manifest-based providers, classic MOF providers,
//!   other kernel groups and WPP messages) needs a manifest, a MOF class or a
//!   TMF file that is not in the ETL file. Its event keeps the header (time,
//!   provider GUID, event id, version, opcode, task, keywords, level, process,
//!   thread) and the payload as hex, with the reason it is not decoded; the
//!   manifest lists each such provider with that reason, and errors.jsonl has
//!   one `etl.provider_not_decoded` warning for each.
//!
//! The file is streamed buffer by buffer, so its size is not limited.

pub mod format;
pub mod kernel;
pub mod tracelogging;
pub mod xpress;

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::artifacts::{Emitter, Stats};
use crate::evtx_source::Sink;
use crate::model::{Severity, SourceRef};
use crate::timefmt::{format_ticks, TimeField, TimeStatus};

use format::{
    BufferError, BufferReader, Clock, LogfileHeader, Record, RecordKind, BUFFER_HEADER_LEN,
    EVENT_HEADER_FLAG_STRING_ONLY, MAX_BUFFER,
};

pub const ARTIFACT: &str = "etl";
pub const DECODER: &str = "WLP ETL reader (src/etl)";
pub const DECODER_SOURCE: &str = "this repository";

/// Payload bytes kept as hex in an event whose payload is not decoded. The
/// locator gives the record's place in the file for the rest.
pub const MAX_PAYLOAD_HEX: usize = 1024;
/// Providers listed one by one in the manifest; the rest are counted.
const MAX_PROVIDERS_LISTED: usize = 500;
/// Damage and decode reports written per file; the rest are counted in one
/// line.
const MAX_REPORTS: u64 = 200;

const FIELD_RECORD: &str = "ETL record timestamp";
const FIELD_START: &str = "ETL log file header StartTime";
const FIELD_END: &str = "ETL log file header EndTime";

/// `EVENT_HEADER_EXTENDED_DATA_ITEM` ExtType values WLP shows by name
/// (evntcons.h, Microsoft's EVENT_HEADER_EXTENDED_DATA_ITEM page).
const EXT_RELATED_ACTIVITYID: u16 = 1;
const EXT_SID: u16 = 2;
const EXT_TS_ID: u16 = 3;
const EXT_EVENT_KEY: u16 = 10;
const EXT_PROCESS_START_KEY: u16 = 13;
const EXT_CONTAINER_ID: u16 = 16;

/// Whether a file starts like an ETL file: a buffer header whose size is
/// plausible, followed by the log file header record (a system record with
/// hook id 0x0000, header type 1 or 2 and marker byte 0xC0).
pub fn has_etl_header(path: &Path) -> bool {
    let mut b = [0u8; BUFFER_HEADER_LEN + 8];
    let ok = std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok();
    ok && head_is_etl(&b)
}

pub fn head_is_etl(b: &[u8]) -> bool {
    let (Some(size), Some(marker), Some(hook)) = (
        format::u32_at(b, 0),
        format::u32_at(b, BUFFER_HEADER_LEN),
        format::u16_at(b, BUFFER_HEADER_LEN + 6),
    ) else {
        return false;
    };
    size as usize >= BUFFER_HEADER_LEN + 0x20
        && size <= MAX_BUFFER
        && marker >> 24 == 0xC0
        && matches!(
            (marker >> 16) as u8,
            format::HT_SYSTEM32 | format::HT_SYSTEM64
        )
        && hook == 0
}

/// Named like an ETL file (`*.etl`, compared ignoring case).
pub fn has_etl_name(rel: &str) -> bool {
    rel.rsplit(['/', '\\'])
        .next()
        .is_some_and(|n| n.len() > 4 && n[n.len() - 4..].eq_ignore_ascii_case(".etl"))
}

/// What reading the file found.
#[derive(Debug)]
pub enum Outcome {
    /// Read as an ETL file (events and errors written).
    Etl,
    /// The file has no bytes, or only zero bytes: a log file the logger
    /// created or preallocated and never wrote a buffer to.
    Empty(String),
    /// Not an ETL file (the reason).
    NotEtl(String),
    Unreadable(String),
}

/// One provider (or kernel group) seen in the file.
#[derive(Default)]
struct Provider {
    guid: Option<String>,
    name: Option<String>,
    record_type: &'static str,
    kernel_group: Option<u8>,
    records: u64,
    decoded: u64,
    /// Decoded by WLP's decoder of this kind of event but not this record
    /// (a version WLP does not know, or a damaged payload).
    decode_failed: u64,
    not_decoded: u64,
    reason: Option<String>,
}

struct Reader<'e, 'a, S: Sink> {
    em: &'e mut Emitter<'a, S>,
    clock: Result<Clock, String>,
    header: Option<LogfileHeader>,
    logger: Option<String>,
    providers: BTreeMap<String, Provider>,
    records_by_type: BTreeMap<&'static str, u64>,
    decoded_by: BTreeMap<&'static str, u64>,
    reports: u64,
    reports_dropped: u64,
}

fn hex_prefix(b: &[u8]) -> (String, bool) {
    let n = b.len().min(MAX_PAYLOAD_HEX);
    (tracelogging::hex_bytes(&b[..n]), b.len() > n)
}

fn fields_json(fields: &[tracelogging::Field]) -> Value {
    Value::Array(
        fields
            .iter()
            .map(|f| json!({"name": f.name, "type": f.in_type, "value": f.value}))
            .collect(),
    )
}

impl<'e, 'a, S: Sink> Reader<'e, 'a, S> {
    fn report(
        &mut self,
        severity: Severity,
        code: &'static str,
        message: String,
        file_offset: Option<u64>,
    ) -> io::Result<()> {
        if self.reports >= MAX_REPORTS {
            self.reports_dropped += 1;
            return Ok(());
        }
        self.reports += 1;
        let stage = if code == "etl.provider_not_decoded" || code == "etl.decode_failed" {
            "decode"
        } else {
            "read"
        };
        self.em.error(severity, stage, code, message, file_offset)
    }

    fn time(&self, raw: Option<u64>) -> (TimeField, Vec<String>) {
        let Some(raw) = raw else {
            return (
                TimeField::missing("the record carries no timestamp", FIELD_RECORD),
                vec![],
            );
        };
        match &self.clock {
            Ok(c) => {
                let mut t = match c.filetime(raw) {
                    Some(ft) => TimeField::from_ticks(ft, FIELD_RECORD),
                    None => TimeField::from_filetime(u64::MAX, FIELD_RECORD),
                };
                if t.status != TimeStatus::Valid {
                    t.raw = Some(raw.to_string());
                    t.reason = Some(format!(
                        "the record's clock value {raw} does not convert to a usable time"
                    ));
                }
                let notes = if c.approximate {
                    vec!["the trace's clock is the CPU cycle counter, whose frequency the file records only to the MHz: the time is approximate".into()]
                } else {
                    vec![]
                };
                (t, notes)
            }
            Err(why) => (
                TimeField {
                    status: TimeStatus::Invalid,
                    value: None,
                    filetime: None,
                    raw: Some(raw.to_string()),
                    reason: Some(format!("no clock to convert it with: {why}")),
                    field: FIELD_RECORD,
                    local: None,
                },
                vec![],
            ),
        }
    }

    /// The log file header record: the clock, the logger, and the trace
    /// start and end events.
    fn header_record(&mut self, r: &Record, loc: &Map<String, Value>) -> io::Result<()> {
        match LogfileHeader::parse(r.payload, r.pointer_size) {
            Ok(h) => {
                let raw = r.raw_time.unwrap_or(0);
                self.clock = Clock::new(&h, raw);
                self.logger = Some(h.logger_name.clone());
                let body = |kind: &str| {
                    json!({
                        "kind": kind,
                        "record_type": r.kind.as_str(),
                        "logger": h.logger_name,
                        "log_file_name": h.log_file_name,
                        "os_version": h.os_version(),
                        "os_build": h.provider_version & 0xFFFF,
                        "process_id": r.process_id,
                        "thread_id": r.thread_id,
                        "raw_timestamp": raw,
                    })
                };
                let start = TimeField::from_filetime(h.start_time, FIELD_START);
                self.em.event(
                    start,
                    loc.clone(),
                    "trace_start",
                    body("trace_start"),
                    vec![],
                )?;
                if h.end_time != 0 {
                    let end = TimeField::from_filetime(h.end_time, FIELD_END);
                    self.em
                        .event(end, loc.clone(), "trace_end", body("trace_end"), vec![])?;
                }
                if let Err(why) = &self.clock {
                    let why = why.clone();
                    self.report(
                        Severity::Error,
                        "etl.no_clock",
                        format!("record times cannot be converted to UTC: {why}"),
                        loc.get("file_offset").and_then(Value::as_u64),
                    )?;
                }
                *self.decoded_by.entry("logfile_header").or_default() += 1;
                self.header = Some(h);
            }
            Err(why) => {
                self.clock = Err(format!("the log file header cannot be read: {why}"));
                self.report(
                    Severity::Error,
                    "etl.bad_logfile_header",
                    format!(
                        "log file header record: {why}; record times cannot be converted to UTC"
                    ),
                    loc.get("file_offset").and_then(Value::as_u64),
                )?;
            }
        }
        Ok(())
    }

    fn record(&mut self, b: &format::Buffer, r: &Record) -> io::Result<()> {
        *self.records_by_type.entry(r.kind.as_str()).or_default() += 1;
        let mut loc = Map::new();
        loc.insert("buffer".into(), b.index.into());
        loc.insert("buffer_offset".into(), b.file_offset.into());
        loc.insert("record_offset".into(), (r.offset as u64).into());
        if b.compressed() {
            loc.insert("compressed".into(), true.into());
        } else {
            loc.insert(
                "file_offset".into(),
                (b.file_offset + r.offset as u64).into(),
            );
        }
        let kernel_header = matches!(
            r.kind,
            RecordKind::System | RecordKind::CompactSystem | RecordKind::PerfInfo
        );
        if kernel_header
            && r.group == Some(kernel::GROUP_HEADER)
            && r.opcode == Some(0)
            && self.header.is_none()
            && b.index == 0
            && r.offset == BUFFER_HEADER_LEN
        {
            return self.header_record(r, &loc);
        }

        let mut body = Map::new();
        let kind: &'static str = match r.kind {
            RecordKind::System | RecordKind::CompactSystem | RecordKind::PerfInfo => "kernel_event",
            RecordKind::EventHeader => "provider_event",
            RecordKind::Classic | RecordKind::Instance => "classic_event",
            RecordKind::Message => "trace_message",
        };
        body.insert("kind".into(), kind.into());
        body.insert("record_type".into(), r.kind.as_str().into());
        if let Some(l) = &self.logger {
            body.insert("logger".into(), l.clone().into());
        }
        // The provider: GUID from the record, or the kernel group's class.
        let mut guid = r.provider_guid.clone();
        let mut name: Option<String> = None;
        let mut group = r.group;
        if kernel_header {
            if let Some((n, g)) =
                kernel::group_provider(r.group.unwrap_or(0xFF), r.opcode.unwrap_or(0))
            {
                name = Some(n.to_string());
                guid = Some(g.to_string());
            }
        } else if matches!(r.kind, RecordKind::Classic | RecordKind::Instance) {
            if let Some((g, n)) = guid.as_deref().and_then(kernel::class_group) {
                name = Some(n.to_string());
                group = Some(g);
            }
        }
        // Extended data items.
        let mut tl_schema = None;
        let mut ext_types = Vec::new();
        for x in &r.ext {
            match x.ext_type {
                tracelogging::EXT_EVENT_SCHEMA_TL => tl_schema = Some(x.data),
                tracelogging::EXT_PROV_TRAITS => {
                    if let Some(n) = tracelogging::provider_name(x.data) {
                        name = Some(n);
                    }
                }
                EXT_RELATED_ACTIVITYID => {
                    if let Some(g) = format::guid_at(x.data, 0) {
                        body.insert("related_activity_id".into(), g.into());
                    }
                }
                EXT_SID => {
                    if let Some((s, _)) = tracelogging::sid_text(x.data) {
                        body.insert("user_sid".into(), s.into());
                    }
                }
                EXT_TS_ID => {
                    if let Some(s) = format::u32_at(x.data, 0) {
                        body.insert("session_id".into(), s.into());
                    }
                }
                EXT_EVENT_KEY => {
                    if let Some(k) = format::u64_at(x.data, 0) {
                        body.insert("event_key".into(), k.into());
                    }
                }
                EXT_PROCESS_START_KEY => {
                    if let Some(k) = format::u64_at(x.data, 0) {
                        body.insert("process_start_key".into(), k.into());
                    }
                }
                EXT_CONTAINER_ID => {
                    if let Some(g) = format::guid_at(x.data, 0) {
                        body.insert("container_id".into(), g.into());
                    }
                }
                _ => {}
            }
            ext_types.push(x.ext_type);
        }
        if let Some(g) = &guid {
            body.insert("provider_guid".into(), g.clone().into());
        }
        if let Some(n) = &name {
            body.insert("provider".into(), n.clone().into());
        }
        if let Some(g) = group {
            body.insert("kernel_group".into(), g.into());
        }
        let num = |m: &mut Map<String, Value>, k: &str, v: Option<u64>| {
            if let Some(v) = v {
                m.insert(k.into(), v.into());
            }
        };
        num(&mut body, "event_id", r.event_id.map(u64::from));
        num(&mut body, "version", r.version.map(u64::from));
        num(&mut body, "opcode", r.opcode.map(u64::from));
        num(&mut body, "task", r.task.map(u64::from));
        num(&mut body, "level", r.level.map(u64::from));
        num(&mut body, "channel", r.channel.map(u64::from));
        if let Some(k) = r.keywords {
            body.insert("keywords".into(), format!("0x{k:016X}").into());
        }
        num(&mut body, "process_id", r.process_id.map(u64::from));
        num(&mut body, "thread_id", r.thread_id.map(u64::from));
        body.insert("processor".into(), b.processor.into());
        if let Some(a) = &r.activity_id {
            if a != format::NULL_GUID {
                body.insert("activity_id".into(), a.clone().into());
            }
        }
        num(
            &mut body,
            "message_sequence",
            r.message_sequence.map(u64::from),
        );
        if let Some(f) = r.header_flags {
            body.insert("header_flags".into(), format!("0x{f:04X}").into());
        }
        if !ext_types.is_empty() {
            body.insert("extended_data_types".into(), json!(ext_types));
        }
        num(&mut body, "raw_timestamp", r.raw_time);
        body.insert("payload_size".into(), (r.payload.len() as u64).into());

        // Decode the payload where the file describes it.
        let mut failed: Option<String> = None;
        let mut not_decoded: Option<String> = None;
        let mut decoded: Option<&'static str> = None;
        if let Some(schema) = tl_schema {
            match tracelogging::decode(schema, r.payload) {
                Ok(d) => {
                    body.insert("event_name".into(), d.event_name.into());
                    body.insert("fields".into(), fields_json(&d.fields));
                    decoded = Some("tracelogging");
                }
                Err(why) => failed = Some(format!("TraceLogging event not decoded: {why}")),
            }
        } else if r.kind == RecordKind::EventHeader
            && r.header_flags.unwrap_or(0) & EVENT_HEADER_FLAG_STRING_ONLY != 0
        {
            let (s, _) = format::utf16z(r.payload);
            body.insert("message".into(), s.into());
            decoded = Some("string");
        } else if let (Some(g), Some(op), Some(v)) = (group, r.opcode, r.version) {
            if kernel_header || name.is_some() {
                match kernel::decode(g, op, v, r.pointer_size, r.payload) {
                    Ok(Some((ev, fields))) => {
                        body.insert("event_name".into(), ev.into());
                        body.insert("fields".into(), fields_json(&fields));
                        decoded = Some("kernel");
                    }
                    Ok(None) => {
                        if let Some(ev) = kernel::event_name(g, op) {
                            body.insert("event_name".into(), ev.into());
                            not_decoded = Some(format!(
                                "{ev} version {v}: WLP decodes this event's versions {} only",
                                kernel::known_versions(g, op)
                            ));
                        } else {
                            not_decoded = Some(format!(
                                "kernel group {g} ({}), event type {op}: WLP decodes the payloads of the Process start, end, rundown and defunct events and the Image load, unload and rundown events only; the layout of this one is a MOF class that is not in the file",
                                name.as_deref().unwrap_or("unknown")
                            ));
                        }
                    }
                    Err(why) => failed = Some(format!("kernel event not decoded: {why}")),
                }
            } else {
                not_decoded = Some(undecoded_reason(r.kind));
            }
        } else {
            not_decoded = Some(undecoded_reason(r.kind));
        }
        if decoded.is_none() {
            let (hex, cut) = hex_prefix(r.payload);
            body.insert("payload_hex".into(), hex.into());
            if cut {
                body.insert("payload_hex_truncated".into(), true.into());
            }
            let why = failed.clone().or(not_decoded.clone()).unwrap_or_default();
            body.insert("not_decoded".into(), why.into());
        }
        *self
            .decoded_by
            .entry(decoded.unwrap_or(if failed.is_some() {
                "decode_failed"
            } else {
                "none"
            }))
            .or_default() += 1;

        // Per-provider counts.
        let key = match (&guid, kernel_header) {
            (_, true) => format!("kernel group {}", r.group.unwrap_or(0)),
            (Some(g), false) => format!("{} {g}", r.kind.as_str()),
            (None, false) => format!("{} (no provider GUID)", r.kind.as_str()),
        };
        let p = self.providers.entry(key).or_default();
        if p.records == 0 {
            p.guid = guid.clone();
            p.record_type = r.kind.as_str();
            p.kernel_group = if kernel_header { r.group } else { group };
        }
        if p.name.is_none() {
            p.name = name.clone();
        }
        p.records += 1;
        let mut warn = None;
        match (decoded, &failed, &not_decoded) {
            (Some(_), _, _) => p.decoded += 1,
            (None, Some(why), _) => {
                p.decode_failed += 1;
                if p.decode_failed == 1 {
                    warn = Some(("etl.decode_failed", why.clone()));
                }
            }
            (None, None, why) => {
                p.not_decoded += 1;
                if p.reason.is_none() {
                    p.reason = why.clone();
                    if let Some(why) = why {
                        warn = Some((
                            "etl.provider_not_decoded",
                            format!(
                                "{}: {why} (events keep their header and payload as hex; further records of this provider are counted in the manifest, not reported again)",
                                provider_label(&guid, &name, r)
                            ),
                        ));
                    }
                }
            }
        }
        if let Some((code, msg)) = warn {
            let off = loc.get("file_offset").and_then(Value::as_u64);
            self.report(Severity::Warning, code, msg, off)?;
        }
        let (time, notes) = self.time(r.raw_time);
        self.em.event(time, loc, kind, Value::Object(body), notes)
    }
}

fn provider_label(guid: &Option<String>, name: &Option<String>, r: &Record) -> String {
    match (name, guid) {
        (Some(n), Some(g)) => format!("{n} {g}"),
        (Some(n), None) => n.clone(),
        (None, Some(g)) => format!("provider {g}"),
        (None, None) => format!("{} records without a provider GUID", r.kind.as_str()),
    }
}

fn undecoded_reason(kind: RecordKind) -> String {
    match kind {
        RecordKind::EventHeader => "manifest-based event: its field layout is in the provider's instrumentation manifest, which is not in the ETL file".into(),
        RecordKind::Classic | RecordKind::Instance => "classic (MOF) event: its field layout is in the provider's MOF class, which is not in the ETL file".into(),
        RecordKind::Message => "WPP message (TraceMessage): its format string is in the provider's TMF file or PDB, which is not in the ETL file".into(),
        _ => "kernel event of a group WLP does not decode".into(),
    }
}

/// Read one ETL file.
pub fn process<S: Sink>(
    path: &Path,
    src: &SourceRef,
    sink: &mut S,
) -> io::Result<(Stats, Outcome)> {
    let mut reader = match BufferReader::open(path) {
        Ok(r) => r,
        Err(e) => return Ok((Stats::default(), Outcome::Unreadable(e.to_string()))),
    };
    if reader.len == 0 {
        return Ok((
            Stats::default(),
            Outcome::Empty("the file is empty (0 bytes): a log file the logger created and never wrote a buffer to".into()),
        ));
    }
    let mut head = [0u8; BUFFER_HEADER_LEN + 8];
    let got = std::fs::File::open(path).and_then(|mut f| f.read_exact(&mut head));
    if got.is_err() || !head_is_etl(&head) {
        let zero = all_zero(path)?;
        if zero {
            return Ok((
                Stats::default(),
                Outcome::Empty(format!(
                    "all {} bytes are zero: a log file the logger preallocated and never wrote a buffer to",
                    reader.len
                )),
            ));
        }
        return Ok((
            Stats::default(),
            Outcome::NotEtl(format!(
                "does not start with an ETL buffer holding the log file header record (first 4 bytes {}, record marker {})",
                tracelogging::hex_bytes(&head[..4]),
                tracelogging::hex_bytes(&head[BUFFER_HEADER_LEN..BUFFER_HEADER_LEN + 4])
            )),
        ));
    }
    let mut em = Emitter::new(src, sink);
    let mut rd = Reader {
        em: &mut em,
        clock: Err("the log file header record was not read".into()),
        header: None,
        logger: None,
        providers: BTreeMap::new(),
        records_by_type: BTreeMap::new(),
        decoded_by: BTreeMap::new(),
        reports: 0,
        reports_dropped: 0,
    };
    let mut buffers = 0u64;
    let mut compressed = 0u64;
    let mut skipped = 0u64;
    let mut flagged_events_lost = 0u64;
    let mut flagged_buffer_lost = 0u64;
    let mut records = 0u64;
    let mut damaged_buffers = 0u64;
    let mut stopped_at: Option<u64> = None;
    while let Some(next) = reader.next_buffer()? {
        let b = match next {
            Ok(b) => b,
            Err(BufferError::Skip {
                file_offset,
                message,
            }) => {
                skipped += 1;
                rd.report(
                    Severity::Error,
                    "etl.bad_buffer",
                    message,
                    Some(file_offset),
                )?;
                continue;
            }
            Err(BufferError::Fatal {
                file_offset,
                message,
            }) => {
                stopped_at = Some(file_offset);
                rd.report(
                    Severity::Error,
                    "etl.bad_buffer",
                    message,
                    Some(file_offset),
                )?;
                break;
            }
        };
        buffers += 1;
        if b.compressed() {
            compressed += 1;
        }
        if b.flags & format::BUFFER_FLAG_EVENTS_LOST != 0 {
            flagged_events_lost += 1;
        }
        if b.flags & format::BUFFER_FLAG_BUFFER_LOST != 0 {
            flagged_buffer_lost += 1;
        }
        let mut off = 0usize;
        loop {
            match format::parse_record(&b.data, off) {
                Ok(None) => break,
                Ok(Some(r)) => {
                    records += 1;
                    let next = format::next_offset(off, r.size);
                    rd.record(&b, &r)?;
                    off = next;
                }
                Err(e) => {
                    damaged_buffers += 1;
                    let at = if b.compressed() {
                        None
                    } else {
                        Some(b.file_offset + e.offset as u64)
                    };
                    let msg = format!(
                        "buffer {} (file offset {}{}), record at buffer offset {}: {}",
                        b.index,
                        b.file_offset,
                        if b.compressed() { ", compressed" } else { "" },
                        e.offset,
                        e.message
                    );
                    rd.report(Severity::Error, "etl.bad_record", msg, at)?;
                    break;
                }
            }
        }
    }
    if rd.header.is_none() {
        rd.report(
            Severity::Error,
            "etl.no_logfile_header",
            "the first buffer's first record is not a readable log file header, so record times cannot be converted to UTC".into(),
            Some(BUFFER_HEADER_LEN as u64),
        )?;
    }
    if rd.reports_dropped > 0 {
        let n = rd.reports_dropped;
        rd.reports = 0;
        rd.report(
            Severity::Warning,
            "etl.reports_capped",
            format!("{n} more error(s) and warning(s) in this file were not written; the first {MAX_REPORTS} were"),
            None,
        )?;
    }

    let h = rd.header.clone();
    let clock = rd.clock.as_ref().ok().copied();
    let clock_err = rd.clock.as_ref().err().cloned();
    let mut providers: Vec<(&String, &Provider)> = rd.providers.iter().collect();
    providers.sort_by(|a, b| b.1.records.cmp(&a.1.records).then(a.0.cmp(b.0)));
    let listed: Vec<Value> = providers
        .iter()
        .take(MAX_PROVIDERS_LISTED)
        .map(|(_, p)| {
            let mut m = Map::new();
            if let Some(g) = &p.guid {
                m.insert("guid".into(), g.clone().into());
            }
            if let Some(n) = &p.name {
                m.insert("name".into(), n.clone().into());
            }
            m.insert("record_type".into(), p.record_type.into());
            if let Some(g) = p.kernel_group {
                m.insert("kernel_group".into(), g.into());
            }
            m.insert("records".into(), p.records.into());
            m.insert("decoded".into(), p.decoded.into());
            m.insert("decode_failed".into(), p.decode_failed.into());
            m.insert("not_decoded".into(), p.not_decoded.into());
            if let Some(r) = &p.reason {
                m.insert("not_decoded_reason".into(), r.clone().into());
            }
            Value::Object(m)
        })
        .collect();
    let decoded_by = rd.decoded_by.clone();
    let records_by_type = rd.records_by_type.clone();
    let mut stats = std::mem::take(&mut em.stats);
    stats.records = records;
    stats.format = match &h {
        Some(h) => format!(
            "ETL, Windows {} build {}, {}-bit, logger {:?}",
            h.os_version(),
            h.provider_version & 0xFFFF,
            h.pointer_size * 8,
            h.logger_name
        ),
        None => "ETL (log file header not read)".into(),
    };
    let ft = |t: u64| {
        i64::try_from(t)
            .ok()
            .filter(|t| *t != 0)
            .and_then(format_ticks)
    };
    stats.etl = Some(json!({
        "logger_name": h.as_ref().map(|h| h.logger_name.clone()),
        "log_file_name": h.as_ref().map(|h| h.log_file_name.clone()),
        "os_version": h.as_ref().map(|h| h.os_version()),
        "os_build": h.as_ref().map(|h| h.provider_version & 0xFFFF),
        "processors": h.as_ref().map(|h| h.processors),
        "pointer_size": h.as_ref().map(|h| h.pointer_size),
        "clock": h.as_ref().map(|h| h.clock_name()),
        "clock_frequency": clock.map(|c| c.freq),
        "clock_approximate": clock.map(|c| c.approximate),
        "clock_problem": clock_err,
        "perf_freq": h.as_ref().map(|h| h.perf_freq),
        "cpu_mhz": h.as_ref().map(|h| h.cpu_mhz),
        "start_time": h.as_ref().and_then(|h| ft(h.start_time)),
        "end_time": h.as_ref().and_then(|h| ft(h.end_time)),
        "boot_time": h.as_ref().and_then(|h| ft(h.boot_time)),
        "time_zone": h.as_ref().map(|h| json!({
            "bias_minutes": h.time_zone.bias,
            "standard_name": h.time_zone.standard_name,
            "standard_bias_minutes": h.time_zone.standard_bias,
            "daylight_name": h.time_zone.daylight_name,
            "daylight_bias_minutes": h.time_zone.daylight_bias,
        })),
        "log_file_mode": h.as_ref().map(|h| format!("0x{:08X}", h.log_file_mode)),
        "buffer_size": h.as_ref().map(|h| h.buffer_size),
        "buffers_written": h.as_ref().map(|h| h.buffers_written),
        "events_lost": h.as_ref().map(|h| h.events_lost),
        "buffers_lost": h.as_ref().map(|h| h.buffers_lost),
        "buffers_read": buffers,
        "buffers_compressed": compressed,
        "buffers_not_decoded": skipped,
        "buffers_with_damaged_records": damaged_buffers,
        "buffers_flagged_events_lost": flagged_events_lost,
        "buffers_flagged_buffer_lost": flagged_buffer_lost,
        "reading_stopped_at": stopped_at,
        "zero_tail_bytes": reader.zero_tail,
        "records_by_type": records_by_type,
        "records_by_decoder": decoded_by,
        "providers": listed,
        "providers_not_listed": providers.len().saturating_sub(MAX_PROVIDERS_LISTED),
    }));
    Ok((stats, Outcome::Etl))
}

fn all_zero(path: &Path) -> io::Result<bool> {
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(true);
        }
        if buf[..n].iter().any(|b| *b != 0) {
            return Ok(false);
        }
    }
}
