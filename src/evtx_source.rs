//! Decode one EVTX file with the `evtx` crate and stream its events and errors
//! to a sink. Nothing is dropped silently: every chunk or record the decoder
//! cannot read becomes an error line with its location.

use std::fs::File;
use std::io::{self, BufReader};
use std::path::Path;
use std::sync::Arc;

use evtx::err::EvtxError;
use evtx::{EvtxParser, ParserSettings, EVTX_CHUNK_SIZE, EVTX_FILE_HEADER_SIZE};
use serde::Serialize;

use crate::model::*;
use crate::render::{self, Element};
use crate::timefmt::{ticks_from_timestamp, TimeField};

const RECORD_HEADER_SIZE: u64 = 24;

/// Receives serialized lines with their sort keys. An `Err` is an output
/// failure and aborts the run.
pub trait Sink {
    fn event(&mut self, key: Vec<u8>, line: Vec<u8>) -> io::Result<()>;
    fn error(&mut self, severity: Severity, key: Vec<u8>, line: Vec<u8>) -> io::Result<()>;
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EvtxHeaderInfo {
    pub major_version: u16,
    pub minor_version: u16,
    pub chunk_count: u16,
    pub next_record_id: u64,
    pub dirty: bool,
    pub full: bool,
    pub header_checksum_ok: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FileStats {
    pub events: u64,
    /// error-severity lines written for this file
    pub errors: u64,
    /// warning-severity lines written for this file
    pub warnings: u64,
    pub chunks_read: u64,
    pub chunks_failed: u64,
    pub records_failed: u64,
    /// values restored from the decoder's JSON rendering (see render.rs)
    pub values_repaired: u64,
    pub header: Option<EvtxHeaderInfo>,
    /// true when the file could not be opened or its header could not be read
    pub unreadable: bool,
    /// earliest and latest valid event time (FILETIME ticks)
    pub first_time: Option<i64>,
    pub last_time: Option<i64>,
}

pub struct Ctx<'a, S: Sink> {
    pub src: &'a SourceRef,
    pub sink: &'a mut S,
    pub stats: FileStats,
}

impl<S: Sink> Ctx<'_, S> {
    pub fn emit_error(
        &mut self,
        severity: Severity,
        stage: &'static str,
        code: &'static str,
        message: String,
        locator: Locator,
    ) -> io::Result<()> {
        let key = error_sort_key(Some(&self.src.relative_path), &locator, code, &message);
        let line = ErrorLine {
            wlp_schema: ERROR_SCHEMA,
            severity,
            stage,
            code,
            message,
            source: Some(self.src),
            locator,
        };
        let bytes = serde_json::to_vec(&line).map_err(io::Error::other)?;
        match severity {
            Severity::Error => self.stats.errors += 1,
            Severity::Warning => self.stats.warnings += 1,
        }
        self.sink.error(severity, key, bytes)
    }
}

/// The error and every cause under it, as one line.
pub fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let m = c.to_string();
        if !s.ends_with(&m) {
            s.push_str(": ");
            s.push_str(&m);
        }
        cur = c.source();
    }
    s
}

fn chunk_file_offset(chunk: u64) -> u64 {
    EVTX_FILE_HEADER_SIZE as u64 + chunk * EVTX_CHUNK_SIZE as u64
}

/// Locate an error the decoder raised.
fn locate(e: &EvtxError, chunk_hint: Option<u64>) -> Locator {
    match e {
        EvtxError::FailedToParseChunk { chunk_id, .. } => Locator {
            chunk_number: Some(*chunk_id),
            file_offset: Some(chunk_file_offset(*chunk_id)),
            ..Default::default()
        },
        EvtxError::FailedToReadRecordAt { chunk, offset, .. } => {
            let c = chunk.or(chunk_hint);
            Locator {
                chunk_number: c,
                file_offset: c.map(|c| chunk_file_offset(c) + offset),
                ..Default::default()
            }
        }
        EvtxError::FailedToParseRecord { record_id, source } => {
            let mut l = locate(source, chunk_hint);
            l.record_number = Some(*record_id);
            l.chunk_number = l.chunk_number.or(chunk_hint);
            l
        }
        _ => Locator {
            chunk_number: chunk_hint,
            ..Default::default()
        },
    }
}

pub fn settings() -> ParserSettings {
    // Checksums are checked here, not by the decoder, so a chunk whose checksum
    // is wrong is still read (its records flagged) rather than skipped.
    ParserSettings::new()
        .indent(false)
        .validate_checksums(false)
}

/// Decode `path` (already identified as EVTX by its magic).
pub fn process<S: Sink>(path: &Path, src: &SourceRef, sink: &mut S) -> io::Result<FileStats> {
    let mut ctx = Ctx {
        src,
        sink,
        stats: FileStats::default(),
    };
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            ctx.stats.unreadable = true;
            ctx.emit_error(
                Severity::Error,
                "read",
                "evtx.open_failed",
                e.to_string(),
                Locator::default(),
            )?;
            return Ok(ctx.stats);
        }
    };
    let parser = match EvtxParser::from_read_seek(BufReader::with_capacity(1 << 16, file)) {
        Ok(p) => p,
        Err(e) => {
            ctx.stats.unreadable = true;
            ctx.emit_error(
                Severity::Error,
                "decode",
                "evtx.file_header_unreadable",
                error_chain(&e),
                Locator {
                    file_offset: Some(0),
                    ..Default::default()
                },
            )?;
            return Ok(ctx.stats);
        }
    };
    let settings = Arc::new(settings());
    let mut parser = parser.with_configuration((*settings).clone());
    let h = parser.header();
    let hi = EvtxHeaderInfo {
        major_version: h.major_version,
        minor_version: h.minor_version,
        chunk_count: h.chunk_count,
        next_record_id: h.next_record_id,
        dirty: h.flags.contains(evtx::HeaderFlags::DIRTY),
        full: h.flags.contains(evtx::HeaderFlags::FULL),
        header_checksum_ok: h.validate_checksum(),
    };
    if !hi.header_checksum_ok {
        ctx.emit_error(
            Severity::Warning,
            "decode",
            "evtx.file_header_checksum_mismatch",
            "file header CRC32 does not match; chunks are still read".into(),
            Locator {
                file_offset: Some(0),
                ..Default::default()
            },
        )?;
    }
    ctx.stats.header = Some(hi);

    for chunk_res in parser.chunks() {
        let mut chunk_data = match chunk_res {
            Ok(c) => c,
            Err(e) => {
                ctx.stats.chunks_failed += 1;
                let loc = locate(&e, None);
                ctx.emit_error(
                    Severity::Error,
                    "decode",
                    "evtx.chunk_unreadable",
                    error_chain(&e),
                    loc,
                )?;
                continue;
            }
        };
        ctx.stats.chunks_read += 1;
        let chunk_no = chunk_data.number;
        let chunk_loc = Locator {
            chunk_number: chunk_no,
            file_offset: chunk_no.map(chunk_file_offset),
            ..Default::default()
        };
        let header_ok = chunk_data.validate_header_checksum();
        let data_ok = chunk_data.validate_data_checksum();
        let mut notes = Vec::new();
        if !header_ok || !data_ok {
            let what = match (header_ok, data_ok) {
                (false, false) => "header and record-data CRC32s do not match",
                (false, true) => "header CRC32 does not match",
                _ => "record-data CRC32 does not match",
            };
            notes.push(format!("chunk checksum mismatch: {what}"));
            ctx.emit_error(
                Severity::Warning,
                "decode",
                "evtx.chunk_checksum_mismatch",
                format!("{what}; records are still decoded and carry a note"),
                chunk_loc,
            )?;
        }
        let mut chunk = match chunk_data.parse(Arc::clone(&settings)) {
            Ok(c) => c,
            Err(e) => {
                ctx.stats.chunks_failed += 1;
                ctx.emit_error(
                    Severity::Error,
                    "decode",
                    "evtx.chunk_unparsable",
                    e.to_string(),
                    chunk_loc,
                )?;
                continue;
            }
        };
        for rec in chunk.iter() {
            match rec {
                Ok(r) => record(&mut ctx, r, chunk_no, &notes)?,
                Err(e) => {
                    ctx.stats.records_failed += 1;
                    let loc = locate(&e, chunk_no);
                    ctx.emit_error(
                        Severity::Error,
                        "decode",
                        "evtx.record_unreadable",
                        error_chain(&e),
                        loc,
                    )?;
                }
            }
        }
    }
    Ok(ctx.stats)
}

fn record<S: Sink>(
    ctx: &mut Ctx<'_, S>,
    r: evtx::EvtxRecord<'_>,
    chunk_no: Option<u64>,
    chunk_notes: &[String],
) -> io::Result<()> {
    let file_offset = chunk_no.map(|c| chunk_file_offset(c) + r.binxml_offset - RECORD_HEADER_SIZE);
    let loc = Locator {
        chunk_number: chunk_no,
        file_offset,
        record_number: Some(r.event_record_id),
        ..Default::default()
    };
    let written =
        TimeField::from_ticks(ticks_from_timestamp(r.timestamp), "record header FILETIME");
    let xml = match r.clone().into_xml() {
        Ok(x) => x,
        Err(e) => {
            ctx.stats.records_failed += 1;
            return ctx.emit_error(
                Severity::Error,
                "decode",
                "evtx.record_render_failed",
                error_chain(&e),
                loc,
            );
        }
    };
    let mut elements: Vec<Element> = match render::parse_xml(&xml.data) {
        Ok(e) => e,
        Err(e) => {
            ctx.stats.records_failed += 1;
            return ctx.emit_error(
                Severity::Error,
                "decode",
                "wlp.record_xml_unreadable",
                e,
                loc,
            );
        }
    };
    let mut notes: Vec<String> = chunk_notes.to_vec();
    // A complete record ends with a copy of its size. The decoder does not
    // require it; a mismatch usually means the record was still being written.
    let start = (r.binxml_offset - RECORD_HEADER_SIZE) as usize;
    let data = r.chunk.data;
    let size = data
        .get(start + 4..start + 8)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    let tail = size
        .and_then(|sz| (start + sz).checked_sub(4).filter(|&t| t >= start + 4))
        .and_then(|t| data.get(t..t + 4))
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    if size.is_none() || tail != size {
        let msg = format!(
            "record size {} but trailing size copy {}; the record may be incomplete",
            size.map_or("?".into(), |s| s.to_string()),
            tail.map_or("unreadable".into(), |s| s.to_string())
        );
        notes.push(msg.clone());
        ctx.emit_error(
            Severity::Warning,
            "decode",
            "evtx.record_size_copy_mismatch",
            msg,
            loc,
        )?;
    }
    if render::may_need_repair(&elements) {
        match r.into_json_value() {
            Ok(j) => {
                let st = render::repair_from_json(&mut elements, &j.data);
                ctx.stats.values_repaired += st.repaired as u64;
                if st.repaired > 0 {
                    notes.push(format!(
                        "{} value(s) restored from the decoder's JSON rendering (control characters XML cannot carry)",
                        st.repaired
                    ));
                }
                if st.ambiguous > 0 {
                    notes.push(format!(
                        "{} value(s) may hold control characters shown as '_' (could not be restored unambiguously)",
                        st.ambiguous
                    ));
                }
            }
            Err(e) => notes.push(format!(
                "JSON rendering for control-character check failed: {}",
                error_chain(&e)
            )),
        }
    }
    let time = TimeField::from_rendered(system_time(&elements), "System/TimeCreated/@SystemTime");
    if let (crate::timefmt::TimeStatus::Valid, Some(t)) = (&time.status, time.filetime) {
        ctx.stats.first_time = Some(ctx.stats.first_time.map_or(t, |f| f.min(t)));
        ctx.stats.last_time = Some(ctx.stats.last_time.map_or(t, |l| l.max(t)));
    }
    let key = event_sort_key(
        &time,
        &ctx.src.relative_path,
        file_offset.unwrap_or(u64::MAX),
    );
    let line = EventLine {
        wlp_schema: EVENT_SCHEMA,
        time,
        written_time: written,
        source: ctx.src,
        locator: loc,
        event: EventBody {
            system: system_from_elements(&elements),
            payload: payload_from_elements(&elements),
            elements,
        },
        notes,
    };
    let bytes = serde_json::to_vec(&line).map_err(io::Error::other)?;
    ctx.stats.events += 1;
    ctx.sink.event(key, bytes)
}
