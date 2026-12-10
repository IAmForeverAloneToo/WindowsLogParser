//! SetupAPI text logs (`%SystemRoot%\INF\setupapi.dev.log`,
//! `setupapi.setup.log`, `setupapi.app.log` and their rotated copies): a header
//! (`[Device Install Log]`, `Key = Value` lines, `[BeginLog]`), then
//! sections:
//!
//! ```text
//! >>>  [Device Install (Hardware initiated) - USB\VID_...]
//! >>>  Section start 2015/11/22 17:59:28.110
//!      dvi: ...
//! <<<  Section end 2015/11/22 17:59:30.006
//! <<<  [Exit status: SUCCESS]
//! ```
//!
//! and `[Boot Session: <time>]` lines between them. Times are local wall
//! clock times with no zone; they are converted to UTC with the input's
//! time zone (`crate::localtime`) or kept local.
//!
//! That is the form in every public sample (Windows 10 and 11). Microsoft's
//! page "Format of a Text Log Section" shows an older form (its example
//! header says OS version 6.0), `>>>  <time>: Section start`, `<<<  [<time>:
//! Section end]` and `<<<  [Exit Status(0x00000000)]`; it is read too.
//!
//! Events: `section_start` and `section_end` for each section (both carry
//! the section's title, exit status and line range), and `boot_session`.

use std::io;

use serde_json::{json, Map, Value};

use super::text::{self, civil_ticks, digits, local_text};
use super::Emitter;
use crate::evtx_source::Sink;
use crate::localtime::Zone;
use crate::model::Severity;

pub const HEADER: &str = "[Device Install Log]";

/// Whether `head` starts with the SetupAPI header line.
pub fn head_fits(head: &[u8]) -> bool {
    text::head_lines(head, 1)
        .first()
        .is_some_and(|l| l.trim_end() == HEADER)
}

/// `YYYY/MM/DD HH:MM:SS.mmm` (`,` is also accepted before the
/// milliseconds) as local ticks.
pub fn parse_time(s: &str) -> Result<i64, String> {
    let b = s.as_bytes();
    let shape = b.len() == 23
        && b[4] == b'/'
        && b[7] == b'/'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':'
        && (b[19] == b'.' || b[19] == b',');
    let f = |at, n| digits(s, at, n);
    match (
        shape,
        f(0, 4),
        f(5, 2),
        f(8, 2),
        f(11, 2),
        f(14, 2),
        f(17, 2),
        f(20, 3),
    ) {
        (true, Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se), Some(ms)) => {
            civil_ticks(y, mo, d, h, mi, se, ms * 10_000)
        }
        _ => Err("not in the form YYYY/MM/DD HH:MM:SS.mmm".into()),
    }
}

#[derive(Default)]
struct Section {
    title: String,
    header_line: u64,
    header_offset: u64,
    start: Option<(String, u64, u64)>,
    end: Option<(String, u64, u64)>,
    exit_status: Option<String>,
    exit_line: Option<u64>,
    body_lines: u64,
}

fn emit_section<S: Sink>(
    sec: Section,
    complete: bool,
    header: &Value,
    zone: &Result<Zone, String>,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    em.stats.records += 1;
    let mut notes = Vec::new();
    if !complete {
        notes.push(
            "the section has no `<<<  [Exit status: ...]` line before the next section or the end of the file"
                .to_string(),
        );
    }
    let body = |kind: &str| {
        json!({
            "kind": kind,
            "title": sec.title,
            "exit_status": sec.exit_status,
            "section_start": sec.start.as_ref().map(|s| &s.0),
            "section_end": sec.end.as_ref().map(|s| &s.0),
            "first_line": sec.header_line,
            "last_line": sec.exit_line.or(sec.end.as_ref().map(|e| e.1)),
            "body_lines": sec.body_lines,
            "log_header": header,
        })
    };
    let mut wrote = false;
    for (kind, field, at) in [
        ("section_start", "setupapi.section_start", &sec.start),
        ("section_end", "setupapi.section_end", &sec.end),
    ] {
        let Some((raw, line, off)) = at else { continue };
        let mut loc = Map::new();
        loc.insert("file_offset".into(), json!(off));
        loc.insert("line".into(), json!(line));
        let tf = local_text(parse_time(raw), raw, field, zone);
        em.event(tf, loc, kind, body(kind), notes.clone())?;
        wrote = true;
    }
    if !wrote {
        em.error(
            Severity::Warning,
            "decode",
            "setupapi.section_without_time",
            format!(
                "line {}: section {:?} has neither a start nor an end time; no event",
                sec.header_line, sec.title
            ),
            Some(sec.header_offset),
        )?;
    }
    Ok(())
}

pub fn decode<S: Sink>(
    data: &[u8],
    zone: &Result<Zone, String>,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let t = text::decode(data);
    em.stats.format = format!("SetupAPI text log, {}", t.encoding.name());
    if t.replaced > 0 {
        em.error(
            Severity::Warning,
            "decode",
            "text.invalid_encoding",
            format!(
                "{} characters are not valid {} and were replaced with U+FFFD",
                t.replaced,
                t.encoding.name()
            ),
            None,
        )?;
    }
    let mut header = Map::new();
    let mut in_header = false;
    let mut current: Option<Section> = None;
    let mut unexpected = 0u64;
    for line in &t.lines {
        let s = line.text.as_str();
        if s.trim_end() == HEADER {
            in_header = true;
            continue;
        }
        if in_header {
            if s.trim_end() == "[BeginLog]" {
                in_header = false;
            } else if let Some((k, v)) = s.split_once(" = ") {
                header.insert(k.trim().to_string(), Value::String(v.trim().to_string()));
            }
            continue;
        }
        if let Some(rest) = s.strip_prefix("[Boot Session: ") {
            let raw = rest.trim_end().trim_end_matches(']');
            let mut loc = Map::new();
            loc.insert("file_offset".into(), json!(line.offset));
            loc.insert("line".into(), json!(line.number));
            let tf = local_text(parse_time(raw), raw, "setupapi.boot_session", zone);
            em.event(
                tf,
                loc,
                "boot_session",
                json!({"kind": "boot_session", "line": line.number, "log_header": Value::Object(header.clone())}),
                vec![],
            )?;
            continue;
        }
        // The older form Microsoft's "Format of a Text Log Section" page
        // shows: `>>>  <time>: Section start`,
        // `<<<  [<time>: Section end]`, `<<<  [Exit Status(<value>)]`.
        let vista_start = s
            .strip_prefix(">>>")
            .map(str::trim_start)
            .and_then(|r| r.trim_end().strip_suffix(": Section start"))
            .filter(|t| parse_time(t).is_ok());
        let vista_end = s
            .strip_prefix("<<<")
            .map(str::trim_start)
            .and_then(|r| r.strip_prefix('['))
            .and_then(|r| r.trim_end().strip_suffix(": Section end]"))
            .filter(|t| parse_time(t).is_ok());
        let vista_exit = s
            .strip_prefix("<<<  [Exit Status(")
            .and_then(|r| r.trim_end().strip_suffix(")]"));
        let start = s
            .strip_prefix(">>>  Section start ")
            .map(str::trim_end)
            .or(vista_start);
        let end = s
            .strip_prefix("<<<  Section end ")
            .map(str::trim_end)
            .or(vista_end);
        let exit = s
            .strip_prefix("<<<  [Exit status: ")
            .map(|r| r.trim_end().trim_end_matches(']'))
            .or(vista_exit);
        if let Some(rest) = start {
            if let Some(sec) = current.as_mut() {
                sec.start = Some((rest.to_string(), line.number, line.offset));
            } else {
                unexpected += 1;
            }
            continue;
        }
        if let Some(rest) = end {
            if let Some(sec) = current.as_mut() {
                sec.end = Some((rest.to_string(), line.number, line.offset));
            } else {
                unexpected += 1;
            }
            continue;
        }
        if let Some(rest) = exit {
            if let Some(mut sec) = current.take() {
                sec.exit_status = Some(rest.to_string());
                sec.exit_line = Some(line.number);
                emit_section(sec, true, &Value::Object(header.clone()), zone, em)?;
            } else {
                unexpected += 1;
            }
            continue;
        }
        if let Some(rest) = s.strip_prefix(">>>  [") {
            if let Some(sec) = current.take() {
                emit_section(sec, false, &Value::Object(header.clone()), zone, em)?;
            }
            current = Some(Section {
                title: rest.trim_end().trim_end_matches(']').to_string(),
                header_line: line.number,
                header_offset: line.offset,
                ..Default::default()
            });
            continue;
        }
        if let Some(sec) = current.as_mut() {
            sec.body_lines += 1;
        }
    }
    if let Some(sec) = current.take() {
        emit_section(sec, false, &Value::Object(header.clone()), zone, em)?;
    }
    if unexpected > 0 {
        em.error(
            Severity::Warning,
            "decode",
            "setupapi.line_outside_section",
            format!("{unexpected} section start, end or exit status lines are not inside a section (no `>>>  [title]` line before them); they are not on the timeline"),
            None,
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert!(parse_time("2015/11/22 17:59:28.110").is_ok());
        assert!(parse_time("2015/11/22 17:59:28,110").is_ok());
        assert!(parse_time("2016/02/30 00:00:00.000").is_err());
        assert!(parse_time("2015-11-22 17:59:28.110").is_err());
    }
}
