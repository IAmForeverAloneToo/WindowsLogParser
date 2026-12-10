//! PowerShell transcripts (`Start-Transcript`, or the
//! `EnableTranscripting` policy): `PowerShell_transcript.<host>.<random>.
//! <time>.txt`.
//!
//! The layout comes from PowerShell's own source
//! (`MshHostUserInterface.cs` and the `TranscriptPrologue`,
//! `MinimalTranscriptPrologue`, `TranscriptEpilogue` and
//! `CommandStartTime` strings in `InternalHostUserInterfaceStrings.resx`):
//! blocks between lines of 22 asterisks.
//!
//! - Prologue: a line naming the transcript start, `Start time:
//!   yyyyMMddHHmmss`, then (in the full form) `Username`, `RunAs User`,
//!   `Configuration Name`, `Machine: <name> (<OS>)`, `Host Application`,
//!   `Process ID`, then one `key: value` line per `$PSVersionTable` entry.
//! - With `-IncludeInvocationHeader`, before each command: `Command start
//!   time: yyyyMMddHHmmss`.
//! - Epilogue: a line naming the transcript end and `End time:
//!   yyyyMMddHHmmss`.
//!
//! Windows PowerShell 5.1 translates the labels (`Startzeit`,
//! `Benutzername`, ...), so the header is read by position, not by label.
//! The times are `DateTime.Now`: local wall clock, converted with the
//! input's time zone or kept local.
//!
//! Events: `transcript_start`, `command_start` and `transcript_end`. The
//! text after a start or command block (commands and their output) is
//! summarised on that event: its line count and the lines in PowerShell's
//! default prompt form (`PS <path>> <command>`).

use std::io;

use serde_json::{json, Map, Value};

use super::text::{self, civil_ticks, digits, local_text, Line};
use super::Emitter;
use crate::evtx_source::Sink;
use crate::localtime::Zone;
use crate::model::Severity;

pub const SEPARATOR: &str = "**********************";
/// Prompt lines kept per event; the total is always given.
pub const MAX_PROMPT_LINES: usize = 200;

fn is_separator(s: &str) -> bool {
    s.trim_end() == SEPARATOR
}

/// The `yyyyMMddHHmmss` after the last `:` of a line, if that is all
/// that follows it.
fn time_after_colon(s: &str) -> Option<&str> {
    let (_, v) = s.rsplit_once(':')?;
    let v = v.trim();
    (v.len() == 14 && v.bytes().all(|b| b.is_ascii_digit())).then_some(v)
}

pub fn parse_time(v: &str) -> Result<i64, String> {
    let f = |at, n| digits(v, at, n);
    match (
        v.len() == 14,
        f(0, 4),
        f(4, 2),
        f(6, 2),
        f(8, 2),
        f(10, 2),
        f(12, 2),
    ) {
        (true, Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) => {
            civil_ticks(y, mo, d, h, mi, s, 0)
        }
        _ => Err("not in the form yyyyMMddHHmmss".into()),
    }
}

/// Whether `head` starts with a transcript prologue: the separator, a line
/// mentioning PowerShell, and a line ending in `: yyyyMMddHHmmss`.
pub fn head_fits(head: &[u8]) -> bool {
    let l = text::head_lines(head, 3);
    l.len() == 3
        && is_separator(&l[0])
        && l[1].contains("PowerShell")
        && time_after_colon(&l[2]).is_some()
}

fn value_after_colon(s: &str) -> String {
    s.split_once(':')
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default()
}

/// What a block of text between separators is.
enum Block<'a> {
    /// A prologue (or, with two lines, possibly an epilogue).
    Marker {
        lines: &'a [Line],
    },
    CommandStart {
        line: &'a Line,
    },
    Output {
        lines: &'a [Line],
    },
}

fn classify(lines: &[Line]) -> Block<'_> {
    if lines.len() >= 2
        && lines[0].text.contains("PowerShell")
        && time_after_colon(&lines[1].text).is_some()
    {
        return Block::Marker { lines };
    }
    if lines.len() == 1 && time_after_colon(&lines[0].text).is_some() {
        return Block::CommandStart { line: &lines[0] };
    }
    Block::Output { lines }
}

fn output_summary(lines: &[Line]) -> Value {
    let prompts: Vec<&str> = lines
        .iter()
        .map(|l| l.text.as_str())
        .filter(|t| t.starts_with("PS ") && t.contains("> "))
        .collect();
    json!({
        "lines": lines.len(),
        "first_line": lines.first().map(|l| l.number),
        "last_line": lines.last().map(|l| l.number),
        "prompt_lines_total": prompts.len(),
        "prompt_lines": prompts.iter().take(MAX_PROMPT_LINES).collect::<Vec<_>>(),
    })
}

struct Pending {
    kind: &'static str,
    field: &'static str,
    raw: String,
    line: u64,
    offset: u64,
    body: Map<String, Value>,
    notes: Vec<String>,
}

pub fn decode<S: Sink>(
    data: &[u8],
    zone: &Result<Zone, String>,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let t = text::decode(data);
    em.stats.format = format!("PowerShell transcript, {}", t.encoding.name());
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
    // Blocks between separator lines.
    let mut blocks: Vec<&[Line]> = Vec::new();
    let mut start: Option<usize> = None;
    for (i, l) in t.lines.iter().enumerate() {
        if is_separator(&l.text) {
            if let Some(s) = start {
                blocks.push(&t.lines[s..i]);
            }
            start = Some(i + 1);
        }
    }
    if let Some(s) = start {
        if s < t.lines.len() {
            blocks.push(&t.lines[s..]);
        }
    }
    let mut session = 0u64;
    // The current transcript's header fields, repeated on its command and
    // end events.
    let mut session_info = Map::new();
    let mut open = false;
    let mut pending: Option<Pending> = None;
    let flush =
        |p: Option<Pending>, output: Option<&[Line]>, em: &mut Emitter<'_, S>| -> io::Result<()> {
            let Some(mut p) = p else { return Ok(()) };
            if let Some(o) = output {
                p.body.insert("output".into(), output_summary(o));
            }
            let mut loc = Map::new();
            loc.insert("file_offset".into(), json!(p.offset));
            loc.insert("line".into(), json!(p.line));
            let tf = local_text(parse_time(&p.raw), &p.raw, p.field, zone);
            em.stats.records += 1;
            em.event(tf, loc, p.kind, Value::Object(p.body), p.notes)
        };
    for b in blocks {
        match classify(b) {
            Block::Marker { lines } => {
                flush(pending.take(), None, em)?;
                let marker = lines[0].text.trim().to_string();
                let lower = marker.to_ascii_lowercase();
                let mut notes = vec![];
                let is_end = if lines.len() > 2 {
                    false
                } else if lower.contains("transcript end") {
                    true
                } else if lower.contains("transcript start") {
                    false
                } else {
                    notes.push(format!(
                        "a two-line block in a language WLP does not recognise ({marker:?}); read as the {} because a transcript is {}open",
                        if open { "end" } else { "start" },
                        if open { "" } else { "not " }
                    ));
                    open
                };
                let raw = time_after_colon(&lines[1].text)
                    .unwrap_or_default()
                    .to_string();
                let mut body = Map::new();
                if is_end {
                    open = false;
                    body.insert("kind".into(), json!("transcript_end"));
                    body.insert("session".into(), json!(session));
                    body.insert("marker".into(), json!(marker));
                    for (k, v) in &session_info {
                        body.insert(k.clone(), v.clone());
                    }
                    pending = Some(Pending {
                        kind: "transcript_end",
                        field: "powershell_transcript.end_time",
                        raw,
                        line: lines[1].number,
                        offset: lines[1].offset,
                        body,
                        notes,
                    });
                } else {
                    session += 1;
                    open = true;
                    body.insert("kind".into(), json!("transcript_start"));
                    body.insert("session".into(), json!(session));
                    body.insert("marker".into(), json!(marker));
                    body.insert(
                        "header".into(),
                        json!(if lines.len() > 2 { "full" } else { "minimal" }),
                    );
                    let names = [
                        "username",
                        "runas_user",
                        "configuration_name",
                        "machine",
                        "host_application",
                        "process_id",
                    ];
                    session_info.clear();
                    for (name, l) in names.iter().zip(lines.iter().skip(2)) {
                        let v = value_after_colon(&l.text);
                        let v = if v.is_empty() {
                            Value::Null
                        } else {
                            Value::String(v)
                        };
                        session_info.insert((*name).into(), v.clone());
                        body.insert((*name).into(), v);
                    }
                    let mut table = Map::new();
                    for l in lines.iter().skip(2 + names.len()) {
                        if let Some((k, v)) = l.text.split_once(':') {
                            table.insert(k.trim().to_string(), Value::String(v.trim().to_string()));
                        }
                    }
                    if !table.is_empty() {
                        body.insert("version_table".into(), Value::Object(table));
                    }
                    pending = Some(Pending {
                        kind: "transcript_start",
                        field: "powershell_transcript.start_time",
                        raw,
                        line: lines[1].number,
                        offset: lines[1].offset,
                        body,
                        notes,
                    });
                }
            }
            Block::CommandStart { line } => {
                flush(pending.take(), None, em)?;
                let raw = time_after_colon(&line.text).unwrap_or_default().to_string();
                let mut body = Map::new();
                body.insert("kind".into(), json!("command_start"));
                body.insert("session".into(), json!(session));
                for (k, v) in &session_info {
                    body.insert(k.clone(), v.clone());
                }
                pending = Some(Pending {
                    kind: "command_start",
                    field: "powershell_transcript.command_start_time",
                    raw,
                    line: line.number,
                    offset: line.offset,
                    body,
                    notes: vec![],
                });
            }
            Block::Output { lines } => {
                if pending.is_some() {
                    flush(pending.take(), Some(lines), em)?;
                } else if !lines.is_empty() {
                    em.error(
                        Severity::Warning,
                        "decode",
                        "powershell_transcript.text_without_time",
                        format!(
                            "lines {} to {}: text between separators with no start or command time before it; not on the timeline",
                            lines[0].number,
                            lines[lines.len() - 1].number
                        ),
                        Some(lines[0].offset),
                    )?;
                }
            }
        }
    }
    flush(pending.take(), None, em)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert!(parse_time("20220721023749").is_ok());
        assert!(parse_time("20220230023749").is_err());
        assert_eq!(
            time_after_colon("Startzeit: 20220824122111"),
            Some("20220824122111")
        );
        assert_eq!(time_after_colon("PS C:\\> x"), None);
    }
}
