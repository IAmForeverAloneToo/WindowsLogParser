//! The Program Compatibility Assistant's text databases in
//! `%SystemRoot%\appcompat\pca` (Windows 11 22H2 and later):
//!
//! - `PcaAppLaunchDic.txt`: one line per executable, `path|time`, the time
//!   being the last launch PCA recorded for it.
//! - `PcaGeneralDb0.txt` and `PcaGeneralDb1.txt`: one line per record,
//!   eight `|`-separated columns: time, run status, path, description,
//!   vendor, version, program ID and exit code (or message).
//!
//! Times are `YYYY-MM-DD HH:MM:SS.mmm` in UTC (Plaso's `winpca` parser and
//! the write-ups cited in docs/text-logs.md read them as UTC). A time that
//! is not a real date, such as 30 February, is reported invalid with the
//! text kept; it is never rolled over into the next month.

use std::io;

use serde_json::{json, Map, Value};

use super::text::{self, civil_ticks, digits, utc_text};
use super::Emitter;
use crate::evtx_source::Sink;
use crate::model::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcaFile {
    /// `PcaAppLaunchDic.txt`.
    AppLaunchDic,
    /// `PcaGeneralDb0.txt`, `PcaGeneralDb1.txt`.
    GeneralDb,
}

/// Which PCA file a name is (case-insensitive base name).
pub fn by_name(base_lower: &str) -> Option<PcaFile> {
    match base_lower {
        "pcaapplaunchdic.txt" => Some(PcaFile::AppLaunchDic),
        "pcageneraldb0.txt" | "pcageneraldb1.txt" => Some(PcaFile::GeneralDb),
        _ => None,
    }
}

/// `YYYY-MM-DD HH:MM:SS.mmm` (exactly 23 characters) as ticks.
pub fn parse_time(s: &str) -> Result<i64, String> {
    let b = s.as_bytes();
    let shape = b.len() == 23
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'.';
    let f = |at, n| digits(s, at, n);
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se), Some(ms)) = (
        f(0, 4),
        f(5, 2),
        f(8, 2),
        f(11, 2),
        f(14, 2),
        f(17, 2),
        f(20, 3),
    ) else {
        return Err("not in the form YYYY-MM-DD HH:MM:SS.mmm".into());
    };
    if !shape {
        return Err("not in the form YYYY-MM-DD HH:MM:SS.mmm".into());
    }
    civil_ticks(y, mo, d, h, mi, se, ms * 10_000)
}

/// Whether the first non-empty line of `head` fits the file's layout (used
/// with the name to detect the file).
pub fn head_fits(which: PcaFile, head: &[u8]) -> bool {
    let lines = text::head_lines(head, 4);
    let Some(first) = lines.iter().find(|l| !l.is_empty()) else {
        return false;
    };
    match which {
        PcaFile::AppLaunchDic => first
            .rsplit_once('|')
            .is_some_and(|(_, t)| t.len() == 23 && t.as_bytes()[4] == b'-'),
        // The head may end inside the first line, so only the time column
        // is checked here.
        PcaFile::GeneralDb => first
            .split('|')
            .next()
            .is_some_and(|t| t.len() == 23 && t.as_bytes()[4] == b'-'),
    }
}

fn opt(s: &str) -> Value {
    if s.is_empty() {
        Value::Null
    } else {
        Value::String(s.to_string())
    }
}

pub fn decode<S: Sink>(which: PcaFile, data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    let t = text::decode(data);
    em.stats.format = match which {
        PcaFile::AppLaunchDic => format!("PcaAppLaunchDic, {}", t.encoding.name()),
        PcaFile::GeneralDb => format!("PcaGeneralDb, {}", t.encoding.name()),
    };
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
    for line in &t.lines {
        if line.text.is_empty() {
            continue;
        }
        let mut loc = Map::new();
        loc.insert("file_offset".into(), json!(line.offset));
        loc.insert("line".into(), json!(line.number));
        match which {
            PcaFile::AppLaunchDic => {
                let Some((path, time)) = line.text.rsplit_once('|') else {
                    em.error(
                        Severity::Error,
                        "decode",
                        "pca.malformed_line",
                        format!(
                            "line {}: no '|' between a path and a time; no event",
                            line.number
                        ),
                        Some(line.offset),
                    )?;
                    continue;
                };
                em.stats.records += 1;
                let tf = utc_text(parse_time(time), time, "pca.last_launch");
                em.event(
                    tf,
                    loc,
                    "app_launch",
                    json!({
                        "kind": "app_launch",
                        "file": "PcaAppLaunchDic",
                        "path": path,
                        "time_text": time,
                    }),
                    vec![],
                )?;
            }
            PcaFile::GeneralDb => {
                let cols: Vec<&str> = line.text.split('|').collect();
                if cols.len() < 8 {
                    em.error(
                        Severity::Error,
                        "decode",
                        "pca.malformed_line",
                        format!(
                            "line {}: {} '|'-separated columns where PcaGeneralDb has 8; no event",
                            line.number,
                            cols.len()
                        ),
                        Some(line.offset),
                    )?;
                    continue;
                }
                let mut notes = vec![];
                // Columns past the eighth are kept with the last one, in
                // order, as written.
                let last = cols[7..].join("|");
                if cols.len() > 8 {
                    notes.push(format!(
                        "{} columns where PcaGeneralDb has 8; columns 8 to {} are kept together as exit_code",
                        cols.len(),
                        cols.len()
                    ));
                }
                em.stats.records += 1;
                let tf = utc_text(parse_time(cols[0]), cols[0], "pca.record_time");
                em.event(
                    tf,
                    loc,
                    "general_db",
                    json!({
                        "kind": "general_db",
                        "file": "PcaGeneralDb",
                        "time_text": cols[0],
                        "run_status": opt(cols[1]),
                        "path": opt(cols[2]),
                        "description": opt(cols[3]),
                        "vendor": opt(cols[4]),
                        "version": opt(cols[5]),
                        "program_id": opt(cols[6]),
                        "exit_code": opt(&last),
                    }),
                    notes,
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let t = parse_time("2022-11-15 00:02:08.476").unwrap();
        assert_eq!(
            crate::timefmt::format_ticks(t).unwrap(),
            "2022-11-15T00:02:08.4760000Z"
        );
        assert!(parse_time("2023-02-30 00:00:00.000").is_err());
        assert!(parse_time("2023-02-28 23:59:60.000").is_err());
        assert!(parse_time("2023-02-28T23:59:59.000").is_err());
        assert!(parse_time("2023-02-28 23:59:59").is_err());
    }
}
