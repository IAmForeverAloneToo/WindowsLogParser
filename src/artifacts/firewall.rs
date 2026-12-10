//! The Windows Firewall log (`pfirewall.log`, `pfirewall.log.old` and the
//! per-profile names an administrator may set): W3C extended log format.
//! `#` lines are directives (`#Version`, `#Software: Microsoft Windows
//! Firewall`, `#Time Format`, `#Fields`); every other line is one record,
//! its values separated by single spaces in the order `#Fields` gives, `-`
//! for an empty value.
//!
//! The date and time columns are converted according to `#Time Format`:
//! `Local` (what Windows writes) with the input's time zone, `UTC` as UTC.
//! When the directive is missing or names something else, the times are
//! kept local and not converted: the log does not say what they are.

use std::io;

use serde_json::{json, Map, Value};

use super::text::{self, civil_ticks, digits, local_text, utc_text};
use super::Emitter;
use crate::evtx_source::Sink;
use crate::localtime::Zone;
use crate::model::Severity;

pub const SOFTWARE: &str = "#Software: Microsoft Windows Firewall";

/// The columns of version 1.5 when a file has no `#Fields` directive.
pub const DEFAULT_FIELDS: [&str; 17] = [
    "date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port", "size",
    "tcpflags", "tcpsyn", "tcpack", "tcpwin", "icmptype", "icmpcode", "info", "path",
];

/// Whether `head` is directives only, up to and including the `#Software`
/// line of the Windows Firewall.
pub fn head_fits(head: &[u8]) -> bool {
    for l in text::head_lines(head, 6) {
        if !l.starts_with('#') {
            return false;
        }
        if l.trim_end() == SOFTWARE {
            return true;
        }
    }
    false
}

/// `YYYY-MM-DD` and `HH:MM:SS` as ticks.
pub fn parse_time(date: &str, time: &str) -> Result<i64, String> {
    let (d, t) = (date.as_bytes(), time.as_bytes());
    let shape = d.len() == 10
        && d[4] == b'-'
        && d[7] == b'-'
        && t.len() == 8
        && t[2] == b':'
        && t[5] == b':';
    match (
        shape,
        digits(date, 0, 4),
        digits(date, 5, 2),
        digits(date, 8, 2),
        digits(time, 0, 2),
        digits(time, 3, 2),
        digits(time, 6, 2),
    ) {
        (true, Some(y), Some(mo), Some(dd), Some(h), Some(mi), Some(s)) => {
            civil_ticks(y, mo, dd, h, mi, s, 0)
        }
        _ => Err("date and time not in the form YYYY-MM-DD HH:MM:SS".into()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TimeFormat {
    Local,
    Utc,
    Unknown,
}

pub fn decode<S: Sink>(
    data: &[u8],
    zone: &Result<Zone, String>,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let t = text::decode(data);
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
    let mut fields: Vec<String> = DEFAULT_FIELDS.iter().map(|s| s.to_string()).collect();
    let mut fields_declared = false;
    let mut time_format = TimeFormat::Unknown;
    let mut time_format_text: Option<String> = None;
    let mut version: Option<String> = None;
    let unknown_zone: Result<Zone, String> = Err(
        "the log has no `#Time Format: Local` or `#Time Format: UTC` line, so it does not say what its times are".into(),
    );
    for line in &t.lines {
        let s = line.text.as_str();
        if s.is_empty() {
            continue;
        }
        if let Some(d) = s.strip_prefix('#') {
            if let Some(v) = d.strip_prefix("Fields:") {
                fields = v.split_whitespace().map(|f| f.to_string()).collect();
                fields_declared = true;
            } else if let Some(v) = d.strip_prefix("Time Format:") {
                let v = v.trim();
                time_format_text = Some(v.to_string());
                time_format = if v.eq_ignore_ascii_case("local") {
                    TimeFormat::Local
                } else if v.eq_ignore_ascii_case("utc") {
                    TimeFormat::Utc
                } else {
                    TimeFormat::Unknown
                };
            } else if let Some(v) = d.strip_prefix("Version:") {
                version = Some(v.trim().to_string());
            }
            continue;
        }
        let values: Vec<&str> = s.split(' ').collect();
        if values.len() != fields.len() {
            em.error(
                Severity::Error,
                "decode",
                "firewall.malformed_line",
                format!(
                    "line {}: {} space-separated values where #Fields names {}; no event",
                    line.number,
                    values.len(),
                    fields.len()
                ),
                Some(line.offset),
            )?;
            continue;
        }
        em.stats.records += 1;
        let mut record = Map::new();
        let mut date = None;
        let mut time = None;
        for (name, value) in fields.iter().zip(&values) {
            match name.as_str() {
                "date" => date = Some(*value),
                "time" => time = Some(*value),
                _ => {}
            }
            let v = if *value == "-" {
                Value::Null
            } else {
                Value::String(value.to_string())
            };
            record.insert(name.replace('-', "_"), v);
        }
        let mut loc = Map::new();
        loc.insert("file_offset".into(), json!(line.offset));
        loc.insert("line".into(), json!(line.number));
        let tf = match (date, time) {
            (Some(d), Some(tm)) => {
                let raw = format!("{d} {tm}");
                let parsed = parse_time(d, tm);
                match time_format {
                    TimeFormat::Local => local_text(parsed, &raw, "firewall.date_time", zone),
                    TimeFormat::Utc => utc_text(parsed, &raw, "firewall.date_time"),
                    TimeFormat::Unknown => {
                        local_text(parsed, &raw, "firewall.date_time", &unknown_zone)
                    }
                }
            }
            _ => crate::timefmt::TimeField::missing(
                "#Fields has no date and time columns",
                "firewall.date_time",
            ),
        };
        let action = record
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        em.event(
            tf,
            loc,
            "connection",
            json!({
                "kind": "connection",
                "action": action,
                "record": Value::Object(record),
                "time_format": time_format_text,
                "fields_declared": fields_declared,
                "version": version,
            }),
            vec![],
        )?;
    }
    em.stats.format = format!(
        "Windows Firewall log (W3C{}), {}",
        version
            .as_deref()
            .map(|v| format!(" version {v}"))
            .unwrap_or_default(),
        t.encoding.name()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        assert!(parse_time("2005-04-11", "08:05:57").is_ok());
        assert!(parse_time("2005-02-30", "08:05:57").is_err());
        assert!(parse_time("2005-04-11", "24:00:00").is_err());
        assert!(head_fits(
            b"#Version: 1.5\r\n#Software: Microsoft Windows Firewall\r\n"
        ));
        assert!(!head_fits(
            b"x\r\n#Software: Microsoft Windows Firewall\r\n"
        ));
    }
}
