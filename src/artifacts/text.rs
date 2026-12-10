//! Shared reading of the text logs (PCA, SetupAPI, the Windows Firewall
//! log, PowerShell transcripts): the encoding, lines with their byte
//! offsets, and strict date checks.
//!
//! A file is UTF-16LE when it starts with the FF FE byte order mark, or
//! when it has no mark and its first bytes are ASCII characters each
//! followed by a zero byte (the PCA database files are written this way:
//! see docs/text-logs.md). Otherwise it is read as UTF-8 (an EF BB BF mark
//! is skipped). Bytes that are not valid in the encoding are replaced with
//! U+FFFD and counted, never dropped silently.

use jiff::civil::{Date, Time};

use crate::timefmt::{TimeField, TimeStatus, FILETIME_UNIX_DIFF_TICKS};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16LeBom,
}

impl Encoding {
    pub fn name(self) -> &'static str {
        match self {
            Encoding::Utf8 => "UTF-8",
            Encoding::Utf8Bom => "UTF-8 with byte order mark",
            Encoding::Utf16Le => "UTF-16LE without byte order mark",
            Encoding::Utf16LeBom => "UTF-16LE with byte order mark",
        }
    }
}

/// One line of a text file: its 1-based number, the byte offset of its
/// first character in the file, and its text without the line ending.
#[derive(Debug, Clone)]
pub struct Line {
    pub number: u64,
    pub offset: u64,
    pub text: String,
}

/// A decoded text file.
#[derive(Debug, Clone)]
pub struct Text {
    pub encoding: Encoding,
    pub lines: Vec<Line>,
    /// Characters replaced with U+FFFD because the bytes were not valid in
    /// the encoding.
    pub replaced: u64,
}

/// Whether `head` looks like UTF-16LE text with no byte order mark: at
/// least 8 code units, every one of the first (up to) 32 an ASCII
/// character other than NUL.
pub fn looks_utf16le(head: &[u8]) -> bool {
    let units: Vec<[u8; 2]> = head
        .chunks_exact(2)
        .take(32)
        .map(|c| [c[0], c[1]])
        .collect();
    units.len() >= 8 && units.iter().all(|u| u[1] == 0 && u[0] != 0 && u[0] < 0x80)
}

/// The encoding of `head` and the length of its byte order mark.
pub fn sniff(head: &[u8]) -> (Encoding, usize) {
    if head.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (Encoding::Utf8Bom, 3)
    } else if head.starts_with(&[0xFF, 0xFE]) {
        (Encoding::Utf16LeBom, 2)
    } else if looks_utf16le(head) {
        (Encoding::Utf16Le, 0)
    } else {
        (Encoding::Utf8, 0)
    }
}

/// The first `max_lines` lines of `head` (for detection), as text.
pub fn head_lines(head: &[u8], max_lines: usize) -> Vec<String> {
    let t = decode(head);
    t.lines
        .into_iter()
        .take(max_lines)
        .map(|l| l.text)
        .collect()
}

/// Decode a whole file into lines. A line ends at LF; a CR before the LF
/// is removed. A last line with no LF is kept; an empty last piece after a
/// final LF is not a line.
pub fn decode(data: &[u8]) -> Text {
    let (encoding, bom) = sniff(data);
    let body = &data[bom..];
    let mut lines = Vec::new();
    let mut replaced = 0u64;
    match encoding {
        Encoding::Utf8 | Encoding::Utf8Bom => {
            let mut start = 0usize;
            let mut number = 1u64;
            while start < body.len() {
                let end = body[start..]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(body.len(), |p| start + p);
                let mut raw = &body[start..end];
                if raw.last() == Some(&b'\r') {
                    raw = &raw[..raw.len() - 1];
                }
                let text = match std::str::from_utf8(raw) {
                    Ok(s) => s.to_string(),
                    Err(_) => {
                        let s = String::from_utf8_lossy(raw).into_owned();
                        replaced += s.chars().filter(|&c| c == '\u{FFFD}').count() as u64;
                        s
                    }
                };
                lines.push(Line {
                    number,
                    offset: (bom + start) as u64,
                    text,
                });
                number += 1;
                start = end + 1;
            }
        }
        Encoding::Utf16Le | Encoding::Utf16LeBom => {
            let units: Vec<u16> = body
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            if body.len() % 2 == 1 {
                replaced += 1;
            }
            let mut start = 0usize;
            let mut number = 1u64;
            while start < units.len() {
                let end = units[start..]
                    .iter()
                    .position(|&u| u == 0x000A)
                    .map_or(units.len(), |p| start + p);
                let mut raw = &units[start..end];
                if raw.last() == Some(&0x000D) {
                    raw = &raw[..raw.len() - 1];
                }
                let mut text = String::with_capacity(raw.len());
                for c in char::decode_utf16(raw.iter().copied()) {
                    match c {
                        Ok(c) => text.push(c),
                        Err(_) => {
                            replaced += 1;
                            text.push('\u{FFFD}');
                        }
                    }
                }
                lines.push(Line {
                    number,
                    offset: (bom + 2 * start) as u64,
                    text,
                });
                number += 1;
                start = end + 1;
            }
        }
    }
    Text {
        encoding,
        lines,
        replaced,
    }
}

/// FILETIME-style ticks of a civil date and time counted as if it were
/// UTC. The date and time must exist in the proleptic Gregorian calendar:
/// 30 February or a 60th second is an error, never rolled over into the
/// next day or month.
pub fn civil_ticks(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    minute: i64,
    second: i64,
    sub_ticks: i64,
) -> Result<i64, String> {
    let in_range = |v: i64, lo: i64, hi: i64| (lo..=hi).contains(&v);
    if !in_range(year, 1601, 9999) {
        return Err(format!("year {year} is outside 1601 to 9999"));
    }
    let date = Date::new(
        year as i16,
        month.clamp(-1, 127) as i8,
        day.clamp(-1, 127) as i8,
    )
    .map_err(|_| format!("{year:04}-{month:02}-{day:02} is not a date"))?;
    if !in_range(hour, 0, 23) || !in_range(minute, 0, 59) || !in_range(second, 0, 59) {
        return Err(format!(
            "{hour:02}:{minute:02}:{second:02} is not a time of day"
        ));
    }
    let time = Time::new(hour as i8, minute as i8, second as i8, 0).map_err(|e| e.to_string())?;
    let dt = date.to_datetime(time);
    let ts = dt
        .to_zoned(jiff::tz::TimeZone::UTC)
        .map_err(|e| e.to_string())?
        .timestamp();
    let secs = ts.as_second();
    Ok(secs * 10_000_000 + FILETIME_UNIX_DIFF_TICKS + sub_ticks)
}

/// `n` ASCII digits starting at byte `at` of `s`, as a number.
pub fn digits(s: &str, at: usize, n: usize) -> Option<i64> {
    let part = s.get(at..at + n)?;
    if part.bytes().all(|b| b.is_ascii_digit()) {
        part.parse().ok()
    } else {
        None
    }
}

/// A time written as text that is not a usable time: `raw` is kept.
pub fn invalid_text(raw: &str, reason: String, field: &'static str) -> TimeField {
    TimeField {
        status: TimeStatus::Invalid,
        value: None,
        filetime: None,
        raw: Some(raw.to_string()),
        reason: Some(reason),
        field,
        local: None,
    }
}

/// A UTC time written as text: valid with `raw` kept, or invalid.
pub fn utc_text(parsed: Result<i64, String>, raw: &str, field: &'static str) -> TimeField {
    match parsed {
        Ok(ticks) => {
            let mut f = TimeField::from_ticks(ticks, field);
            f.raw = Some(raw.to_string());
            f
        }
        Err(why) => invalid_text(raw, why, field),
    }
}

/// A local time written as text: converted with the input's zone, kept
/// local, or invalid.
pub fn local_text(
    parsed: Result<i64, String>,
    raw: &str,
    field: &'static str,
    zone: &Result<crate::localtime::Zone, String>,
) -> TimeField {
    match parsed {
        Ok(ticks) => {
            let mut f = TimeField::from_local(ticks, field, zone);
            if f.status != TimeStatus::Invalid {
                // Keep the text exactly as written; `local.wall_clock` has the
                // normalised form.
                f.raw = Some(raw.to_string());
            }
            f
        }
        Err(why) => invalid_text(raw, why, field),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impossible_dates_are_errors() {
        assert!(civil_ticks(2023, 2, 30, 0, 0, 0, 0).is_err());
        assert!(civil_ticks(2023, 2, 28, 23, 59, 60, 0).is_err());
        assert!(civil_ticks(2023, 13, 1, 0, 0, 0, 0).is_err());
        assert!(civil_ticks(2024, 2, 29, 0, 0, 0, 0).is_ok());
        assert!(civil_ticks(2023, 2, 29, 0, 0, 0, 0).is_err());
        let t = civil_ticks(1970, 1, 1, 0, 0, 0, 0).unwrap();
        assert_eq!(t, FILETIME_UNIX_DIFF_TICKS);
        let t = civil_ticks(2022, 11, 15, 0, 2, 8, 4_760_000).unwrap();
        assert_eq!(
            crate::timefmt::format_ticks(t).unwrap(),
            "2022-11-15T00:02:08.4760000Z"
        );
    }

    #[test]
    fn utf16_without_bom_and_offsets() {
        let s: Vec<u8> = "ab|2022-01-01\r\nc\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let t = decode(&s);
        assert_eq!(t.encoding, Encoding::Utf16Le);
        assert_eq!(t.lines.len(), 2);
        assert_eq!(t.lines[0].text, "ab|2022-01-01");
        assert_eq!(t.lines[1].offset, 30);
        assert_eq!(t.lines[1].text, "c");
        let t = decode(b"\xEF\xBB\xBFx\r\ny\xFFz");
        assert_eq!(t.encoding, Encoding::Utf8Bom);
        assert_eq!(t.lines[1].offset, 6);
        assert_eq!(t.lines[1].text, "y\u{FFFD}z");
        assert_eq!(t.replaced, 1);
    }
}
