//! The Sleuth Kit body file, version 3 (TSK 3.0 and later):
//! `MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime`,
//! one line per timeline event that has a valid time. `mactime` and Plaso's
//! `bodyfile` parser read it (see docs/exports.md).
//!
//! What the format forces:
//! - Times are whole seconds since 1970-01-01 UTC. WLP writes the second the
//!   instant falls in (rounded toward the past, so 1969-12-31T23:59:59.5Z is
//!   -1) and keeps the full 100 ns UTC value in `name`. `mactime -z UTC`
//!   shows the times in UTC; without `-z` it uses the analysis host's zone.
//! - A time of 0 means "not set", so an event in the first second of
//!   1970-01-01 UTC cannot be written; it is left out and counted.
//! - TSK writes these columns as unsigned numbers, and `mactime` drops
//!   negative ones without a word, so an event before 1970 is left out and
//!   counted rather than written where its main reader would lose it.
//! - An event with no valid time is left out and counted; it is never written
//!   as a date.
//! - Each line carries one time; the columns its MACB letters name hold it,
//!   the others are 0.
//!
//! `name`: `mactime` splits lines on every `|` and decodes `%XX` in every
//! field, so WLP writes `%` as `%25` and `|` as `%7C` (it decodes them back).
//! `mactime` drops an entry whose name holds a line break, so control
//! characters (U+0000 to U+001F, U+007F to U+009F) become `^`, as TSK's own
//! `fls` writes them. Plaso's bodyfile parser decodes `\\`, `\|` and `\xNN`, so
//! a Windows path such as `\WinSxS\x86_...` would reach it mangled: `\` is
//! written as `/`, as `fls` writes NTFS paths. The exact name is in
//! `timeline.jsonl` at the same locator. Nothing else is changed.

use super::row::Row;

pub const FIELDS: usize = 11;
pub const SOURCE_ID_LEN: usize = "wlp-src-".len() + 16;
const SUFFIX: &str = "source_id=";

/// Why an event has no body file line.
pub const SKIP_NO_VALID_TIME: &str = "no_valid_time";
pub const SKIP_UNIX_SECOND_ZERO: &str = "unix_second_zero";
pub const SKIP_BEFORE_1970: &str = "before_1970";

/// Control characters as TSK's `fls` writes them.
pub fn controls_to_caret(s: &str) -> String {
    s.chars()
        .map(|c| {
            let cp = c as u32;
            if cp < 0x20 || (0x7f..0xa0).contains(&cp) {
                '^'
            } else {
                c
            }
        })
        .collect()
}

pub fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in controls_to_caret(s).chars() {
        match c {
            '%' => o.push_str("%25"),
            '|' => o.push_str("%7C"),
            '\\' => o.push('/'),
            c => o.push(c),
        }
    }
    o
}

/// Undo [`escape`] (except `^` and `/`): decode every `%XX`, as `mactime` does.
pub fn unescape(s: &str) -> Result<String, String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = s.get(i + 1..i + 3).ok_or("truncated %XX")?;
            out.push(u8::from_str_radix(h, 16).map_err(|_| format!("bad escape %{h}"))?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "escapes do not decode to UTF-8".to_string())
}

/// The `name` column (before escaping): what the event is about, then its
/// provenance, ending with the source ID so a reader finds it at a fixed
/// place from the end.
pub fn name(row: &Row) -> String {
    let mut p = vec![
        format!("relative_path={}", row.relative_path),
        format!("evidence_instance={}", row.evidence_instance),
        format!("artifact={}", row.artifact),
        format!("locator={}", row.locator_text()),
        format!("time_field={}", row.time.field),
    ];
    if let Some(t) = &row.time.value {
        p.push(format!("time_utc={t}"));
    }
    p.push(format!("{SUFFIX}{}", row.source_id));
    format!("{} (wlp: {})", row.label, p.join("; "))
}

/// The line for a row, or why it has none.
pub fn line(row: &Row) -> Result<String, &'static str> {
    let secs = row.time.unix_seconds().ok_or(SKIP_NO_VALID_TIME)?;
    if secs == 0 {
        return Err(SKIP_UNIX_SECOND_ZERO);
    }
    if secs < 0 {
        return Err(SKIP_BEFORE_1970);
    }
    // atime, mtime, ctime, crtime from M, A, C, B; with no MACB letter (an
    // artifact Plaso has no MACB meaning for), the time goes in mtime.
    let m = row.macb;
    let any = m.iter().any(|&x| x);
    let t = |on: bool| if on { secs } else { 0 };
    Ok(format!(
        "0|{}|{}|0|0|0|{}|{}|{}|{}|{}",
        escape(&name(row)),
        row.inode.unwrap_or(0),
        row.size.unwrap_or(0),
        t(m[1]),
        t(m[0] || !any),
        t(m[2]),
        t(m[3])
    ))
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReadLine {
    pub name: String,
    pub source_id: String,
    /// atime, mtime, ctime, crtime
    pub times: [i64; 4],
}

/// Split a line on `|` and decode the name. Independent of the writer's code.
pub fn parse(line: &str) -> Result<ReadLine, String> {
    let mut fields: Vec<String> = line.split('|').map(str::to_string).collect();
    if fields.len() != FIELDS {
        return Err(format!("{} fields, expected {FIELDS}", fields.len()));
    }
    let mut times = [0i64; 4];
    for (i, t) in times.iter_mut().enumerate() {
        *t = fields[7 + i]
            .parse()
            .map_err(|_| format!("time column {} is not an integer", 8 + i))?;
    }
    let name = unescape(&fields.swap_remove(1))?;
    let tail = name
        .strip_suffix(')')
        .ok_or("name does not end with the WLP provenance")?;
    let sid = tail
        .len()
        .checked_sub(SOURCE_ID_LEN)
        .and_then(|i| tail.get(i..))
        .filter(|s| s.starts_with("wlp-src-"))
        .ok_or("name does not end with a source ID")?;
    if !tail[..tail.len() - SOURCE_ID_LEN].ends_with(SUFFIX) {
        return Err("name does not end with source_id=".into());
    }
    Ok(ReadLine {
        source_id: sid.to_string(),
        name,
        times,
    })
}

#[cfg(test)]
mod tests {
    use super::super::row::{Row, RowTime};
    use super::*;

    fn row(macb: [bool; 4], ft: Option<i64>, label: &str) -> Row {
        Row {
            source_id: "wlp-src-0123456789abcdef".into(),
            relative_path: "C/$MFT".into(),
            evidence_instance: "case".into(),
            artifact: "mft".into(),
            locator: vec![("file_offset".into(), "1024".into())],
            time: RowTime {
                status: if ft.is_some() { "valid" } else { "invalid" }.into(),
                value: ft.map(|_| "2016-07-08T18:12:51.6816408Z".to_string()),
                filetime: ft,
                raw: None,
                reason: None,
                field: "$STANDARD_INFORMATION".into(),
            },
            macb,
            descriptions: vec![],
            source_short: "FILE",
            source_long: "NTFS file stat".into(),
            user: None,
            host: None,
            short: String::new(),
            desc: String::new(),
            inode: Some(42),
            size: Some(7),
            label: label.into(),
            notes: vec![],
            extra: vec![],
        }
    }

    #[test]
    fn columns_follow_macb() {
        let l = line(&row(
            [true, false, false, true],
            Some(131124751716816408),
            "\\a.txt",
        ))
        .unwrap();
        let r = parse(&l).unwrap();
        assert_eq!(r.times, [0, 1468001571, 0, 1468001571]);
        assert_eq!(r.source_id, "wlp-src-0123456789abcdef");
        assert!(l.starts_with("0|/a.txt (wlp: relative_path=C/$MFT;"), "{l}");
        assert!(l.contains("|42|0|0|0|7|"), "{l}");
        // no MACB letter: mtime
        let l = line(&row([false; 4], Some(131124751716816408), "x")).unwrap();
        assert_eq!(parse(&l).unwrap().times, [0, 1468001571, 0, 0]);
    }

    #[test]
    fn skips_are_reported_not_written() {
        assert_eq!(line(&row([true; 4], None, "x")), Err(SKIP_NO_VALID_TIME));
        // 1970-01-01T00:00:00.5Z
        let ft = crate::timefmt::FILETIME_UNIX_DIFF_TICKS + 5_000_000;
        assert_eq!(
            line(&row([true; 4], Some(ft), "x")),
            Err(SKIP_UNIX_SECOND_ZERO)
        );
        // 1969-12-31T23:59:59.9999999Z
        let ft = crate::timefmt::FILETIME_UNIX_DIFF_TICKS - 1;
        assert_eq!(line(&row([true; 4], Some(ft), "x")), Err(SKIP_BEFORE_1970));
        // 1970-01-01T00:00:01Z is written
        let ft = crate::timefmt::FILETIME_UNIX_DIFF_TICKS + 10_000_000;
        let l = line(&row([true; 4], Some(ft), "x")).unwrap();
        assert_eq!(parse(&l).unwrap().times, [1, 1, 1, 1]);
    }

    #[test]
    fn escaping_round_trips() {
        let nasty = "a|b\\c%41\u{1}d\u{85}e\n (wlp: source_id=wlp-src-ffffffffffffffff)";
        let l = line(&row([true; 4], Some(131124751716816408), nasty)).unwrap();
        assert_eq!(l.matches('|').count(), 10);
        assert!(!l.contains('\n'));
        assert!(l.starts_with("0|a%7Cb/c%2541^d^e^ (wlp: "), "{l}");
        let r = parse(&l).unwrap();
        assert!(r
            .name
            .starts_with(&controls_to_caret(nasty).replace('\\', "/")));
        assert_eq!(r.source_id, "wlp-src-0123456789abcdef");
        assert!(parse("0|x|0|0|0|0|0|1|1|1").is_err());
        assert!(parse("0|x (wlp: source_id=nope)|0|0|0|0|0|1|1|1|1").is_err());
        assert!(unescape("%4").is_err());
    }
}
