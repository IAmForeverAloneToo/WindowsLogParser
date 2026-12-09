//! Plaso's `l2tcsv` format: the 17 fixed fields of the legacy log2timeline
//! CSV, as Plaso's `plaso/output/l2t_csv.py` writes them (see docs/exports.md
//! for the pinned revision). The layout is checked against Plaso's own
//! output; no viewer (such as Timeline Explorer) was used to check it.
//!
//! What the format forces:
//! - `date` is `MM/DD/YYYY` and `time` `HH:MM:SS`: whole seconds. WLP
//!   truncates (the second the instant falls in, as Plaso does) and keeps the
//!   full 100 ns value in `extra` (`time_utc`, `time_filetime`).
//! - Fields are not quoted. Like Plaso, WLP replaces every comma, carriage
//!   return and line feed in a value with a space and prefixes a value that
//!   starts with `=`, `+`, `-` or `@` (and is longer than one character) with
//!   an apostrophe, so a spreadsheet does not run it as a formula. WLP also
//!   replaces the other control characters (U+0000 to U+001F, U+007F) with a
//!   space, which Plaso does not. `timeline.jsonl` keeps the exact values.
//! - An event with no valid time is written as Plaso writes one: date
//!   `00/00/0000`, time `'--:--:--` (Plaso's formula guard adds the
//!   apostrophe), time zone `-`, MACB `....`, type `Not a time`; never a
//!   made-up date. `notes` says why; `extra` keeps the time's field.

use super::row::Row;

pub const FIELDS: [&str; 17] = [
    "date",
    "time",
    "timezone",
    "MACB",
    "source",
    "sourcetype",
    "type",
    "user",
    "host",
    "short",
    "desc",
    "version",
    "filename",
    "inode",
    "notes",
    "format",
    "extra",
];

/// The only time zone WLP writes in the `timezone` column.
pub const TIME_ZONE: &str = "UTC";
pub const NO_DATE: &str = "00/00/0000";
/// `--:--:--` after Plaso's sanitizer, which is what Plaso writes.
pub const NO_TIME: &str = "'--:--:--";

pub fn header() -> String {
    FIELDS.join(",")
}

/// Plaso's `_SanitizeField`, plus the other control characters.
pub fn sanitize(field: &str) -> String {
    let mut s: String = field
        .chars()
        .map(|c| match c {
            ',' | '\r' | '\n' => ' ',
            c if (c as u32) < 0x20 || c as u32 == 0x7f => ' ',
            c => c,
        })
        .collect();
    if s.chars().count() > 1 && matches!(s.chars().next(), Some('=' | '+' | '-' | '@')) {
        s.insert(0, '\'');
    }
    s
}

fn or_dash(v: Option<&str>) -> String {
    match v {
        Some(x) if !x.is_empty() => sanitize(x),
        _ => "-".into(),
    }
}

/// `key: value` pairs joined with `; `, provenance first. Plaso sorts its
/// extra attributes by name; WLP keeps `source_id` first so a reader can find
/// it without parsing the rest.
pub fn extra(row: &Row) -> String {
    let mut parts: Vec<String> = row
        .provenance()
        .into_iter()
        .chain(row.extra.iter().cloned())
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    if parts.is_empty() {
        parts.push("-".into());
    }
    parts.join("; ")
}

pub fn notes(row: &Row) -> Option<String> {
    let mut n = row.notes.clone();
    if !row.time.is_valid() {
        n.insert(
            0,
            format!(
                "no valid time: {}{}",
                row.time.status,
                row.time
                    .reason
                    .as_ref()
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default()
            ),
        );
    }
    (!n.is_empty()).then(|| n.join("; "))
}

/// Plaso cuts the short message to 80 characters (77 and `...`); the full
/// text is in `desc`.
pub fn short(s: &str) -> String {
    if s.chars().count() > 80 {
        let mut t: String = s.chars().take(77).collect();
        t.push_str("...");
        t
    } else {
        s.to_string()
    }
}

/// One CSV line, without the line feed.
pub fn line(row: &Row) -> String {
    let (date, time, tz) = match row.time.utc_fields() {
        Some((y, mo, d, h, mi, s)) => (
            format!("{mo:02}/{d:02}/{y:04}"),
            format!("{h:02}:{mi:02}:{s:02}"),
            TIME_ZONE.to_string(),
        ),
        None => (NO_DATE.into(), "--:--:--".into(), "-".into()),
    };
    // Plaso joins a MACB group's descriptions in sorted order.
    let ty = if row.descriptions.is_empty() {
        row.time.field.clone()
    } else {
        let mut d = row.descriptions.clone();
        d.sort();
        d.join("; ")
    };
    let fields: [String; 17] = [
        sanitize(&date),
        sanitize(&time),
        tz,
        row.macb_string(),
        sanitize(row.source_short),
        or_dash(Some(&row.source_long)),
        or_dash(Some(&ty)),
        or_dash(row.user.as_deref()),
        or_dash(row.host.as_deref()),
        or_dash(Some(&short(&row.short))),
        or_dash(Some(&row.desc)),
        "2".into(),
        or_dash(Some(&row.relative_path)),
        row.inode
            .map(|i| i.to_string())
            .unwrap_or_else(|| "-".into()),
        or_dash(notes(row).as_deref()),
        or_dash(Some(&format!("wlp/{}", row.artifact))),
        or_dash(Some(&extra(row))),
    ];
    fields.join(",")
}

/// A row as read back from disk: the fields a reader needs to reconcile.
#[derive(Debug, PartialEq, Eq)]
pub struct ReadRow<'a> {
    pub date: &'a str,
    pub time: &'a str,
    pub timezone: &'a str,
    pub filename: &'a str,
    pub source_id: &'a str,
}

/// Split one line back into its 17 fields and find the source ID (the first
/// `extra` item). Independent of the writer: a plain split on commas, which
/// is only right because no field may hold one.
pub fn parse(line: &str) -> Result<ReadRow<'_>, String> {
    let f: Vec<&str> = line.split(',').collect();
    if f.len() != FIELDS.len() {
        return Err(format!("{} fields, expected {}", f.len(), FIELDS.len()));
    }
    let first = f[16].split("; ").next().unwrap_or("");
    let source_id = first
        .strip_prefix("source_id: ")
        .ok_or("extra does not start with the source_id")?;
    Ok(ReadRow {
        date: f[0],
        time: f[1],
        timezone: f[2],
        filename: f[12],
        source_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_is_plasos() {
        assert_eq!(
            header(),
            "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra"
        );
    }

    #[test]
    fn sanitizer_matches_plaso_and_drops_controls() {
        assert_eq!(sanitize("a,b\r\nc"), "a b  c");
        assert_eq!(sanitize("=SUM(A1)"), "'=SUM(A1)");
        assert_eq!(sanitize("-5"), "'-5");
        assert_eq!(sanitize("-"), "-");
        assert_eq!(sanitize("@x"), "'@x");
        assert_eq!(sanitize("a\0b\tc\x7f"), "a b c ");
        assert_eq!(sanitize("ünï,cödé"), "ünï cödé");
    }

    #[test]
    fn parse_round_trip() {
        let l = "01/02/2003,04:05:06,UTC,...B,EVT,WinEVTX,Creation Time,-,-,s,d,2,a/b.evtx,-,-,wlp/evtx,source_id: wlp-src-0123456789abcdef; relative_path: a/b.evtx";
        let r = parse(l).unwrap();
        assert_eq!(r.source_id, "wlp-src-0123456789abcdef");
        assert_eq!(r.filename, "a/b.evtx");
        assert!(parse("a,b").is_err());
        assert!(parse(&l.replace("source_id: ", "sid: ")).is_err());
    }
}
