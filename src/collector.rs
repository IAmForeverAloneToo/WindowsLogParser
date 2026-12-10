//! The DFIR collector's own record of a collection: `collection_metadata.json`
//! (host, collection time, the switches it ran with, whether it finished) and
//! `collection.log` (one line per step, with a level). Neither holds timeline
//! events; both go into `manifest.json` (`collections`) and `report.md`.
//!
//! The format is read from what the collector writes, not from its code:
//! `ConvertTo-Json` of an ordered table written with `Out-File -Encoding
//! UTF8`, and log lines `[yyyy-MM-dd HH:mm:ss] [LEVEL  ] message` written with
//! `Add-Content -Encoding UTF8`. Windows PowerShell 5.1 writes a UTF-8 BOM for
//! that encoding and PowerShell 7 does not, so both are accepted. See
//! docs/collector-metadata.md.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use serde::Serialize;
use serde_json::{Map, Value};

pub const METADATA_NAME: &str = "collection_metadata.json";
pub const LOG_NAME: &str = "collection.log";
pub const ARTIFACT_METADATA: &str = "collector_metadata";
pub const ARTIFACT_LOG: &str = "collector_log";

/// Largest metadata file read (the collector's is a few KiB).
const METADATA_MAX: u64 = 16 << 20;
/// Longest log line kept; the rest of a longer line is counted, not kept.
const LINE_MAX: usize = 64 * 1024;
/// WARN and ERROR lines kept for the manifest; later ones are counted.
pub const NOTICES_MAX: usize = 5000;
/// Characters of one notice kept (a stack trace can be long).
const NOTICE_CHARS: usize = 4000;

/// The suffix the collector gives a copy that failed part-way.
const PARTIAL_SUFFIX: &str = ".PARTIAL-DO-NOT-USE";

fn name_of(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

pub fn is_metadata_name(rel: &str) -> bool {
    name_of(rel).eq_ignore_ascii_case(METADATA_NAME)
}

pub fn is_log_name(rel: &str) -> bool {
    name_of(rel).eq_ignore_ascii_case(LOG_NAME)
}

/// The collection directory a metadata or log file describes: its own
/// directory, relative to the input (`""` for the input root).
pub fn root_of(rel: &str) -> String {
    rel.rsplit_once('/')
        .map(|(d, _)| d.to_string())
        .unwrap_or_default()
}

pub fn has_partial_suffix(rel: &str) -> bool {
    let n = name_of(rel);
    n.len() > PARTIAL_SUFFIX.len() && n.to_ascii_uppercase().ends_with(PARTIAL_SUFFIX)
}

fn strip_bom(b: &[u8]) -> (&[u8], bool) {
    match b.strip_prefix(b"\xEF\xBB\xBF") {
        Some(r) => (r, true),
        None => (b, false),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Metadata {
    pub relative_path: String,
    pub source_id: String,
    /// The file as written, every field kept.
    pub content: Map<String, Value>,
    /// `CollectionTime` (local time with its UTC offset) converted to UTC.
    pub collection_time_utc: Option<String>,
    /// The UTC offset `CollectionTime` carries, e.g. `+09:00`.
    pub collection_time_offset: Option<String>,
    /// `CollectionComplete`: `true`, `false`, or `null` when absent or not
    /// `True`/`False`.
    pub complete: Option<bool>,
    pub utf8_bom: bool,
}

/// What reading a metadata file found.
pub enum MetadataRead {
    Ok(Metadata),
    /// Not the collector's metadata (valid JSON without its fields).
    NotCollector(String),
    /// Unusable: not JSON, too large.
    Invalid(String),
}

pub fn read_metadata(path: &Path, rel: &str, source_id: &str) -> io::Result<MetadataRead> {
    let f = File::open(path)?;
    let mut b = Vec::new();
    f.take(METADATA_MAX + 1).read_to_end(&mut b)?;
    if b.len() as u64 > METADATA_MAX {
        return Ok(MetadataRead::Invalid(format!(
            "larger than {} MiB; not read",
            METADATA_MAX >> 20
        )));
    }
    let (body, bom) = strip_bom(&b);
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return Ok(MetadataRead::Invalid(format!("not valid JSON: {e}"))),
    };
    let Value::Object(content) = v else {
        return Ok(MetadataRead::NotCollector(
            "JSON but not an object, so not the collector's metadata".into(),
        ));
    };
    if !(content.contains_key("ScriptVersion") && content.contains_key("Hostname")) {
        return Ok(MetadataRead::NotCollector(
            "JSON without the collector's ScriptVersion and Hostname fields".into(),
        ));
    }
    let raw_time = content.get("CollectionTime").and_then(Value::as_str);
    let (utc, offset) = match raw_time.and_then(parse_offset_time) {
        Some((u, o)) => (Some(u), Some(o)),
        None => (None, None),
    };
    let complete = match content.get("CollectionComplete") {
        Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => Some(true),
        Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => Some(false),
        Some(Value::Bool(b)) => Some(*b),
        _ => None,
    };
    Ok(MetadataRead::Ok(Metadata {
        relative_path: rel.to_string(),
        source_id: source_id.to_string(),
        content,
        collection_time_utc: utc,
        collection_time_offset: offset,
        complete,
        utf8_bom: bom,
    }))
}

/// A round-trip ("o") date and time with a UTC offset, e.g.
/// `2026-08-20T01:01:01.1234567+09:00`: (UTC with 100 ns digits, offset).
/// `None` without an offset: WLP never assumes a time zone.
pub fn parse_offset_time(s: &str) -> Option<(String, String)> {
    let ts: jiff::Timestamp = s.parse().ok()?;
    // the offset as written: the text after the seconds field
    let t = s.find('T')?;
    let tail = &s[t..];
    let off = if tail.ends_with('Z') || tail.ends_with('z') {
        "+00:00".to_string()
    } else {
        let i = tail.rfind(['+', '-'])?;
        tail[i..].to_string()
    };
    Some((format!("{ts:.7}"), off))
}

#[derive(Debug, Clone, Serialize)]
pub struct Notice {
    /// 1-based line number of the entry's first line.
    pub line: u64,
    /// As written: the collecting machine's local time, no offset.
    pub time_local: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Log {
    pub relative_path: String,
    pub source_id: String,
    pub lines: u64,
    /// Entries per level (`INFO`, `SUCCESS`, `WARN`, `ERROR`).
    pub by_level: BTreeMap<String, u64>,
    /// Lines that do not start an entry (continuations of a multi-line message).
    pub continuation_lines: u64,
    pub first_time_local: Option<String>,
    pub last_time_local: Option<String>,
    /// WARN and ERROR entries in file order, at most `NOTICES_MAX`.
    pub notices: Vec<Notice>,
    pub notices_omitted: u64,
    pub lines_not_utf8: u64,
    pub lines_truncated: u64,
    pub utf8_bom: bool,
}

/// `[yyyy-MM-dd HH:mm:ss] [LEVEL  ] message` -> (time, level, message).
fn parse_entry(line: &str) -> Option<(&str, &str, &str)> {
    let b = line.as_bytes();
    if b.len() < 24 || b[0] != b'[' || b[20] != b']' || b[21] != b' ' || b[22] != b'[' {
        return None;
    }
    let time = &line[1..20];
    let tb = time.as_bytes();
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    if !digits.iter().all(|&i| tb[i].is_ascii_digit())
        || tb[4] != b'-'
        || tb[7] != b'-'
        || tb[10] != b' '
        || tb[13] != b':'
        || tb[16] != b':'
    {
        return None;
    }
    let rest = &line[23..];
    let close = rest.find(']')?;
    let level = rest[..close].trim_end();
    if !matches!(level, "INFO" | "WARN" | "ERROR" | "SUCCESS") {
        return None;
    }
    let msg = rest[close + 1..]
        .strip_prefix(' ')
        .unwrap_or(&rest[close + 1..]);
    Some((time, level, msg))
}

/// `None` when the file does not look like the collector's log (its first
/// non-empty line is not an entry).
pub fn read_log(path: &Path, rel: &str, source_id: &str) -> io::Result<Option<Log>> {
    let mut r = BufReader::with_capacity(1 << 16, File::open(path)?);
    let mut log = Log {
        relative_path: rel.to_string(),
        source_id: source_id.to_string(),
        ..Log::default()
    };
    let mut buf = Vec::new();
    let mut first_content = true;
    // index into notices of the entry the next continuation line belongs to
    let mut open_notice: Option<usize> = None;
    loop {
        buf.clear();
        let n = (&mut r).take(LINE_MAX as u64).read_until(b'\n', &mut buf)?;
        if n == 0 {
            break;
        }
        if n == LINE_MAX && buf.last() != Some(&b'\n') {
            // discard the rest of an over-long line
            log.lines_truncated += 1;
            let mut skip = Vec::new();
            loop {
                skip.clear();
                let k = (&mut r)
                    .take(LINE_MAX as u64)
                    .read_until(b'\n', &mut skip)?;
                if k == 0 || skip.last() == Some(&b'\n') {
                    break;
                }
            }
        }
        log.lines += 1;
        let mut line: &[u8] = &buf;
        if log.lines == 1 {
            let (l, bom) = strip_bom(line);
            line = l;
            log.utf8_bom = bom;
        }
        while let Some(l) = line
            .strip_suffix(b"\n")
            .or_else(|| line.strip_suffix(b"\r"))
        {
            line = l;
        }
        let text = match std::str::from_utf8(line) {
            Ok(t) => std::borrow::Cow::Borrowed(t),
            Err(_) => {
                log.lines_not_utf8 += 1;
                String::from_utf8_lossy(line)
            }
        };
        if first_content {
            if text.trim().is_empty() {
                continue;
            }
            if parse_entry(&text).is_none() {
                return Ok(None);
            }
            first_content = false;
        }
        match parse_entry(&text) {
            Some((time, level, msg)) => {
                *log.by_level.entry(level.to_string()).or_default() += 1;
                if log.first_time_local.is_none() {
                    log.first_time_local = Some(time.to_string());
                }
                log.last_time_local = Some(time.to_string());
                open_notice = None;
                if matches!(level, "WARN" | "ERROR") {
                    if log.notices.len() < NOTICES_MAX {
                        log.notices.push(Notice {
                            line: log.lines,
                            time_local: time.to_string(),
                            level: level.to_string(),
                            message: clip(msg),
                        });
                        open_notice = Some(log.notices.len() - 1);
                    } else {
                        log.notices_omitted += 1;
                    }
                }
            }
            None => {
                log.continuation_lines += 1;
                if let Some(i) = open_notice {
                    let m = &mut log.notices[i].message;
                    if m.chars().count() < NOTICE_CHARS {
                        m.push('\n');
                        m.push_str(&text);
                        *m = clip(m);
                    }
                }
            }
        }
    }
    if first_content {
        // empty file: nothing to say it is the collector's
        return Ok(None);
    }
    Ok(Some(log))
}

fn clip(s: &str) -> String {
    if s.chars().count() <= NOTICE_CHARS {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(NOTICE_CHARS).collect();
        t.push_str(" [...]");
        t
    }
}

/// One collection directory: what its metadata and log say.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Collection {
    /// The collection directory, relative to the input (`""`: the input root).
    pub root: String,
    pub metadata: Option<Metadata>,
    pub log: Option<Log>,
    /// Files under the root the collector marked as failed copies.
    pub partial_copies: Vec<String>,
}

/// A part read by a worker.
#[derive(Debug, Clone)]
pub enum Part {
    Metadata(Metadata),
    Log(Log),
}

/// Groups the parts by collection directory, and lists each one's partial
/// copies from `rels` (every file discovered).
pub fn assemble<'a>(parts: Vec<Part>, rels: impl Iterator<Item = &'a str>) -> Vec<Collection> {
    let mut by_root: BTreeMap<String, Collection> = BTreeMap::new();
    for p in parts {
        let root = match &p {
            Part::Metadata(m) => root_of(&m.relative_path),
            Part::Log(l) => root_of(&l.relative_path),
        };
        let c = by_root.entry(root.clone()).or_insert_with(|| Collection {
            root,
            ..Collection::default()
        });
        match p {
            Part::Metadata(m) => c.metadata = Some(m),
            Part::Log(l) => c.log = Some(l),
        }
    }
    let rels: Vec<&str> = rels.filter(|r| has_partial_suffix(r)).collect();
    for c in by_root.values_mut() {
        c.partial_copies = rels
            .iter()
            .filter(|r| {
                c.root.is_empty()
                    || r.len() > c.root.len()
                        && r.starts_with(c.root.as_str())
                        && r.as_bytes()[c.root.len()] == b'/'
            })
            .map(|r| r.to_string())
            .collect();
    }
    by_root.into_values().collect()
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "null".into(),
        other => other.to_string(),
    }
}

/// Fields shown first, in this order; every other field follows as written.
const KNOWN: [(&str, &str); 14] = [
    ("Hostname", "Host"),
    ("Domain", "Domain"),
    ("OS", "Operating system"),
    ("OSVersion", "OS version"),
    ("Architecture", "Architecture"),
    ("CollectionTime", "Collection time (as written)"),
    ("Collector", "Collected by (account)"),
    ("ScriptVersion", "Collector version"),
    ("SystemVolume", "System volume collected"),
    ("FixedVolumes", "Fixed volumes"),
    ("VSSRequested", "Shadow copy requested"),
    ("VSSEnabled", "Shadow copy used"),
    ("OutputFreeSpaceMBAtStart", "Free space at start (MB)"),
    ("OutputDir", "Output directory on the host"),
];

/// Notices shown per level in report.md; the manifest holds the rest.
const REPORT_NOTICES: usize = 50;

/// The report section ("" when no collection metadata or log was found).
pub fn report_section(cs: &[Collection]) -> String {
    use std::fmt::Write;
    if cs.is_empty() {
        return String::new();
    }
    let mut o = String::new();
    let _ = writeln!(o, "## Collector metadata\n");
    let _ = writeln!(o, "What the DFIR collector recorded about each collection it made, read from its `{METADATA_NAME}` and `{LOG_NAME}`. These hold no timeline events. Everything here is in `manifest.json` under `collections`, with every field as written.\n");
    for c in cs {
        let root = if c.root.is_empty() { "." } else { &c.root };
        let _ = writeln!(o, "### Collection `{}`\n", md(root));
        match &c.metadata {
            None => {
                let _ = writeln!(o, "No `{METADATA_NAME}` in this directory.\n");
            }
            Some(m) => {
                match m.complete {
                    Some(true) => {
                        let _ =
                            writeln!(o, "- Collection finished: yes (`CollectionComplete` True)");
                    }
                    Some(false) => {
                        let _ = writeln!(o, "- Collection finished: **no** (`CollectionComplete` False): the collector did not reach its end, so artifacts it would have taken later may be missing");
                    }
                    None => {
                        let _ = writeln!(o, "- Collection finished: unknown (`CollectionComplete` absent or not True/False)");
                    }
                }
                if let (Some(u), Some(off)) = (&m.collection_time_utc, &m.collection_time_offset) {
                    let _ = writeln!(o, "- Collection time (UTC): {u} (the collecting machine's offset then: {off})");
                }
                let _ = writeln!(o);
                let _ = writeln!(o, "| Field | Value |");
                let _ = writeln!(o, "|---|---|");
                for (k, label) in KNOWN {
                    if let Some(v) = m.content.get(k) {
                        let _ = writeln!(o, "| {label} | `{}` |", md(&value_text(v)));
                    }
                }
                for (k, v) in &m.content {
                    if KNOWN.iter().any(|(n, _)| n == k)
                        || matches!(
                            k.as_str(),
                            "Options" | "OtherVolumes" | "CollectionComplete"
                        )
                    {
                        continue;
                    }
                    let _ = writeln!(o, "| {} | `{}` |", md(k), md(&value_text(v)));
                }
                let _ = writeln!(o);
                if let Some(Value::Object(opts)) = m.content.get("Options") {
                    let _ = writeln!(
                        o,
                        "Collection options (the switches the collector ran with, as written):\n"
                    );
                    let _ = writeln!(o, "| Option | Value |");
                    let _ = writeln!(o, "|---|---|");
                    for (k, v) in opts {
                        let _ = writeln!(o, "| {} | `{}` |", md(k), md(&value_text(v)));
                    }
                    let _ = writeln!(o);
                }
                if let Some(Value::Object(vols)) = m.content.get("OtherVolumes") {
                    if !vols.is_empty() {
                        let _ = writeln!(o, "Other volumes:\n");
                        let _ = writeln!(o, "| Volume | What the collector recorded |");
                        let _ = writeln!(o, "|---|---|");
                        for (k, v) in vols {
                            let _ = writeln!(o, "| {} | `{}` |", md(k), md(&value_text(v)));
                        }
                        let _ = writeln!(o);
                    }
                }
            }
        }
        match &c.log {
            None => {
                let _ = writeln!(o, "No `{LOG_NAME}` in this directory.\n");
            }
            Some(l) => {
                let levels: Vec<String> = ["ERROR", "WARN", "SUCCESS", "INFO"]
                    .iter()
                    .map(|k| format!("{} {k}", l.by_level.get(*k).copied().unwrap_or(0)))
                    .collect();
                let _ = writeln!(
                    o,
                    "`{}`: {} line(s): {}; {} continuation line(s). First entry {}, last entry {} (the collecting machine's local clock, no offset recorded; WLP does not convert these).\n",
                    md(&l.relative_path),
                    l.lines,
                    levels.join(", "),
                    l.continuation_lines,
                    l.first_time_local.as_deref().unwrap_or("-"),
                    l.last_time_local.as_deref().unwrap_or("-"),
                );
                for level in ["ERROR", "WARN"] {
                    let all: Vec<&Notice> = l.notices.iter().filter(|n| n.level == level).collect();
                    let total = l.by_level.get(level).copied().unwrap_or(0);
                    if total == 0 {
                        continue;
                    }
                    let _ = writeln!(o, "{level} entries ({total}):\n");
                    for n in all.iter().take(REPORT_NOTICES) {
                        let _ =
                            writeln!(o, "- line {}, {}: {}", n.line, n.time_local, md(&n.message));
                    }
                    let shown = all.len().min(REPORT_NOTICES) as u64;
                    if total > shown {
                        let _ = writeln!(
                            o,
                            "- ... {} more; {} in `manifest.json`",
                            total - shown,
                            if l.notices_omitted > 0 {
                                format!("the first {NOTICES_MAX} WARN and ERROR entries are")
                            } else {
                                "all are".into()
                            }
                        );
                    }
                    let _ = writeln!(o);
                }
            }
        }
        if !c.partial_copies.is_empty() {
            let _ = writeln!(
                o,
                "Copies the collector marked as failed part-way (`{PARTIAL_SUFFIX}`):\n"
            );
            for p in &c.partial_copies {
                let _ = writeln!(o, "- `{}`", md(p));
            }
            let _ = writeln!(o);
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_parse() {
        let (t, l, m) = parse_entry("[2026-08-20 01:01:01] [WARN   ] Partial     : x").unwrap();
        assert_eq!(
            (t, l, m),
            ("2026-08-20 01:01:01", "WARN", "Partial     : x")
        );
        let (_, l, _) = parse_entry("[2026-08-20 01:01:01] [SUCCESS] Collected   : y").unwrap();
        assert_eq!(l, "SUCCESS");
        assert!(parse_entry("[2026-08-20 01:01:01] [DEBUG  ] z").is_none());
        assert!(parse_entry("at line 3").is_none());
    }

    #[test]
    fn offset_times() {
        let (u, o) = parse_offset_time("2026-08-20T01:01:01.1234567+09:00").unwrap();
        assert_eq!(u, "2026-08-19T16:01:01.1234567Z");
        assert_eq!(o, "+09:00");
        let (_, o) = parse_offset_time("2026-08-20T01:01:01.1234567-04:30").unwrap();
        assert_eq!(o, "-04:30");
        assert!(parse_offset_time("2026-08-20T01:01:01.1234567").is_none());
    }

    #[test]
    fn partial_copies_by_root() {
        let rels = [
            "A/03_EventLogs/Security.evtx.PARTIAL-DO-NOT-USE",
            "B/01_FileSystem/$MFT.partial-do-not-use",
            "AB/x.PARTIAL-DO-NOT-USE",
        ];
        let parts = vec![Part::Log(Log {
            relative_path: "A/collection.log".into(),
            ..Log::default()
        })];
        let c = assemble(parts, rels.iter().copied());
        assert_eq!(c[0].partial_copies, vec![rels[0].to_string()]);
    }
}
