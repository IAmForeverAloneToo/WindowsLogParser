//! Windows WebCache: `AppData\Local\Microsoft\Windows\WebCache\WebCacheV01.dat`
//! (or `V24`), the ESE database where Internet Explorer, the legacy Edge and
//! WinINet keep their history, cache, cookies and downloads. See
//! docs/webcache.md for the tables, the times WLP places on the timeline and
//! how it was checked against Plaso and dissect.
//!
//! Read with `sootmark-ese` (as SRUM is, `crate::srum`): the database as
//! collected, without replaying its ESE logs. A database that was not shut
//! down cleanly (a live system's always is) is reported as
//! `webcache.dirty_database`, naming the logs collected beside it.
//!
//! A database is WebCache when it has a `Containers` table with
//! `ContainerId`, `Name` and `Directory` columns (Plaso's `msie_webcache`
//! plugin requires the same table). Every row of the tables below gives one
//! event per FILETIME column that is set; a row with none set gives one event
//! with a missing time. 0 is unset and 0x7FFFFFFFFFFFFFFF means "never"
//! (Plaso: `Infinite`); neither is a time, so neither gets an event, and the
//! body says which it was.

use std::collections::BTreeMap;
use std::io;

use serde_json::{json, Map, Value};

use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::srum::json_value;
use crate::timefmt::TimeField;

pub const ARTIFACT: &str = "webcache";
pub const CONTAINERS: &str = "Containers";
const MAX_PROBLEMS_PER_TABLE: usize = 100;
/// FILETIME value WebCache writes for "never" (Plaso: `Infinite`).
pub const NEVER: i64 = 0x7FFF_FFFF_FFFF_FFFF;

/// A kind of WebCache table: how its name starts, the kind written for a row
/// with no time set, and its FILETIME columns with the event kind and time
/// field of each. Column names and types: libyal esedb-kb "MSIE web cache"
/// and the tables of the sample databases (docs/webcache.md).
pub struct TableKind {
    /// The table's name, or its prefix before `_<number>`.
    pub name: &'static str,
    pub numbered: bool,
    pub record: &'static str,
    pub times: &'static [(&'static str, &'static str, &'static str)],
}

pub const TABLE_KINDS: [TableKind; 13] = [
    TableKind {
        name: "Containers",
        numbered: false,
        record: "containers",
        times: &[
            (
                "LastAccessTime",
                "containers_last_access",
                "WebCache Containers LastAccessTime",
            ),
            (
                "LastScavengeTime",
                "containers_last_scavenge",
                "WebCache Containers LastScavengeTime",
            ),
        ],
    },
    TableKind {
        name: "Container",
        numbered: true,
        record: "container_entry",
        times: &[
            ("SyncTime", "entry_synced", "WebCache Container SyncTime"),
            (
                "CreationTime",
                "entry_created",
                "WebCache Container CreationTime",
            ),
            (
                "ExpiryTime",
                "entry_expires",
                "WebCache Container ExpiryTime",
            ),
            (
                "ModifiedTime",
                "entry_modified",
                "WebCache Container ModifiedTime",
            ),
            (
                "AccessedTime",
                "entry_accessed",
                "WebCache Container AccessedTime",
            ),
            (
                "PostCheckTime",
                "entry_post_check",
                "WebCache Container PostCheckTime",
            ),
        ],
    },
    TableKind {
        name: "CookieEntryEx",
        numbered: true,
        record: "cookie",
        times: &[
            (
                "Expires",
                "cookie_expires",
                "WebCache CookieEntryEx Expires",
            ),
            (
                "LastModified",
                "cookie_modified",
                "WebCache CookieEntryEx LastModified",
            ),
        ],
    },
    TableKind {
        name: "LeakFiles",
        numbered: false,
        record: "leak_file",
        times: &[(
            "CreationTime",
            "leak_file_created",
            "WebCache LeakFiles CreationTime",
        )],
    },
    TableKind {
        name: "Partitions",
        numbered: false,
        record: "partition",
        times: &[(
            "LastScavengeTime",
            "partition_last_scavenge",
            "WebCache Partitions LastScavengeTime",
        )],
    },
    TableKind {
        name: "PartitionsEx",
        numbered: false,
        record: "partition",
        times: &[(
            "LastScavengeTime",
            "partition_last_scavenge",
            "WebCache Partitions LastScavengeTime",
        )],
    },
    TableKind {
        name: "BlobEntry",
        numbered: true,
        record: "blob_entry",
        times: &[(
            "ModifiedTime",
            "blob_modified",
            "WebCache BlobEntry ModifiedTime",
        )],
    },
    TableKind {
        name: "AppCacheEntry",
        numbered: true,
        record: "app_cache_entry",
        times: &[
            (
                "ExpiryTime",
                "app_cache_entry_expires",
                "WebCache AppCacheEntry ExpiryTime",
            ),
            (
                "ModifiedTime",
                "app_cache_entry_modified",
                "WebCache AppCacheEntry ModifiedTime",
            ),
            (
                "PostCheckTime",
                "app_cache_entry_post_check",
                "WebCache AppCacheEntry PostCheckTime",
            ),
        ],
    },
    TableKind {
        name: "AppCacheEntryEx",
        numbered: true,
        record: "app_cache_entry",
        times: &[
            (
                "ExpiryTime",
                "app_cache_entry_expires",
                "WebCache AppCacheEntry ExpiryTime",
            ),
            (
                "ModifiedTime",
                "app_cache_entry_modified",
                "WebCache AppCacheEntry ModifiedTime",
            ),
            (
                "PostCheckTime",
                "app_cache_entry_post_check",
                "WebCache AppCacheEntry PostCheckTime",
            ),
        ],
    },
    TableKind {
        name: "AppCache",
        numbered: true,
        record: "app_cache",
        times: &[(
            "AccessTime",
            "app_cache_accessed",
            "WebCache AppCache AccessTime",
        )],
    },
    TableKind {
        name: "AppCacheEx",
        numbered: true,
        record: "app_cache",
        times: &[(
            "AccessTime",
            "app_cache_accessed",
            "WebCache AppCache AccessTime",
        )],
    },
    TableKind {
        name: "DependencyEntry",
        numbered: true,
        record: "dependency_entry",
        times: &[(
            "ModifiedTime",
            "dependency_modified",
            "WebCache DependencyEntry ModifiedTime",
        )],
    },
    TableKind {
        name: "DependencyEntryEx",
        numbered: true,
        record: "dependency_entry",
        times: &[(
            "ModifiedTime",
            "dependency_modified",
            "WebCache DependencyEntry ModifiedTime",
        )],
    },
];

/// HstsEntryEx is listed apart: its `Expires` is not marked a FILETIME in
/// esedb-kb, so it is checked against the samples (docs/webcache.md).
pub const HSTS: TableKind = TableKind {
    name: "HstsEntryEx",
    numbered: true,
    record: "hsts_entry",
    times: &[
        ("Expires", "hsts_expires", "WebCache HstsEntryEx Expires"),
        (
            "LastTimeUsed",
            "hsts_last_used",
            "WebCache HstsEntryEx LastTimeUsed",
        ),
    ],
};

/// Every event kind this module writes.
pub fn event_kinds() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    for k in TABLE_KINDS.iter().chain(std::iter::once(&HSTS)) {
        for t in k.times {
            if !v.contains(&t.1) {
                v.push(t.1);
            }
        }
        if !v.contains(&k.record) {
            v.push(k.record);
        }
    }
    v
}

/// The kind of a table and, for a numbered one, its number.
pub fn table_kind(name: &str) -> Option<(&'static TableKind, Option<i64>)> {
    let (stem, n) = match name.rsplit_once('_') {
        Some((s, d)) if !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) => {
            (s, d.parse::<i64>().ok())
        }
        _ => (name, None),
    };
    TABLE_KINDS
        .iter()
        .chain(std::iter::once(&HSTS))
        .find(|k| k.name.eq_ignore_ascii_case(stem) && k.numbered == n.is_some())
        .map(|k| (k, n))
}

// ---------------------------------------------------------------- names --

fn base_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

/// `WebCacheVNN.dat`: the ESE instance's base name `VNN` when so named.
fn instance(rel: &str) -> Option<String> {
    let n = base_name(rel).to_ascii_lowercase();
    let v = n.strip_prefix("webcache")?.strip_suffix(".dat")?;
    (v.len() == 3 && v.starts_with('v') && v[1..].bytes().all(|c| c.is_ascii_digit()))
        .then(|| v.to_string())
}

/// Named like a WebCache database (`WebCacheV01.dat`, `WebCacheV24.dat`).
pub fn is_database_name(rel: &str) -> bool {
    instance(rel).is_some()
}

/// What an ESE file of a WebCache instance (base name `V01`, `V24`) is, and
/// the instance, from its name: as for SRUM (`crate::srum::sidecar_kind`),
/// Microsoft's "Extensible Storage Engine Files" names `V01.log`,
/// `V01tmp.log`, `V01XXXXX.log` (`.jtx`), `V01resXXXXX.jrs`, `V01.chk`
/// (`.jcp`) and the flush map `WebCacheV01.jfm`.
pub fn sidecar_kind(rel: &str) -> Option<(&'static str, String)> {
    let name = base_name(rel).to_ascii_lowercase();
    if let Some(v) = name
        .strip_prefix("webcache")
        .and_then(|s| s.strip_suffix(".jfm"))
    {
        if v.len() == 3 && v.starts_with('v') && v[1..].bytes().all(|c| c.is_ascii_digit()) {
            return Some(("ESE flush map", v.to_string()));
        }
        return None;
    }
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.len() < 3 || !stem.starts_with('v') || !stem[1..3].bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let (inst, rest) = stem.split_at(3);
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit());
    let what = match ext {
        "chk" | "jcp" if rest.is_empty() => "ESE checkpoint file",
        "log" | "jtx" if rest.is_empty() => "ESE transaction log",
        "log" | "jtx" if rest == "tmp" => "ESE temporary transaction log",
        "log" | "jtx" if (rest.len() == 5 || rest.len() == 8) && hex(rest) => "ESE transaction log",
        "jrs"
            if rest
                .strip_prefix("res")
                .is_some_and(|n| n.len() == 5 && hex(n)) =>
        {
            "ESE reserved transaction log"
        }
        _ => return None,
    };
    Some((what, inst.to_string()))
}

/// Each WebCache database with the ESE files of its instance in the same
/// folder.
pub fn pair(found: &[crate::discover::Discovered]) -> BTreeMap<usize, Vec<usize>> {
    use crate::discover::Kind;
    let mut out = BTreeMap::new();
    for (i, d) in found.iter().enumerate() {
        if d.kind != Kind::File || crate::discover::has_partial_copy_marker(&d.rel) {
            continue;
        }
        let Some(inst) = instance(&d.rel) else {
            continue;
        };
        let dir = crate::srum::parent(&d.rel);
        let mut members: Vec<usize> = found
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.kind == Kind::File
                    && crate::srum::parent(&s.rel).eq_ignore_ascii_case(dir)
                    && sidecar_kind(&s.rel).is_some_and(|(_, v)| v == inst)
            })
            .map(|(k, _)| k)
            .collect();
        if members.is_empty() {
            continue;
        }
        members.sort_by(|&a, &b| found[a].rel.cmp(&found[b].rel));
        out.insert(i, members);
    }
    out
}

/// A WebCache database: a `Containers` table with `ContainerId`, `Name`
/// and `Directory`.
pub fn is_webcache(db: &ese::Database) -> bool {
    db.table(CONTAINERS).is_some_and(|t| {
        ["ContainerId", "Name", "Directory"]
            .iter()
            .all(|c| t.column_index(c).is_some())
    })
}

// --------------------------------------------------------------- values --

/// Binary columns that hold text: HTTP headers (UTF-8, esedb-kb) and a
/// cookie's name and value (UTF-8 with a trailing NUL, as Plaso reads them).
fn text_column(record: &str, col: &str) -> bool {
    matches!(col, "RequestHeaders" | "ResponseHeaders")
        || (record == "cookie" && matches!(col, "Name" | "Value"))
}

fn column_value(record: &str, col: &str, v: &ese::Value, out: &mut Map<String, Value>) {
    if let ese::Value::Binary(b) = v {
        if text_column(record, col) {
            match std::str::from_utf8(b) {
                Ok(s) => {
                    out.insert(col.into(), json!(s.trim_end_matches('\0')));
                }
                Err(_) => {
                    out.insert(col.into(), json_value(v));
                    out.insert(format!("{col}_not_utf8"), json!(true));
                }
            }
            return;
        }
    }
    out.insert(col.into(), json_value(v));
}

/// What a FILETIME column holds, for the body.
fn time_note(n: i64, field: &'static str) -> Value {
    match n {
        0 => json!("unset"),
        NEVER => json!("never"),
        _ => match TimeField::from_filetime(n as u64, field).value {
            Some(v) => json!(v),
            None => json!(format!("invalid: {n}")),
        },
    }
}

// -------------------------------------------------------------- decoding --

fn is_state_problem(p: &str) -> bool {
    p.starts_with("dirty shutdown: ") || p.starts_with("database state ")
}

/// The page numbers a reader problem names ("page 379: block 2: ...",
/// "table X, record on page 12: ...").
fn pages_named(problem: &str) -> Vec<u32> {
    let mut out = Vec::new();
    let mut rest = problem;
    while let Some(i) = rest.find("page ") {
        rest = &rest[i + 5..];
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(n) = digits.parse() {
            out.push(n);
        }
    }
    out
}

fn damage<S: Sink>(em: &mut Emitter<'_, S>, what: &str, problems: &[String]) -> io::Result<u64> {
    for p in problems.iter().take(MAX_PROBLEMS_PER_TABLE) {
        em.error(
            Severity::Error,
            "decode",
            "webcache.damaged",
            format!("{what}: {p}"),
            None,
        )?;
    }
    if problems.len() > MAX_PROBLEMS_PER_TABLE {
        em.error(
            Severity::Error,
            "decode",
            "webcache.damaged",
            format!(
                "{what}: {} more problem(s) of the same kind not listed",
                problems.len() - MAX_PROBLEMS_PER_TABLE
            ),
            None,
        )?;
    }
    Ok(problems.len() as u64)
}

struct Container {
    name: Option<String>,
    directory: Option<String>,
}

/// Read one WebCache database (checked with [`is_webcache`]).
pub fn decode<S: Sink>(
    db: &ese::Database,
    sidecars: &[String],
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let h = &db.header;
    em.stats.format = format!(
        "ESE database, format 0x{:x} revision 0x{:x}, {} KiB pages",
        h.format_version,
        h.format_revision,
        h.page_size / 1024
    );
    let header_problems: Vec<String> = db
        .problems
        .iter()
        .filter(|p| !is_state_problem(p))
        .cloned()
        .collect();
    if h.state != ese::DatabaseState::CleanShutdown {
        let logs = if sidecars.is_empty() {
            "no ESE log file was collected beside it".to_string()
        } else {
            format!(
                "{} ESE file(s) collected beside it, not read: {}",
                sidecars.len(),
                sidecars.join(", ")
            )
        };
        em.error(
            Severity::Warning,
            "read",
            "webcache.dirty_database",
            format!(
                "database state {:?}: changes still only in its transaction logs are missing, because WLP reads the database as collected and does not replay ESE logs; {logs}",
                h.state
            ),
            None,
        )?;
    }
    let mut damaged = damage(em, "database", &header_problems)?;

    // ---- the containers, for the names of Container_N and CookieEntryEx_N ----
    let mut containers: BTreeMap<i64, Container> = BTreeMap::new();
    {
        let t = db.table(CONTAINERS).expect("checked by the caller");
        let rows = db
            .rows(CONTAINERS)
            .map_err(|e| io::Error::other(e.to_string()))?;
        for row in rows {
            let Some(id) = row.get(t, "ContainerId").and_then(ese::Value::as_i64) else {
                continue;
            };
            let text = |c: &str| match row.get(t, c) {
                Some(ese::Value::Text(s)) => Some(s.clone()),
                _ => None,
            };
            containers.entry(id).or_insert(Container {
                name: text("Name"),
                directory: text("Directory"),
            });
        }
    }

    let mut tables = Vec::new();
    for t in &db.tables {
        if t.name.starts_with("MSys") {
            continue;
        }
        let mut rows = db
            .rows(&t.name)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let Some((kind, number)) = table_kind(&t.name) else {
            let n = (&mut rows).count() as u64;
            damaged += damage(em, &format!("table {}", t.name), rows.problems())?;
            tables.push(json!({
                "name": t.name, "kind": null, "rows": n, "timelined": false,
                "reason": "not a WebCache table WLP knows the times of",
            }));
            continue;
        };
        // a time column is read only when it is a 64-bit integer, as the
        // tables of every sample database have it
        let times: Vec<(usize, &str, &'static str, &'static str)> = kind
            .times
            .iter()
            .filter_map(|&(col, ek, field)| {
                let i = t.column_index(col)?;
                (t.columns[i].column_type == ese::ColumnType::LongLong)
                    .then_some((i, col, ek, field))
            })
            .collect();
        let missing_cols: Vec<&str> = kind
            .times
            .iter()
            .filter(|(c, _, _)| !times.iter().any(|x| x.1 == *c))
            .map(|x| x.0)
            .collect();
        let container = (kind.name == "Container" || kind.name == "CookieEntryEx")
            .then_some(number)
            .flatten();
        let named = container.and_then(|n| containers.get(&n));
        let no_time_field: &'static str = kind.times.first().map_or("WebCache", |t| t.2);
        let (mut n_rows, mut n_events, mut n_never) = (0u64, 0u64, 0u64);
        // pages the reader found damaged (a checksum mismatch, a record it
        // could not fully read): the rows still read from them carry a note
        let (mut seen, mut bad_pages) = (0usize, std::collections::BTreeSet::new());
        while let Some(row) = rows.next() {
            for p in &rows.problems()[seen..] {
                bad_pages.extend(pages_named(p));
            }
            seen = rows.problems().len();
            let notes: Vec<String> = if bad_pages.contains(&row.page) {
                vec![format!(
                    "page {} of this table is damaged (see errors.jsonl); values read from it may be wrong",
                    row.page
                )]
            } else {
                Vec::new()
            };
            let ordinal = n_rows;
            n_rows += 1;
            let mut cols = Map::new();
            for (c, v) in t.columns.iter().zip(&row.values) {
                column_value(kind.record, &c.name, v, &mut cols);
            }
            let mut set: Vec<(i64, &str, &'static str, &'static str)> = Vec::new();
            for &(i, col, ek, field) in &times {
                if let Some(ese::Value::I64(n)) = row.values.get(i) {
                    cols.insert(format!("{col}_utc"), time_note(*n, field));
                    if *n == NEVER {
                        n_never += 1;
                    }
                    if *n != 0 && *n != NEVER {
                        set.push((*n, col, ek, field));
                    }
                }
            }
            let mut b = Map::new();
            b.insert("record".into(), json!(kind.record));
            b.insert("event".into(), Value::Null);
            b.insert("table".into(), json!(t.name));
            if let Some(n) = container {
                b.insert("container_id".into(), json!(n));
                b.insert(
                    "container_name".into(),
                    json!(named.and_then(|c| c.name.clone())),
                );
                b.insert(
                    "container_directory".into(),
                    json!(named.and_then(|c| c.directory.clone())),
                );
            }
            b.insert("columns".into(), Value::Object(cols));
            let mut loc = Map::new();
            loc.insert("table".into(), json!(t.name));
            loc.insert("row".into(), json!(ordinal));
            loc.insert("page".into(), json!(row.page));
            let body = Value::Object(b);
            if set.is_empty() {
                em.event(
                    TimeField::missing("no time column of this row is set", no_time_field),
                    loc,
                    kind.record,
                    body,
                    notes,
                )?;
                n_events += 1;
                continue;
            }
            for (n, col, ek, field) in set {
                let mut b2 = body.clone();
                b2["event"] = json!(col);
                em.event(
                    TimeField::from_filetime(n as u64, field),
                    loc.clone(),
                    ek,
                    b2,
                    notes.clone(),
                )?;
                n_events += 1;
            }
        }
        em.stats.records += n_rows;
        let p = damage(em, &format!("table {}", t.name), rows.problems())?;
        damaged += p;
        let mut info = json!({
            "name": t.name,
            "kind": kind.record,
            "rows": n_rows,
            "events": n_events,
            "timelined": true,
            "never_values": n_never,
            "damage_reports": p,
        });
        if let Some(n) = container {
            info["container_id"] = json!(n);
            info["container_name"] = json!(named.and_then(|c| c.name.clone()));
        }
        if !missing_cols.is_empty() {
            info["time_columns_absent"] = json!(missing_cols);
        }
        tables.push(info);
    }
    em.stats.webcache = Some(json!({
        "decoder": crate::srum::DECODER,
        "ese": {
            "format_version": format!("0x{:x}", h.format_version),
            "format_revision": format!("0x{:x}", h.format_revision),
            "page_size": h.page_size,
            "pages": db.page_count(),
            "state": format!("{:?}", h.state),
            "header_from_shadow_copy": h.from_shadow,
            "repair_count": h.repair_count,
            "windows_version": format!("{}.{}.{}", h.windows_version.0, h.windows_version.1, h.windows_version.2),
        },
        "ese_files_beside_it": sidecars,
        "log_replay": "not done: the database is read as collected",
        "containers": containers.len(),
        "tables": tables,
        "damage_reports": damaged,
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn damaged_pages() {
        assert_eq!(
            pages_named("page 379: block 2: XOR checksum mismatch: stored 0x1, computed 0x2"),
            vec![379]
        );
        assert_eq!(
            pages_named("table C, record on page 12: tag 3 runs past the page"),
            vec![12]
        );
        assert_eq!(pages_named("page 5 holds page number 6"), vec![5]);
        assert!(pages_named("outside the database's 198 pages").is_empty());
    }

    #[test]
    fn names() {
        assert!(is_database_name("u/WebCache/WebCacheV01.dat"));
        assert!(is_database_name("WEBCACHEV24.DAT"));
        assert!(!is_database_name("WebCacheV1.dat"));
        assert!(!is_database_name("SRUDB.dat"));
        let k = |s: &str| sidecar_kind(s).map(|(w, v)| format!("{w}/{v}"));
        assert_eq!(k("a/V01.log").as_deref(), Some("ESE transaction log/v01"));
        assert_eq!(
            k("a/V0100209.log").as_deref(),
            Some("ESE transaction log/v01")
        );
        assert_eq!(
            k("V01tmp.log").as_deref(),
            Some("ESE temporary transaction log/v01")
        );
        assert_eq!(
            k("V01res00001.jrs").as_deref(),
            Some("ESE reserved transaction log/v01")
        );
        assert_eq!(k("V01.chk").as_deref(), Some("ESE checkpoint file/v01"));
        assert_eq!(k("WebCacheV01.jfm").as_deref(), Some("ESE flush map/v01"));
        assert_eq!(k("V24.log").as_deref(), Some("ESE transaction log/v24"));
        assert_eq!(k("SRU.log"), None);
        assert_eq!(k("V01x.log"), None);
        assert_eq!(k("V01.dat"), None);
    }

    #[test]
    fn kinds() {
        let k = |s: &str| table_kind(s).map(|(k, n)| (k.record, n));
        assert_eq!(k("Containers"), Some(("containers", None)));
        assert_eq!(k("Container_12"), Some(("container_entry", Some(12))));
        assert_eq!(k("Container"), None);
        assert_eq!(k("CookieEntryEx_3"), Some(("cookie", Some(3))));
        assert_eq!(k("PartitionsEx"), Some(("partition", None)));
        assert_eq!(k("AppCacheEntryEx_7"), Some(("app_cache_entry", Some(7))));
        assert_eq!(k("AppCacheEx_7"), Some(("app_cache", Some(7))));
        assert_eq!(k("HstsEntryEx_4"), Some(("hsts_entry", Some(4))));
        assert_eq!(k("LeakFiles"), Some(("leak_file", None)));
        assert_eq!(k("Something_1"), None);
        let all = event_kinds();
        assert!(all.contains(&"entry_accessed") && all.contains(&"container_entry"));
    }

    #[test]
    fn values() {
        let mut m = Map::new();
        column_value(
            "cookie",
            "Name",
            &ese::Value::Binary(b"sid\0".to_vec()),
            &mut m,
        );
        column_value(
            "container_entry",
            "ResponseHeaders",
            &ese::Value::Binary(vec![0xff, 0x41]),
            &mut m,
        );
        column_value(
            "container_entry",
            "Group",
            &ese::Value::Binary(vec![1, 2]),
            &mut m,
        );
        assert_eq!(m["Name"], json!("sid"));
        assert_eq!(m["ResponseHeaders"], json!("ff41"));
        assert_eq!(m["ResponseHeaders_not_utf8"], json!(true));
        assert_eq!(m["Group"], json!("0102"));
        assert_eq!(time_note(0, "f"), json!("unset"));
        assert_eq!(time_note(NEVER, "f"), json!("never"));
        assert_eq!(time_note(-5, "f"), json!("invalid: -5"));
        assert_eq!(
            time_note(131_769_938_800_000_000, "f"),
            json!("2018-07-25T12:04:40.0000000Z")
        );
    }
}
