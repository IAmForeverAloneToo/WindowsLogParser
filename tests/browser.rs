//! Browser database tests on databases built at test time with the bundled
//! SQLite (rusqlite): a History with a live write-ahead log, a History with a
//! hot rollback journal, damaged databases, lone sidecars, SQLite files WLP
//! does not read, and ZIP input. They run on every platform.

mod common;
use common::*;
use rusqlite::Connection;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const HISTORY_SCHEMA: &str = "
CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR,
  visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL,
  last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY AUTOINCREMENT, url INTEGER NOT NULL,
  visit_time INTEGER NOT NULL, from_visit INTEGER, transition INTEGER DEFAULT 0 NOT NULL,
  segment_id INTEGER, visit_duration INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE filler(id INTEGER PRIMARY KEY, pad BLOB);
INSERT INTO meta VALUES('version', '70');
";

/// 2026-11-01T09:00:00Z as Chromium time (microseconds since 1601-01-01).
const T0: i64 = (1_793_523_600 + 11_644_473_600) * 1_000_000;
const PROFILE: &str = "DFIR_T_20261210/06_Browser/alice/Chrome/Default";

/// Read a file another handle holds open (Rust's default share mode on
/// Windows allows it; `fs::copy` may not).
fn copy_open(from: &Path, to: &Path) {
    fs::create_dir_all(to.parent().unwrap()).unwrap();
    fs::write(to, fs::read(from).unwrap()).unwrap();
}

fn url(c: &Connection, id: i64, u: &str, title: &str, t: i64) {
    c.execute(
        "INSERT INTO urls(id,url,title,visit_count,typed_count,last_visit_time,hidden) VALUES(?1,?2,?3,1,0,?4,0)",
        rusqlite::params![id, u, title, t],
    )
    .unwrap();
}

fn visit(c: &Connection, id: i64, url: i64, t: i64, from: i64) {
    // LINK | CHAIN_START | CHAIN_END (ui/base/page_transition_types.h)
    c.execute(
        "INSERT INTO visits(id,url,visit_time,from_visit,transition) VALUES(?1,?2,?3,?4,805306368)",
        rusqlite::params![id, url, t, from],
    )
    .unwrap();
}

/// A History whose WAL holds one committed transaction that adds visit 3,
/// deletes visit 2 and renames URL 1. Writes the database and its `-wal`
/// (and `-shm`, which WLP must not need) under `input`.
fn wal_history(work: &Path, input: &Path) -> PathBuf {
    let p = work.join("History");
    let c = Connection::open(&p).unwrap();
    c.execute_batch(HISTORY_SCHEMA).unwrap();
    let mode: String = c
        .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    c.execute_batch("PRAGMA wal_autocheckpoint=0").unwrap();
    url(&c, 1, "https://www.example.com/", "Example", T0);
    url(&c, 2, "https://www.example.org/", "Org", T0 + 1_000_000);
    visit(&c, 1, 1, T0, 0);
    visit(&c, 2, 2, T0 + 1_000_000, 1);
    // everything so far into the database file
    c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    c.execute_batch(&format!(
        "BEGIN;
         INSERT INTO visits(id,url,visit_time,from_visit,transition) VALUES(3,1,{},0,805306368);
         DELETE FROM visits WHERE id=2;
         UPDATE urls SET title='Example (renamed)' WHERE id=1;
         COMMIT;",
        T0 + 2_000_000
    ))
    .unwrap();
    let dst = input.join(PROFILE).join("History");
    for s in ["", "-wal", "-shm"] {
        copy_open(
            &PathBuf::from(format!("{}{s}", p.display())),
            &PathBuf::from(format!("{}{s}", dst.display())),
        );
    }
    drop(c);
    dst
}

/// A History in rollback-journal mode with a transaction that never
/// committed: its change already reached the database file (the page cache
/// spilled) and the hot journal holds the pages as they were.
fn journal_history(work: &Path, input: &Path) -> PathBuf {
    let p = work.join("History-j");
    let c = Connection::open(&p).unwrap();
    c.execute_batch(HISTORY_SCHEMA).unwrap();
    c.execute_batch("PRAGMA journal_mode=DELETE").unwrap();
    url(&c, 1, "https://intranet.example.com/", "Intranet", T0);
    visit(&c, 1, 1, T0, 0);
    {
        let mut st = c
            .prepare("INSERT INTO filler(id,pad) VALUES(?1, zeroblob(200))")
            .unwrap();
        c.execute_batch("BEGIN").unwrap();
        for i in 1..=2000 {
            st.execute([i]).unwrap();
        }
        c.execute_batch("COMMIT").unwrap();
    }
    c.execute_batch("PRAGMA cache_size=1; BEGIN").unwrap();
    url(
        &c,
        2,
        "https://never-committed.example.com/",
        "Uncommitted",
        T0 + 600_000_000,
    );
    visit(&c, 2, 2, T0 + 600_000_000, 1);
    c.execute_batch("UPDATE filler SET pad = zeroblob(201)")
        .unwrap();
    let dst = input.join("DFIR_T_20261210/06_Browser/bob/Edge/Profile 1/History");
    copy_open(&p, &dst);
    copy_open(
        &PathBuf::from(format!("{}-journal", p.display())),
        &PathBuf::from(format!("{}-journal", dst.display())),
    );
    c.execute_batch("ROLLBACK").unwrap();
    drop(c);
    // the premise: the uncommitted visit is in the copied file
    let uri = format!(
        "file:{}?immutable=1",
        dst.display().to_string().replace('\\', "/")
    );
    let chk = Connection::open_with_flags(
        uri,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .unwrap();
    let n: i64 = chk
        .query_row("SELECT count(*) FROM visits WHERE id=2", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        n, 1,
        "the uncommitted visit did not reach the file; the case is void"
    );
    dst
}

/// (visit_id, view, changed) of every page_visited event in one file.
fn visits_of(events: &[Value], rel_suffix: &str) -> Vec<(i64, String, bool)> {
    let mut v: Vec<(i64, String, bool)> = events
        .iter()
        .filter(|e| {
            e["source"]["relative_path"]
                .as_str()
                .unwrap()
                .ends_with(rel_suffix)
                && e["chromium_history"]["kind"] == "page_visited"
        })
        .map(|e| {
            let b = &e["chromium_history"];
            assert_eq!(b["sqlite_view"], e["locator"]["view"]);
            (
                b["visit_id"].as_i64().unwrap(),
                b["sqlite_view"].as_str().unwrap().to_string(),
                b["changed_between_views"] == true,
            )
        })
        .collect();
    v.sort();
    v
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

fn rel_of(input: &Path, p: &Path) -> String {
    p.strip_prefix(input)
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/")
}

#[test]
fn wal_and_hot_journal_are_read_as_both_views_without_touching_the_input() {
    let base = tmp("browser-views");
    let work = base.join("work");
    fs::create_dir_all(&work).unwrap();
    let input = base.join("in");
    let wal_db = wal_history(&work, &input);
    let j_db = journal_history(&work, &input);
    let before = snapshot(&input);
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&input), before, "inputs changed");
    assert!(!out.join(".wlp-work").exists(), "work copies left behind");
    let m = manifest(&out);
    assert_eq!(m["totals"]["error_lines"], 0);
    let events = lines(&out.join("timeline.jsonl"));

    // WAL: visit 1 is in both views but its joined URL title changed, so both
    // versions are on the timeline; visit 2 was deleted by the WAL; visit 3
    // exists only with the WAL applied.
    assert_eq!(
        visits_of(&events, "alice/Chrome/Default/History"),
        vec![
            (1, "file_superseded_by_wal".into(), true),
            (1, "wal".into(), true),
            (2, "file_superseded_by_wal".into(), false),
            (3, "wal".into(), false),
        ]
    );
    let titles: Vec<&str> = events
        .iter()
        .filter(|e| e["chromium_history"]["visit_id"] == 1)
        .filter_map(|e| e["chromium_history"]["title"].as_str())
        .collect();
    assert!(titles.contains(&"Example") && titles.contains(&"Example (renamed)"));
    let wal_rel = rel_of(&input, &wal_db);
    let f = file(&m, &wal_rel);
    assert_eq!(f["disposition"], "parsed_with_events");
    assert_eq!(f["details"]["sqlite"]["sidecar"]["kind"], "wal");
    assert_eq!(
        f["details"]["sqlite"]["profile"],
        serde_json::json!({"user": "alice", "browser": "Chrome", "profile": "Default", "from": "collector layout"})
    );
    let w = file(&m, &format!("{wal_rel}-wal"));
    assert!(
        w["reason"].as_str().unwrap().starts_with("applied to "),
        "{}",
        w["reason"]
    );
    assert_eq!(w["disposition"], "parsed_no_events");
    let shm = file(&m, &format!("{wal_rel}-shm"));
    assert_eq!(shm["disposition"], "parsed_no_events");
    assert!(shm["reason"]
        .as_str()
        .unwrap()
        .starts_with("shared-memory index of "));

    // Journal: visit 1 is the same either way; visit 2 is in the file alone,
    // from a transaction that never committed.
    assert_eq!(
        visits_of(&events, "bob/Edge/Profile 1/History"),
        vec![
            (1, "file_and_journal".into(), false),
            (2, "file_uncommitted".into(), false),
        ]
    );
    let j_rel = rel_of(&input, &j_db);
    assert_eq!(
        file(&m, &j_rel)["details"]["sqlite"]["sidecar"]["kind"],
        "journal"
    );

    // Same outputs with one worker and with four.
    let out1 = base.join("out1");
    let out4 = base.join("out4");
    assert_eq!(code(&run(&input, &out1, &["--workers", "1"])), 0);
    assert_eq!(code(&run(&input, &out4, &["--workers", "4"])), 0);
    assert_eq!(comparable_outputs(&out1), comparable_outputs(&out4));
    assert_eq!(snapshot(&input), before, "inputs changed");
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn zip_input_gives_the_same_events_as_the_folder() {
    let base = tmp("browser-zip");
    let work = base.join("work");
    fs::create_dir_all(&work).unwrap();
    let input = base.join("DFIR_T_20261210");
    let staged = base.join("staged");
    wal_history(&work, &staged);
    journal_history(&work, &staged);
    // the collection folder itself is the input
    fs::rename(staged.join("DFIR_T_20261210"), &input).unwrap();
    let mut files = Vec::new();
    let mut stack = vec![input.clone()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                files.push((rel_of(&input, &p), fs::read(&p).unwrap()));
            }
        }
    }
    files.sort();
    let z = base.join("DFIR_T_20261210.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&z).unwrap());
    let opts = zip::write::SimpleFileOptions::default();
    for (rel, b) in &files {
        w.start_file(rel.as_str(), opts).unwrap();
        w.write_all(b).unwrap();
    }
    w.finish().unwrap();
    let (od, oz) = (base.join("out-dir"), base.join("out-zip"));
    assert_eq!(code(&run(&input, &od, &[])), 0);
    let o = run(&z, &oz, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!oz.join(".wlp-work").exists());
    let (a, b) = (
        fs::read(od.join("timeline.jsonl")).unwrap(),
        fs::read(oz.join("timeline.jsonl")).unwrap(),
    );
    assert!(!a.is_empty());
    assert_eq!(a, b, "timeline differs between the folder and its ZIP");
    assert_eq!(
        fs::read(od.join("timeline.l2t.csv")).unwrap(),
        fs::read(oz.join("timeline.l2t.csv")).unwrap()
    );
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn damaged_databases_and_lone_sidecars_are_reported() {
    let base = tmp("browser-damaged");
    let work = base.join("work");
    fs::create_dir_all(&work).unwrap();
    let staged = base.join("staged");
    let good = wal_history(&work, &staged);
    let good_bytes = fs::read(&good).unwrap();
    let input = base.join("in");
    let put = |rel: &str, b: &[u8]| {
        let p = input.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b).unwrap();
    };
    // a History cut to its first two pages: the schema's tables are gone
    let page = u16::from_be_bytes([good_bytes[16], good_bytes[17]]) as usize;
    put("u1/Chrome/Default/History", &good_bytes[..2 * page]);
    // a History of 2,000 visits whose last page is overwritten: the visits
    // before the damaged page are read, then the query stops with an error
    let big = work.join("big");
    let c = Connection::open(&big).unwrap();
    c.execute_batch(HISTORY_SCHEMA).unwrap();
    url(&c, 1, "https://www.example.com/", "Example", T0);
    c.execute_batch("BEGIN").unwrap();
    for i in 1..=2000 {
        visit(&c, i, 1, T0 + i, 0);
    }
    c.execute_batch("COMMIT").unwrap();
    drop(c);
    let mut bad = fs::read(&big).unwrap();
    let n = bad.len();
    for b in &mut bad[n - page..] {
        *b = 0xA5;
    }
    put("u2/Chrome/Default/History", &bad);
    // the SQLite header and nothing else
    put("u3/Chrome/Default/History", &good_bytes[..100]);
    // sidecars with no database beside them
    let wal = fs::read(PathBuf::from(format!("{}-wal", good.display()))).unwrap();
    put("u4/Chrome/Default/History-wal", &wal);
    put("u4/Chrome/Default/Cookies-shm", &[0u8; 32768]);
    // a SQLite database that is no browser database WLP reads
    let other = work.join("other.sqlite");
    let c = Connection::open(&other).unwrap();
    c.execute_batch(
        "CREATE TABLE moz_formhistory(id INTEGER PRIMARY KEY, fieldname TEXT, value TEXT);",
    )
    .unwrap();
    drop(c);
    put(
        "u5/Firefox/p.default/formhistory.sqlite",
        &fs::read(&other).unwrap(),
    );

    let before = snapshot(&input);
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&input), before, "inputs changed");
    assert!(!out.join(".wlp-work").exists());
    let m = manifest(&out);
    let f = file(&m, "u1/Chrome/Default/History");
    assert_eq!(f["disposition"], "failed", "{f}");
    assert!(f["errors"].as_u64().unwrap() > 0);
    let f = file(&m, "u2/Chrome/Default/History");
    assert_eq!(f["disposition"], "partial", "{f}");
    let got = f["events"].as_u64().unwrap();
    assert!(got > 1000 && got < 2000, "{got}");
    assert_eq!(f["errors"], 1);
    let e = lines(&out.join("errors.jsonl"))
        .into_iter()
        .find(|e| e["source"]["relative_path"] == "u2/Chrome/Default/History")
        .unwrap();
    assert_eq!(e["code"], "sqlite.query_failed");
    // the visits read are the first ones, in order, with none skipped
    let ids: Vec<i64> = lines(&out.join("timeline.jsonl"))
        .iter()
        .filter(|e| e["source"]["relative_path"] == "u2/Chrome/Default/History")
        .map(|e| e["chromium_history"]["visit_id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, (1..=got as i64).collect::<Vec<_>>());
    let f = file(&m, "u3/Chrome/Default/History");
    assert_eq!(f["disposition"], "failed", "{f}");
    let f = file(&m, "u4/Chrome/Default/History-wal");
    assert_eq!(f["disposition"], "unsupported");
    assert!(f["reason"]
        .as_str()
        .unwrap()
        .starts_with("SQLite write-ahead log with no database"));
    let f = file(&m, "u4/Chrome/Default/Cookies-shm");
    assert_eq!(f["disposition"], "unsupported");
    assert!(f["reason"]
        .as_str()
        .unwrap()
        .starts_with("SQLite shared-memory index"));
    let f = file(&m, "u5/Firefox/p.default/formhistory.sqlite");
    assert_eq!(f["disposition"], "unsupported");
    assert!(f["reason"]
        .as_str()
        .unwrap()
        .contains("tables: moz_formhistory"));
    // every error names its file, and errors.jsonl agrees with the manifest
    let errs = lines(&out.join("errors.jsonl"));
    let mut per: BTreeMap<String, u64> = BTreeMap::new();
    for e in &errs {
        if let Some(r) = e["source"]["relative_path"].as_str() {
            *per.entry(r.to_string()).or_default() += 1;
        }
    }
    for f in m["files"].as_array().unwrap() {
        let r = f["relative_path"].as_str().unwrap();
        assert_eq!(
            per.get(r).copied().unwrap_or(0),
            f["errors"].as_u64().unwrap(),
            "{r}"
        );
    }
    fs::remove_dir_all(&base).unwrap();
}
