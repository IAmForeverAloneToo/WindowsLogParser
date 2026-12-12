//! Windows Timeline, push notification and WebCache tests on the pinned
//! public samples (tests/fixtures/winact-samples.lock: Plaso's test data, the
//! DFIR Artifact Museum's Windows 10 and 11 databases, and dissect.target's
//! test data, fetched at test time).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The value-by-value comparisons are
//! tools/winact-eval: plaso_winact.py (Plaso, event by event), dissect_winact.py
//! (dissect.esedb and dissect.database, every value) and make_synthetic.py
//! (synthetic databases and damaged WebCache copies); tools/verify_output.py
//! checks every event's time against its row.

mod common;
use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn tree() -> PathBuf {
    let p = std::env::var_os("WLP_WINACT_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-winact"));
    assert!(
        p.join("plaso/WebCacheV01.dat").is_file(),
        "samples missing in {}: run scripts/fetch-samples.sh .samples-winact tests/fixtures/winact-samples.lock",
        p.display()
    );
    p
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

fn want(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
    pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

const TL: &str = "museum/Windows/WindowsTimeline";

#[test]
#[ignore = "needs the samples (scripts/fetch-samples.sh .samples-winact tests/fixtures/winact-samples.lock)"]
fn public_samples_decode_with_exact_counts() {
    let t = tree();
    let before = snapshot(&t);
    let base = tmp("winact-samples");
    let out = base.join("out");
    let o = run(&t, &out, &["--evidence-instance", "winact-samples"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["files_discovered"], 28);
    let d = &m["totals"]["by_disposition"];
    assert_eq!(
        (
            &d["parsed_with_events"],
            &d["parsed_no_events"],
            &d["unsupported"],
            &d["failed"],
            &d["partial"]
        ),
        (
            &Value::from(15),
            &Value::from(13),
            &Value::from(0),
            &Value::from(0),
            &Value::from(0)
        )
    );
    assert_eq!(m["totals"]["error_lines"], 0);
    assert_eq!(m["totals"]["warning_lines"], 2);
    // the two Plaso WebCache databases were not shut down cleanly
    let errors = lines(&out.join("errors.jsonl"));
    let mut dirty: Vec<&str> = errors
        .iter()
        .map(|e| {
            assert_eq!(e["code"], "webcache.dirty_database");
            e["source"]["relative_path"].as_str().unwrap()
        })
        .collect();
    dirty.sort();
    assert_eq!(
        dirty,
        [
            "plaso/PartitionsEx-WebCacheV01.dat",
            "plaso/WebCacheV01_cookies.dat"
        ]
    );

    // ---- events per database ----
    let events = lines(&out.join("timeline.jsonl"));
    let mut per = BTreeMap::new();
    let mut kinds = BTreeMap::new();
    for e in &events {
        let a = e["source"]["artifact"].as_str().unwrap();
        let b = &e[a];
        *per.entry(e["source"]["relative_path"].as_str().unwrap().to_string())
            .or_insert(0u64) += 1;
        let k = if a == "webcache" {
            format!(
                "{}/{}",
                b["record"].as_str().unwrap(),
                b["event"].as_str().unwrap_or("none")
            )
        } else {
            format!(
                "{}/{}",
                b["kind"].as_str().unwrap(),
                b["sqlite_view"].as_str().unwrap()
            )
        };
        *kinds
            .entry(format!("{a}/{k}/{}", e["time"]["status"].as_str().unwrap()))
            .or_insert(0u64) += 1;
    }
    assert_eq!(
        per,
        want(&[
            ("dt/WebCacheV01.dat", 2355),
            ("dt/activitiescache_ActivitiesCache.db", 102),
            ("dt/notifications_wpndatabase.db", 250),
            (
                "museum/Windows/WindowsNotificationDB/Win10/wpndatabase.db",
                318
            ),
            (
                "museum/Windows/WindowsNotificationDB/Win11/wpndatabase.db",
                360
            ),
            (
                &format!("{TL}/Win10/APTSimulatorVM/ActivitiesCache.db"),
                181
            ),
            (
                &format!("{TL}/Win10/BelkasoftCTF_InsiderThreat/L.User/ActivitiesCache.db"),
                290
            ),
            (
                &format!("{TL}/Win10/BelkasoftCTF_InsiderThreat/L.anit.ghosh/ActivitiesCache.db"),
                197
            ),
            (&format!("{TL}/Win10/RathbunVM/ActivitiesCache.db"), 64),
            (&format!("{TL}/Win11/RathbunVM/ActivitiesCache.db"), 140),
            ("plaso/ActivitiesCache.db", 527),
            ("plaso/PartitionsEx-WebCacheV01.dat", 7871),
            ("plaso/WebCacheV01.dat", 3920),
            ("plaso/WebCacheV01_cookies.dat", 15911),
            ("plaso/wpndatabase.db", 148),
        ])
    );
    assert_eq!(
        kinds,
        want(&[
            ("webcache/app_cache/AccessTime/valid", 7),
            ("webcache/app_cache_entry/ExpiryTime/valid", 140),
            ("webcache/app_cache_entry/ModifiedTime/valid", 136),
            ("webcache/app_cache_entry/none/missing", 8),
            ("webcache/blob_entry/ModifiedTime/valid", 137),
            ("webcache/container_entry/AccessedTime/valid", 12154),
            ("webcache/container_entry/CreationTime/valid", 1379),
            ("webcache/container_entry/ExpiryTime/valid", 1548),
            ("webcache/container_entry/ModifiedTime/valid", 1534),
            ("webcache/container_entry/SyncTime/valid", 12154),
            ("webcache/containers/LastAccessTime/valid", 81),
            ("webcache/cookie/Expires/valid", 230),
            ("webcache/cookie/LastModified/valid", 230),
            ("webcache/dependency_entry/ModifiedTime/valid", 54),
            ("webcache/hsts_entry/Expires/valid", 62),
            ("webcache/hsts_entry/LastTimeUsed/valid", 62),
            ("webcache/hsts_entry/none/missing", 10),
            ("webcache/leak_file/CreationTime/valid", 71),
            ("webcache/partition/LastScavengeTime/valid", 15),
            ("webcache/partition/none/missing", 45),
            ("windows_push_notifications/handler_created/file/valid", 518),
            (
                "windows_push_notifications/handler_modified/file/valid",
                518
            ),
            (
                "windows_push_notifications/notification_arrived/file/valid",
                25
            ),
            (
                "windows_push_notifications/notification_expires/file/valid",
                15
            ),
            ("windows_timeline/activity_ended/file/valid", 185),
            ("windows_timeline/activity_ended/wal/valid", 28),
            ("windows_timeline/activity_expires/file/valid", 278),
            ("windows_timeline/activity_expires/file_and_wal/valid", 1),
            ("windows_timeline/activity_expires/wal/valid", 43),
            ("windows_timeline/activity_last_modified/file/valid", 278),
            (
                "windows_timeline/activity_last_modified/file_and_wal/valid",
                1
            ),
            ("windows_timeline/activity_last_modified/wal/valid", 43),
            (
                "windows_timeline/activity_last_modified_on_client/file/valid",
                278
            ),
            (
                "windows_timeline/activity_last_modified_on_client/file_and_wal/valid",
                1
            ),
            (
                "windows_timeline/activity_last_modified_on_client/wal/valid",
                43
            ),
            ("windows_timeline/activity_started/file/valid", 278),
            ("windows_timeline/activity_started/file_and_wal/valid", 1),
            ("windows_timeline/activity_started/wal/valid", 43),
        ])
    );

    // ---- a Windows 11 database whose schema is only in its WAL ----
    let w11 = format!("{TL}/Win11/RathbunVM/ActivitiesCache.db");
    assert!(events
        .iter()
        .filter(|e| e["source"]["relative_path"] == w11.as_str())
        .all(|e| e["locator"]["view"] == "wal"));
    let first = events
        .iter()
        .find(|e| {
            e["source"]["relative_path"] == w11.as_str()
                && e["locator"]["rowid"] == 1
                && e["windows_timeline"]["kind"] == "activity_started"
        })
        .unwrap();
    assert_eq!(first["time"]["value"], "2022-03-05T13:34:57.0000000Z");
    assert_eq!(
        first["windows_timeline"]["application"],
        "microsoft.default.default"
    );
    assert!(file(&m, &format!("{w11}-wal"))["reason"]
        .as_str()
        .unwrap()
        .starts_with(&format!("applied to {w11} on a copy")));

    // ---- Plaso's own test values ----
    // the handler times are SQLite UTC text (Plaso's test: 2020-12-11 19:09:13)
    let h = events
        .iter()
        .find(|e| {
            e["source"]["relative_path"] == "plaso/wpndatabase.db"
                && e["locator"]["table"] == "NotificationHandler"
                && e["locator"]["rowid"] == 1
                && e["windows_push_notifications"]["kind"] == "handler_created"
        })
        .unwrap();
    assert_eq!(h["time"]["raw"], "2020-12-11 19:09:13");
    assert_eq!(h["time"]["value"], "2020-12-11T19:09:13.0000000Z");
    assert_eq!(
        h["windows_push_notifications"]["PrimaryId"],
        "FamilySafety_Settings"
    );
    let c = events
        .iter()
        .find(|e| {
            e["source"]["relative_path"] == "plaso/WebCacheV01.dat"
                && e["locator"]["table"] == "Containers"
                && e["locator"]["row"] == 0
        })
        .unwrap();
    assert_eq!(c["time"]["value"], "2014-05-12T07:30:25.4861987Z");
    assert_eq!(c["webcache"]["columns"]["Name"], "Content");

    // ---- the WebCache statistics ----
    let st = &file(&m, "plaso/WebCacheV01.dat")["details"]["webcache"];
    assert_eq!(st["ese"]["page_size"], 32768);
    fs::remove_dir_all(&base).unwrap();
}

/// Every file under `root`, by `/`-separated relative path.
fn files_of(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p
                    .strip_prefix(root)
                    .unwrap()
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                files.push((rel, fs::read(&p).unwrap()));
            }
        }
    }
    files.sort();
    files
}

#[test]
#[ignore = "needs the samples (scripts/fetch-samples.sh .samples-winact tests/fixtures/winact-samples.lock)"]
fn a_zip_of_the_samples_gives_the_same_events_as_the_folder() {
    let t = tree();
    let base = tmp("winact-zip");
    let files = files_of(&t);
    assert_eq!(files.len(), 28);
    let z = base.join("winact.zip");
    let mut w = zip::ZipWriter::new(fs::File::create(&z).unwrap());
    let opts = zip::write::SimpleFileOptions::default();
    for (rel, b) in &files {
        w.start_file(rel.as_str(), opts).unwrap();
        w.write_all(b).unwrap();
    }
    w.finish().unwrap();
    let (od, oz) = (base.join("out-dir"), base.join("out-zip"));
    let instance = ["--evidence-instance", "winact"];
    assert_eq!(code(&run(&t, &od, &instance)), 0);
    let o = run(&z, &oz, &instance);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!oz.join(".wlp-work").exists());
    for name in ["timeline.jsonl", "errors.jsonl", "timeline.l2t.csv"] {
        let (a, b) = (
            fs::read(od.join(name)).unwrap(),
            fs::read(oz.join(name)).unwrap(),
        );
        assert!(!a.is_empty(), "{name}");
        assert_eq!(a, b, "{name} differs between the folder and its ZIP");
    }
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[ignore = "needs the samples (scripts/fetch-samples.sh .samples-winact tests/fixtures/winact-samples.lock)"]
fn damaged_webcache_databases_fail_or_decode_partly_without_panicking() {
    let src = fs::read(tree().join("plaso/WebCacheV01.dat")).unwrap();
    let n = src.len();
    let base = tmp("webcache-damaged");
    let input = base.join("in");
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for (num, den) in [(1usize, 1000usize), (1, 100), (1, 4), (1, 2), (9, 10)] {
        cases.push((format!("trunc_{num}_{den}"), src[..n * num / den].to_vec()));
    }
    // deterministic byte changes past the two header pages (xorshift)
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for k in 0..5 {
        let mut b = src.clone();
        for _ in 0..200 {
            let i = 65536 + (next() as usize) % (n - 65536);
            b[i] = next() as u8;
        }
        cases.push((format!("mutated_{k}"), b));
    }
    let mut zeroed = src.clone();
    zeroed[32768 * 2..32768 * 40].fill(0);
    cases.push(("zeroed_pages".into(), zeroed));
    for (name, b) in &cases {
        fs::create_dir_all(input.join(name)).unwrap();
        fs::write(input.join(name).join("WebCacheV01.dat"), b).unwrap();
    }
    let out = base.join("out");
    let started = Instant::now();
    let o = run(&input, &out, &[]);
    let took = started.elapsed();
    assert!(took < Duration::from_secs(300), "took {took:?}");
    assert!(
        code(&o) == 0 || code(&o) == 3,
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    let errors = lines(&out.join("errors.jsonl"));
    assert!(
        errors.iter().all(|e| e["code"] != "wlp.decoder_panic"),
        "a decoder panicked"
    );
    let mut damaged = 0;
    for (name, _) in &cases {
        let rel = format!("{name}/WebCacheV01.dat");
        let f = file(&m, &rel);
        let disp = f["disposition"].as_str().unwrap();
        let mine: Vec<&Value> = errors
            .iter()
            .filter(|e| e["source"]["relative_path"] == rel.as_str())
            .collect();
        assert!(
            mine.iter()
                .all(|e| e["code"].as_str().unwrap().starts_with("webcache.")),
            "{rel}"
        );
        // a byte change can land in free space and leave every row as it
        // was, and the last page any table uses is page 417 of 1,024, so
        // cutting the file in half loses nothing; any other outcome must be
        // reported
        match disp {
            "parsed_with_events" => {
                assert!(
                    name.starts_with("mutated_") || name == "trunc_1_2" || name == "trunc_9_10",
                    "{rel}"
                );
                assert_eq!(f["events"], 3920, "{rel}");
            }
            "partial" => {
                damaged += 1;
                assert!(f["errors"].as_u64().unwrap() > 0, "{rel}");
            }
            "failed" => {
                damaged += 1;
                assert_eq!(f["events"], 0, "{rel}");
            }
            other => panic!("{rel}: {other} ({})", f["reason"]),
        }
    }
    assert!(damaged >= 6, "{damaged}");
    // the two that lose the catalog fail outright, as unreadable
    for name in ["trunc_1_1000", "zeroed_pages"] {
        let rel = format!("{name}/WebCacheV01.dat");
        assert_eq!(file(&m, &rel)["disposition"], "failed", "{rel}");
        assert!(errors
            .iter()
            .any(|e| e["source"]["relative_path"] == rel.as_str()
                && e["code"] == "webcache.unreadable"));
    }
    fs::remove_dir_all(&base).unwrap();
}
