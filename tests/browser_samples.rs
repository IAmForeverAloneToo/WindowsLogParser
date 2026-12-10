//! Browser database tests on the pinned public samples
//! (tests/fixtures/browser-samples.lock: Plaso's Chrome and Firefox test data
//! and Hindsight's Chrome History files and synthetic Firefox profile).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The comparisons with Plaso and
//! Hindsight are tools/browser-eval/plaso_browser.py and hindsight_browser.py;
//! the row-by-row read-back with Python's own sqlite3 is tools/verify_output.py.

mod common;
use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn tree() -> PathBuf {
    let p = std::env::var_os("WLP_BROWSER_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-browser"));
    assert!(
        p.join("plaso/chrome/History").is_file(),
        "browser samples missing in {}: run scripts/fetch-samples.sh .samples-browser tests/fixtures/browser-samples.lock",
        p.display()
    );
    p
}

const BROWSER_ARTIFACTS: [&str; 7] = [
    "chromium_history",
    "chromium_cookies",
    "chromium_autofill",
    "chromium_extension_activity",
    "firefox_places",
    "firefox_cookies",
    "firefox_downloads",
];

fn by_kind(events: &[Value]) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    for e in events {
        let a = e["source"]["artifact"].as_str().unwrap();
        assert!(BROWSER_ARTIFACTS.contains(&a), "{a}");
        let k = format!(
            "{a}/{}/{}",
            e[a]["kind"].as_str().unwrap(),
            e["time"]["status"].as_str().unwrap()
        );
        *m.entry(k).or_default() += 1;
    }
    m
}

fn want(pairs: &[(&str, u64)]) -> BTreeMap<String, u64> {
    pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

fn first<'a>(events: &'a [Value], rel: &str, pred: impl Fn(&Value) -> bool) -> &'a Value {
    events
        .iter()
        .find(|e| e["source"]["relative_path"] == rel && pred(e))
        .unwrap_or_else(|| panic!("no matching event in {rel}"))
}

#[test]
#[ignore = "needs the browser samples (scripts/fetch-samples.sh .samples-browser tests/fixtures/browser-samples.lock)"]
fn public_browser_samples_decode_with_exact_counts() {
    let t = tree();
    let before = snapshot(&t);
    let base = tmp("browser-samples");
    let out = base.join("out");
    let o = run(&t, &out, &["--evidence-instance", "browser-samples"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    assert!(!out.join(".wlp-work").exists(), "work copies left behind");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["files_discovered"], 24);
    assert_eq!(m["totals"]["by_disposition"]["parsed_with_events"], 22);
    assert_eq!(m["totals"]["by_disposition"]["unsupported"], 2);
    assert_eq!(m["totals"]["error_lines"], 0);
    assert_eq!(m["totals"]["warning_lines"], 0);
    // Hindsight's form history and permissions databases are SQLite that WLP
    // does not read; they are named as such rather than skipped silently.
    for rel in [
        "hindsight/firefox/formhistory.sqlite",
        "hindsight/firefox/permissions.sqlite",
    ] {
        let f = file(&m, rel);
        assert_eq!(f["disposition"], "unsupported");
        assert!(f["reason"]
            .as_str()
            .unwrap()
            .starts_with("SQLite database whose tables match none"));
    }
    let events = lines(&out.join("timeline.jsonl"));
    assert_eq!(events.len(), 2908);
    assert_eq!(
        by_kind(&events),
        want(&[
            ("chromium_autofill/autofill_created/valid", 3),
            ("chromium_autofill/autofill_last_used/valid", 3),
            ("chromium_cookies/cookie_created/valid", 565),
            ("chromium_cookies/cookie_expires/valid", 565),
            ("chromium_cookies/cookie_last_accessed/valid", 565),
            ("chromium_extension_activity/extension_activity/valid", 56),
            ("chromium_history/download_finished/valid", 10),
            ("chromium_history/download_started/valid", 16),
            ("chromium_history/page_visited/valid", 368),
            ("firefox_cookies/cookie_created/valid", 105),
            ("firefox_cookies/cookie_expires/valid", 104),
            ("firefox_cookies/cookie_last_accessed/valid", 105),
            ("firefox_downloads/download_finished/valid", 1),
            ("firefox_downloads/download_started/valid", 1),
            ("firefox_places/bookmark_added/valid", 138),
            ("firefox_places/bookmark_annotation_added/valid", 14),
            ("firefox_places/bookmark_annotation_modified/valid", 7),
            ("firefox_places/bookmark_modified/valid", 138),
            ("firefox_places/download_finished/valid", 8),
            ("firefox_places/download_started/valid", 9),
            ("firefox_places/page_visited/valid", 127),
        ])
    );
    // No sidecar files in the samples, so every row comes from the file view.
    assert!(events.iter().all(|e| e["locator"]["view"] == "file"));

    // Values Plaso's own tests assert for the same files
    // (tests/parsers/sqlite_plugins/chrome_history.py and firefox_history.py
    // at the pinned commit): the first visit and first download of the
    // Chrome History file, and the first Firefox visit.
    let v = first(&events, "plaso/chrome/History", |e| {
        e["chromium_history"]["kind"] == "page_visited"
    });
    assert_eq!(v["time"]["value"], "2011-04-07T12:03:11.0000000Z");
    assert_eq!(
        v["chromium_history"]["url"],
        "http://start.ubuntu.com/10.04/Google/"
    );
    assert_eq!(v["chromium_history"]["title"], "Ubuntu Start Page");
    assert_eq!(v["chromium_history"]["visit_count"], 4);
    assert_eq!(v["chromium_history"]["visit_source"], 3);
    let d = first(&events, "plaso/chrome/History", |e| {
        e["chromium_history"]["kind"] == "download_started"
    });
    assert_eq!(d["time"]["value"], "2011-05-23T08:35:30.0000000Z");
    assert_eq!(
        d["time"]["field"],
        "Chromium downloads.start_time (time_t, schema before 27)"
    );
    assert_eq!(
        d["chromium_history"]["full_path"],
        "/home/john/Downloads/funcats_scr.exe"
    );
    assert_eq!(d["chromium_history"]["total_bytes"], 1132155);
    let f = first(&events, "plaso/firefox/places.sqlite", |e| {
        e["firefox_places"]["kind"] == "page_visited"
    });
    assert_eq!(f["time"]["value"], "2011-07-01T11:16:21.3719350Z");
    assert_eq!(f["firefox_places"]["url"], "http://news.google.com/");
    assert_eq!(f["firefox_places"]["visit_type"], 2);
    assert_eq!(f["firefox_places"]["visit_type_name"], "TYPED");

    // Each file's statistics name the database and the schema version read.
    let h = file(&m, "plaso/chrome/History");
    assert_eq!(h["details"]["sqlite"]["database"], "ChromiumHistory");
    assert_eq!(h["details"]["sqlite"]["chromium_meta_version"], "20");
    assert_eq!(h["details"]["sqlite"]["records"]["visit"]["file"], 69);

    // Pivots: every download start, from all three download sources, and nothing else.
    let net = lines(&out.join("pivots/network.jsonl"));
    let mut rules: BTreeMap<String, u64> = BTreeMap::new();
    for r in &net {
        for id in r["rules"].as_array().unwrap() {
            *rules.entry(id.as_str().unwrap().to_string()).or_default() += 1;
        }
    }
    assert_eq!(
        rules,
        want(&[
            ("network.browser_download_chromium", 16),
            ("network.browser_download_firefox", 9),
            ("network.browser_download_firefox_legacy", 1),
        ])
    );
    for p in [
        "execution",
        "logon",
        "persistence",
        "lateral_movement",
        "powershell",
    ] {
        assert!(
            lines(&out.join(format!("pivots/{p}.jsonl"))).is_empty(),
            "{p}"
        );
    }

    // A second run with one worker writes the same outputs.
    let out2 = base.join("out2");
    let o = run(
        &t,
        &out2,
        &["--evidence-instance", "browser-samples", "--workers", "1"],
    );
    assert_eq!(code(&o), 0);
    assert_eq!(comparable_outputs(&out), comparable_outputs(&out2));
    fs::remove_dir_all(&base).unwrap();
}
