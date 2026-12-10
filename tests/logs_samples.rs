//! PCA, SetupAPI, Windows Firewall log, PowerShell transcript and Defender
//! DetectionHistory tests on the pinned public samples
//! (tests/fixtures/logs-samples.lock: Plaso's test data, the DFIR Artifact
//! Museum, and Plaso's SYSTEM test hive in `zone/` for the time zone).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The comparison with Plaso is
//! tools/export-eval/plaso_compare.py; the second reference is the
//! `sootmark-winlogs` and `sootmark-defender` crates, compared here.

mod common;
use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const SYSTEM: &str = "zone/SYSTEM";

fn tree() -> PathBuf {
    let p = std::env::var_os("WLP_LOGS_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-logs"));
    assert!(
        p.join(SYSTEM).is_file(),
        "log samples missing in {}: run scripts/fetch-samples.sh .samples-logs tests/fixtures/logs-samples.lock",
        p.display()
    );
    p
}

const LOG_ARTIFACTS: [&str; 5] = [
    "pca",
    "setupapi",
    "firewall_log",
    "powershell_transcript",
    "defender_detection",
];

fn by_kind(events: &[Value]) -> BTreeMap<String, u64> {
    let mut m = BTreeMap::new();
    for e in events {
        let a = e["source"]["artifact"].as_str().unwrap();
        if !LOG_ARTIFACTS.contains(&a) {
            continue;
        }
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

#[test]
#[ignore = "needs the log samples (scripts/fetch-samples.sh .samples-logs tests/fixtures/logs-samples.lock)"]
fn public_log_samples_decode_with_exact_counts_and_converted_times() {
    let t = tree();
    let before = snapshot(&t);
    let out = tmp("logs-samples").join("out");
    let o = run(&t, &out, &["--evidence-instance", "logs-samples"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["files_discovered"], 30);
    assert_eq!(m["totals"]["error_lines"], 0);
    assert_eq!(m["totals"]["warning_lines"], 0);
    assert_eq!(m["time_zone"]["status"], "derived");
    let events = lines(&out.join("timeline.jsonl"));
    // Every local time is converted with the SYSTEM hive's zone (US Eastern).
    assert_eq!(
        by_kind(&events),
        want(&[
            ("defender_detection/initial_detection/valid", 15),
            ("defender_detection/last_status_change/valid", 17),
            ("defender_detection/remediation/valid", 15),
            ("defender_detection/tracking_start/valid", 30),
            ("firewall_log/connection/valid", 15),
            ("pca/app_launch/valid", 59),
            ("pca/general_db/valid", 179),
            ("powershell_transcript/command_start/valid", 2),
            ("powershell_transcript/transcript_end/valid", 1),
            ("powershell_transcript/transcript_start/valid", 2),
            ("setupapi/boot_session/valid", 20),
            ("setupapi/section_end/valid", 261),
            ("setupapi/section_start/valid", 261),
        ])
    );
    // One converted time read back by hand: windows_firewall.log's first
    // record, 2005-04-11 08:05:57 local, is 12:05:57 UTC in US daylight time.
    let fw = events
        .iter()
        .find(|e| e["source"]["relative_path"] == "plaso/firewall/windows_firewall.log")
        .unwrap();
    assert_eq!(fw["time"]["value"], "2005-04-11T12:05:57.0000000Z");
    assert_eq!(fw["time"]["raw"], "2005-04-11 08:05:57");
    assert_eq!(fw["time"]["local"]["utc_offset"], "-04:00");
    assert_eq!(fw["time"]["local"]["daylight_saving"], true);
    assert_eq!(fw["time"]["local"]["zone"], "Eastern Standard Time");
    // Each file's decoder statistics count what was converted.
    let f = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == "plaso/setupapi/setupapi.dev.log")
        .unwrap();
    assert_eq!(f["details"]["local_times_converted"], 400);
    assert!(f["details"]["local_times_not_converted"].is_null());
    // The PCA databases from the museum are UTF-16LE without a byte order mark.
    let f = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == "museum/pca-win11/PcaGeneralDb1.txt")
        .unwrap();
    assert_eq!(
        f["details"]["format"],
        "PcaGeneralDb, UTF-16LE without byte order mark"
    );
    // The pivots: every PCA launch-dictionary entry, every transcript start
    // and command start, and every firewall log line, and nothing else.
    let rows_of = |pivot: &str, rule: &str| {
        lines(&out.join(format!("pivots/{pivot}.jsonl")))
            .iter()
            .filter(|r| r["rules"].as_array().unwrap().iter().any(|x| x == rule))
            .count()
    };
    assert_eq!(rows_of("execution", "execution.pca_app_launch"), 59);
    assert_eq!(rows_of("powershell", "powershell.transcript_command"), 4);
    assert_eq!(rows_of("network", "network.firewall_log_connection"), 15);
    for (p, n) in [("execution", 59), ("powershell", 4), ("network", 15)] {
        let all = lines(&out.join(format!("pivots/{p}.jsonl"))).len();
        assert_eq!(all, n, "{p}: rows from other rules");
    }
    // A second run writes the same timeline.
    let out2 = tmp("logs-samples-2").join("out");
    let o = run(&t, &out2, &["--evidence-instance", "logs-samples"]);
    assert_eq!(code(&o), 0);
    assert_eq!(
        fs::read(out.join("timeline.jsonl")).unwrap(),
        fs::read(out2.join("timeline.jsonl")).unwrap()
    );
}

fn copy_tree(from: &Path, to: &Path, skip: &str) {
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let p = e.path();
        let rel = p.strip_prefix(from).unwrap();
        if rel.to_string_lossy() == skip {
            continue;
        }
        let dst = to.join(rel);
        if p.is_dir() {
            fs::create_dir_all(&dst).unwrap();
            copy_tree(&p, &dst, "");
        } else {
            fs::copy(&p, &dst).unwrap();
        }
    }
}

#[test]
#[ignore = "needs the log samples (scripts/fetch-samples.sh .samples-logs tests/fixtures/logs-samples.lock)"]
fn without_a_system_hive_local_times_stay_local_and_out_of_the_exports() {
    let t = tree();
    let root = tmp("logs-no-zone");
    let input = root.join("in");
    fs::create_dir_all(&input).unwrap();
    copy_tree(&t, &input, "zone");
    let out = root.join("out");
    let o = run(&input, &out, &["--bodyfile"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(m["time_zone"]["status"], "not_found");
    let events = lines(&out.join("timeline.jsonl"));
    let k = by_kind(&events);
    assert_eq!(k["setupapi/section_start/local"], 261);
    assert_eq!(k["setupapi/boot_session/local"], 20);
    assert_eq!(k["firewall_log/connection/local"], 15);
    assert_eq!(k["powershell_transcript/transcript_start/local"], 2);
    assert!(!k.keys().any(|k| (k.starts_with("setupapi")
        || k.starts_with("firewall")
        || k.starts_with("powershell"))
        && !k.ends_with("/local")));
    let local = events
        .iter()
        .filter(|e| e["time"]["status"] == "local")
        .count() as u64;
    assert_eq!(local, 261 * 2 + 20 + 15 + 5);
    let e = events
        .iter()
        .find(|e| e["source"]["relative_path"] == "plaso/firewall/windows_firewall.log")
        .unwrap();
    assert_eq!(e["time"]["raw"], "2005-04-11 08:05:57");
    assert!(e["time"]["value"].is_null());
    assert!(e["time"]["reason"]
        .as_str()
        .unwrap()
        .starts_with("local time, not converted to UTC: no SYSTEM hive"));
    // Neither export has a row for them, and both say how many were left out.
    let rows = fs::read_to_string(out.join("timeline.l2t.csv"))
        .unwrap()
        .lines()
        .count() as u64
        - 1;
    assert_eq!(rows, events.len() as u64 - local);
    for ex in ["timeline.l2t.csv", "timeline.body"] {
        let x = &m["exports"][ex];
        assert_eq!(x["skipped"]["local_time_not_converted"], local, "{ex}: {x}");
    }
}

/// An ISO 8601 rendering without the trailing `Z`: the crates write local
/// (zone-less) times without one.
fn bare(s: Option<String>) -> String {
    s.map(|s| s.trim_end_matches('Z').to_string())
        .unwrap_or_else(|| "-".into())
}

/// The time WLP read, as the wall clock the file holds (local logs) or the
/// UTC text (PCA, Defender), without `Z`.
fn wlp_time(e: &Value) -> String {
    let t = &e["time"];
    if let Some(w) = t["local"]["wall_clock"].as_str() {
        return w.to_string();
    }
    bare(t["value"].as_str().map(str::to_string))
}

fn s(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(x) => x.clone(),
        other => other.to_string(),
    }
}

/// Each side's items per file, as comparable strings; the tally of equal
/// and differing items is checked against the documented outcome.
#[test]
#[ignore = "needs the log samples (scripts/fetch-samples.sh .samples-logs tests/fixtures/logs-samples.lock)"]
fn second_reference_sootmark_crates_agree() {
    let t = tree();
    let out = tmp("logs-ref").join("out");
    let o = run(&t, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let events = lines(&out.join("timeline.jsonl"));
    let mut wlp: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut refs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for e in &events {
        let rel = e["source"]["relative_path"].as_str().unwrap().to_string();
        let a = e["source"]["artifact"].as_str().unwrap();
        if !LOG_ARTIFACTS.contains(&a) {
            continue;
        }
        let b = &e[a];
        let item = match (a, b["kind"].as_str().unwrap()) {
            ("pca", "app_launch") => format!("{} {}", s(&b["path"]), wlp_time(e)),
            ("pca", "general_db") => format!(
                "{} {} {} {} {}",
                wlp_time(e),
                s(&b["run_status"]),
                s(&b["path"]),
                s(&b["program_id"]),
                s(&b["exit_code"])
            ),
            ("setupapi", "section_start") => format!(
                "{} start {} {}",
                s(&b["title"]),
                wlp_time(e),
                s(&b["exit_status"])
            ),
            ("setupapi", "section_end") => format!(
                "{} end {} {}",
                s(&b["title"]),
                wlp_time(e),
                s(&b["exit_status"])
            ),
            ("firewall_log", _) => format!(
                "{} {} {} {}",
                wlp_time(e),
                s(&b["record"]["action"]),
                s(&b["record"]["src_ip"]),
                s(&b["record"]["dst_port"])
            ),
            ("powershell_transcript", k) => format!("{k} {}", wlp_time(e)),
            // Tagged with the resource, to pick the last one below.
            ("defender_detection", k) => format!(
                "{k} {} @{:04}",
                wlp_time(e),
                b["resource"].as_u64().unwrap_or(0)
            ),
            _ => continue,
        };
        wlp.entry(rel).or_default().push(item);
    }
    let mut problems: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for e in walk(&t) {
        let rel = e
            .strip_prefix(&t)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let data = fs::read(&e).unwrap();
        let name = rel.rsplit('/').next().unwrap().to_ascii_lowercase();
        let items = refs.entry(rel.clone()).or_default();
        let mut probs = Vec::new();
        if name == "pcaapplaunchdic.txt" {
            let p = winlogs::pca::launches(&data);
            for l in &p.entries {
                items.push(format!("{} {}", l.program, bare(l.last_run.to_iso8601())));
            }
            probs = p.problems;
        } else if name.starts_with("pcageneraldb") {
            let p = winlogs::pca::general(&data);
            for l in &p.entries {
                items.push(format!(
                    "{} {} {} {} {}",
                    bare(l.time.to_iso8601()),
                    l.run_status,
                    l.program,
                    l.program_id,
                    l.exit_code
                ));
            }
            probs = p.problems;
        } else if rel.contains("setupapi") {
            let p = winlogs::setupapi::read(&data);
            for sec in &p.entries {
                let st = sec.exit_status.clone().unwrap_or_default();
                if let Some(x) = sec.start {
                    items.push(format!("{} start {} {st}", sec.title, bare(x.to_iso8601())));
                }
                if let Some(x) = sec.end {
                    items.push(format!("{} end {} {st}", sec.title, bare(x.to_iso8601())));
                }
            }
            probs = p.problems;
        } else if rel.contains("firewall") {
            let p = winlogs::w3c::read(&data);
            for en in &p.entries {
                let f = |k: &str| {
                    en.fields
                        .iter()
                        .find(|(n, _)| n == k)
                        .map(|(_, v)| if v == "-" { String::new() } else { v.clone() })
                        .unwrap_or_default()
                };
                items.push(format!(
                    "{} {} {} {}",
                    bare(en.time.and_then(|x| x.to_iso8601())),
                    f("action"),
                    f("src-ip"),
                    f("dst-port")
                ));
            }
            probs = p.problems;
        } else if rel.contains("transcript") {
            let p = winlogs::transcript::read(&data);
            if let Some(x) = p.start {
                items.push(format!("transcript_start {}", bare(x.to_iso8601())));
            }
            // A block's time is the transcript's start or the last command
            // start before it: each change after the start is a command start.
            let mut prev = p.start.and_then(|x| x.to_iso8601());
            for b in &p.blocks {
                let t = b.time.and_then(|x| x.to_iso8601());
                if t != prev {
                    items.push(format!("command_start {}", bare(t.clone())));
                    prev = t;
                }
            }
            if let Some(x) = p.end {
                items.push(format!("transcript_end {}", bare(x.to_iso8601())));
            }
            probs = p.problems;
        } else if rel.contains("defender") {
            match defender::read(&data) {
                Ok(d) => {
                    for (k, x) in [
                        ("last_status_change", d.status_changed),
                        ("initial_detection", d.initial_detection),
                        ("remediation", d.remediation),
                        ("tracking_start", d.start_time()),
                    ] {
                        if let Some(x) = x {
                            items.push(format!("{k} {}", bare(x.to_iso8601())));
                        }
                    }
                    probs = d.problems;
                }
                Err(why) => probs.push(why.to_string()),
            }
        }
        if !probs.is_empty() {
            problems.insert(rel, probs);
        }
    }
    let mut tally: BTreeMap<String, u64> = BTreeMap::new();
    let mut diffs: Vec<String> = Vec::new();
    for (rel, r) in &refs {
        if rel.starts_with("zone/") {
            continue;
        }
        let mut w = wlp.get(rel).cloned().unwrap_or_default();
        let mut r = r.clone();
        let art = rel.split('/').nth(1).unwrap_or("").to_string();
        if rel.contains("defender") {
            // The crate keeps one value per time (the last resource that has
            // it); WLP writes one event per resource. Compare WLP's last.
            let mut last: BTreeMap<String, (String, String)> = BTreeMap::new();
            for x in &w {
                let (item, res) = x.rsplit_once(" @").unwrap();
                let k = item.split(' ').next().unwrap().to_string();
                let e = last.entry(k).or_insert((res.to_string(), item.to_string()));
                if res >= e.0.as_str() {
                    *e = (res.to_string(), item.to_string());
                }
            }
            let n = w.len() - last.len();
            *tally
                .entry("defender:wlp_earlier_resource_times".into())
                .or_default() += n as u64;
            w = last.into_values().map(|(_, item)| item).collect();
        }
        w.sort();
        r.sort();
        let wc: std::collections::BTreeMap<&String, usize> =
            w.iter().fold(BTreeMap::new(), |mut m, x| {
                *m.entry(x).or_default() += 1;
                m
            });
        let rc: std::collections::BTreeMap<&String, usize> =
            r.iter().fold(BTreeMap::new(), |mut m, x| {
                *m.entry(x).or_default() += 1;
                m
            });
        for (k, n) in &wc {
            let m = rc.get(k).copied().unwrap_or(0);
            *tally.entry(format!("{art}:equal")).or_default() += (*n).min(m) as u64;
            if *n > m {
                *tally.entry(format!("{art}:only_wlp")).or_default() += (*n - m) as u64;
                diffs.push(format!("only WLP {rel}: {k}"));
            }
        }
        for (k, n) in &rc {
            let m = wc.get(k).copied().unwrap_or(0);
            if *n > m {
                *tally.entry(format!("{art}:only_crate")).or_default() += (*n - m) as u64;
                diffs.push(format!("only crate {rel}: {k}"));
            }
        }
    }
    for d in &diffs {
        eprintln!("{d}");
    }
    eprintln!("tally {tally:?}");
    eprintln!("crate problems {problems:?}");
    let expect: BTreeMap<String, u64> = serde_json::from_str(
        &fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/logs-reference-expected.json"),
        )
        .unwrap(),
    )
    .map(|v: Value| {
        // Every outcome other than equal must be explained.
        for k in v["tally"].as_object().unwrap().keys() {
            assert!(
                k.ends_with(":equal") || v["explanations"][k.as_str()].is_string(),
                "{k} is not explained"
            );
        }
        v["tally"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, n)| (k.clone(), n.as_u64().unwrap()))
            .collect()
    })
    .unwrap();
    assert_eq!(
        tally, expect,
        "see tests/fixtures/logs-reference-expected.json"
    );
}

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                v.push(p);
            }
        }
    }
    v.sort();
    v
}

/// Why the crate is a reference and not the decoder: it rolls an impossible
/// date over into a real one (30 February 2023 becomes 2 March), where WLP
/// reports the time invalid and keeps the text
/// (tests/text_logs.rs, impossible_dates_are_invalid_with_the_text_kept_never_rolled_over).
/// Needs no sample, so it is not ignored.
#[test]
fn sootmark_winlogs_rolls_an_impossible_date_over() {
    let p = winlogs::pca::launches(b"C:\\x.exe|2023-02-30 01:02:03.000\r\n");
    assert_eq!(p.entries.len(), 1, "{:?}", p.problems);
    assert_eq!(
        bare(p.entries[0].last_run.to_iso8601()),
        "2023-03-02T01:02:03.0000000"
    );
}
