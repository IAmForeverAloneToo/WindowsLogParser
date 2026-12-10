//! SRUM tests on the pinned public samples (tests/fixtures/srum-samples.lock:
//! Plaso's SRUDB.dat and the DFIR Artifact Museum's Windows 10, Windows 11
//! and Server 2022 databases, with SOFTWARE hives and ESE log files).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The value-by-value comparisons are
//! tools/srum-eval: plaso_srum.py (Plaso), dissect_srum.py (dissect.esedb)
//! and srumecmd_compare.py (SrumECmd, on Windows); tools/verify_output.py
//! checks every event's time and locator against the file.

mod common;
use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn tree() -> PathBuf {
    let p = std::env::var_os("WLP_SRUM_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-srum"));
    assert!(
        p.join("plaso/SRUDB.dat").is_file(),
        "SRUM samples missing in {}: run scripts/fetch-samples.sh .samples-srum tests/fixtures/srum-samples.lock",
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

const DFIR: &str = "DFIR_W11RATHBUN/04_Execution";

#[test]
#[ignore = "needs the SRUM samples (scripts/fetch-samples.sh .samples-srum tests/fixtures/srum-samples.lock)"]
fn public_srum_samples_decode_with_exact_counts() {
    let t = tree();
    let before = snapshot(&t);
    let base = tmp("srum-samples");
    let out = base.join("out");
    let o = run(&t, &out, &["--evidence-instance", "srum-samples"]);
    // 3: the Belkasoft SOFTWARE hive is dirty with no transaction logs
    // collected beside it (registry.dirty_hive_not_recovered)
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["files_discovered"], 33);
    let d = &m["totals"]["by_disposition"];
    assert_eq!(
        (
            &d["parsed_with_events"],
            &d["parsed_no_events"],
            &d["partial"],
            &d["unsupported"],
            &d["excluded"],
            &d["failed"]
        ),
        (
            &Value::from(11),
            &Value::from(4),
            &Value::from(1),
            &Value::from(16),
            &Value::from(1),
            &Value::from(0)
        )
    );
    assert_eq!(m["totals"]["error_lines"], 1);
    assert_eq!(m["totals"]["warning_lines"], 2);

    // ---- events per database ----
    let events = lines(&out.join("timeline.jsonl"));
    let mut per = BTreeMap::new();
    let mut kinds = BTreeMap::new();
    for e in events.iter().filter(|e| e["source"]["artifact"] == "srum") {
        *per.entry(e["source"]["relative_path"].as_str().unwrap().to_string())
            .or_insert(0u64) += 1;
        let b = &e["srum"];
        *kinds
            .entry(format!(
                "{}/{}/{}",
                b["kind"].as_str().unwrap(),
                b["event"].as_str().unwrap(),
                e["time"]["status"].as_str().unwrap()
            ))
            .or_insert(0u64) += 1;
    }
    assert_eq!(
        per,
        want(&[
            ("DFIR_W11RATHBUN/04_Execution/SRUDB.dat", 3342),
            ("plaso/SRUDB.dat", 24323),
            ("server2022-aptsimulator/sru/SRUDB.dat", 171),
            ("w10-aptsimulator/Windows/System32/sru/SRUDB.dat", 4073),
            ("w10-belkasoft/Clean/SRUDB.dat", 11170),
            ("w10-belkasoft/Dirty/SRUDB.dat", 11170),
            ("w10-rathbun/Clean/SRUDB.dat", 481),
            ("w10-rathbun/Dirty/SRUDB.dat", 481),
            ("w11-rathbun/Clean/SRUDB.dat", 3342),
        ])
    );
    assert_eq!(
        kinds,
        want(&[
            ("app_resource_usage/recorded/valid", 22632),
            ("app_timeline/EndTime/valid", 14633),
            ("app_timeline/recorded/valid", 14633),
            ("energy_estimation/recorded/valid", 1661),
            ("energy_usage/EventTimestamp/valid", 26),
            ("energy_usage/recorded/valid", 26),
            ("energy_usage_long_term/recorded/valid", 8),
            ("network_connectivity/ConnectStartTime/valid", 390),
            ("network_connectivity/recorded/valid", 390),
            ("network_usage/recorded/valid", 3198),
            ("other_provider/recorded/valid", 10),
            ("push_notification/recorded/valid", 40),
            ("vfu/EndTime/valid", 302),
            ("vfu/StartTime/valid", 302),
            ("vfu/recorded/valid", 302),
        ])
    );
    for (rel, f) in [
        ("plaso/SRUDB.dat", 24323),
        ("w10-aptsimulator/Windows/System32/sru/SRUDB.dat", 4073),
    ] {
        assert_eq!(file(&m, rel)["events"], f);
        assert_eq!(file(&m, rel)["disposition"], "parsed_with_events");
    }

    // ---- the collector's copy in SRU_Dir is byte-identical: read once ----
    let copy = file(&m, &format!("{DFIR}/SRU_Dir/SRUDB.dat"));
    assert_eq!(copy["disposition"], "excluded");
    assert!(copy["reason"]
        .as_str()
        .unwrap()
        .starts_with(&format!("byte-identical copy of {DFIR}/SRUDB.dat")));

    // ---- ESE files beside a database are named, never read ----
    let sidecars = [
        ("SRU.chk", "ESE checkpoint file"),
        ("SRU.log", "ESE transaction log"),
        ("SRU00059.log", "ESE transaction log"),
        ("SRU0005A.log", "ESE transaction log"),
        ("SRU0005B.log", "ESE transaction log"),
        ("SRUDB.jfm", "ESE flush map"),
        ("SRUres00001.jrs", "ESE reserved transaction log"),
        ("SRUtmp.log", "ESE temporary transaction log"),
    ];
    for (name, kind) in sidecars {
        let f = file(&m, &format!("{DFIR}/SRU_Dir/{name}"));
        assert_eq!(f["disposition"], "unsupported", "{name}");
        assert_eq!(
            f["reason"].as_str().unwrap(),
            format!("{kind} of {DFIR}/SRU_Dir/SRUDB.dat; WLP reads the database as collected and does not replay ESE logs, so this file is not read")
        );
    }

    // ---- dirty databases: one warning each, listing the logs collected
    // beside the database or its identical copy; never reported as damage ----
    let errors = lines(&out.join("errors.jsonl"));
    let codes: Vec<(String, String)> = errors
        .iter()
        .map(|e| {
            (
                e["code"].as_str().unwrap().to_string(),
                e["source"]["relative_path"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        codes,
        vec![
            (
                "srum.dirty_database".to_string(),
                format!("{DFIR}/SRUDB.dat")
            ),
            (
                "registry.dirty_hive_not_recovered".to_string(),
                "w10-belkasoft/Dirty/SOFTWARE".to_string()
            ),
            (
                "srum.dirty_database".to_string(),
                "w10-belkasoft/Dirty/SRUDB.dat".to_string()
            ),
        ]
    );
    let dfir_warn = errors[0]["message"].as_str().unwrap();
    assert!(dfir_warn.starts_with("database state DirtyShutdown: "));
    assert!(dfir_warn.contains("8 ESE file(s) collected beside it, not read"));
    for (name, _) in sidecars {
        assert!(
            dfir_warn.contains(&format!("{DFIR}/SRU_Dir/{name}")),
            "{name}"
        );
    }
    assert!(errors[2]["message"]
        .as_str()
        .unwrap()
        .ends_with("no ESE log file was collected beside it"));

    // ---- which SOFTWARE hive names each database's users ----
    let sw = |rel: &str| file(&m, rel)["details"]["srum"]["software_hive"].clone();
    for (rel, hive, basis) in [
        (
            "DFIR_W11RATHBUN/04_Execution/SRUDB.dat",
            "DFIR_W11RATHBUN/02_Registry/SOFTWARE",
            "the SOFTWARE hive of the same collection",
        ),
        (
            "w10-aptsimulator/Windows/System32/sru/SRUDB.dat",
            "w10-aptsimulator/Windows/System32/config/SOFTWARE",
            "the SOFTWARE hive of the same Windows installation",
        ),
        (
            "w10-belkasoft/Dirty/SRUDB.dat",
            "w10-belkasoft/Dirty/SOFTWARE",
            "the SOFTWARE hive in the same directory",
        ),
    ] {
        let s = sw(rel);
        assert_eq!(s["relative_path"], hive, "{rel}");
        assert_eq!(s["basis"], basis, "{rel}");
    }
    let unpaired = sw("plaso/SRUDB.dat");
    assert!(unpaired["relative_path"].is_null());
    assert!(unpaired["reason"]
        .as_str()
        .unwrap()
        .starts_with("3 SOFTWARE hives were decoded and none is tied to this database"));
    // user names come only from a paired hive
    let mut named = BTreeMap::new();
    for e in events.iter().filter(|e| e["source"]["artifact"] == "srum") {
        if e["srum"]["user_name"].is_string() {
            *named
                .entry(e["source"]["relative_path"].as_str().unwrap().to_string())
                .or_insert(0u64) += 1;
        }
    }
    assert_eq!(
        named,
        want(&[
            ("DFIR_W11RATHBUN/04_Execution/SRUDB.dat", 2009),
            ("w10-aptsimulator/Windows/System32/sru/SRUDB.dat", 3721),
            ("w10-belkasoft/Dirty/SRUDB.dat", 10265),
        ])
    );

    // ---- network pivot rows: every network usage record and connection
    // start, no other ----
    let rows_of = |rule: &str| {
        lines(&out.join("pivots/network.jsonl"))
            .iter()
            .filter(|r| r["rules"].as_array().unwrap().iter().any(|x| x == rule))
            .count()
    };
    assert_eq!(rows_of("network.srum_network_usage"), 3198);
    assert_eq!(rows_of("network.srum_network_connectivity"), 390);
    assert_eq!(lines(&out.join("pivots/network.jsonl")).len(), 3198 + 390);
    assert!(lines(&out.join("pivots/execution.jsonl")).is_empty());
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
#[ignore = "needs the SRUM samples (scripts/fetch-samples.sh .samples-srum tests/fixtures/srum-samples.lock)"]
fn collector_zip_gives_the_same_srum_events_as_the_folder() {
    let t = tree();
    let base = tmp("srum-zip");
    // The collector's layout: SRUDB.dat in 04_Execution, the SRU directory
    // in SRU_Dir, SOFTWARE in 02_Registry.
    let input = base.join("DFIR_W11RATHBUN");
    let files = files_of(&t.join("DFIR_W11RATHBUN"));
    assert_eq!(files.len(), 13);
    for (rel, b) in &files {
        let p = input.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, b).unwrap();
    }
    let z = base.join("DFIR_W11RATHBUN.zip");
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
    for name in ["timeline.jsonl", "errors.jsonl", "timeline.l2t.csv"] {
        let (a, b) = (
            fs::read(od.join(name)).unwrap(),
            fs::read(oz.join(name)).unwrap(),
        );
        assert!(!a.is_empty(), "{name}");
        assert_eq!(a, b, "{name} differs between the folder and its ZIP");
    }
    let m = manifest(&oz);
    assert_eq!(file(&m, "04_Execution/SRUDB.dat")["events"], 3342);
    assert_eq!(
        file(&m, "04_Execution/SRUDB.dat")["details"]["srum"]["software_hive"]["relative_path"],
        "02_Registry/SOFTWARE"
    );
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[ignore = "needs the SRUM samples (scripts/fetch-samples.sh .samples-srum tests/fixtures/srum-samples.lock)"]
fn damaged_srum_databases_fail_or_decode_partly_without_panicking() {
    let src = fs::read(tree().join("plaso/SRUDB.dat")).unwrap();
    let n = src.len();
    let base = tmp("srum-damaged");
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
            let i = 8192 + (next() as usize) % (n - 8192);
            b[i] = next() as u8;
        }
        cases.push((format!("mutated_{k}"), b));
    }
    let mut zeroed = src.clone();
    zeroed[4096 * 2..4096 * 40].fill(0);
    cases.push(("zeroed_pages".into(), zeroed));
    for (name, b) in &cases {
        fs::create_dir_all(input.join(name)).unwrap();
        fs::write(input.join(name).join("SRUDB.dat"), b).unwrap();
    }
    let out = base.join("out");
    let started = Instant::now();
    let o = run(&input, &out, &[]);
    let took = started.elapsed();
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(took < Duration::from_secs(300), "took {took:?}");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    let errors = lines(&out.join("errors.jsonl"));
    assert!(
        errors.iter().all(|e| e["code"] != "wlp.decoder_panic"),
        "a decoder panicked"
    );
    for (name, _) in &cases {
        let rel = format!("{name}/SRUDB.dat");
        let f = file(&m, &rel);
        let disp = f["disposition"].as_str().unwrap();
        assert!(
            disp == "partial" || disp == "failed",
            "{rel}: {disp} ({})",
            f["reason"]
        );
        assert!(f["events"].as_u64().unwrap() < 24323, "{rel}");
        assert!(f["errors"].as_u64().unwrap() > 0, "{rel}");
        let mine: Vec<&Value> = errors
            .iter()
            .filter(|e| e["source"]["relative_path"] == rel.as_str())
            .collect();
        assert!(
            mine.iter().all(|e| {
                let c = e["code"].as_str().unwrap();
                c.starts_with("srum.") && c != "srum.dirty_database"
            }),
            "{rel}"
        );
        if disp == "failed" {
            assert_eq!(f["events"], 0, "{rel}");
        }
    }
    // the two that lose the catalog fail outright, as unreadable
    for name in ["trunc_1_1000", "zeroed_pages"] {
        let rel = format!("{name}/SRUDB.dat");
        assert_eq!(file(&m, &rel)["disposition"], "failed", "{rel}");
        assert!(errors.iter().any(
            |e| e["source"]["relative_path"] == rel.as_str() && e["code"] == "srum.unreadable"
        ));
    }
    fs::remove_dir_all(&base).unwrap();
}
