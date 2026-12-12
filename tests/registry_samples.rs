//! End-to-end registry tests on the pinned public samples
//! (tests/fixtures/registry-samples.lock, plus one EVTX sample from
//! tests/fixtures/samples.lock for the mixed tree).
//!
//! `#[ignore]`d so a plain `cargo test` without the samples reports them as
//! ignored, never as passed. CI fetches both sample sets and runs them with
//! `cargo test -- --include-ignored`, where a missing sample makes them fail.

mod common;
use common::*;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

fn dir(var: &str, default: &str, probe: &str) -> PathBuf {
    let p = std::env::var_os(var)
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(default));
    assert!(
        p.join(probe).is_file(),
        "samples missing in {}: run scripts/fetch-samples.sh first (see docs/samples.md)",
        p.display()
    );
    p
}

fn reg_samples() -> PathBuf {
    dir(
        "WLP_REGISTRY_SAMPLES",
        ".samples-registry",
        "input/yarp/NewDirtyHive1/NewDirtyHive",
    )
}

fn evtx_samples() -> PathBuf {
    dir("WLP_SAMPLES", ".samples", "omerbenamram-evtx/security.evtx")
}

fn copy(src: &Path, dst: &Path) {
    fs::create_dir_all(dst.parent().unwrap()).unwrap();
    fs::copy(src, dst).unwrap();
}

fn copy_dir(src: &Path, dst: &Path) {
    for e in fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        copy(&e.path(), &dst.join(e.file_name()));
    }
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

/// (key path, time, values) of every registry event, sorted by key path.
fn key_view(out: &Path) -> Vec<(String, Value, Value)> {
    let mut v: Vec<_> = lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["artifact"] == "registry_hive")
        .map(|e| {
            (
                e["registry"]["key_path"].as_str().unwrap().to_string(),
                e["time"].clone(),
                e["registry"]["values"].clone(),
            )
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

/// The hive Windows 10 itself recovered from NewDirtyHive1 and its logs
/// (published with yarp) must give the same keys, times and values as WLP's
/// in-memory replay of the dirty hive.
#[test]
#[ignore = "needs the pinned registry samples (scripts/fetch-samples.sh)"]
fn replay_matches_the_hive_windows_recovered() {
    let s = reg_samples();
    let base = tmp("regs-win10");
    let dirty = base.join("dirty");
    copy_dir(&s.join("input/yarp/NewDirtyHive1"), &dirty);
    let before = snapshot(&dirty);
    let out = base.join("out-dirty");
    let o = run(&dirty, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(before, snapshot(&dirty), "inputs must be unchanged");
    let m = manifest(&out);
    let h = &file(&m, "NewDirtyHive")["registry"];
    assert_eq!(h["dirty"], true);
    assert_eq!(h["image"], "recovered");
    assert_eq!(h["log_replay"], "applied", "{h}");

    let rec = base.join("recovered");
    copy(
        &s.join("reference/yarp/NewDirtyHive1/RecoveredHive_Windows10"),
        &rec.join("RecoveredHive_Windows10"),
    );
    let out2 = base.join("out-recovered");
    let o = run(&rec, &out2, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let a = key_view(&out);
    assert!(h["log_entries_applied"].as_u64().unwrap() > 0);
    assert_eq!(a, key_view(&out2));

    // and the comparison is not trivial: without its logs the hive differs
    let alone = base.join("alone");
    copy(&dirty.join("NewDirtyHive"), &alone.join("NewDirtyHive"));
    let out3 = base.join("out-alone");
    let o = run(&alone, &out3, &[]);
    assert_eq!(
        code(&o),
        3,
        "dirty and not recovered: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_ne!(a, key_view(&out3));
    fs::remove_dir_all(&base).unwrap();
}

/// EVTX, healthy and dirty hives, damaged copies, old-format logs, an orphan
/// log and an unsupported file side by side.
fn build_mixed_tree(root: &Path) {
    let s = reg_samples();
    let e = evtx_samples();
    copy(
        &e.join("omerbenamram-evtx/security.evtx"),
        &root.join("WKS01/winevt/Security.evtx"),
    );
    let single = s.join("input/regipy/single");
    copy(&single.join("SYSTEM"), &root.join("WKS01/config/SYSTEM"));
    copy(
        &single.join("SOFTWARE"),
        &root.join("WKS01/config/SOFTWARE"),
    );
    copy_dir(
        &s.join("input/regipy/transactions"),
        &root.join("WKS01/Users/u1"),
    );
    copy_dir(
        &s.join("input/yarp/NewDirtyHive1"),
        &root.join("WKS02/dirty"),
    );
    copy_dir(&s.join("input/yarp/OldDirtyHive"), &root.join("WKS02/old"));
    copy(
        &s.join("input/yarp/NewDirtyHive1/NewDirtyHive.LOG1"),
        &root.join("WKS02/orphan/SECURITY.LOG1"),
    );
    // a SYSTEM copy cut short half-way, and one with a damaged base block
    let sys = fs::read(single.join("SYSTEM")).unwrap();
    fs::create_dir_all(root.join("damaged")).unwrap();
    fs::write(root.join("damaged/SYSTEM-truncated"), &sys[..sys.len() / 2]).unwrap();
    let mut bad = sys.clone();
    bad[100] ^= 0xFF;
    fs::write(root.join("damaged/SYSTEM-badbase"), &bad).unwrap();
    fs::write(root.join("WKS01/notes.txt"), b"collected by IR team").unwrap();
}

#[test]
#[ignore = "needs the pinned registry and EVTX samples (scripts/fetch-samples.sh)"]
fn mixed_tree_with_registry_evtx_and_damage() {
    let base = tmp("regs-mixed");
    let inp = base.join("case-9");
    build_mixed_tree(&inp);
    let before = snapshot(&inp);
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 3, "{stderr}");
    assert_eq!(before, snapshot(&inp), "inputs must be unchanged");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["verification"]["inputs_unchanged"], true);
    let d = |rel: &str| file(&m, rel)["disposition"].as_str().unwrap().to_string();
    assert_eq!(d("WKS01/winevt/Security.evtx"), "parsed_with_events");
    assert_eq!(d("WKS01/config/SYSTEM"), "parsed_with_events");
    assert_eq!(d("WKS01/config/SOFTWARE"), "parsed_with_events");
    assert_eq!(
        d("WKS01/Users/u1/transactions_NTUSER.DAT"),
        "parsed_with_events"
    );
    assert_eq!(
        file(&m, "WKS01/Users/u1/transactions_NTUSER.DAT")["registry"]["log_replay"],
        "applied"
    );
    assert_eq!(
        d("WKS01/Users/u1/transactions_ntuser.dat.log1"),
        "parsed_no_events"
    );
    assert_eq!(d("WKS02/dirty/NewDirtyHive"), "parsed_with_events");
    assert_eq!(
        d("WKS02/old/OldDirtyHive"),
        "partial",
        "dirty, old-format logs not replayed"
    );
    assert_eq!(d("WKS02/old/OldDirtyHive.LOG1"), "unsupported");
    assert_eq!(d("WKS02/orphan/SECURITY.LOG1"), "unsupported");
    assert_eq!(d("WKS01/notes.txt"), "unsupported");
    assert_eq!(d("damaged/SYSTEM-truncated"), "partial");
    assert_ne!(d("damaged/SYSTEM-badbase"), "parsed_with_events");

    // every event and error carries source ID, relative path, evidence instance
    let ids: std::collections::BTreeMap<String, String> = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["source_id"].as_str().unwrap().into(),
                f["relative_path"].as_str().unwrap().into(),
            )
        })
        .collect();
    let ev = lines(&out.join("timeline.jsonl"));
    let mut kinds = std::collections::BTreeSet::new();
    for e in ev.iter().chain(lines(&out.join("errors.jsonl")).iter()) {
        let src = &e["source"];
        if src.is_null() {
            continue; // run-level line
        }
        let id = src["source_id"].as_str().unwrap();
        assert_eq!(ids[id], src["relative_path"].as_str().unwrap());
        assert_eq!(src["evidence_instance"], "case-9");
        assert!(e["locator"].is_object() || e["severity"].is_string(), "{e}");
        kinds.insert(src["artifact"].as_str().unwrap_or("").to_string());
    }
    assert!(
        kinds.contains("evtx") && kinds.contains("registry_hive"),
        "{kinds:?}"
    );
    // valid times are in non-decreasing UTC order across artifacts
    let times: Vec<&str> = ev
        .iter()
        .filter(|e| e["time"]["status"] == "valid")
        .map(|e| e["time"]["value"].as_str().unwrap())
        .collect();
    assert!(times.windows(2).all(|w| w[0] <= w[1]));

    let tz = &m["time_zone"];
    assert_eq!(tz["evidence_instance"], "case-9");
    // the three SYSTEM copies agree (regipy's SYSTEM sample is US Eastern)
    assert_eq!(tz["status"], "derived");
    assert_eq!(
        tz["settings"]["time_zone_key_name"],
        "Eastern Standard Time"
    );
    assert_eq!(tz["settings"]["utc_offset_standard"], "-05:00");
    let srcs: Vec<&str> = tz["sources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["relative_path"].as_str().unwrap())
        .collect();
    assert_eq!(
        srcs,
        [
            "WKS01/config/SYSTEM",
            "damaged/SYSTEM-badbase",
            "damaged/SYSTEM-truncated"
        ]
    );
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("## Evidence time zone"));
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[ignore = "needs the pinned registry and EVTX samples (scripts/fetch-samples.sh)"]
fn registry_outputs_identical_across_workers_memory_and_working_directory() {
    let base = tmp("regs-determinism");
    let inp = base.join("in");
    build_mixed_tree(&inp);
    copy_dir(
        &reg_samples().join("input/yarp/single"),
        &inp.join("yarp-single"),
    );
    let strip = |out: &Path| {
        let mut m = manifest(out);
        m.as_object_mut().unwrap().remove("run");
        (
            fs::read(out.join("timeline.jsonl")).unwrap(),
            fs::read(out.join("errors.jsonl")).unwrap(),
            fs::read(out.join("report.md")).unwrap().len(),
            m,
        )
    };
    let out1 = base.join("o1");
    let o = run(&inp, &out1, &["--workers", "1"]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let cwd = base.join("elsewhere");
    fs::create_dir_all(&cwd).unwrap();
    let o = wlp()
        .current_dir(&cwd)
        .args([
            "timeline",
            "../in",
            "--out",
            "../o2",
            "--workers",
            "8",
            "--sort-memory-mb",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let (t1, e1, _, m1) = strip(&out1);
    let (t2, e2, _, m2) = strip(&base.join("o2"));
    assert!(t1 == t2, "timeline differs");
    assert!(e1 == e2, "errors differ");
    assert_eq!(m1, m2);
    fs::remove_dir_all(&base).unwrap();
}

/// Plaso's NTUSER-WIN7.DAT (tests/fixtures/registry-artifact-samples.lock)
/// holds three REG_DWORD values stored with 8 bytes (`lParam` under
/// `Group Policy\History\<GUID>\0`). Each keeps all 8 bytes, as yarp reads
/// them; the decoder used to return the first 4.
#[test]
#[ignore = "needs the registry value-parser samples (scripts/fetch-samples.sh .samples-registry-artifacts tests/fixtures/registry-artifact-samples.lock)"]
fn eight_byte_dwords_keep_all_their_bytes() {
    let s = dir(
        "WLP_REGISTRY_ARTIFACT_SAMPLES",
        ".samples-registry-artifacts",
        "input/plaso/NTUSER-WIN7.DAT",
    );
    let base = tmp("reg-wide-dword");
    let inp = base.join("in");
    copy(
        &s.join("input/plaso/NTUSER-WIN7.DAT"),
        &inp.join("NTUSER-WIN7.DAT"),
    );
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let mut wide = Vec::new();
    for e in lines(&out.join("timeline.jsonl")) {
        if e["registry"]["event_type"] != "key_last_write" {
            continue;
        }
        for v in e["registry"]["values"].as_array().unwrap() {
            if (v["type_code"] == 4 || v["type_code"] == 5) && v["size"] != 4 {
                wide.push((
                    e["registry"]["key_path"].as_str().unwrap().to_string(),
                    v.clone(),
                ));
            }
        }
    }
    wide.sort_by(|a, b| a.0.cmp(&b.0));
    let keys: Vec<&str> = wide.iter().map(|(k, _)| k.as_str()).collect();
    let h = "Software\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\History\\";
    assert_eq!(
        keys,
        [
            format!("{h}{{35378EAC-683F-11D2-A89A-00C04FBBCFA2}}\\0"),
            format!("{h}{{42B5FAAE-6536-11d2-AE5A-0000F87571E3}}\\0"),
            format!("{h}{{5794DAFD-BE60-433f-88A2-1A31939AC01F}}\\0"),
        ]
    );
    for (k, v) in &wide {
        assert_eq!(v["name"], "lParam", "{k}");
        assert_eq!(v["size"], 8, "{k}");
        assert_eq!(v["data_length"], 8, "{k}");
        assert_eq!(v["data_hex"], "0000000000000000", "{k}");
        assert!(v.get("data").is_none_or(|d| d.is_null()), "{k}");
        let notes = v["notes"].to_string();
        assert!(!notes.contains("decoder returned"), "{k}: {notes}");
    }
    let _ = fs::remove_dir_all(&base);
}
