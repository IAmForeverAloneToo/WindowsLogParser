//! End-to-end tests on the pinned public samples (tests/fixtures/samples.lock).
//!
//! These are `#[ignore]`d so a plain `cargo test` without the samples reports
//! them as ignored, never as passed. CI fetches the samples with
//! `scripts/fetch-samples.sh` and runs them with `cargo test -- --include-ignored`,
//! where a missing sample makes them fail.

mod common;
use common::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn samples() -> PathBuf {
    let p = std::env::var_os("WLP_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples"));
    assert!(
        p.join("omerbenamram-evtx/security.evtx").is_file(),
        "samples missing in {}: run scripts/fetch-samples.sh first",
        p.display()
    );
    p
}

fn copy(src: &Path, dst: &Path) {
    fs::create_dir_all(dst.parent().unwrap()).unwrap();
    fs::copy(src, dst).unwrap();
}

const CHUNK: usize = 65536;
const HDR: usize = 4096;

/// Healthy logs, damaged copies of them and an unsupported file side by side.
fn build_mixed_tree(root: &Path) {
    let s = samples();
    let o = s.join("omerbenamram-evtx");
    copy(
        &o.join("security.evtx"),
        &root.join("WKS01/winevt/Security.evtx"),
    );
    copy(
        &s.join("python-evtx/system.evtx"),
        &root.join("WKS01/winevt/System.evtx"),
    );
    copy(
        &o.join("Application.evtx"),
        &root.join("WKS02/Logs/Application.evtx"),
    );
    copy(
        &o.join("sample_with_a_bad_chunk_magic.evtx"),
        &root.join("WKS02/Logs/Dirty.evtx"),
    );
    fs::write(
        root.join("WKS02/collection-notes.txt"),
        b"collected 2026-12-01 by IR team\n",
    )
    .unwrap();

    let sec = fs::read(o.join("security.evtx")).unwrap();
    // 1. cut off in the middle of chunk 3
    fs::create_dir_all(root.join("WKS03/damaged")).unwrap();
    fs::write(
        root.join("WKS03/damaged/Security-truncated.evtx"),
        &sec[..HDR + 3 * CHUNK + 20_000],
    )
    .unwrap();
    // 2. chunk 1's header magic overwritten
    let mut z = sec.clone();
    z[HDR + CHUNK..HDR + CHUNK + 8].copy_from_slice(b"XXXXXXXX");
    fs::write(root.join("WKS03/damaged/Security-badchunk.evtx"), &z).unwrap();
    // 3. bytes inside records of chunk 2 overwritten (record data, not headers)
    let mut c = sec.clone();
    for b in &mut c[HDR + 2 * CHUNK + 0x2000..HDR + 2 * CHUNK + 0x2400] {
        *b = 0xFF;
    }
    fs::write(root.join("WKS03/damaged/Security-corrupt-records.evtx"), &c).unwrap();
}

fn events_by_source(out: &Path) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for l in fs::read_to_string(out.join("timeline.jsonl"))
        .unwrap()
        .lines()
    {
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        m.entry(v["source"]["relative_path"].as_str().unwrap().to_string())
            .or_default()
            .push(l.to_string());
    }
    m
}

fn file<'a>(m: &'a serde_json::Value, rel: &str) -> &'a serde_json::Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap()
}

#[test]
#[ignore = "needs the pinned samples (scripts/fetch-samples.sh)"]
fn mixed_tree_healthy_files_complete_and_damage_is_located() {
    let base = tmp("mixed");
    let inp = base.join("evidence");
    build_mixed_tree(&inp);
    let before = snapshot(&inp);
    let out = base.join("out");
    let o = run(&inp, &out, &["--evidence-instance", "case-A"]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 3, "{stderr}");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(before, snapshot(&inp), "inputs unchanged");

    assert_eq!(
        disposition_of(&m, "WKS01/winevt/Security.evtx"),
        "parsed_with_events"
    );
    assert_eq!(
        disposition_of(&m, "WKS01/winevt/System.evtx"),
        "parsed_with_events"
    );
    assert_eq!(
        disposition_of(&m, "WKS02/Logs/Application.evtx"),
        "parsed_with_events"
    );
    assert_eq!(disposition_of(&m, "WKS02/Logs/Dirty.evtx"), "partial");
    assert_eq!(
        disposition_of(&m, "WKS02/collection-notes.txt"),
        "unsupported"
    );
    for d in [
        "Security-truncated.evtx",
        "Security-badchunk.evtx",
        "Security-corrupt-records.evtx",
    ] {
        assert_eq!(
            disposition_of(&m, &format!("WKS03/damaged/{d}")),
            "partial",
            "{d}"
        );
    }
    assert_eq!(file(&m, "WKS01/winevt/Security.evtx")["events"], 2261);
    assert_eq!(file(&m, "WKS01/winevt/System.evtx")["events"], 1601);
    assert_eq!(file(&m, "WKS02/Logs/Application.evtx")["events"], 6419);

    // Each healthy file's events are byte-identical to a run on that file alone.
    let ev = events_by_source(&out);
    for rel in [
        "WKS01/winevt/Security.evtx",
        "WKS01/winevt/System.evtx",
        "WKS02/Logs/Application.evtx",
    ] {
        let solo = base.join(format!("solo-{}", rel.replace('/', "_")));
        let solo_in = solo.join("evidence");
        copy(&inp.join(rel), &solo_in.join(rel));
        let o = run(
            &solo_in,
            &solo.join("out"),
            &["--evidence-instance", "case-A"],
        );
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
        let solo_ev = events_by_source(&solo.join("out"));
        assert_eq!(
            ev[rel], solo_ev[rel],
            "{rel}: events differ when damaged files are present"
        );
    }

    // Damage is reported where it is.
    let errs = lines(&out.join("errors.jsonl"));
    let errs_of = |rel: &str| -> Vec<&serde_json::Value> {
        errs.iter()
            .filter(|e| e["source"]["relative_path"] == rel && e["severity"] == "error")
            .collect()
    };
    let t = errs_of("WKS03/damaged/Security-truncated.evtx");
    assert!(!t.is_empty());
    for e in &t {
        let off = e["locator"]["file_offset"].as_u64().unwrap_or(0) as usize;
        assert!(
            off >= HDR + 3 * CHUNK,
            "truncation error located before the cut: {e}"
        );
    }
    let b = errs_of("WKS03/damaged/Security-badchunk.evtx");
    assert_eq!(b.len(), 1, "{b:?}");
    assert_eq!(b[0]["code"], "evtx.chunk_unreadable");
    assert_eq!(b[0]["locator"]["chunk_number"], 1);
    assert_eq!(b[0]["locator"]["file_offset"], (HDR + CHUNK) as u64);
    let c = errs_of("WKS03/damaged/Security-corrupt-records.evtx");
    assert!(!c.is_empty());
    for e in &c {
        assert_eq!(e["locator"]["chunk_number"], 2, "{e}");
    }
    // Records of undamaged chunks of the damaged copies are all there.
    let full: Vec<_> = ev["WKS01/winevt/Security.evtx"]
        .iter()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .collect();
    let in_chunk = |v: &Vec<serde_json::Value>, ch: u64| {
        v.iter()
            .filter(|e| e["locator"]["chunk_number"] == ch)
            .count()
    };
    let bad: Vec<_> = ev["WKS03/damaged/Security-badchunk.evtx"]
        .iter()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .collect();
    assert_eq!(in_chunk(&bad, 1), 0);
    for ch in [0u64, 2, 3, 10, 20] {
        assert_eq!(in_chunk(&bad, ch), in_chunk(&full, ch), "chunk {ch}");
    }
    let tr: Vec<_> = ev["WKS03/damaged/Security-truncated.evtx"]
        .iter()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .collect();
    for ch in [0u64, 1, 2] {
        assert_eq!(in_chunk(&tr, ch), in_chunk(&full, ch), "chunk {ch}");
    }
    assert!(in_chunk(&tr, 3) < in_chunk(&full, 3));
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[ignore = "needs the pinned samples (scripts/fetch-samples.sh)"]
fn outputs_identical_across_workers_memory_and_working_directory() {
    let base = tmp("determinism");
    let inp = base.join("evidence");
    build_mixed_tree(&inp);
    let s = samples();
    copy(
        &s.join("omerbenamram-evtx/2-system-Security-dirty.evtx"),
        &inp.join("WKS04/Security.evtx"),
    );
    copy(
        &s.join("omerbenamram-evtx/sysmon.evtx"),
        &inp.join("WKS04/Sysmon.evtx"),
    );
    // collected $MFT files alongside the logs
    copy(
        &s.join("omerbenamram-mft/samples/MFT"),
        &inp.join("WKS05/C/$MFT"),
    );
    copy(
        &s.join("omerbenamram-mft/samples/ntfs1-gen2.MFT"),
        &inp.join("WKS06/C/$MFT"),
    );

    let mut results = Vec::new();
    // (working directory, input arg, output arg, extra args)
    let variants: Vec<(PathBuf, String, &str, Vec<&str>)> = vec![
        (
            base.clone(),
            "evidence".into(),
            "out-w1",
            vec!["--workers", "1"],
        ),
        (
            base.clone(),
            "evidence".into(),
            "out-w4-spill",
            vec!["--workers", "4", "--sort-memory-mb", "1"],
        ),
        (
            base.join("evidence"),
            ".".into(),
            "../out-dot",
            vec!["--workers", "8", "--evidence-instance", "evidence"],
        ),
        (
            std::env::temp_dir(),
            inp.to_string_lossy().into_owned(),
            "",
            vec!["--workers", "3"],
        ),
    ];
    for (i, (cwd, input, out, extra)) in variants.iter().enumerate() {
        let out_path = if out.is_empty() {
            base.join("out-abs")
        } else {
            cwd.join(out)
        };
        let mut c = wlp();
        c.current_dir(cwd)
            .arg("timeline")
            .arg(input)
            .arg("--out")
            .arg(if out.is_empty() {
                out_path.clone()
            } else {
                PathBuf::from(out)
            })
            .args(extra);
        let o = c.output().unwrap();
        assert_eq!(
            code(&o),
            3,
            "variant {i}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        results.push((i, comparable_outputs(&out_path)));
    }
    let (_, first) = &results[0];
    assert_eq!(
        first.keys().cloned().collect::<Vec<_>>(),
        [
            "errors.jsonl",
            "manifest.json",
            "pivots/execution.jsonl",
            "pivots/lateral_movement.jsonl",
            "pivots/logon.jsonl",
            "pivots/network.jsonl",
            "pivots/persistence.jsonl",
            "pivots/powershell.jsonl",
            "report.md",
            "timeline.jsonl",
            "timeline.l2t.csv"
        ]
    );
    for (i, r) in &results[1..] {
        for (name, bytes) in first {
            assert!(r[name] == *bytes, "variant {i}: {name} differs");
        }
    }
    fs::remove_dir_all(&base).unwrap();
}

/// A write failure while writing timeline.jsonl itself.
#[cfg(unix)]
#[test]
#[ignore = "needs the pinned samples (scripts/fetch-samples.sh)"]
fn timeline_write_failure_is_surfaced() {
    let base = tmp("efbig-samples");
    let inp = base.join("in");
    copy(
        &samples().join("omerbenamram-evtx/security.evtx"),
        &inp.join("Security.evtx"),
    );
    let out = base.join("out");
    // 2 MiB limit: sort runs (1 MiB budget) fit, the ~7 MiB timeline does not.
    let o = std::process::Command::new("sh")
        .arg("-c")
        .arg("trap '' XFSZ; ulimit -f 4096; exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_wlp"))
        .arg("timeline")
        .arg(&inp)
        .args(["--workers", "1", "--sort-memory-mb", "1", "--out"])
        .arg(&out)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 2, "{stderr}");
    assert!(stderr.contains("timeline.jsonl"), "{stderr}");
    assert!(!stderr.contains("complete:"), "{stderr}");
    assert!(!out.join("timeline.jsonl").exists());
    assert_eq!(manifest(&out)["status"], "failed");
    fs::remove_dir_all(&base).unwrap();
}
