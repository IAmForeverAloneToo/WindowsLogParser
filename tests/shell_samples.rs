//! Prefetch, LNK, jump list and Recycle Bin tests on the pinned public samples
//! (tests/fixtures/shell-samples.lock: Plaso's test data and Eric Zimmerman's
//! Prefetch, Lnk, JumpList and RBCmd test files).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. The comparisons with the public
//! references are tools/export-eval/plaso_compare.py (Plaso) and
//! tools/shell-eval/ez_compare.py (PECmd, LECmd, JLECmd, RBCmd).

mod common;
use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const DEVENV: &str = "ez-prefetch/Win10/DEVENV.EXE-854D7862.pf";

fn tree() -> PathBuf {
    let p = std::env::var_os("WLP_SHELL_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-shell"));
    assert!(
        p.join(DEVENV).is_file(),
        "shell samples missing in {}: run scripts/fetch-samples.sh .samples-shell tests/fixtures/shell-samples.lock",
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

#[test]
#[ignore = "needs the shell samples (scripts/fetch-samples.sh .samples-shell tests/fixtures/shell-samples.lock)"]
fn public_samples_decode_with_exact_counts_and_deterministically() {
    let t = tree();
    let before = snapshot(&t);
    let root = tmp("shell-samples");
    let out = root.join("out");
    let o = run(&t, &out, &["--evidence-instance", "shell-samples"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["files_discovered"], 1101);
    assert_eq!(m["totals"]["events"], 6169);
    assert_eq!(m["totals"]["error_lines"], 0);
    assert_eq!(m["totals"]["warning_lines"], 0);
    let d = &m["totals"]["by_disposition"];
    assert_eq!(d["parsed_with_events"], 1096);
    assert_eq!(d["parsed_no_events"], 2);
    assert_eq!(d["unsupported"], 3);
    assert_eq!(d["failed"], 0);
    assert_eq!(d["partial"], 0);

    // Files and events per artifact, and events per kind.
    let mut files: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    for f in m["files"].as_array().unwrap() {
        let a = f["artifact"].as_str().unwrap_or("-").to_string();
        let e = files.entry(a.clone()).or_default();
        e.0 += 1;
        e.1 += f["events"].as_u64().unwrap();
        if let Some(k) = f["details"]["events_by_kind"].as_object() {
            for (k, v) in k {
                *kinds.entry(format!("{a}/{k}")).or_default() += v.as_u64().unwrap();
            }
        }
    }
    let want_files: BTreeMap<String, (u64, u64)> = [
        ("-", (3, 0)),
        ("jump_list", (14, 378)),
        ("lnk", (1003, 5568)),
        ("prefetch", (63, 199)),
        ("recycle_bin", (18, 24)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    assert_eq!(files, want_files);
    let want_kinds: BTreeMap<String, u64> = [
        ("jump_list/destlist_entry", 40),
        ("jump_list/destlist_tracker_created", 35),
        ("jump_list/shell_item_times", 123),
        ("jump_list/target_times", 124),
        ("jump_list/tracker_created", 56),
        ("lnk/shell_item_times", 3285),
        ("lnk/target_times", 1691),
        ("lnk/tracker_created", 592),
        ("prefetch/run", 124),
        ("prefetch/volume_created", 75),
        ("recycle_bin/deleted", 24),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    assert_eq!(kinds, want_kinds);

    // A Windows 10 MAM-compressed Prefetch file: eight run times and its volume.
    let f = file(&m, DEVENV);
    assert_eq!(f["details"]["format"], "SCCA version 30, MAM compressed");
    assert_eq!(f["details"]["events_by_kind"]["run"], 8);
    assert_eq!(f["details"]["events_by_kind"]["volume_created"], 1);
    assert_eq!(f["last_event_time"], "2016-01-13T16:50:34.6578416Z");
    // Named .pf but not a Prefetch file; and one without a usable name.
    assert_eq!(
        file(&m, "ez-prefetch/Bad/notAPrefetch.pf")["disposition"],
        "unsupported"
    );
    assert_eq!(
        file(&m, "plaso/prefetch/mam_compressed.bin")["disposition"],
        "unsupported"
    );

    // The six shell items whose extension block WLP re-read (sootmark-shell
    // 0.3.0 looks for it in the wrong place; docs/shell-artifacts.md).
    let ev = lines(&out.join("timeline.jsonl"));
    let reread: Vec<&Value> = ev
        .iter()
        .filter(|e| {
            e["notes"].as_array().is_some_and(|n| {
                n.iter()
                    .any(|n| n.as_str().unwrap().starts_with("re-read by WLP"))
            })
        })
        .collect();
    assert_eq!(reread.len(), 6);
    for e in &reread {
        let p = e["source"]["relative_path"].as_str().unwrap();
        assert!(
            p == "ez-lnk/Misc/native.xp.15.test" || p == "ez-lnk/Misc/native.xp.16.test",
            "{p}"
        );
    }

    // Every Prefetch run time is a row of the execution pivot.
    let exec = lines(&out.join("pivots/execution.jsonl"));
    let prefetch_rows = exec
        .iter()
        .filter(|r| r.to_string().contains("execution.prefetch_run"))
        .count();
    assert_eq!(prefetch_rows, 124);

    // Same output with one worker as with four.
    let out1 = root.join("out1");
    let o = run(
        &t,
        &out1,
        &["--evidence-instance", "shell-samples", "--workers", "1"],
    );
    assert_eq!(code(&o), 0);
    let out4 = root.join("out4");
    let o = run(
        &t,
        &out4,
        &["--evidence-instance", "shell-samples", "--workers", "4"],
    );
    assert_eq!(code(&o), 0);
    assert_eq!(comparable_outputs(&out1), comparable_outputs(&out4));
    assert_eq!(comparable_outputs(&out), comparable_outputs(&out1));
    let _ = std::fs::remove_dir_all(&root);
}
