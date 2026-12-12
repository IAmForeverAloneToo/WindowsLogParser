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

/// Where the `DestList` directory entry sits in a compound file: its name is
/// UTF-16LE at the start of the 128-byte entry.
fn destlist_entry(data: &[u8]) -> usize {
    let name: Vec<u8> = "DestList"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let at: Vec<usize> = (0..data.len().saturating_sub(name.len()))
        .step_by(128)
        .filter(|&i| data[i..].starts_with(&name))
        .collect();
    assert_eq!(at.len(), 1, "one DestList directory entry");
    at[0]
}

#[test]
#[ignore = "needs the shell samples (scripts/fetch-samples.sh .samples-shell tests/fixtures/shell-samples.lock)"]
fn empty_missing_and_short_destlist_streams_are_named() {
    // The decoder gives "version 0" and no problem for all three; WLP looks
    // at the stream itself.
    let t = tree();
    let root = tmp("shell-destlist");
    let input = root.join("in");
    std::fs::create_dir_all(&input).unwrap();
    std::fs::copy(
        t.join("ez-jumplist/Win10/5f7b5f1e01b83767.automaticDestinations-ms"),
        input.join("5f7b5f1e01b83767.automaticDestinations-ms"),
    )
    .unwrap();
    let good = std::fs::read(t.join("ez-jumplist/Win10/7e4dca80246863e3.automaticDestinations-ms"))
        .unwrap();
    let at = destlist_entry(&good);
    // Renamed: no stream called DestList.
    let mut missing = good.clone();
    missing[at] = b'X';
    std::fs::write(
        input.join("1111111111111111.automaticDestinations-ms"),
        &missing,
    )
    .unwrap();
    // A 332-byte stream whose directory entry says 16 bytes.
    assert_eq!(
        u64::from_le_bytes(good[at + 120..at + 128].try_into().unwrap()),
        332
    );
    let mut short = good.clone();
    short[at + 120..at + 128].copy_from_slice(&16u64.to_le_bytes());
    std::fs::write(
        input.join("2222222222222222.automaticDestinations-ms"),
        &short,
    )
    .unwrap();

    let out = root.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    let format = |rel: &str| file(&m, rel)["details"]["format"].clone();
    assert_eq!(
        format("5f7b5f1e01b83767.automaticDestinations-ms"),
        "automatic, empty DestList"
    );
    assert_eq!(
        disposition_of(&m, "5f7b5f1e01b83767.automaticDestinations-ms"),
        "parsed_no_events"
    );
    assert_eq!(
        format("1111111111111111.automaticDestinations-ms"),
        "automatic, no DestList stream"
    );
    assert_eq!(
        format("2222222222222222.automaticDestinations-ms"),
        "automatic, DestList of 16 bytes"
    );
    let errs = lines(&out.join("errors.jsonl"));
    let codes: Vec<(String, String, String)> = errs
        .iter()
        .map(|e| {
            (
                e["source"]["relative_path"].as_str().unwrap().to_string(),
                e["severity"].as_str().unwrap().to_string(),
                e["code"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(codes.contains(&(
        "1111111111111111.automaticDestinations-ms".into(),
        "warning".into(),
        "jump_list.no_destlist".into()
    )));
    assert!(codes.contains(&(
        "2222222222222222.automaticDestinations-ms".into(),
        "error".into(),
        "jump_list.damaged".into()
    )));
    assert!(
        !codes
            .iter()
            .any(|c| c.0 == "5f7b5f1e01b83767.automaticDestinations-ms"),
        "{codes:?}"
    );
    // The shortcut streams are still read in both damaged copies.
    for rel in [
        "1111111111111111.automaticDestinations-ms",
        "2222222222222222.automaticDestinations-ms",
    ] {
        assert!(file(&m, rel)["events"].as_u64().unwrap() > 0, "{rel}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Explorer writes a custom jump list under a temporary name first
/// (`<random>.temp`, or `~RF<hex>.TMP` for a replaced one); content detection
/// reads those. One that is byte-identical to a jump list in the same folder
/// is excluded with the name of the file read; one that differs is read. A
/// collection that holds the same jump list folders twice (a copy of `Recent`
/// that includes them, and the folders again on their own) gets each file
/// read once: the second copy is excluded with the name of the first.
#[test]
#[ignore = "needs the shell samples (scripts/fetch-samples.sh .samples-shell tests/fixtures/shell-samples.lock)"]
fn temporary_custom_jump_lists_are_read_and_doubled_folders_once() {
    let t = tree();
    let root = tmp("shell-jl-copies");
    let input = root.join("in");
    let custom = t.join("ez-jumplist/dtformats/5afe4de1b92fc382.customDestinations-ms");
    let other = t.join("plaso/jumplist/368d807282ccde9d.customDestinations-ms");
    let auto = t.join("ez-jumplist/Win10/7e4dca80246863e3.automaticDestinations-ms");
    let user = input.join("Users/u");
    for top in ["RecentItems", "JumpLists"] {
        for (dir, src, name) in [
            (
                "CustomDestinations",
                &custom,
                "5afe4de1b92fc382.customDestinations-ms",
            ),
            (
                "AutomaticDestinations",
                &auto,
                "7e4dca80246863e3.automaticDestinations-ms",
            ),
        ] {
            let d = user.join(top).join(dir);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::copy(src, d.join(name)).unwrap();
        }
        // the same temporary file in both copies of the folder
        std::fs::copy(
            &custom,
            user.join(top)
                .join("CustomDestinations/ABCDEFGHIJ0123456789.temp"),
        )
        .unwrap();
    }
    let cd = user.join("JumpLists/CustomDestinations");
    std::fs::copy(
        &custom,
        cd.join("5afe4de1b92fc382.customDestinations-ms~RF1a2b3c.TMP"),
    )
    .unwrap();
    // a temporary file holding another application's list: read in full
    std::fs::copy(&other, cd.join("~RF4d5e6f.TMP")).unwrap();
    // The same jump list with one byte changed is not a copy: read in full.
    let mut changed = std::fs::read(&auto).unwrap();
    let last = changed.len() - 1;
    changed[last] ^= 0xff;
    std::fs::write(
        user.join("RecentItems/AutomaticDestinations/1111111111111111.automaticDestinations-ms"),
        &changed,
    )
    .unwrap();
    std::fs::copy(
        &auto,
        user.join("JumpLists/AutomaticDestinations/1111111111111111.automaticDestinations-ms"),
    )
    .unwrap();

    let out = root.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    let events = |rel: &str| file(&m, rel)["events"].as_u64().unwrap();
    let base_custom = "Users/u/JumpLists/CustomDestinations/5afe4de1b92fc382.customDestinations-ms";
    assert!(events(base_custom) > 0);
    let tmp_other = "Users/u/JumpLists/CustomDestinations/~RF4d5e6f.TMP";
    assert_eq!(disposition_of(&m, tmp_other), "parsed_with_events");
    assert_eq!(file(&m, tmp_other)["artifact"], "jump_list");
    assert!(events(tmp_other) > 0);
    // JumpLists sorts before RecentItems, so the JumpLists copy is read.
    for (first, second, why) in [
        (
            base_custom,
            "Users/u/RecentItems/CustomDestinations/5afe4de1b92fc382.customDestinations-ms",
            "the same jump list collected twice",
        ),
        (
            "Users/u/JumpLists/AutomaticDestinations/7e4dca80246863e3.automaticDestinations-ms",
            "Users/u/RecentItems/AutomaticDestinations/7e4dca80246863e3.automaticDestinations-ms",
            "the same jump list collected twice",
        ),
        (
            base_custom,
            "Users/u/JumpLists/CustomDestinations/ABCDEFGHIJ0123456789.temp",
            "a temporary file left in the same folder",
        ),
        (
            base_custom,
            "Users/u/JumpLists/CustomDestinations/5afe4de1b92fc382.customDestinations-ms~RF1a2b3c.TMP",
            "a temporary file left in the same folder",
        ),
        // its own folder's finished list is itself a copy: the file read is named
        (
            base_custom,
            "Users/u/RecentItems/CustomDestinations/ABCDEFGHIJ0123456789.temp",
            "",
        ),
    ] {
        assert_eq!(disposition_of(&m, first), "parsed_with_events", "{first}");
        assert_eq!(disposition_of(&m, second), "excluded", "{second}");
        assert_eq!(file(&m, second)["events"], 0, "{second}");
        assert!(file(&m, second)["sha256"].is_string(), "{second}");
        let reason = file(&m, second)["reason"].as_str().unwrap().to_string();
        assert!(
            reason.starts_with(&format!("byte-identical copy of {first} (same SHA-256), {why}")),
            "{reason}"
        );
    }
    for rel in [
        "Users/u/JumpLists/AutomaticDestinations/1111111111111111.automaticDestinations-ms",
        "Users/u/RecentItems/AutomaticDestinations/1111111111111111.automaticDestinations-ms",
    ] {
        assert_eq!(disposition_of(&m, rel), "parsed_with_events", "{rel}");
    }
    // No event in the timeline comes from an excluded copy.
    let ev = lines(&out.join("timeline.jsonl"));
    let mut from: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for e in &ev {
        from.insert(e["source"]["relative_path"].as_str().unwrap().to_string());
    }
    assert_eq!(
        from.into_iter().collect::<Vec<_>>(),
        vec![
            "Users/u/JumpLists/AutomaticDestinations/1111111111111111.automaticDestinations-ms",
            "Users/u/JumpLists/AutomaticDestinations/7e4dca80246863e3.automaticDestinations-ms",
            base_custom,
            tmp_other,
            "Users/u/RecentItems/AutomaticDestinations/1111111111111111.automaticDestinations-ms",
        ]
    );
    let _ = std::fs::remove_dir_all(&root);
}
