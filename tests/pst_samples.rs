//! Outlook PST/OST tests on the pinned public stores
//! (tests/fixtures/pst-samples.lock) and on damaged copies of them made by
//! tools/pst-eval/mutate.py.
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples, writes the damaged tree and runs them with
//! `--include-ignored`, where a missing tree makes them fail. The
//! value-by-value comparisons are tools/pst-eval: compare.py against libpff
//! (pypff) and lspst_compare.py against libpst; tools/verify_output.py checks
//! every event against its file and body.

mod common;
use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn tree(var: &str, dir: &str, probe: &str, how: &str) -> PathBuf {
    let p = std::env::var_os(var)
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(dir));
    assert!(p.join(probe).is_file(), "{how} (looked in {})", p.display());
    p
}

fn samples() -> PathBuf {
    tree(
        "WLP_PST_SAMPLES",
        ".samples-pst",
        "go-enron.pst",
        "PST samples missing: run scripts/fetch-samples.sh .samples-pst tests/fixtures/pst-samples.lock",
    )
}

fn mutated() -> PathBuf {
    tree(
        "WLP_PST_MUTATED",
        ".samples-pst-mutated",
        "edge/wip-encrypted.pst",
        "damaged PST tree missing: run python -I tools/pst-eval/mutate.py .samples-pst .samples-pst-mutated 12",
    )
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

#[test]
#[ignore = "needs the PST samples (scripts/fetch-samples.sh .samples-pst tests/fixtures/pst-samples.lock)"]
fn public_pst_and_ost_samples_decode_with_exact_counts() {
    let t = samples();
    let before = snapshot(&t);
    let base = tmp("pst-samples");
    let out = base.join("out");
    let o = run(&t, &out, &["--evidence-instance", "pst-samples"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["files_discovered"], 10);
    assert_eq!(m["totals"]["by_disposition"]["parsed_with_events"], 9);
    assert_eq!(m["totals"]["by_disposition"]["parsed_no_events"], 1);
    assert_eq!(m["totals"]["events"], 10758);
    assert_eq!(m["totals"]["error_lines"], 0);
    assert_eq!(m["totals"]["warning_lines"], 0);

    // (file, events, messages, attachments, recipients, folders, format, encoding)
    let expect = [
        (
            "go-32-bit.pst",
            6,
            1,
            0,
            7,
            5,
            "PST (ANSI, wVer 14)",
            "permute",
        ),
        (
            "go-enron.pst",
            8712,
            2178,
            168,
            4029,
            22,
            "PST (Unicode, wVer 23)",
            "permute",
        ),
        (
            "jl-dist-list.pst",
            16,
            4,
            2,
            0,
            24,
            "PST (Unicode, wVer 23)",
            "permute",
        ),
        (
            "jl-example-2013.ost",
            9,
            3,
            0,
            3,
            46,
            "OST (Unicode with 4 KiB pages, wVer 36)",
            "none",
        ),
        (
            "jl-passworded.pst",
            10,
            3,
            0,
            0,
            24,
            "PST (Unicode, wVer 23)",
            "permute",
        ),
        (
            "ms-Empty.pst",
            0,
            0,
            0,
            0,
            6,
            "PST (Unicode, wVer 23)",
            "permute",
        ),
        (
            "pe-enron.pst",
            284,
            71,
            70,
            127,
            11,
            "PST (Unicode, wVer 23)",
            "permute",
        ),
        (
            "pe-test.ost",
            887,
            183,
            34,
            26,
            57,
            "OST (Unicode with 4 KiB pages, wVer 36)",
            "none",
        ),
        (
            "pe-testpdf.ost",
            806,
            162,
            12,
            2,
            53,
            "OST (Unicode with 4 KiB pages, wVer 36)",
            "none",
        ),
        (
            "tika-testPST.pst",
            28,
            7,
            1,
            8,
            7,
            "PST (Unicode, wVer 23)",
            "permute",
        ),
    ];
    for (rel, events, msgs, atts, rcps, folders, format, enc) in expect {
        let f = file(&m, rel);
        let p = &f["details"]["pst"];
        assert_eq!(f["artifact"], "outlook_pst", "{rel}");
        assert_eq!(f["events"], events, "{rel}");
        assert_eq!(f["details"]["format"], format, "{rel}");
        assert_eq!(p["encoding"], enc, "{rel}");
        assert_eq!(p["messages_read"], msgs, "{rel}");
        assert_eq!(p["messages_failed"], 0, "{rel}");
        assert_eq!(p["messages_without_folder"], 0, "{rel}");
        assert_eq!(p["attachments"], atts, "{rel}");
        assert_eq!(p["recipients"], rcps, "{rel}");
        assert_eq!(p["folders_named"], folders, "{rel}");
    }
    // PidTagPstPassword: java-libpst's PasswordTest says passworded.pst is
    // protected and dist-list.pst is not; an OST's value is not a password.
    let pw = |rel: &str| file(&m, rel)["details"]["pst"].clone();
    assert_eq!(pw("jl-passworded.pst")["password_protected"], true);
    assert_eq!(pw("jl-passworded.pst")["password_property"], "0xE61EB50F");
    assert_eq!(pw("jl-dist-list.pst")["password_protected"], false);
    assert_eq!(pw("pe-test.ost")["password_protected"], Value::Null);
    assert_eq!(pw("pe-test.ost")["password_property"], "0xFFFFFFFF");
    assert_eq!(file(&m, "ms-Empty.pst")["disposition"], "parsed_no_events");

    let events = lines(&out.join("timeline.jsonl"));
    let mut kinds = BTreeMap::new();
    for e in &events {
        *kinds
            .entry(format!(
                "{}/{}",
                e["outlook_pst"]["kind"].as_str().unwrap(),
                e["time"]["status"].as_str().unwrap()
            ))
            .or_insert(0u64) += 1;
    }
    assert_eq!(
        kinds,
        want(&[
            ("appointment_end/valid", 331),
            ("appointment_start/valid", 331),
            ("created/valid", 2612),
            ("delivered/valid", 2610),
            ("modified/valid", 2264),
            ("submitted/valid", 2610),
        ])
    );

    // java-libpst's Version36Test: in example-2013.ost the folder 8578
    // (0x2182) holds 2 messages, one of them 2097284 (0x200084).
    let ost: Vec<&Value> = events
        .iter()
        .filter(|e| {
            e["source"]["relative_path"] == "jl-example-2013.ost"
                && e["outlook_pst"]["kind"] == "created"
        })
        .collect();
    let mut in_inbox: Vec<&str> = ost
        .iter()
        .filter(|e| e["outlook_pst"]["folder_node_id"] == "0x00002182")
        .map(|e| e["outlook_pst"]["node_id"].as_str().unwrap())
        .collect();
    in_inbox.sort();
    assert_eq!(in_inbox, vec!["0x00200084", "0x002000E4"]);

    // The subject's prefix marker ([MS-PST] 2.5.3.1.1.1) is removed: no
    // subject starts with U+0001 and the Tika store's reply keeps its "Re: ".
    assert!(events.iter().all(|e| !e["outlook_pst"]["subject"]
        .as_str()
        .unwrap_or("")
        .starts_with('\u{1}')));
    assert!(events
        .iter()
        .any(|e| e["source"]["relative_path"] == "tika-testPST.pst"
            && e["outlook_pst"]["subject"] == "Re: Feature Generators"));
    fs::remove_dir_all(&base).unwrap();
}

#[test]
#[ignore = "needs the damaged PST tree (tools/pst-eval/mutate.py)"]
fn damaged_stores_fail_or_decode_partly_without_panicking() {
    let t = mutated();
    let before = snapshot(&t);
    let base = tmp("pst-damaged");
    let out = base.join("out");
    let started = Instant::now();
    let o = run(&t, &out, &["--evidence-instance", "pst-damaged"]);
    let took = started.elapsed();
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(took < Duration::from_secs(600), "took {took:?}");
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    let errors = lines(&out.join("errors.jsonl"));
    assert!(
        errors.iter().all(|e| e["code"] != "wlp.decoder_panic"),
        "a decoder panicked"
    );
    for (rel, disp, code, starts) in [
        (
            "edge/wip-encrypted.pst",
            "failed",
            Some("pst.encrypted"),
            "its blocks are encrypted with Windows Information Protection",
        ),
        (
            "edge/wver37.pst",
            "failed",
            Some("pst.unreadable"),
            "PST (Unicode, Windows Information Protection capable, wVer 37) is a layout",
        ),
        (
            "edge/unknown-crypt.pst",
            "failed",
            Some("pst.unreadable"),
            "unknown block encoding (bCryptMethod 0x07)",
        ),
        (
            "edge/pab.pst",
            "unsupported",
            None,
            "a Personal Address Book",
        ),
        (
            "edge/bad-crc.pst",
            "failed",
            Some("pst.unreadable"),
            "the PST (Unicode, wVer 23) cannot be opened: Invalid HEADER dwCRCPartial",
        ),
        (
            "edge/ansi-bad-crc.pst",
            "failed",
            Some("pst.unreadable"),
            "the PST (ANSI, wVer 14) cannot be opened: Invalid HEADER dwCRCPartial",
        ),
        (
            "edge/truncated-header.pst",
            "failed",
            Some("pst.unreadable"),
            "the file ends inside the PST header (300 bytes)",
        ),
        (
            "edge/truncated-half.pst",
            "failed",
            Some("pst.unreadable"),
            "the PST (Unicode, wVer 23) cannot be opened: ",
        ),
        (
            "edge/not-a-store.pst",
            "unsupported",
            None,
            "named like an Outlook data file",
        ),
        (
            "edge/empty.ost",
            "unsupported",
            None,
            "named like an Outlook data file",
        ),
    ] {
        let f = file(&m, rel);
        assert_eq!(f["disposition"], disp, "{rel}: {}", f["reason"]);
        let r = f["reason"].as_str().unwrap();
        assert!(r.starts_with(starts), "{rel}: {r}");
        let codes: Vec<&str> = errors
            .iter()
            .filter(|e| e["source"]["relative_path"] == rel)
            .map(|e| e["code"].as_str().unwrap())
            .collect();
        assert_eq!(codes, code.into_iter().collect::<Vec<_>>(), "{rel}");
    }
    // the half store names the size its header records
    assert!(file(&m, "edge/truncated-half.pst")["reason"]
        .as_str()
        .unwrap()
        .contains("(ROOT ibFileEof): it was cut short"));
    // every damaged copy ends in a known disposition, and a failed or
    // partial one says why in errors.jsonl
    for f in m["files"].as_array().unwrap() {
        let rel = f["relative_path"].as_str().unwrap();
        if rel.starts_with("edge/") {
            continue;
        }
        let d = f["disposition"].as_str().unwrap();
        assert!(
            [
                "parsed_with_events",
                "parsed_no_events",
                "partial",
                "failed"
            ]
            .contains(&d),
            "{rel}: {d}"
        );
        if d == "failed" || d == "partial" {
            assert!(f["errors"].as_u64().unwrap() > 0, "{rel}");
        }
    }
    fs::remove_dir_all(&base).unwrap();
}
