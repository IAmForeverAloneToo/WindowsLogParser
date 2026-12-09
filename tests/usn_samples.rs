//! USN journal tests on the pinned public samples (tests/fixtures/usn-samples.lock),
//! built into an evidence tree by scripts/prepare-usn-samples.sh.
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI prepares the tree and runs them with `--include-ignored`, where
//! a missing tree makes them fail. The field-by-field comparison with the
//! independent reference (dissect.ntfs, libfsntfs) is tools/verify_usn.py.

mod common;
use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const SZ: &str = "SZECHUAN/C/$Extend/$J";

fn tree() -> PathBuf {
    let p = std::env::var_os("WLP_USN_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".usn-samples/tree"));
    assert!(
        p.join(SZ).is_file() && p.join("PLASO/vol/$MFT").is_file(),
        "USN sample tree missing in {}: run scripts/fetch-samples.sh and scripts/prepare-usn-samples.sh",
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
#[ignore = "needs the USN sample tree (scripts/prepare-usn-samples.sh)"]
fn sample_journals_decode_completely_with_paths() {
    let t = tree();
    let before = snapshot(&t);
    let root = tmp("usn-samples");
    let out = root.join("out");
    let o = run(&t, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    type Expect<'a> = (&'a str, u64, &'a str, &'a [(&'a str, u64)]);
    let expect: [Expect; 4] = [
        (
            SZ,
            82151,
            "paired",
            &[
                ("resolved", 68120),
                ("parent_reused", 4600),
                ("parent_unreadable", 9431),
            ],
        ),
        ("PLASO/vol/$Extend/$J", 19, "paired", &[("resolved", 19)]),
        ("NARCOS/C/$Extend/$J", 248, "none", &[("no_mft", 248)]),
        ("PB/$UsnJrnl_$J", 6, "none", &[("no_mft", 6)]),
    ];
    for (rel, events, pairing, statuses) in expect {
        let f = file(&m, rel);
        assert_eq!(f["disposition"], "parsed_with_events", "{rel}");
        assert_eq!(f["events"], events, "{rel}");
        assert_eq!(f["errors"], 0, "{rel}");
        assert_eq!(f["warnings"], 0, "{rel}");
        assert_eq!(f["usn"]["mft"]["status"], pairing, "{rel}");
        assert_eq!(f["usn"]["usn_position_mismatches"], 0, "{rel}");
        assert_eq!(f["usn"]["invalid_times"], 0, "{rel}");
        let got: BTreeMap<String, u64> =
            serde_json::from_value(f["usn"]["path_status"].clone()).unwrap();
        let want: BTreeMap<String, u64> =
            statuses.iter().map(|(k, v)| (k.to_string(), *v)).collect();
        assert_eq!(got, want, "{rel}");
    }
    // the collector dropped the sparse start of these two: USN = offset + constant
    assert_eq!(
        file(&m, "NARCOS/C/$Extend/$J")["usn"]["usn_minus_offset"],
        67100672
    );
    assert_eq!(
        file(&m, "PB/$UsnJrnl_$J")["usn"]["usn_minus_offset"],
        8388608
    );
    // the paired $MFT files are also decoded as artifacts of their own
    for rel in ["SZECHUAN/C/$MFT", "PLASO/vol/$MFT"] {
        assert_eq!(file(&m, rel)["disposition"], "parsed_with_events", "{rel}");
        assert_eq!(file(&m, rel)["artifact"], "mft", "{rel}");
    }
    // a path from each paired volume, as dissect.ntfs also resolves it
    let ev = lines(&out.join("timeline.jsonl"));
    let first = |rel: &str| {
        ev.iter()
            .find(|e| e["source"]["relative_path"] == rel)
            .unwrap()
    };
    assert_eq!(
        first(SZ)["usn"]["path"]["full_path"],
        "\\Windows\\WindowsUpdate.log"
    );
    assert_eq!(
        first("PLASO/vol/$Extend/$J")["usn"]["path"]["full_path"],
        "\\Nieuw - Tekstdocument.txt"
    );
}

/// The parts of an event that must not change when other bytes of the
/// journal are damaged (the source ID changes with the content).
fn essence(e: &Value) -> String {
    serde_json::to_string(&(&e["time"], &e["locator"], &e["usn"])).unwrap()
}

#[test]
#[ignore = "needs the USN sample tree (scripts/prepare-usn-samples.sh)"]
fn damaged_sample_journal_keeps_every_untouched_record() {
    let t = tree();
    let healthy = fs::read(t.join(SZ)).unwrap();
    let root = tmp("usn-samples-damage");
    let (good_in, bad_in) = (root.join("good"), root.join("bad"));
    for d in [&good_in, &bad_in] {
        fs::create_dir_all(d.join("C/$Extend")).unwrap();
        fs::copy(t.join("SZECHUAN/C/$MFT"), d.join("C/$MFT")).unwrap();
    }
    fs::write(good_in.join("C/$Extend/$J"), &healthy).unwrap();
    // 1) 512 bytes of 0xFF in the middle of a page, 2) one record's length
    // field made absurd, 3) the file cut in the middle of its last record.
    let mut bad = healthy.clone();
    let region = 4_000_000 - 4_000_000 % 4096 + 1024;
    bad[region..region + 512].fill(0xFF);
    let lenfield = 6_000_000 - 6_000_000 % 4096; // a page start holds a record header
    bad[lenfield..lenfield + 4].copy_from_slice(&0xFFFFu32.to_le_bytes());
    let cut = healthy.len() - 40;
    bad.truncate(cut);
    let damaged: [(usize, usize); 3] = [
        (region, region + 512),
        (lenfield, lenfield + 4),
        (cut, healthy.len()),
    ];
    fs::write(bad_in.join("C/$Extend/$J"), &bad).unwrap();

    let (good_out, bad_out) = (root.join("good-out"), root.join("bad-out"));
    assert_eq!(code(&run(&good_in, &good_out, &[])), 0);
    let o = run(&bad_in, &bad_out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&bad_out);
    assert_eq!(m["status"], "complete");
    let f = file(&m, "C/$Extend/$J");
    assert_eq!(f["disposition"], "partial");

    // only the journal's events; the $MFT is the same in both runs
    let usn_only = |e: &Value| e["source"]["artifact"] == "usn";
    let good: Vec<Value> = lines(&good_out.join("timeline.jsonl"))
        .into_iter()
        .filter(usn_only)
        .collect();
    let badev: BTreeMap<u64, String> = lines(&bad_out.join("timeline.jsonl"))
        .iter()
        .filter(|e| usn_only(e))
        .map(|e| (e["locator"]["file_offset"].as_u64().unwrap(), essence(e)))
        .collect();
    let mut untouched = 0;
    let mut lost_to_damage = 0;
    for e in &good {
        let off = e["locator"]["file_offset"].as_u64().unwrap() as usize;
        let len = e["usn"]["record_length"].as_u64().unwrap() as usize;
        let hit = damaged.iter().any(|&(a, b)| off < b && a < off + len);
        if hit {
            lost_to_damage += 1;
            continue;
        }
        untouched += 1;
        assert_eq!(
            badev.get(&(off as u64)),
            Some(&essence(e)),
            "record at {off} was not damaged but changed or disappeared"
        );
    }
    assert!(
        untouched > 82_000 && lost_to_damage >= 3,
        "{untouched} {lost_to_damage}"
    );
    // every error is located inside or right at a damaged region
    let errs = lines(&bad_out.join("errors.jsonl"));
    assert!(!errs.is_empty());
    for e in &errs {
        let at = e["locator"]["file_offset"].as_u64().unwrap() as usize;
        assert!(
            damaged.iter().any(|&(a, b)| at + 4096 > a && at < b),
            "error at {at} is not near any damage: {e}"
        );
        assert_eq!(e["source"]["source_id"], f["source_id"]);
    }
    assert_eq!(f["errors"].as_u64().unwrap() as usize, errs.len());
}
