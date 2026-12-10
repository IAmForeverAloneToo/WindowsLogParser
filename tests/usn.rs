//! USN change journal input, on journals built byte by byte here (V2, V3,
//! V4, sparse start, page padding, damage, invalid times) and on the
//! committed synthetic `$MFT` from the dependency proof (path resolution).

mod common;
use common::*;
use serde_json::Value;
use std::fs;
use std::path::Path;

const PAGE: usize = 4096;
/// 2024-03-15T05:00:30.1234567Z
const T0: u64 = 133_549_524_301_234_567;

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn pad8(mut v: Vec<u8>) -> Vec<u8> {
    v.resize(v.len().next_multiple_of(8), 0);
    v
}

/// USN_RECORD_V2; the USN field is set by `Journal::push`.
fn v2(file: u64, parent: u64, time: u64, reason: u32, name: &str) -> Vec<u8> {
    let n = utf16(name);
    let len = 60 + n.len();
    let mut r = vec![0u8; len];
    // RecordLength includes the padding to 8 bytes
    r[0..4].copy_from_slice(&(len.next_multiple_of(8) as u32).to_le_bytes());
    r[4..6].copy_from_slice(&2u16.to_le_bytes());
    r[8..16].copy_from_slice(&file.to_le_bytes());
    r[16..24].copy_from_slice(&parent.to_le_bytes());
    r[32..40].copy_from_slice(&time.to_le_bytes());
    r[40..44].copy_from_slice(&reason.to_le_bytes());
    r[44..48].copy_from_slice(&2u32.to_le_bytes()); // source info: AUXILIARY_DATA
    r[48..52].copy_from_slice(&0x105u32.to_le_bytes());
    r[52..56].copy_from_slice(&0x20u32.to_le_bytes());
    r[56..58].copy_from_slice(&(n.len() as u16).to_le_bytes());
    r[58..60].copy_from_slice(&60u16.to_le_bytes());
    r[60..].copy_from_slice(&n);
    pad8(r)
}

/// USN_RECORD_V3 (128-bit references).
fn v3(file: u128, parent: u128, time: u64, reason: u32, name: &str) -> Vec<u8> {
    let n = utf16(name);
    let len = 76 + n.len();
    let mut r = vec![0u8; len];
    r[0..4].copy_from_slice(&(len.next_multiple_of(8) as u32).to_le_bytes());
    r[4..6].copy_from_slice(&3u16.to_le_bytes());
    r[8..24].copy_from_slice(&file.to_le_bytes());
    r[24..40].copy_from_slice(&parent.to_le_bytes());
    r[48..56].copy_from_slice(&time.to_le_bytes());
    r[56..60].copy_from_slice(&reason.to_le_bytes());
    r[64..68].copy_from_slice(&7u32.to_le_bytes());
    r[68..72].copy_from_slice(&0x80u32.to_le_bytes());
    r[72..74].copy_from_slice(&(n.len() as u16).to_le_bytes());
    r[74..76].copy_from_slice(&76u16.to_le_bytes());
    r[76..].copy_from_slice(&n);
    pad8(r)
}

/// USN_RECORD_V4 with `extents` as (offset, length).
fn v4(file: u128, parent: u128, reason: u32, extents: &[(u64, u64)]) -> Vec<u8> {
    let len = 64 + 16 * extents.len();
    let mut r = vec![0u8; len];
    r[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    r[4..6].copy_from_slice(&4u16.to_le_bytes());
    r[8..24].copy_from_slice(&file.to_le_bytes());
    r[24..40].copy_from_slice(&parent.to_le_bytes());
    r[48..52].copy_from_slice(&reason.to_le_bytes());
    r[60..62].copy_from_slice(&(extents.len() as u16).to_le_bytes());
    r[62..64].copy_from_slice(&16u16.to_le_bytes());
    for (i, (o, l)) in extents.iter().enumerate() {
        r[64 + 16 * i..72 + 16 * i].copy_from_slice(&o.to_le_bytes());
        r[72 + 16 * i..80 + 16 * i].copy_from_slice(&l.to_le_bytes());
    }
    r
}

fn nref(entry: u64, seq: u16) -> u64 {
    entry | (seq as u64) << 48
}

/// A `$J` as NTFS writes it: records 8-byte aligned, never across a 4 KiB
/// page (the rest of the page is zeros), USN = offset.
struct Journal {
    b: Vec<u8>,
}

impl Journal {
    fn with_zeros(n: usize) -> Journal {
        Journal { b: vec![0; n] }
    }
    /// Appends `rec` and returns its offset.
    fn push(&mut self, mut rec: Vec<u8>) -> u64 {
        let left = PAGE - self.b.len() % PAGE;
        if rec.len() > left {
            self.b.resize(self.b.len() + left, 0);
        }
        let off = self.b.len() as u64;
        let at = if u16::from_le_bytes([rec[4], rec[5]]) == 2 {
            24
        } else {
            40
        };
        rec[at..at + 8].copy_from_slice(&off.to_le_bytes());
        self.b.extend_from_slice(&rec);
        off
    }
}

fn file_entry<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

fn events_of(out: &Path, rel: &str) -> Vec<Value> {
    lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["relative_path"] == rel)
        .collect()
}

fn errors_of(out: &Path, rel: &str) -> Vec<Value> {
    lines(&out.join("errors.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["relative_path"] == rel)
        .collect()
}

fn at(events: &[Value], off: u64) -> &Value {
    events
        .iter()
        .find(|e| e["locator"]["file_offset"] == off)
        .unwrap_or_else(|| panic!("no event at offset {off}"))
}

#[test]
fn v2_v3_v4_after_a_sparse_start_and_page_padding() {
    let root = tmp("usn-versions");
    let input = root.join("in");
    // 3 MiB of zeros: longer than the decoder's 1 MiB window, so records
    // are found across refills.
    let mut j = Journal::with_zeros(3 << 20);
    let a = j.push(v2(nref(70, 3), nref(5, 5), T0, 0x100, "créé.txt"));
    let mut offs = vec![a];
    // fill most of a page so the next record must move to the next page
    for i in 0..45 {
        offs.push(j.push(v2(
            nref(80 + i, 1),
            nref(5, 5),
            T0 + 1 + i,
            0x2,
            "fill-name-.bin",
        )));
    }
    let b = j.push(v3(
        nref(90, 2) as u128,
        nref(5, 5) as u128,
        T0 + 100,
        0x8000_0100,
        "v3.dat",
    ));
    let refs_id: u128 = 0xdead_beef << 64 | 0x1234;
    let c = j.push(v4(refs_id, 7 << 64 | 9, 0x2, &[(0, 4096), (65536, 512)]));
    fs::create_dir_all(input.join("C/$Extend")).unwrap();
    fs::write(input.join("C/$Extend/$J"), &j.b).unwrap();
    let out = root.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    let f = file_entry(&m, "C/$Extend/$J");
    assert_eq!(f["disposition"], "parsed_with_events");
    assert_eq!(f["artifact"], "usn");
    assert_eq!(f["events"], 48);
    assert_eq!(f["usn"]["records_v2"], 46);
    assert_eq!(f["usn"]["records_v3"], 1);
    assert_eq!(f["usn"]["records_v4"], 1);
    assert_eq!(f["usn"]["leading_zero_bytes"], 3 << 20);
    assert_eq!(f["usn"]["usn_minus_offset"], 0);
    assert_eq!(f["usn"]["usn_position_mismatches"], 0);
    assert_eq!(f["usn"]["mft"]["status"], "none");
    assert_eq!(f["usn"]["path_status"]["no_mft"], 48);
    assert_eq!(f["first_event_time"], "2024-03-15T05:00:30.1234567Z");

    let ev = events_of(&out, "C/$Extend/$J");
    let e = at(&ev, a);
    assert_eq!(e["wlp_schema"], "wlp.timeline.event/1");
    assert_eq!(e["time"]["status"], "valid");
    assert_eq!(e["time"]["value"], "2024-03-15T05:00:30.1234567Z");
    assert_eq!(e["time"]["filetime"], T0);
    assert_eq!(e["locator"]["usn"], a);
    assert_eq!(e["source"]["artifact"], "usn");
    assert_eq!(e["source"]["source_id"], f["source_id"]);
    assert_eq!(e["source"]["evidence_instance"], "in");
    let u = &e["usn"];
    assert_eq!(u["record_version"], "2.0");
    assert_eq!(u["file_name"], "créé.txt");
    assert_eq!(u["reasons"], serde_json::json!(["FILE_CREATE"]));
    assert_eq!(u["reason_flags"], "0x00000100");
    assert_eq!(u["source_info"], serde_json::json!(["AUXILIARY_DATA"]));
    assert_eq!(u["file_reference"]["entry"], 70);
    assert_eq!(u["file_reference"]["sequence"], 3);
    assert_eq!(u["file_reference"]["raw"], "0x0003000000000046");
    assert_eq!(u["parent_reference"]["entry"], 5);
    assert_eq!(u["file_attributes"], serde_json::json!(["ARCHIVE"]));
    assert_eq!(u["security_id"], 0x105);
    assert_eq!(u["path"]["status"], "no_mft");

    // the record that did not fit moved to the next page
    assert_eq!(b % PAGE as u64, 0);
    let e3 = at(&ev, b);
    assert_eq!(e3["usn"]["record_version"], "3.0");
    assert_eq!(e3["usn"]["file_reference"]["entry"], 90);
    assert_eq!(
        e3["usn"]["file_reference"]["raw"].as_str().unwrap().len(),
        34
    );
    assert_eq!(
        e3["usn"]["reasons"],
        serde_json::json!(["FILE_CREATE", "CLOSE"])
    );
    let e4 = at(&ev, c);
    assert_eq!(e4["usn"]["record_version"], "4.0");
    assert_eq!(e4["time"]["status"], "missing");
    assert!(e4["time"]["value"].is_null());
    assert!(e4["usn"]["file_reference"]["entry"].is_null());
    assert_eq!(
        e4["usn"]["file_reference"]["raw"],
        "0x00000000deadbeef0000000000001234"
    );
    assert_eq!(
        e4["usn"]["ranges"]["extents"],
        serde_json::json!([[0, 4096], [65536, 512]])
    );
    // the timed events come first, in time order; the V4 event is last
    assert_eq!(ev.last().unwrap()["locator"]["file_offset"], c);
    assert_eq!(ev[0]["locator"]["file_offset"], a);
}

#[test]
fn zero_and_out_of_range_times_are_invalid_not_real() {
    let root = tmp("usn-times");
    let input = root.join("in");
    let mut j = Journal::with_zeros(0);
    let cases: [(u64, &str); 6] = [
        (0, "invalid"),
        (u64::MAX, "invalid"),
        (0x7FFF_FFFF_FFFF_FFFF, "invalid"),
        (0x8000_0000_0000_0001, "invalid"),
        (2_650_467_744_000_000_000, "invalid"), // year 10000
        (1, "valid"),                           // 1601-01-01T00:00:00.0000001Z
    ];
    let offs: Vec<u64> = cases
        .iter()
        .map(|(t, _)| j.push(v2(nref(40, 1), nref(5, 5), *t, 0x200, "t")))
        .collect();
    fs::create_dir_all(&input).unwrap();
    fs::write(input.join("$UsnJrnl%3A$J"), &j.b).unwrap();
    let out = root.join("out");
    assert_eq!(code(&run(&input, &out, &[])), 0);
    let ev = events_of(&out, "$UsnJrnl%3A$J");
    for (off, (raw, status)) in offs.iter().zip(cases) {
        let t = &at(&ev, *off)["time"];
        assert_eq!(t["status"], status, "{raw}");
        if status == "invalid" {
            assert!(t["value"].is_null() && t["filetime"].is_null(), "{raw}");
            assert_eq!(t["raw"], raw.to_string(), "{raw}");
        } else {
            assert_eq!(t["value"], "1601-01-01T00:00:00.0000001Z");
        }
    }
    let m = manifest(&out);
    assert_eq!(file_entry(&m, "$UsnJrnl%3A$J")["usn"]["invalid_times"], 5);
    // the valid time sorts first; invalid ones after, by offset
    assert_eq!(ev[0]["locator"]["file_offset"], offs[5]);
}

#[test]
fn damage_is_located_and_healthy_records_survive() {
    let root = tmp("usn-damage");
    let input = root.join("in");
    fs::create_dir_all(input.join("ok")).unwrap();
    fs::create_dir_all(input.join("bad")).unwrap();

    // healthy records, garbage in the middle of a page, more records, then a
    // record cut short by the end of the file
    let mut j = Journal::with_zeros(PAGE);
    let mut healthy = Vec::new();
    for i in 0..10 {
        healthy.push(j.push(v2(nref(100 + i, 1), nref(5, 5), T0 + i, 0x2, "before.log")));
    }
    let garbage_at = j.b.len() as u64;
    j.b.extend_from_slice(&[0xA5; 96]);
    for i in 0..10 {
        healthy.push(j.push(v2(
            nref(200 + i, 1),
            nref(5, 5),
            T0 + 50 + i,
            0x2,
            "after.log",
        )));
    }
    let cut_at = j.b.len() as u64;
    let last = v2(nref(300, 1), nref(5, 5), T0 + 99, 0x2, "cut.log");
    let mut tail = last.clone();
    tail[24..32].copy_from_slice(&cut_at.to_le_bytes());
    j.b.extend_from_slice(&tail[..40]);
    fs::write(input.join("bad/$J"), &j.b).unwrap();
    // a file named like a journal that holds no journal at all
    fs::write(input.join("bad/$UsnJrnl_$J"), vec![0x5Au8; 3000]).unwrap();
    // an all-zero journal (everything freed) and an empty one
    fs::write(input.join("ok/$J"), vec![0u8; 3 * PAGE]).unwrap();
    fs::write(input.join("ok/$UsnJrnl.$J"), b"").unwrap();
    let before = snapshot(&input);

    let out = root.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(snapshot(&input), before, "inputs changed");

    let f = file_entry(&m, "bad/$J");
    assert_eq!(f["disposition"], "partial");
    assert_eq!(f["events"], 20);
    assert_eq!(f["errors"], 2);
    assert_eq!(f["usn"]["unreadable_bytes"], 96);
    assert_eq!(f["usn"]["truncated_records"], 1);
    let ev = events_of(&out, "bad/$J");
    for off in &healthy {
        at(&ev, *off);
    }
    let errs = errors_of(&out, "bad/$J");
    let codes: Vec<(&str, u64)> = errs
        .iter()
        .map(|e| {
            (
                e["code"].as_str().unwrap(),
                e["locator"]["file_offset"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        codes,
        [
            ("usn.unreadable_bytes", garbage_at),
            ("usn.truncated_record", cut_at)
        ]
    );
    for e in &errs {
        assert_eq!(e["source"]["source_id"], f["source_id"]);
        assert_eq!(e["source"]["evidence_instance"], "in");
        assert_eq!(e["severity"], "error");
    }

    let g = file_entry(&m, "bad/$UsnJrnl_$J");
    assert_eq!(g["disposition"], "failed");
    assert_eq!(g["events"], 0);
    assert!(g["errors"].as_u64().unwrap() >= 1);
    for rel in ["ok/$J", "ok/$UsnJrnl.$J"] {
        let z = file_entry(&m, rel);
        assert_eq!(z["disposition"], "parsed_no_events", "{rel}");
        assert_eq!(z["errors"], 0);
    }
}

/// The dependency proof's synthetic volume `$MFT` (ntfs-3g), whose paths are
/// recorded in synth-truth.json.
fn synth_mft() -> Vec<u8> {
    fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mft/synth.MFT")).unwrap()
}

fn seq_of(mft: &[u8], entry: u64) -> u16 {
    let o = entry as usize * 1024 + 16;
    u16::from_le_bytes([mft[o], mft[o + 1]])
}

#[test]
fn paths_resolve_against_the_paired_mft_and_failures_are_marked() {
    let root = tmp("usn-paths");
    let input = root.join("in");
    let mft = synth_mft();
    let truth: Value = serde_json::from_slice(
        &fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mft/synth-truth.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let inode = |p: &str| -> u64 {
        truth["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["path"] == p)
            .unwrap_or_else(|| panic!("{p} not in truth"))["inode"]
            .as_u64()
            .unwrap()
    };
    let docs = inode("Users/alice/Documents");
    let users = inode("Users");
    let file = inode("Big/fragA.bin");
    let entries = (mft.len() / 1024) as u64;

    let mut j = Journal::with_zeros(PAGE);
    let r_docs = j.push(v2(
        nref(900, 1),
        nref(docs, seq_of(&mft, docs)),
        T0,
        0x100,
        "new.txt",
    ));
    let r_root = j.push(v2(nref(901, 1), nref(5, 5), T0, 0x100, "top.txt"));
    let r_seq0 = j.push(v2(nref(902, 1), nref(users, 0), T0, 0x100, "any.txt"));
    let r_reused = j.push(v2(
        nref(903, 1),
        nref(docs, seq_of(&mft, docs).wrapping_add(7)),
        T0,
        0x100,
        "old.txt",
    ));
    let r_notdir = j.push(v2(
        nref(904, 1),
        nref(file, seq_of(&mft, file)),
        T0,
        0x100,
        "x",
    ));
    let r_past = j.push(v2(
        nref(905, 1),
        nref(entries + 10, 1),
        T0,
        0x100,
        "gone.txt",
    ));
    let r_v3 = j.push(v3(nref(906, 1) as u128, 1 << 64 | 5, T0, 0x100, "refs.txt"));
    fs::create_dir_all(input.join("C/$Extend")).unwrap();
    fs::write(input.join("C/$Extend/$J"), &j.b).unwrap();
    fs::write(input.join("C/$MFT"), &mft).unwrap();
    // a second volume with two equally close MFTs, and a third whose MFT is junk
    fs::create_dir_all(input.join("D")).unwrap();
    fs::write(input.join("D/$J"), &j.b).unwrap();
    fs::write(input.join("D/$MFT"), &mft).unwrap();
    fs::write(input.join("D/copy.mft"), &mft).unwrap();
    fs::create_dir_all(input.join("E/$Extend")).unwrap();
    fs::write(input.join("E/$Extend/$UsnJrnl_$J"), &j.b).unwrap();
    fs::write(input.join("E/$MFT"), vec![0x11u8; 8192]).unwrap();

    let out = root.join("out");
    let o = run(&input, &out, &[]);
    // exit 3: the junk E/$MFT is also decoded as an $MFT of its own, and fails
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(file_entry(&m, "E/$MFT")["disposition"], "failed");
    let c = file_entry(&m, "C/$Extend/$J");
    let mft_entry = file_entry(&m, "C/$MFT");
    assert_eq!(c["usn"]["mft"]["status"], "paired");
    assert_eq!(c["usn"]["mft"]["relative_path"], "C/$MFT");
    assert_eq!(c["usn"]["mft"]["source_id"], mft_entry["source_id"]);
    assert_eq!(c["usn"]["mft"]["sha256"], mft_entry["sha256"]);
    assert_eq!(mft_entry["disposition"], "parsed_with_events");

    let ev = events_of(&out, "C/$Extend/$J");
    let path = |off: u64| at(&ev, off)["usn"]["path"].clone();
    let p = path(r_docs);
    assert_eq!(p["status"], "resolved");
    assert_eq!(p["full_path"], "\\Users\\alice\\Documents\\new.txt");
    assert_eq!(p["parent_path"], "\\Users\\alice\\Documents");
    assert_eq!(p["mft_source_id"], mft_entry["source_id"]);
    assert_eq!(path(r_root)["full_path"], "\\top.txt");
    assert_eq!(path(r_seq0)["full_path"], "\\Users\\any.txt");
    let p = path(r_reused);
    assert_eq!(p["status"], "parent_reused");
    assert_eq!(
        p["full_path"],
        format!(
            "<unresolved:{docs}-{}>\\old.txt",
            seq_of(&mft, docs).wrapping_add(7)
        )
    );
    assert_eq!(path(r_notdir)["status"], "parent_not_directory");
    assert_eq!(path(r_past)["status"], "parent_unreadable");
    assert_eq!(path(r_v3)["status"], "not_ntfs_reference");

    // USN and $MFT events share one resolver: every directory a resolved USN
    // record names is a directory path among the $MFT's own events.
    let mft_dirs: std::collections::BTreeSet<String> = events_of(&out, "C/$MFT")
        .iter()
        .filter(|e| e["event"]["is_directory"] == true && e["event"]["path_status"] == "resolved")
        .filter_map(|e| e["event"]["path"].as_str().map(String::from))
        .collect();
    for e in &ev {
        let p = &e["usn"]["path"];
        if p["status"] == "resolved" && p["parent_path"] != "\\" {
            assert!(
                mft_dirs.contains(p["parent_path"].as_str().unwrap()),
                "{}",
                p["parent_path"]
            );
        }
    }

    let d = file_entry(&m, "D/$J");
    assert_eq!(d["usn"]["mft"]["status"], "ambiguous");
    assert_eq!(d["warnings"], 1);
    assert!(events_of(&out, "D/$J")
        .iter()
        .all(|e| e["usn"]["path"]["status"] == "mft_ambiguous"));
    let e = file_entry(&m, "E/$Extend/$UsnJrnl_$J");
    assert_eq!(e["usn"]["mft"]["status"], "unreadable");
    assert_eq!(e["disposition"], "parsed_with_events");
    let w = errors_of(&out, "E/$Extend/$UsnJrnl_$J");
    assert_eq!(w.len(), 1);
    assert_eq!(w[0]["code"], "usn.mft_unreadable");
    assert_eq!(w[0]["severity"], "warning");
}

#[test]
fn outputs_identical_across_workers_and_working_directory() {
    let root = tmp("usn-determinism");
    let input = root.join("in");
    let mft = synth_mft();
    let mut j = Journal::with_zeros(2 * PAGE);
    for i in 0..3000u64 {
        // times out of file order, many equal times
        j.push(v2(
            nref(1000 + i, 1),
            nref(5, 5),
            T0 + (i * 7919) % 500,
            0x2,
            &format!("f{i}.tmp"),
        ));
    }
    for d in ["A", "B", "C/x"] {
        fs::create_dir_all(input.join(d)).unwrap();
        fs::write(input.join(d).join("$J"), &j.b).unwrap();
    }
    fs::write(input.join("A/$MFT"), &mft).unwrap();
    let mut outs = Vec::new();
    for (k, (workers, cwd)) in [("1", &root), ("4", &input), ("16", &root)]
        .into_iter()
        .enumerate()
    {
        let out = root.join(format!("out{k}"));
        let o = wlp()
            .current_dir(cwd)
            .arg("timeline")
            .arg(&input)
            .arg("--out")
            .arg(&out)
            .args(["--workers", workers, "--sort-memory-mb", "1"])
            .output()
            .unwrap();
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
        outs.push(out);
    }
    let strip = |p: &Path| {
        let mut m = manifest(p);
        m.as_object_mut().unwrap().remove("run");
        m
    };
    for o in &outs[1..] {
        for name in ["timeline.jsonl", "errors.jsonl", "report.md"] {
            assert_eq!(
                fs::read(outs[0].join(name)).unwrap(),
                fs::read(o.join(name)).unwrap(),
                "{name}"
            );
        }
        assert_eq!(strip(&outs[0]), strip(o));
    }
    // 3 journals of 3,000 records, and the synthetic $MFT's own 2,970 events
    assert_eq!(manifest(&outs[0])["totals"]["events"], 9000 + 2970);
}

/// A collector layout that writes the `$J` stream under the bare name
/// `$UsnJrnl` and the `$Max` stream as `$UsnJrnl_$Max`, one directory per
/// volume, and renames a copy that failed part-way to
/// `<name>.PARTIAL-DO-NOT-USE`.
#[test]
fn bare_usnjrnl_name_pairs_per_volume_and_partial_copies_are_excluded() {
    let root = tmp("usn-collector-layout");
    let input = root.join("in");
    let mft = synth_mft();
    let mut j = Journal::with_zeros(PAGE);
    j.push(v2(nref(901, 1), nref(5, 5), T0, 0x100, "top.txt"));
    j.push(v2(nref(902, 1), nref(5, 5), T0 + 10, 0x200, "top.txt"));

    let sys = input.join("01_FileSystem");
    let other = input.join("11_OtherVolumes/D");
    for d in [&sys, &other] {
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("$MFT"), &mft).unwrap();
        fs::write(d.join("$UsnJrnl"), &j.b).unwrap();
        fs::write(d.join("$UsnJrnl_$Max"), [0u8; 32]).unwrap();
    }
    // Copies that failed part-way: each still carries its format's signature,
    // so only the name keeps them from being decoded as whole artifacts.
    fs::write(sys.join("$MFT.PARTIAL-DO-NOT-USE"), &mft[..4096]).unwrap();
    let ev = input.join("03_EventLogs");
    fs::create_dir_all(&ev).unwrap();
    let mut evtx = b"ElfFile\0".to_vec();
    evtx.resize(4096, 0);
    fs::write(ev.join("Security.evtx.PARTIAL-DO-NOT-USE"), &evtx).unwrap();
    let reg = input.join("02_Registry");
    fs::create_dir_all(&reg).unwrap();
    let h = common::hive::hive(&common::hive::key("ROOT", T0), (1, 1), "SOFTWARE");
    fs::write(reg.join("SOFTWARE.PARTIAL-DO-NOT-USE"), &h).unwrap();

    let before = snapshot(&input);
    let out = root.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&input), before, "input changed");
    let m = manifest(&out);

    for (vol, mft_rel) in [
        ("01_FileSystem", "01_FileSystem/$MFT"),
        ("11_OtherVolumes/D", "11_OtherVolumes/D/$MFT"),
    ] {
        let rel = format!("{vol}/$UsnJrnl");
        let f = file_entry(&m, &rel);
        assert_eq!(f["artifact"], "usn", "{rel}");
        assert_eq!(f["disposition"], "parsed_with_events", "{rel}");
        assert_eq!(f["events"], 2, "{rel}");
        assert_eq!(f["usn"]["mft"]["status"], "paired", "{rel}");
        assert_eq!(f["usn"]["mft"]["relative_path"], mft_rel, "{rel}");
        let evs = events_of(&out, &rel);
        assert_eq!(evs.len(), 2);
        assert!(evs
            .iter()
            .all(|e| e["usn"]["path"]["full_path"] == "\\top.txt"));
        assert_eq!(file_entry(&m, mft_rel)["disposition"], "parsed_with_events");

        let max = file_entry(&m, &format!("{vol}/$UsnJrnl_$Max"));
        assert_eq!(max["disposition"], "unsupported");
        assert!(max["reason"].as_str().unwrap().contains("$Max"));
    }

    for rel in [
        "01_FileSystem/$MFT.PARTIAL-DO-NOT-USE",
        "03_EventLogs/Security.evtx.PARTIAL-DO-NOT-USE",
        "02_Registry/SOFTWARE.PARTIAL-DO-NOT-USE",
    ] {
        let f = file_entry(&m, rel);
        assert_eq!(f["disposition"], "excluded", "{rel}");
        assert_eq!(f["events"], 0, "{rel}");
        assert_eq!(f["warnings"], 1, "{rel}");
        assert!(f["sha256"].is_string(), "{rel}");
        assert!(events_of(&out, rel).is_empty(), "{rel}");
        let w = errors_of(&out, rel);
        assert_eq!(w.len(), 1, "{rel}");
        assert_eq!(w[0]["code"], "input.partial_copy_excluded");
        assert_eq!(w[0]["severity"], "warning");
        assert_eq!(w[0]["source"]["source_id"], f["source_id"]);
    }
}
