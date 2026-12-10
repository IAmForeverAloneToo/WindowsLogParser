//! A collection read from its ZIP archive must give the same results as the
//! directory the archive extracts to, and an archive's own problems (unsafe
//! names, encryption, unknown methods, damage, duplicates) must be reported
//! file by file without stopping the rest. Also: the DFIR collector's
//! metadata and log. Synthetic inputs only; no downloaded samples.

mod common;
use common::hive::*;
use common::zipw::{self, Entry};
use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

/// 2024-03-15T05:00:30.1234567Z
const T_USN: u64 = 133_549_524_301_234_567;

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// USN_RECORD_V2 with the given USN (see tests/usn.rs for the layout).
fn usn_v2(usn: u64, file: u64, parent: u64, name: &str) -> Vec<u8> {
    let n = utf16(name);
    let len = (60 + n.len()).next_multiple_of(8);
    let mut r = vec![0u8; len];
    r[0..4].copy_from_slice(&(len as u32).to_le_bytes());
    r[4..6].copy_from_slice(&2u16.to_le_bytes());
    r[8..16].copy_from_slice(&file.to_le_bytes());
    r[16..24].copy_from_slice(&parent.to_le_bytes());
    r[24..32].copy_from_slice(&usn.to_le_bytes());
    r[32..40].copy_from_slice(&T_USN.to_le_bytes());
    r[40..44].copy_from_slice(&0x100u32.to_le_bytes());
    r[52..56].copy_from_slice(&0x20u32.to_le_bytes());
    r[56..58].copy_from_slice(&(n.len() as u16).to_le_bytes());
    r[58..60].copy_from_slice(&60u16.to_le_bytes());
    r[60..60 + n.len()].copy_from_slice(&n);
    r
}

fn nref(entry: u64, seq: u16) -> u64 {
    entry | (seq as u64) << 48
}

const METADATA: &str = "\u{feff}{\r\n    \"ScriptVersion\":  \"1.31.1\",\r\n    \"Hostname\":  \"WS042\",\r\n    \"CollectionTime\":  \"2026-08-20T01:01:01.1234567+09:00\",\r\n    \"Collector\":  \"SYSTEM\",\r\n    \"OS\":  \"Microsoft Windows 11 Pro\",\r\n    \"OSVersion\":  \"10.0.26100\",\r\n    \"Architecture\":  \"AMD64\",\r\n    \"Domain\":  \"CORP\",\r\n    \"SystemVolume\":  \"C:\",\r\n    \"OtherVolumes\":  {\r\n\r\n                     },\r\n    \"VSSEnabled\":  \"True\",\r\n    \"Options\":  {\r\n                    \"CredentialHives\":  \"False\",\r\n                    \"Compressed\":  \"True\"\r\n                },\r\n    \"CollectionComplete\":  \"False\"\r\n}\r\n";

const LOG: &str = "\u{feff}[2026-08-20 01:01:01] [INFO   ] DFIR collector starting\r\n[2026-08-20 01:01:02] [SUCCESS] Collected   : $MFT\r\n[2026-08-20 01:01:03] [WARN   ] Partial     : Security.evtx\r\n[2026-08-20 01:01:04] [ERROR  ] Failed      : SAM | access denied\r\n   at line 3\r\n[2026-08-20 01:01:05] [INFO   ] done\r\n";

/// A collection directory with every kind of input WLP has: $MFT, a USN
/// journal paired with it, a hive with a transaction log, a damaged EVTX, an
/// unsupported file, an empty file, a failed copy, a non-ASCII path, and the
/// collector's metadata and log.
fn collection() -> Vec<(String, Vec<u8>)> {
    let mft = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/mft/synth.MFT"
    ))
    .unwrap();
    let mut j = vec![0u8; 4096]; // sparse start
    let mut usn = 4096u64;
    for (f, name) in [(nref(64, 1), "a.txt"), (nref(65, 1), "b.txt")] {
        let r = usn_v2(usn, f, nref(5, 5), name);
        usn += r.len() as u64;
        j.extend(r);
    }
    let old_root = key("ROOT", T0).child(key("Select", T0 + 1).dword("Current", 1));
    let new_root = key("ROOT", T0)
        .child(key("Select", T0 + 1).dword("Current", 1))
        .child(key("Run", T0 + 9).sz("evil", "C:\\x.exe"));
    let newer = hive(&new_root, (9, 9), "SOFTWARE");
    let mut on_disk = hive(&old_root, (9, 8), "SOFTWARE");
    on_disk[40..44].copy_from_slice(&newer[40..44]);
    fix_checksum(&mut on_disk);
    let log = new_format_log(&on_disk, &newer, 8);
    let mut garbage = b"ElfFile\0".to_vec();
    garbage.extend(std::iter::repeat_n(0xA5u8, 300));
    vec![
        ("01_FileSystem/$MFT".into(), mft),
        ("01_FileSystem/$Extend/$J".into(), j),
        ("02_Registry/SOFTWARE".into(), on_disk),
        ("02_Registry/SOFTWARE.LOG1".into(), log),
        ("03_EventLogs/broken.evtx".into(), garbage.clone()),
        (
            "03_EventLogs/Security.evtx.PARTIAL-DO-NOT-USE".into(),
            garbage,
        ),
        ("04_Execution/notes.txt".into(), b"not an artifact".to_vec()),
        ("04_Execution/empty.bin".into(), Vec::new()),
        (
            "05_UserData/Jos\u{e9} \u{30e6}\u{30fc}\u{30b6}/x.txt".into(),
            b"x".to_vec(),
        ),
        (
            "collection_metadata.json".into(),
            METADATA.as_bytes().to_vec(),
        ),
        ("collection.log".into(), LOG.as_bytes().to_vec()),
    ]
}

fn write_dir(root: &Path, files: &[(String, Vec<u8>)]) {
    for (rel, b) in files {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b).unwrap();
    }
}

/// The archive an archiver would write: Deflate, directory entries, UTF-8 names.
fn write_zip(p: &Path, files: &[(String, Vec<u8>)], method: zip::CompressionMethod) {
    write_zip_with(p, files, method, false)
}

/// `zip64`: every member carries ZIP64 size fields (APPNOTE 4.5.3), as an
/// archiver writes for members over 4 GiB.
fn write_zip_with(
    p: &Path,
    files: &[(String, Vec<u8>)],
    method: zip::CompressionMethod,
    zip64: bool,
) {
    let mut w = zip::ZipWriter::new(fs::File::create(p).unwrap());
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(method)
        .large_file(zip64);
    let mut dirs = std::collections::BTreeSet::new();
    for (rel, _) in files {
        let mut d = rel.as_str();
        while let Some((parent, _)) = d.rsplit_once('/') {
            dirs.insert(parent.to_string());
            d = parent;
        }
    }
    for d in &dirs {
        w.add_directory(d.as_str(), opts).unwrap();
    }
    for (rel, b) in files {
        w.start_file(rel.as_str(), opts).unwrap();
        w.write_all(b).unwrap();
    }
    w.finish().unwrap();
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

fn codes_of(out: &Path) -> Vec<String> {
    lines(&out.join("errors.jsonl"))
        .iter()
        .map(|e| e["code"].as_str().unwrap().to_string())
        .collect()
}

/// Outputs comparable between a ZIP run and a directory run: manifest
/// without `run` (run metadata) and `input` (what the input is).
fn comparable(out: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut m = comparable_outputs(out);
    let mut v: Value = serde_json::from_slice(&m["manifest.json"]).unwrap();
    v.as_object_mut().unwrap().remove("input");
    m.insert(
        "manifest.json".into(),
        serde_json::to_vec_pretty(&v).unwrap(),
    );
    m
}

#[test]
fn zip_and_its_extracted_directory_give_the_same_outputs() {
    let base = tmp("zip-same");
    let files = collection();
    let dir = base.join("DFIR_WS042_20260820_010101");
    write_dir(&dir, &files);
    let zdir = base.join("zips");
    fs::create_dir(&zdir).unwrap();
    let mut prev: Option<BTreeMap<String, Vec<u8>>> = None;
    let o = run(&dir, &base.join("out-dir"), &["--workers", "3"]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let from_dir = comparable(&base.join("out-dir"));
    for (n, (method, workers, zip64)) in [
        (zip::CompressionMethod::Deflated, "1", false),
        (zip::CompressionMethod::Deflated, "4", false),
        (zip::CompressionMethod::Stored, "2", false),
        (zip::CompressionMethod::Deflated, "2", true),
    ]
    .into_iter()
    .enumerate()
    {
        let zd = zdir.join(n.to_string());
        fs::create_dir(&zd).unwrap();
        let z = zd.join("DFIR_WS042_20260820_010101.zip");
        write_zip_with(&z, &files, method, zip64);
        let before = snapshot(&zd);
        let out = base.join(format!("out-zip-{n}"));
        let o = run(&z, &out, &["--workers", workers]);
        let stderr = String::from_utf8_lossy(&o.stderr);
        assert_eq!(code(&o), 3, "{stderr}");
        assert_eq!(before, snapshot(&zd), "the archive must be unchanged");
        let m = manifest(&out);
        assert_eq!(m["status"], "complete", "{stderr}");
        assert_eq!(m["evidence_instance"], "DFIR_WS042_20260820_010101");
        assert_eq!(m["input"]["kind"], "zip");
        assert_eq!(
            m["input"]["sha256"],
            wlp::discover::sha256_file(&z).unwrap()
        );
        assert_eq!(m["input"]["summary"]["files"], 11);
        // the $MFT is spooled for its own job and again for the journal
        assert_eq!(m["run"]["zip_spool"]["members_spooled"], 12);
        assert!(!out.join(".wlp-work").exists());
        let got = comparable(&out);
        assert_eq!(
            got.keys().collect::<Vec<_>>(),
            from_dir.keys().collect::<Vec<_>>()
        );
        for (k, v) in &from_dir {
            assert!(
                got[k] == *v,
                "{k} differs between the ZIP ({method}, {workers} workers) and the directory"
            );
        }
        if let Some(p) = &prev {
            assert!(p == &got);
        }
        prev = Some(got);
    }
    // what the outputs hold
    let out = base.join("out-dir");
    let m = manifest(&out);
    assert_eq!(m["input"], serde_json::json!({"kind": "directory"}));
    for (rel, disp) in [
        ("01_FileSystem/$MFT", "parsed_with_events"),
        ("01_FileSystem/$Extend/$J", "parsed_with_events"),
        ("02_Registry/SOFTWARE", "parsed_with_events"),
        ("03_EventLogs/broken.evtx", "failed"),
        ("04_Execution/notes.txt", "unsupported"),
        ("collection_metadata.json", "parsed_no_events"),
        ("collection.log", "parsed_no_events"),
    ] {
        assert_eq!(file(&m, rel)["disposition"], disp, "{rel}");
    }
    assert_eq!(
        file(&m, "collection_metadata.json")["artifact"],
        "collector_metadata"
    );
    assert_eq!(file(&m, "collection.log")["artifact"], "collector_log");
    let j = file(&m, "01_FileSystem/$Extend/$J");
    assert_eq!(j["usn"]["mft"]["status"], "paired");
    // a replayed registry log key reached the timeline
    let tl = lines(&out.join("timeline.jsonl"));
    assert!(tl
        .iter()
        .any(|e| e["source"]["relative_path"] == "02_Registry/SOFTWARE"
            && e.to_string().contains("\"Run\"")));
    let c = &m["collections"][0];
    assert_eq!(c["root"], "");
    assert_eq!(c["metadata"]["content"]["Hostname"], "WS042");
    assert_eq!(
        c["metadata"]["collection_time_utc"],
        "2026-08-19T16:01:01.1234567Z"
    );
    assert_eq!(c["metadata"]["collection_time_offset"], "+09:00");
    assert_eq!(c["metadata"]["complete"], false);
    assert_eq!(c["metadata"]["utf8_bom"], true);
    assert_eq!(
        c["log"]["by_level"],
        serde_json::json!({"ERROR": 1, "INFO": 2, "SUCCESS": 1, "WARN": 1})
    );
    assert_eq!(c["log"]["continuation_lines"], 1);
    assert_eq!(
        c["log"]["notices"][1]["message"],
        "Failed      : SAM | access denied\n   at line 3"
    );
    assert_eq!(
        c["partial_copies"],
        serde_json::json!(["03_EventLogs/Security.evtx.PARTIAL-DO-NOT-USE"])
    );
    let codes = codes_of(&out);
    for c in ["collector.incomplete", "collector.log_errors"] {
        assert!(codes.iter().any(|x| x == c), "{c} in {codes:?}");
    }
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("## Collector metadata"));
    assert!(report.contains("| Host | `WS042` |"));
    assert!(report.contains("Collection finished: **no**"));
    assert!(report.contains("| CredentialHives | `False` |"));
    assert!(report.contains("SAM \\| access denied"));
    assert!(report.contains("- `03_EventLogs/Security.evtx.PARTIAL-DO-NOT-USE`"));
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn hostile_and_damaged_members_are_reported_one_by_one() {
    let base = tmp("zip-hostile");
    let parent = base.join("case");
    fs::create_dir(&parent).unwrap();
    let mut enc = Entry::new("enc.evtx", b"ElfFile\0....");
    enc.flags = 1;
    let mut bz = Entry::new("bzip2.evtx", b"ElfFile\0....");
    bz.method = 12;
    let mut badcrc = Entry::new("03/badcrc.evtx", b"ElfFile\0 payload");
    badcrc.crc = Some(0x1234_5678);
    let mut cp437 = Entry::new("", b"cp437");
    cp437.name = b"caf\x82.txt".to_vec();
    let mut link = Entry::new("link", b"/etc/passwd");
    link.unix_mode = Some(0o120777);
    let entries = vec![
        Entry::new("ok.txt", b"plain"),
        Entry::new("../escape.txt", b"zip-slip"),
        Entry::new("a/../../escape2.txt", b"zip-slip"),
        Entry::new("/abs.txt", b"absolute"),
        Entry::new("C:/Windows/drive.txt", b"drive"),
        Entry::new("dir\\back.txt", b"backslash"),
        Entry::new("dir/back.txt", b"same path"),
        Entry::new("Case.txt", b"one"),
        Entry::new("case.txt", b"two"),
        Entry::new("dup.txt", b"first"),
        Entry::new("dup.txt", b"second"),
        enc,
        bz,
        badcrc,
        cp437,
        link,
    ];
    let z = parent.join("hostile.zip");
    fs::write(&z, zipw::build(&entries)).unwrap();
    let before = snapshot(&base);
    let out = base.join("out");
    let o = run(&z, &out, &["--workers", "2"]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 3, "{stderr}");
    let after = snapshot(&base);
    let new: Vec<&String> = after.keys().filter(|k| !before.contains_key(*k)).collect();
    assert!(
        new.iter().all(|k| k.starts_with("out")),
        "written outside the output: {new:?}"
    );
    assert_eq!(
        before,
        after
            .into_iter()
            .filter(|(k, _)| !k.starts_with("out"))
            .collect(),
        "inputs unchanged"
    );
    let m = manifest(&out);
    assert_eq!(m["status"], "complete", "{stderr}");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["evidence_instance"], "hostile");
    let disp = |rel: &str| file(&m, rel)["disposition"].as_str().unwrap().to_string();
    for rel in [
        "../escape.txt",
        "a/../../escape2.txt",
        "/abs.txt",
        "C:/Windows/drive.txt",
    ] {
        assert_eq!(disp(rel), "excluded", "{rel}");
    }
    assert_eq!(disp("ok.txt"), "unsupported");
    assert_eq!(disp("enc.evtx"), "failed");
    assert_eq!(disp("bzip2.evtx"), "failed");
    assert_eq!(disp("03/badcrc.evtx"), "failed");
    assert_eq!(disp("link"), "excluded");
    assert_eq!(disp("caf\u{e9}.txt"), "unsupported");
    // dir\back.txt and dir/back.txt name one path: the first is read
    let back: Vec<&Value> = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["relative_path"] == "dir/back.txt")
        .collect();
    assert_eq!(back.len(), 2);
    assert_eq!(
        back.iter()
            .filter(|f| f["disposition"] == "excluded")
            .count(),
        1
    );
    let codes = codes_of(&out);
    for c in [
        "zip.unsafe_path",
        "zip.member_encrypted",
        "zip.member_method_unsupported",
        "zip.member_unreadable",
        "zip.duplicate_name",
        "zip.duplicate_entries",
        "zip.name_case_collision",
        "zip.name_codepage_assumed",
    ] {
        assert!(codes.iter().any(|x| x == c), "{c} missing from {codes:?}");
    }
    assert_eq!(codes.iter().filter(|c| *c == "zip.unsafe_path").count(), 4);
    assert_eq!(
        codes
            .iter()
            .filter(|c| *c == "zip.name_case_collision")
            .count(),
        2
    );
    // every error line names its file, except the archive-wide duplicate note
    for e in lines(&out.join("errors.jsonl")) {
        if e["code"] == "zip.duplicate_entries" {
            assert!(e["source"].is_null());
        } else {
            assert!(e["source"]["source_id"].is_string(), "{e}");
        }
    }
    // a `\` separator is not an evidence problem: counted in the manifest only
    assert_eq!(m["input"]["summary"]["backslash_separators"], 1);
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("Problems with the ZIP archive as a whole"));
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn unreadable_archives_and_other_files_are_handled() {
    let base = tmp("zip-unreadable");
    // a .zip with no end of central directory record (truncated)
    let full = zipw::build(&[Entry::new("a.txt", b"hello")]);
    let z = base.join("truncated.zip");
    fs::write(&z, &full[..full.len() - 30]).unwrap();
    let out = base.join("out1");
    let o = run(&z, &out, &[]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 3, "{stderr}");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["totals"]["files_discovered"], 0);
    assert_eq!(codes_of(&out), vec!["zip.unreadable".to_string()]);
    assert_eq!(
        m["input"]["sha256"],
        wlp::discover::sha256_file(&z).unwrap()
    );
    // a file that is neither a directory nor a ZIP: usage error, nothing written
    let f = base.join("Security.evtx");
    fs::write(&f, b"ElfFile\0").unwrap();
    let o = run(&f, &base.join("out2"), &[]);
    assert_eq!(code(&o), 64);
    assert!(!base.join("out2").exists());
    // an archive the collector marked as a failed write
    let p = base.join("DFIR_X_1.zip.PARTIAL-DO-NOT-USE");
    fs::write(&p, &full).unwrap();
    let o = run(&p, &base.join("out3"), &[]);
    assert_eq!(code(&o), 64);
    assert!(String::from_utf8_lossy(&o.stderr).contains("incomplete"));
    assert!(!base.join("out3").exists());
    // an empty archive is a clean, empty run
    let e = base.join("empty.zip");
    fs::write(&e, zipw::build(&[])).unwrap();
    let o = run(&e, &base.join("out4"), &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn damaged_deflate_data_fails_that_member_only() {
    let base = tmp("zip-deflate-damage");
    let files = collection();
    let z = base.join("c.zip");
    write_zip(&z, &files, zip::CompressionMethod::Deflated);
    // flip bytes in the middle of the $MFT member's compressed data
    let mut b = fs::read(&z).unwrap();
    let name = b"01_FileSystem/$MFT";
    let at = b.windows(name.len()).position(|w| w == name).unwrap() + name.len() + 2000;
    for x in &mut b[at..at + 64] {
        *x ^= 0x5A;
    }
    fs::write(&z, &b).unwrap();
    let out = base.join("out");
    let o = run(&z, &out, &[]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 3, "{stderr}");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete", "{stderr}");
    assert_eq!(file(&m, "01_FileSystem/$MFT")["disposition"], "failed");
    let mft_err = lines(&out.join("errors.jsonl"))
        .into_iter()
        .find(|e| e["source"]["relative_path"] == "01_FileSystem/$MFT")
        .unwrap();
    assert_eq!(mft_err["code"], "zip.member_unreadable");
    // the journal still decodes; its paired $MFT is reported as unusable
    let j = file(&m, "01_FileSystem/$Extend/$J");
    assert_eq!(j["disposition"], "parsed_with_events");
    assert_eq!(j["usn"]["mft"]["status"], "unreadable");
    assert_eq!(
        file(&m, "02_Registry/SOFTWARE")["disposition"],
        "parsed_with_events"
    );
    assert!(!out.join(".wlp-work").exists());
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn crc32_matches_the_check_value() {
    // the standard CRC-32 check value (ISO-HDLC): crc("123456789")
    assert_eq!(zipw::crc32(b"123456789"), 0xCBF4_3926);
}
