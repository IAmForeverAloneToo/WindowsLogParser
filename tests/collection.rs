//! A pounce collection (`<name>.tar.zst` or `.tar.xz` with its manifest
//! beside it) read by wlp must give the same results as the directory it
//! unpacks to; files the collector recorded as partial or failed are
//! reported; and a collection that does not match its manifest is not read
//! at all. Synthetic inputs only; no downloaded samples.

mod common;
use common::hive::*;
use common::*;
use forensicat_core::manifest::*;
use forensicat_core::verify;
use forensicat_core::writer::{Codec, CollectionWriter};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const NAME: &str = "pounce_WS042_20261214T010101Z";
const LOG: &[u8] = b"2026-12-14T01:01:01Z INFO pounce starting\n";

fn files() -> Vec<(String, Vec<u8>)> {
    let mft = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/mft/synth.MFT"
    ))
    .unwrap();
    let root = key("ROOT", T0)
        .child(key("Select", T0 + 1).dword("Current", 1))
        .child(key("Run", T0 + 9).sz("evil", "C:\\x.exe"));
    let mut garbage = b"ElfFile\0".to_vec();
    garbage.extend(std::iter::repeat_n(0xA5u8, 300));
    vec![
        ("01_FileSystem/$MFT".into(), mft),
        (
            "02_Registry/SOFTWARE".into(),
            hive(&root, (3, 3), "SOFTWARE"),
        ),
        ("03_EventLogs/broken.evtx".into(), garbage),
        ("04_Execution/notes.txt".into(), b"not an artifact".to_vec()),
        (
            "05_UserData/Jos\u{e9} \u{30e6}\u{30fc}\u{30b6}/x.txt".into(),
            b"x".to_vec(),
        ),
    ]
}

fn record(path: &str, status: FileStatus) -> FileRecord {
    FileRecord {
        path: path.into(),
        source: format!("C:\\{}", path.replace('/', "\\")),
        method: "api".into(),
        origin: "snapshot".into(),
        target: "test".into(),
        status,
        size: None,
        bytes_read: None,
        sha256: None,
        segment: None,
        error: None,
        created_utc: None,
        modified_utc: None,
        accessed_utc: None,
        mft_record: None,
    }
}

/// Write `files` as a collection in `dir`, plus a partial and a failed
/// record when `recorded_problems`. Returns the collection's path and the
/// manifest's bytes.
fn build(dir: &Path, codec: Codec, recorded_problems: bool) -> (PathBuf, Vec<u8>) {
    let path = dir.join(format!("{NAME}{}", codec.extension()));
    // a small segment target, so the files span several segments
    let mut w = CollectionWriter::create(&path, codec, 2048).unwrap();
    let mut recs = Vec::new();
    for (rel, b) in files() {
        let (s, _) = w
            .add(&rel, b.len() as u64, 1_765_000_000, &mut &b[..])
            .unwrap();
        let mut r = record(&rel, FileStatus::Complete);
        r.size = Some(s.size);
        r.bytes_read = Some(s.bytes_read);
        r.sha256 = Some(s.sha256);
        r.segment = Some(s.segment);
        recs.push(r);
    }
    if recorded_problems {
        struct Fails(usize);
        impl Read for Fails {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 == 0 {
                    return Err(std::io::Error::other("lock violation"));
                }
                let n = buf.len().min(self.0);
                buf[..n].fill(b'p');
                self.0 -= n;
                Ok(n)
            }
        }
        let rel = "03_EventLogs/Security.evtx";
        let (s, _) = w.add(rel, 900, 1_765_000_000, &mut Fails(300)).unwrap();
        let mut r = record(rel, FileStatus::Partial);
        r.size = Some(s.size);
        r.bytes_read = Some(s.bytes_read);
        r.sha256 = Some(s.sha256);
        r.segment = Some(s.segment);
        r.error = s.source_error;
        recs.push(r);
        let mut r = record("02_Registry/SAM", FileStatus::Failed);
        r.error = Some("access denied".into());
        recs.push(r);
    }
    let m = Manifest {
        format: FORMAT.into(),
        format_version: FORMAT_VERSION,
        collection: NAME.into(),
        collector: Collector {
            name: "pounce".into(),
            version: "0.0.0-test".into(),
            binary_sha256: None,
            binary_path: None,
        },
        case: Some("CASE-1".into()),
        operator: Some("analyst".into()),
        host: Host {
            name_reported: "WS042".into(),
            name_sanitised: "WS042".into(),
            os: Some("Windows 11 Pro".into()),
            source: "live".into(),
            system_volume: "C:".into(),
        },
        started_utc: "2026-12-14T01:01:01Z".into(),
        finished_utc: "2026-12-14T01:02:01Z".into(),
        settings: Default::default(),
        compression: Compression {
            method: codec.method().into(),
            level: 3,
            extreme: false,
            threads: 1,
            segment_target_bytes: 2048,
        },
        file_name: path.file_name().unwrap().to_string_lossy().into_owned(),
        segments: vec![],
        final_segment_offset: 0,
        files: recs,
        targets: vec![],
        phases: vec![],
        snapshots: vec![],
        free_space: Default::default(),
        warnings: vec![],
    };
    let bytes = w
        .finish(LOG, |segs, off| {
            let mut m = m.clone();
            m.segments = segs.to_vec();
            m.final_segment_offset = off;
            m.to_bytes()
        })
        .unwrap();
    fs::write(verify::manifest_path(&path).unwrap(), &bytes).unwrap();
    (path, bytes)
}

fn codes_of(out: &Path) -> Vec<String> {
    lines(&out.join("errors.jsonl"))
        .iter()
        .map(|e| e["code"].as_str().unwrap().to_string())
        .collect()
}

/// Outputs comparable between a collection run and a directory run: the
/// manifest without `input`, the report without its Collection section.
fn comparable(out: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut m = comparable_outputs(out);
    let mut v: Value = serde_json::from_slice(&m["manifest.json"]).unwrap();
    v.as_object_mut().unwrap().remove("input");
    // report.md is compared below, without its Collection section
    v["outputs"].as_object_mut().unwrap().remove("report.md");
    m.insert(
        "manifest.json".into(),
        serde_json::to_vec_pretty(&v).unwrap(),
    );
    let report = String::from_utf8(m["report.md"].clone()).unwrap();
    let stripped = match report.find("## Collection\n") {
        Some(i) => {
            let rest = &report[i + 3..];
            let end = rest
                .find("\n## ")
                .map(|j| i + 3 + j + 1)
                .unwrap_or(report.len());
            format!("{}{}", &report[..i], &report[end..])
        }
        None => report,
    };
    m.insert("report.md".into(), stripped.into_bytes());
    m
}

#[test]
fn collection_and_its_unpacked_directory_give_the_same_outputs() {
    let base = tmp("collection-same");
    for codec in [
        Codec::Zstd { level: 3 },
        Codec::Xz {
            preset: 6,
            extreme: false,
        },
    ] {
        let cdir = base.join(codec.method());
        fs::create_dir_all(&cdir).unwrap();
        let (coll, manifest_bytes) = build(&cdir, codec, false);
        let r = verify::verify(&coll, None);
        assert!(r.intact(), "{:#?}", r.problems);
        assert!(r.segments_checked > 2, "files span several segments");
        // the directory the collection unpacks to: its files, the
        // collection log and this collection's manifest, written here from
        // the inputs rather than by unpacking
        let dir = cdir.join("unpacked").join(NAME);
        for (rel, b) in files() {
            let p = dir.join(&rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, b).unwrap();
        }
        fs::write(dir.join(LOG_ENTRY), LOG).unwrap();
        fs::write(dir.join(MANIFEST_ENTRY), &manifest_bytes).unwrap();
        let o = run(&dir, &cdir.join("out-dir"), &[]);
        let c = code(&o);
        assert!(c == 0 || c == 3, "{}", String::from_utf8_lossy(&o.stderr));
        let want = comparable(&cdir.join("out-dir"));
        let out = base.join(format!("out-{}", codec.method()));
        let o = run(&coll, &out, &["--workers", "2"]);
        let c = code(&o);
        assert!(c == 0 || c == 3, "{}", String::from_utf8_lossy(&o.stderr));
        let m = manifest(&out);
        assert_eq!(m["input"]["kind"], "forensicat_collection");
        assert_eq!(m["input"]["verify"]["intact"], true);
        assert_eq!(m["input"]["collection"]["host"], "WS042");
        assert_eq!(m["input"]["collection"]["case"], "CASE-1");
        assert_eq!(
            m["input"]["sha256"],
            forensicat_core::writer::sha256_file(&coll).unwrap()
        );
        let report = fs::read_to_string(out.join("report.md")).unwrap();
        assert!(report.contains("## Collection\n"), "{report}");
        assert!(report.contains("- Verify: intact;"), "{report}");
        let got = comparable(&out);
        assert_eq!(
            got.keys().collect::<Vec<_>>(),
            want.keys().collect::<Vec<_>>()
        );
        for (k, v) in &want {
            assert!(
                got[k] == *v,
                "{k} differs between the {} collection and the directory:\n--- dir\n{}\n--- collection\n{}",
                codec.method(),
                String::from_utf8_lossy(v),
                String::from_utf8_lossy(&got[k])
            );
        }
        // nothing is left behind in the output's work area
        assert!(!out.join(".wlp-work").exists());
    }
}

#[test]
fn recorded_partial_and_failed_files_are_reported() {
    let base = tmp("collection-recorded");
    let (coll, _) = build(&base, Codec::Zstd { level: 3 }, true);
    let out = base.join("out");
    let o = run(&coll, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let errs = lines(&out.join("errors.jsonl"));
    let partial = errs
        .iter()
        .find(|e| e["code"] == "collection.file_partial")
        .expect("partial recorded");
    assert!(partial.to_string().contains("Security.evtx"), "{partial}");
    let failed = errs
        .iter()
        .find(|e| e["code"] == "collection.file_failed")
        .expect("failed recorded");
    assert!(failed.to_string().contains("SAM"), "{failed}");
    let m = manifest(&out);
    assert_eq!(m["input"]["verify"]["files_partial"], 1);
    assert_eq!(m["input"]["verify"]["files_failed"], 1);
    // the rest of the collection was still read
    assert!(!codes_of(&out).contains(&"collection.not_intact".to_string()));
}

#[test]
fn a_damaged_collection_is_not_read() {
    let base = tmp("collection-damaged");
    let (coll, _) = build(&base, Codec::Zstd { level: 3 }, false);
    // one flipped byte inside the first segment's compressed data
    let mut b = fs::read(&coll).unwrap();
    let i = b.len() / 4;
    b[i] ^= 0x40;
    fs::write(&coll, &b).unwrap();
    assert!(!verify::verify(&coll, None).intact());
    let out = base.join("out");
    let o = run(&coll, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let codes = codes_of(&out);
    assert!(
        codes.iter().any(|c| c == "collection.not_intact"),
        "{codes:?}"
    );
    let m = manifest(&out);
    assert_eq!(m["input"]["verify"]["intact"], false);
    // nothing in it was read: no events, no files listed
    assert!(
        lines(&out.join("timeline.jsonl")).is_empty(),
        "a damaged collection produced events"
    );
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("NOT intact, nothing was read"), "{report}");
    // and the manifest beside it is missing: also not read
    let base2 = tmp("collection-no-manifest");
    let (coll2, _) = build(&base2, Codec::Zstd { level: 3 }, false);
    fs::remove_file(verify::manifest_path(&coll2).unwrap()).unwrap();
    let out2 = base2.join("out");
    let o = run(&coll2, &out2, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(codes_of(&out2).iter().any(|c| c == "collection.not_intact"));
}
