//! End-to-end tests of the l2tcsv and body file exports on the committed
//! synthetic `$MFT` (which has times before 1970, after 2038, at the Unix
//! epoch and zero/invalid ones), a damaged EVTX header and an unsupported
//! file. No downloaded samples are needed.

mod common;
use common::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

const L2T: &str = "timeline.l2t.csv";
const BODY: &str = "timeline.body";

fn tree(name: &str) -> (PathBuf, PathBuf) {
    let base = tmp(name);
    let inp = base.join("case-x");
    let put = |p: &Path, b: &[u8]| {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b).unwrap();
    };
    put(
        &inp.join("C/$MFT"),
        &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mft/synth.MFT"))
            .unwrap(),
    );
    put(&inp.join("notes, with comma.txt"), b"not an artifact");
    let mut bad = b"ElfFile\0".to_vec();
    bad.extend(std::iter::repeat_n(0x5Au8, 300));
    put(&inp.join("logs/damaged.evtx"), &bad);
    (base, inp)
}

fn text(p: &Path) -> String {
    fs::read_to_string(p).unwrap()
}

/// Events per source ID, and how many have a valid time from 1970-01-01T00:00:01Z on.
fn timeline_counts(out: &Path) -> (BTreeMap<String, u64>, u64, u64, u64) {
    let mut per = BTreeMap::new();
    let (mut writable, mut invalid, mut before) = (0, 0, 0);
    for e in lines(&out.join("timeline.jsonl")) {
        *per.entry(e["source"]["source_id"].as_str().unwrap().to_string())
            .or_insert(0) += 1;
        match e["time"]["filetime"].as_i64() {
            Some(t) if e["time"]["status"] == "valid" => {
                let secs = (t - 116_444_736_000_000_000).div_euclid(10_000_000);
                if secs > 0 {
                    writable += 1
                } else {
                    before += 1
                }
            }
            _ => invalid += 1,
        }
    }
    (per, writable, invalid, before)
}

#[test]
fn l2tcsv_by_default_bodyfile_on_request_both_reconciled() {
    let (base, inp) = tree("exports");
    let before = snapshot(&inp);
    let out = base.join("out");
    let o = run(&inp, &out, &["--bodyfile"]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(snapshot(&inp), before, "inputs unchanged");

    let (per, writable, invalid, before_1970) = timeline_counts(&out);
    let events: u64 = per.values().sum();
    assert!(
        invalid > 0 && before_1970 > 0,
        "the synthetic MFT covers these"
    );

    // l2tcsv: header, one row per event, provenance first in extra
    let l2t = text(&out.join(L2T));
    let rows: Vec<&str> = l2t.lines().collect();
    assert_eq!(
        rows[0],
        "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra"
    );
    assert_eq!(rows.len() as u64, events + 1);
    let mut per_l2t: BTreeMap<String, u64> = BTreeMap::new();
    let mut no_time = 0;
    for r in &rows[1..] {
        let f: Vec<&str> = r.split(',').collect();
        assert_eq!(f.len(), 17, "{r}");
        let sid = f[16]
            .strip_prefix("source_id: ")
            .unwrap()
            .split("; ")
            .next()
            .unwrap();
        *per_l2t.entry(sid.to_string()).or_insert(0) += 1;
        assert!(f[16].contains("; relative_path: C/$MFT; evidence_instance: case-x; artifact: mft; locator: file_offset="), "{r}");
        if f[0] == "00/00/0000" {
            // Plaso's placeholders, never a made-up date
            assert_eq!(&f[1..4], ["'--:--:--", "-", "...."], "{r}");
            assert_eq!(f[6], "Not a time");
            assert!(f[14].starts_with("no valid time: invalid"), "{r}");
            no_time += 1;
        } else {
            assert_eq!(f[2], "UTC");
            assert!(f[16].contains("; time_utc: "), "{r}");
        }
    }
    assert_eq!(per_l2t, per);
    assert_eq!(no_time, invalid);
    // a time before 1970 and one after 2038 keep their real dates
    assert!(rows
        .iter()
        .any(|r| r.starts_with("06/01/1950,00:00:00,UTC,")));
    assert!(rows
        .iter()
        .any(|r| r.starts_with("01/01/2500,00:00:00,UTC,")));

    // body file: one line per writable event, the rest counted by reason
    let body = text(&out.join(BODY));
    let n = body.lines().count() as u64;
    assert_eq!(n, writable);
    let ex = &m["exports"];
    assert_eq!(ex[L2T]["rows"], events);
    assert_eq!(ex[L2T]["timezone"], "UTC");
    assert_eq!(ex[BODY]["rows"], writable);
    let sk = &ex[BODY]["skipped"];
    assert_eq!(sk["no_valid_time"], invalid);
    assert_eq!(
        sk["before_1970"].as_u64().unwrap() + sk["unix_second_zero"].as_u64().unwrap(),
        before_1970
    );
    for l in body.lines() {
        let f: Vec<&str> = l.split('|').collect();
        assert_eq!(f.len(), 11, "{l}");
        assert!(f[1].contains("(wlp: relative_path=C/$MFT; "), "{l}");
        assert!(!f[1].contains('\\'), "backslashes are written as /: {l}");
        let t: Vec<i64> = f[7..].iter().map(|x| x.parse().unwrap()).collect();
        assert!(t.iter().all(|&x| x >= 0) && t.iter().any(|&x| x > 0), "{l}");
    }
    assert_eq!(m["outputs"][L2T]["sha256"], ex[L2T]["sha256"]);
    assert_eq!(m["outputs"][BODY]["lines"], n);
    assert_eq!(ex[L2T]["evidence_time_zone_applied"], false);
    let report = text(&out.join("report.md"));
    assert!(report.contains("## Exports"), "{report}");
    assert!(
        report.contains("| `timeline.body` | bodyfile |"),
        "{report}"
    );
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn exports_can_be_turned_off_and_bodyfile_is_off_by_default() {
    let (base, inp) = tree("exports-off");
    let a = base.join("a");
    assert_eq!(code(&run(&inp, &a, &[])), 3);
    assert!(a.join(L2T).exists());
    assert!(!a.join(BODY).exists());
    let b = base.join("b");
    assert_eq!(code(&run(&inp, &b, &["--no-l2tcsv"])), 3);
    assert!(!b.join(L2T).exists());
    let m = manifest(&b);
    assert_eq!(m["exports"], Value::Object(Default::default()));
    assert!(m["outputs"].get(L2T).is_none());
    // the timeline itself does not change
    assert_eq!(
        fs::read(a.join("timeline.jsonl")).unwrap(),
        fs::read(b.join("timeline.jsonl")).unwrap()
    );
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn exports_are_identical_across_workers_and_working_directories() {
    let (base, inp) = tree("exports-det");
    let a = base.join("a");
    let b = base.join("b");
    assert_eq!(code(&run(&inp, &a, &["--bodyfile", "--workers", "1"])), 3);
    let o = wlp()
        .current_dir(&base)
        .args([
            "timeline",
            "case-x",
            "--out",
            "b",
            "--bodyfile",
            "--workers",
            "4",
        ])
        .args(["--sort-memory-mb", "1"])
        .output()
        .unwrap();
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    for f in [L2T, BODY, "timeline.jsonl", "report.md"] {
        assert_eq!(
            fs::read(a.join(f)).unwrap(),
            fs::read(b.join(f)).unwrap(),
            "{f} differs"
        );
    }
    let (mut ma, mut mb) = (manifest(&a), manifest(&b));
    ma.as_object_mut().unwrap().remove("run");
    mb.as_object_mut().unwrap().remove("run");
    assert_eq!(ma, mb);
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn empty_input_gives_header_only_exports() {
    let base = tmp("exports-empty");
    let inp = base.join("in");
    fs::create_dir_all(&inp).unwrap();
    let out = base.join("out");
    assert_eq!(code(&run(&inp, &out, &["--bodyfile"])), 0);
    assert_eq!(text(&out.join(L2T)).lines().count(), 1);
    assert_eq!(text(&out.join(BODY)), "");
    assert_eq!(manifest(&out)["exports"][BODY]["rows"], 0);
    fs::remove_dir_all(&base).unwrap();
}
