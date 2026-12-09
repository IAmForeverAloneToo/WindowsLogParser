//! End-to-end tests on synthetic inputs. These need no downloaded samples.

mod common;
use common::*;
use std::fs;

fn write(p: &std::path::Path, b: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, b).unwrap();
}

#[test]
fn unsupported_empty_and_damaged_headers_are_accounted_for() {
    let base = tmp("synthetic");
    let inp = base.join("case-17");
    write(&inp.join("host/notes.txt"), b"not a log");
    write(&inp.join("host/empty.evtx"), b"");
    let mut garbage = b"ElfFile\0".to_vec();
    garbage.extend(std::iter::repeat_n(0xA5u8, 200));
    write(&inp.join("host/deep/er/garbage.evtx"), &garbage);
    let mut short = b"ElfFile\0".to_vec();
    short.resize(3000, 0);
    write(&inp.join("host/short.bin"), &short); // EVTX signature, no .evtx extension
    write(
        &inp.join("host/wrongmagic.evtx"),
        b"MZ\x90\0 this is a PE, not a log",
    );
    let before = snapshot(&inp);
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 3, "{stderr}");
    assert!(stderr.contains("complete:"), "{stderr}");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["evidence_instance"], "case-17");
    assert_eq!(disposition_of(&m, "host/notes.txt"), "unsupported");
    for f in [
        "host/empty.evtx",
        "host/deep/er/garbage.evtx",
        "host/short.bin",
        "host/wrongmagic.evtx",
    ] {
        assert_eq!(disposition_of(&m, f), "failed", "{f}");
    }
    assert_eq!(fs::read_to_string(out.join("timeline.jsonl")).unwrap(), "");
    let errs = lines(&out.join("errors.jsonl"));
    assert_eq!(errs.len(), 4);
    for e in &errs {
        assert_eq!(e["severity"], "error");
        assert!(e["source"]["source_id"]
            .as_str()
            .unwrap()
            .starts_with("wlp-src-"));
        assert!(e["source"]["relative_path"].is_string());
        assert_eq!(e["source"]["evidence_instance"], "case-17");
    }
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(before, snapshot(&inp), "inputs must be unchanged");
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("| unsupported | 1 | 0 |"));
    assert!(report.contains("| failed | 4 | 0 |"));
    assert!(!out.join(".wlp-work").exists());
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn empty_input_is_a_clean_run() {
    let base = tmp("empty");
    let inp = base.join("in");
    fs::create_dir_all(&inp).unwrap();
    let out = base.join("out");
    let o = run(&inp, &out, &["--evidence-instance", "lab-1"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["evidence_instance"], "lab-1");
    assert_eq!(m["totals"]["files_discovered"], 0);
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn refuses_non_empty_output_and_overlap() {
    let base = tmp("refuse");
    let inp = base.join("in");
    write(&inp.join("a.txt"), b"x");
    let out = base.join("out");
    write(&out.join("keep.txt"), b"earlier result");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 64);
    assert_eq!(
        fs::read_dir(&out).unwrap().count(),
        1,
        "must not touch a non-empty output directory"
    );
    assert_eq!(fs::read(out.join("keep.txt")).unwrap(), b"earlier result");

    let o = run(&inp, &inp.join("out"), &[]);
    assert_eq!(code(&o), 64);
    assert!(
        !inp.join("out").exists(),
        "must not write into the evidence"
    );
    let o = run(&inp, &base, &[]);
    assert_eq!(code(&o), 64, "input inside output");
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn unusable_output_location_fails_without_reporting_success() {
    let base = tmp("outfile");
    let inp = base.join("in");
    write(&inp.join("a.txt"), b"x");
    write(&base.join("afile"), b"x");
    let o = run(&inp, &base.join("afile").join("out"), &[]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 2, "{stderr}");
    assert!(stderr.contains("FAILED"), "{stderr}");
    assert!(!stderr.contains("complete:"), "{stderr}");
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn usage_errors() {
    assert_eq!(wlp().output().unwrap().status.code(), Some(64));
    assert_eq!(
        wlp()
            .args(["timeline", "x"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(64)
    );
    assert_eq!(
        wlp().args(["bogus"]).output().unwrap().status.code(),
        Some(64)
    );
    let base = tmp("usage");
    let o = run(&base.join("missing"), &base.join("out"), &[]);
    assert_eq!(code(&o), 64);
    assert!(!base.join("out").exists());
    fs::remove_dir_all(&base).unwrap();
}

#[cfg(unix)]
#[test]
fn symlinks_are_excluded_not_followed() {
    let base = tmp("symlink");
    let inp = base.join("in");
    write(&inp.join("real.txt"), b"x");
    let outside = base.join("outside");
    write(&outside.join("secret.evtx"), b"ElfFile\0");
    std::os::unix::fs::symlink(&outside, inp.join("dirlink")).unwrap();
    std::os::unix::fs::symlink(outside.join("secret.evtx"), inp.join("filelink.evtx")).unwrap();
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(disposition_of(&m, "dirlink"), "excluded");
    assert_eq!(disposition_of(&m, "filelink.evtx"), "excluded");
    assert_eq!(m["totals"]["files_discovered"], 3);
    fs::remove_dir_all(&base).unwrap();
}

/// A write failure part-way through the exports (file size limit) must give
/// exit status 2 and no success message.
#[cfg(unix)]
#[test]
fn write_failure_is_surfaced() {
    let base = tmp("efbig");
    let inp = base.join("in");
    for i in 0..20 {
        let mut g = b"ElfFile\0".to_vec();
        g.extend(std::iter::repeat_n(0x11u8, 100));
        write(&inp.join(format!("bad-{i:02}.evtx")), &g);
    }
    let out = base.join("out");
    // 1 KiB file-size limit: errors.jsonl (20 lines of ~400 bytes) cannot be written.
    let o = std::process::Command::new("sh")
        .arg("-c")
        .arg("trap '' XFSZ; ulimit -f 2; exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_wlp"))
        .args(["timeline"])
        .arg(&inp)
        .arg("--out")
        .arg(&out)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 2, "{stderr}");
    assert!(stderr.contains("FAILED"), "{stderr}");
    assert!(!stderr.contains("complete:"), "{stderr}");
    assert!(
        !out.join("errors.jsonl").exists(),
        "no export under its final name"
    );
    if out.join("manifest.json").exists() {
        assert_eq!(manifest(&out)["status"], "failed");
    }
    fs::remove_dir_all(&base).unwrap();
}
