//! SRUM database handling that needs no sample: files named like the SRUM
//! database or its ESE sidecars that WLP cannot read are reported, never
//! skipped silently. The decoding itself is tested on the pinned public
//! databases in tests/srum_samples.rs.

mod common;
use common::*;
use std::fs;

fn ese_header_only() -> Vec<u8> {
    // The ESE database header's magic (offset 4) and file type 0 (offset 12),
    // with no page size: it cannot be opened.
    let mut b = vec![0u8; 8192];
    b[4..8].copy_from_slice(&[0xef, 0xcd, 0xab, 0x89]);
    b
}

fn reason(m: &serde_json::Value, rel: &str) -> String {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))["reason"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn files_named_like_srum_that_are_not_readable_are_reported() {
    let base = tmp("srum-named");
    let input = base.join("in");
    fs::create_dir_all(input.join("sru")).unwrap();
    fs::create_dir_all(input.join("other")).unwrap();
    fs::create_dir_all(input.join("lone")).unwrap();
    fs::write(input.join("sru/SRUDB.dat"), b"not a database".repeat(10)).unwrap();
    fs::write(input.join("sru/SRU.log"), vec![b'x'; 100]).unwrap();
    fs::write(input.join("sru/SRU0005A.log"), vec![b'x'; 100]).unwrap();
    fs::write(input.join("sru/SRUDB.jfm"), vec![b'x'; 100]).unwrap();
    fs::write(input.join("other/Other.edb"), ese_header_only()).unwrap();
    fs::write(input.join("other/SRUDB.dat"), ese_header_only()).unwrap();
    fs::write(input.join("lone/SRU.chk"), vec![b'x'; 100]).unwrap();
    fs::write(input.join("lone/SRUres00001.jrs"), vec![b'x'; 100]).unwrap();
    let before = snapshot(&input);
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    // one file failed (an ESE header that cannot be opened, named SRUDB.dat)
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&input), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["events"], 0);

    assert_eq!(disposition_of(&m, "sru/SRUDB.dat"), "unsupported");
    assert!(reason(&m, "sru/SRUDB.dat")
        .starts_with("named like the SRUM database (SRUDB.dat) but not an ESE database"));
    for (rel, kind) in [
        ("sru/SRU.log", "ESE transaction log of sru/SRUDB.dat"),
        ("sru/SRU0005A.log", "ESE transaction log of sru/SRUDB.dat"),
        ("sru/SRUDB.jfm", "ESE flush map of sru/SRUDB.dat"),
    ] {
        assert_eq!(disposition_of(&m, rel), "unsupported", "{rel}");
        let r = reason(&m, rel);
        assert!(r.starts_with(kind), "{rel}: {r}");
        assert!(r.contains("does not replay ESE logs"), "{rel}: {r}");
    }
    // an ESE file of another name is not assumed to be SRUM
    assert_eq!(disposition_of(&m, "other/Other.edb"), "unsupported");
    assert!(reason(&m, "other/Other.edb")
        .starts_with("starts with the ESE database header but cannot be opened"));
    // a SRUDB.dat with the header is: it failed
    assert_eq!(disposition_of(&m, "other/SRUDB.dat"), "failed");
    let errors = lines(&out.join("errors.jsonl"));
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0]["code"], "srum.unreadable");
    assert_eq!(errors[0]["source"]["relative_path"], "other/SRUDB.dat");
    // sidecars with no database beside them say so
    for rel in ["lone/SRU.chk", "lone/SRUres00001.jrs"] {
        assert_eq!(disposition_of(&m, rel), "unsupported", "{rel}");
        assert!(
            reason(&m, rel).contains("with no SRUDB.dat beside it"),
            "{rel}"
        );
    }
    fs::remove_dir_all(&base).unwrap();
}
