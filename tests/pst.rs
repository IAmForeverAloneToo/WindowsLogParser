//! Outlook PST/OST handling that needs no sample: files named like a store
//! that are not one, and headers WLP refuses before the decoder opens the
//! file. The decoding itself is tested on the pinned public stores in
//! tests/pst_samples.rs.

mod common;
use common::*;
use serde_json::Value;
use std::fs;

/// A 564-byte Unicode header: !BDN, the client, wVer and bCryptMethod at
/// 0x201 ([MS-PST] 2.2.2.6). Nothing past it, so the decoder could not open it.
fn header(client: &[u8; 2], ver: u16, crypt: u8) -> Vec<u8> {
    let mut h = vec![0u8; 564];
    h[..4].copy_from_slice(b"!BDN");
    h[8..10].copy_from_slice(client);
    h[10..12].copy_from_slice(&ver.to_le_bytes());
    h[0x201] = crypt;
    h
}

fn entry<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

#[test]
fn stores_wlp_cannot_read_are_reported_with_the_reason() {
    let base = tmp("pst-refused");
    let input = base.join("in");
    fs::create_dir_all(&input).unwrap();
    fs::write(input.join("not-a-store.pst"), b"plain text\r\n".repeat(50)).unwrap();
    fs::write(input.join("empty.ost"), b"").unwrap();
    fs::write(input.join("short.pst"), &header(b"SM", 23, 1)[..300]).unwrap();
    fs::write(input.join("wip.ost"), header(b"SO", 36, 0x10)).unwrap();
    fs::write(input.join("wver37.pst"), header(b"SM", 37, 1)).unwrap();
    fs::write(input.join("crypt7.pst"), header(b"SM", 23, 7)).unwrap();
    fs::write(input.join("address-book.pab"), header(b"AB", 23, 1)).unwrap();
    fs::write(input.join("header-only.pst"), header(b"SM", 23, 1)).unwrap();
    // a store found by its signature whatever its name
    fs::write(input.join("renamed.bin"), header(b"SM", 23, 0x10)).unwrap();
    let before = snapshot(&input);
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&input), before, "inputs changed");
    let m = manifest(&out);
    assert_eq!(m["status"], "complete");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(m["totals"]["events"], 0);

    let check = |rel: &str, disp: &str, starts: &str| {
        let f = entry(&m, rel);
        assert_eq!(f["disposition"], disp, "{rel}: {}", f["reason"]);
        let r = f["reason"].as_str().unwrap();
        assert!(r.starts_with(starts), "{rel}: {r}");
        if disp != "unsupported" {
            assert_eq!(f["artifact"], "outlook_pst", "{rel}");
        }
    };
    check(
        "not-a-store.pst",
        "unsupported",
        "named like an Outlook data file (*.pst, *.ost) but does not start with the PST header signature !BDN; not decoded",
    );
    check(
        "empty.ost",
        "unsupported",
        "named like an Outlook data file",
    );
    check(
        "short.pst",
        "failed",
        "the file ends inside the PST header (300 bytes)",
    );
    check(
        "wip.ost",
        "failed",
        "its blocks are encrypted with Windows Information Protection (bCryptMethod 0x10)",
    );
    check(
        "renamed.bin",
        "failed",
        "its blocks are encrypted with Windows Information Protection",
    );
    check(
        "wver37.pst",
        "failed",
        "PST (Unicode, Windows Information Protection capable, wVer 37) is a layout the decoder does not read",
    );
    check(
        "crypt7.pst",
        "failed",
        "unknown block encoding (bCryptMethod 0x07)",
    );
    check(
        "address-book.pab",
        "unsupported",
        "a Personal Address Book (wMagicClient \"AB\"), not a mail store; not decoded",
    );
    check(
        "header-only.pst",
        "failed",
        "the PST (Unicode, wVer 23) cannot be opened: ",
    );

    let codes: Vec<(String, String)> = lines(&out.join("errors.jsonl"))
        .iter()
        .map(|e| {
            (
                e["source"]["relative_path"].as_str().unwrap().to_string(),
                e["code"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let want: Vec<(String, String)> = [
        ("crypt7.pst", "pst.unreadable"),
        ("header-only.pst", "pst.unreadable"),
        ("renamed.bin", "pst.encrypted"),
        ("short.pst", "pst.unreadable"),
        ("wip.ost", "pst.encrypted"),
        ("wver37.pst", "pst.unreadable"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    let mut got = codes.clone();
    got.sort();
    assert_eq!(got, want);
    fs::remove_dir_all(&base).unwrap();
}
