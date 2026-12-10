//! Prefetch, LNK, jump list and Recycle Bin handling on small synthetic files
//! whose every byte is written here, so the expected events follow from the
//! format specifications ([MS-SHLLINK] 2.1; the $I layout in libyal's
//! "Windows Recycle.Bin" notes) rather than from WLP's own output.
//! The pinned public samples are in tests/shell_samples.rs.

mod common;
use common::*;
use std::fs;

const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// A shell link of the 76-byte header alone ([MS-SHLLINK] 2.1 ShellLinkHeader).
fn lnk(created: u64, accessed: u64, modified: u64, size: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0x4c];
    b[0..4].copy_from_slice(&0x4cu32.to_le_bytes());
    b[4..20].copy_from_slice(&LNK_CLSID);
    b[24..28].copy_from_slice(&0x20u32.to_le_bytes()); // FILE_ATTRIBUTE_ARCHIVE
    b[28..36].copy_from_slice(&created.to_le_bytes());
    b[36..44].copy_from_slice(&accessed.to_le_bytes());
    b[44..52].copy_from_slice(&modified.to_le_bytes());
    b[52..56].copy_from_slice(&size.to_le_bytes());
    b[60..64].copy_from_slice(&1u32.to_le_bytes()); // SW_SHOWNORMAL
    b
}

/// A Windows 10 $I file (version 2): version, size, deletion FILETIME, path
/// length in characters including the terminator, UTF-16LE path.
fn dollar_i_v2(size: u64, deleted: u64, path: &str) -> Vec<u8> {
    let units: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut b = Vec::new();
    b.extend_from_slice(&2u64.to_le_bytes());
    b.extend_from_slice(&size.to_le_bytes());
    b.extend_from_slice(&deleted.to_le_bytes());
    b.extend_from_slice(&(units.len() as u32).to_le_bytes());
    for u in units {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b
}

// 2024-03-01T12:00:00Z, +1 h, +2 h as FILETIMEs.
const T0: u64 = 133_537_680_000_000_000;
const HOUR: u64 = 36_000_000_000;

#[test]
fn synthetic_shell_artifacts() {
    let root = tmp("artifacts");
    let input = root.join("in");
    fs::create_dir_all(input.join("Recent")).unwrap();
    fs::create_dir_all(input.join("$Recycle.Bin")).unwrap();
    fs::create_dir_all(input.join("Prefetch")).unwrap();
    // Three distinct header times: three events.
    fs::write(
        input.join("Recent/report.lnk"),
        lnk(T0, T0 + 2 * HOUR, T0 + HOUR, 1234),
    )
    .unwrap();
    // Created equals accessed: two events, the first carrying both.
    fs::write(input.join("Recent/same.lnk"), lnk(T0, T0, T0 + HOUR, 0)).unwrap();
    // No times at all: one event without a valid time, so the link is still
    // in the timeline.
    fs::write(input.join("Recent/zero.lnk"), lnk(0, 0, 0, 0)).unwrap();
    // The header signature, then nothing: not decodable.
    fs::write(input.join("Recent/cut.lnk"), &lnk(T0, T0, T0, 0)[..30]).unwrap();
    let path = "C:\\Users\\u\\Documents\\plan.docx";
    fs::write(
        input.join("$Recycle.Bin/$IABC123.docx"),
        dollar_i_v2(4096, T0 + HOUR, path),
    )
    .unwrap();
    // Named like $I but neither header version: unsupported, with the reason.
    fs::write(input.join("$Recycle.Bin/$IBAD.txt"), [0u8; 40]).unwrap();
    // Named .pf, no SCCA or MAM header: unsupported, with the reason.
    fs::write(
        input.join("Prefetch/NOTREAL.EXE-00000000.pf"),
        b"not a prefetch file",
    )
    .unwrap();

    let out = root.join("out");
    let o = run(&input, &out, &["--bodyfile"]);
    let m = manifest(&out);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(m["status"], "complete");
    assert_eq!(
        disposition_of(&m, "Recent/report.lnk"),
        "parsed_with_events"
    );
    assert_eq!(disposition_of(&m, "Recent/same.lnk"), "parsed_with_events");
    assert_eq!(disposition_of(&m, "Recent/zero.lnk"), "parsed_with_events");
    assert_eq!(disposition_of(&m, "Recent/cut.lnk"), "failed");
    assert_eq!(
        disposition_of(&m, "$Recycle.Bin/$IABC123.docx"),
        "parsed_with_events"
    );
    assert_eq!(disposition_of(&m, "$Recycle.Bin/$IBAD.txt"), "unsupported");
    assert_eq!(
        disposition_of(&m, "Prefetch/NOTREAL.EXE-00000000.pf"),
        "unsupported"
    );
    let reasons: Vec<String> = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["disposition"] == "unsupported")
        .map(|f| f["reason"].as_str().unwrap().to_string())
        .collect();
    assert!(
        reasons
            .iter()
            .any(|r| r.starts_with("named like a Recycle Bin $I file")),
        "{reasons:?}"
    );
    assert!(
        reasons
            .iter()
            .any(|r| r.starts_with("named like a Prefetch file")),
        "{reasons:?}"
    );

    let ev = lines(&out.join("timeline.jsonl"));
    let of = |rel: &str| -> Vec<&serde_json::Value> {
        ev.iter()
            .filter(|e| e["source"]["relative_path"] == rel)
            .collect()
    };
    let r = of("Recent/report.lnk");
    assert_eq!(r.len(), 3);
    let times: Vec<&str> = r
        .iter()
        .map(|e| e["time"]["value"].as_str().unwrap())
        .collect();
    assert_eq!(
        times,
        [
            "2024-03-01T12:00:00.0000000Z",
            "2024-03-01T13:00:00.0000000Z",
            "2024-03-01T14:00:00.0000000Z"
        ]
    );
    for e in &r {
        assert_eq!(e["source"]["artifact"], "lnk");
        assert_eq!(e["lnk"]["kind"], "target_times");
        assert_eq!(e["lnk"]["file_size"], 1234);
        assert_eq!(e["lnk"]["file_attributes"], "0x00000020");
    }
    assert_eq!(of("Recent/same.lnk").len(), 2);
    let z = of("Recent/zero.lnk");
    assert_eq!(z.len(), 1);
    assert_eq!(z[0]["time"]["status"], "invalid");
    assert_eq!(z[0]["time"]["reason"], "FILETIME is zero (unset)");
    let d = of("$Recycle.Bin/$IABC123.docx");
    assert_eq!(d.len(), 1);
    assert_eq!(d[0]["time"]["value"], "2024-03-01T13:00:00.0000000Z");
    assert_eq!(d[0]["recycle_bin"]["original_path"], path);
    assert_eq!(d[0]["recycle_bin"]["file_size"], 4096);

    let errs = lines(&out.join("errors.jsonl"));
    assert!(
        errs.iter()
            .any(|e| e["source"]["relative_path"] == "Recent/cut.lnk"
                && e["code"] == "lnk.unreadable"),
        "{errs:?}"
    );

    // l2tcsv rows: Plaso's source and source type names for each artifact.
    let csv = fs::read_to_string(out.join("timeline.l2t.csv")).unwrap();
    let rows: Vec<&str> = csv.lines().skip(1).collect();
    // 3 + 2 + 1 dated rows, and the zero-time link as a "Not a time" row.
    assert_eq!(rows.len(), 3 + 2 + 1 + 1);
    assert!(rows
        .iter()
        .any(|l| l.starts_with("00/00/0000,'--:--:--,-,....,LNK,Windows Shortcut,Not a time,")));
    assert!(rows.iter().any(
        |l| l.starts_with("03/01/2024,13:00:00,UTC,M...,RECBIN,Recycle Bin,Content Deletion Time,")
    ));
    assert_eq!(
        rows.iter()
            .filter(|l| l.contains(",LNK,Windows Shortcut,"))
            .count(),
        6
    );
    // Every event with a valid time has a bodyfile line.
    let body = fs::read_to_string(out.join("timeline.body")).unwrap();
    assert_eq!(body.lines().count(), 6);
    let _ = fs::remove_dir_all(&root);
}

/// A target shell item holding a property store whose first storage has a
/// bad size and the `1SPS` signature 4 bytes in: sootmark-shell 0.3.0 looped
/// forever on it (WLP vendors the crate with the fix, vendor/sootmark-shell.patch).
#[test]
fn damaged_property_store_does_not_hang() {
    let mut item = vec![0u8; 22];
    item[0..2].copy_from_slice(&22u16.to_le_bytes());
    item[2] = 0x00; // class: property view
    item[6..10].copy_from_slice(&0x1014_1981u32.to_le_bytes());
    item[10..14].copy_from_slice(&5u32.to_le_bytes()); // storage size below the 24 minimum
    item[14..18].copy_from_slice(b"1SPS");
    let mut b = lnk(T0, T0, T0, 0);
    b[20..24].copy_from_slice(&1u32.to_le_bytes()); // HasLinkTargetIDList
    b.extend_from_slice(&((item.len() + 2) as u16).to_le_bytes());
    b.extend_from_slice(&item);
    b.extend_from_slice(&[0, 0]);
    let root = tmp("artifacts-hang");
    let input = root.join("in");
    fs::create_dir_all(&input).unwrap();
    fs::write(input.join("store.lnk"), &b).unwrap();
    let out = root.join("out");
    let mut child = wlp()
        .arg("timeline")
        .arg(&input)
        .arg("--out")
        .arg(&out)
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            panic!("wlp did not finish within 60 s on a damaged property store");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0));
    assert_eq!(
        disposition_of(&manifest(&out), "store.lnk"),
        "parsed_with_events"
    );
    let _ = fs::remove_dir_all(&root);
}

/// A shell item FAT date of 30 February is impossible and gives no time;
/// sootmark-shell 0.3.0 rolled it over to 1 March (vendor/sootmark-shell.patch).
#[test]
fn impossible_fat_date_gives_no_time() {
    fn entry(class: u8, date: u16, name: &[u8]) -> Vec<u8> {
        let mut it = vec![0u8; 14];
        it[2] = class;
        it[8..10].copy_from_slice(&date.to_le_bytes());
        it[10..12].copy_from_slice(&(12u16 << 11).to_le_bytes()); // 12:00:00
        it.extend_from_slice(name);
        it.push(0);
        let n = it.len() as u16;
        it[0..2].copy_from_slice(&n.to_le_bytes());
        it
    }
    // [MS-SHLLINK] IDList: items, then a 2-byte zero terminator. FAT date:
    // (year - 1980) << 9 | month << 5 | day.
    let feb28 = (36u16 << 9) | (2 << 5) | 28;
    let feb30 = (36u16 << 9) | (2 << 5) | 30;
    let mut list = entry(0x31, feb28, b"DIR");
    list.extend(entry(0x32, feb30, b"FILE.TXT"));
    list.extend_from_slice(&[0, 0]);
    let mut b = lnk(T0, T0, T0, 0);
    b[20..24].copy_from_slice(&1u32.to_le_bytes()); // HasLinkTargetIDList
    b.extend_from_slice(&(list.len() as u16).to_le_bytes());
    b.extend_from_slice(&list);
    let root = tmp("artifacts-fat");
    let input = root.join("in");
    fs::create_dir_all(&input).unwrap();
    fs::write(input.join("fat.lnk"), &b).unwrap();
    let out = root.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let items: Vec<serde_json::Value> = lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| e["lnk"]["kind"] == "shell_item_times")
        .collect();
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0]["time"]["value"], "2016-02-28T12:00:00.0000000Z");
    assert_eq!(items[0]["lnk"]["shell_item"]["name"], "DIR");
    let _ = fs::remove_dir_all(&root);
}
