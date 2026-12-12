//! End-to-end tests of registry hive input on synthetic hives and logs built
//! by tests/common/hive.rs. These need no downloaded samples.

mod common;
use common::hive::*;
use common::*;
use serde_json::Value;
use std::fs;
use std::path::Path;

fn write(p: &Path, b: &[u8]) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, b).unwrap();
}

fn tf(year: u16, month: u16, day: u16, hour: u16, dow: u16) -> Vec<u8> {
    [year, month, day, hour, 0, 0, 0, dow]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect()
}

/// TimeZoneInformation as Windows writes it for US Eastern time.
fn eastern(lw: u64) -> Key {
    key("TimeZoneInformation", lw)
        .dword("Bias", 300)
        .sz("StandardName", "@tzres.dll,-112")
        .dword("StandardBias", 0)
        .bin("StandardStart", &tf(0, 11, 1, 2, 0))
        .sz("DaylightName", "@tzres.dll,-111")
        .dword("DaylightBias", (-60i32) as u32)
        .bin("DaylightStart", &tf(0, 3, 2, 2, 0))
        .dword("ActiveTimeBias", 240)
        .sz("TimeZoneKeyName", "Eastern Standard Time")
        .dword("DynamicDaylightTimeDisabled", 0)
}

fn tokyo(lw: u64) -> Key {
    key("TimeZoneInformation", lw)
        .dword("Bias", (-540i32) as u32)
        .sz("StandardName", "@tzres.dll,-632")
        .dword("StandardBias", 0)
        .bin("StandardStart", &[0u8; 16])
        .sz("DaylightName", "@tzres.dll,-631")
        .dword("DaylightBias", (-60i32) as u32)
        .bin("DaylightStart", &[0u8; 16])
        .dword("ActiveTimeBias", (-540i32) as u32)
        .sz("TimeZoneKeyName", "Tokyo Standard Time")
        .dword("DynamicDaylightTimeDisabled", 0)
}

fn system_root(tz: Key) -> Key {
    key("ROOT", T0)
        .child(
            key("Select", T0 + 1)
                .dword("Current", 1)
                .dword("Default", 1),
        )
        .child(
            key("ControlSet001", T0 + 2)
                .child(key("Control", T0 + 3).child(tz))
                .child(key("Services", T0 + 4)),
        )
        .child(key("Setup", 0)) // zero last-write time
}

fn reg_events(out: &Path) -> Vec<Value> {
    lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["artifact"] == "registry_hive")
        .collect()
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

fn codes(out: &Path) -> Vec<String> {
    lines(&out.join("errors.jsonl"))
        .iter()
        .map(|e| e["code"].as_str().unwrap().to_string())
        .collect()
}

/// File offsets of the cells in the first hive bin.
fn cells(h: &[u8]) -> Vec<usize> {
    let mut v = Vec::new();
    let mut o = 4096 + 32;
    while o < 8192 {
        let size = i32::from_le_bytes(h[o..o + 4].try_into().unwrap()).unsigned_abs() as usize;
        v.push(o);
        o += size;
    }
    v
}

fn snapshot_text(out: &Path) -> (String, String, Value) {
    let mut m = manifest(out);
    m.as_object_mut().unwrap().remove("run");
    (
        fs::read_to_string(out.join("timeline.jsonl")).unwrap(),
        fs::read_to_string(out.join("errors.jsonl")).unwrap(),
        m,
    )
}

#[test]
fn clean_system_hive_gives_key_events_and_time_zone() {
    let base = tmp("reg-clean");
    let inp = base.join("host-a");
    write(
        &inp.join("C/Windows/System32/config/SYSTEM"),
        &hive(
            &system_root(eastern(T0 + 5)),
            (7, 7),
            "\\??\\C:\\Windows\\System32\\config\\SYSTEM",
        ),
    );
    let before = snapshot(&inp);
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let rel = "C/Windows/System32/config/SYSTEM";
    let m = manifest(&out);
    let f = file(&m, rel);
    assert_eq!(f["artifact"], "registry_hive");
    assert_eq!(f["disposition"], "parsed_with_events");
    assert_eq!(f["registry"]["dirty"], false);
    assert_eq!(f["registry"]["image"], "primary");
    assert_eq!(f["registry"]["log_replay"], "none");
    assert_eq!(f["registry"]["walk"]["keys"], 7);
    assert_eq!(f["registry"]["walk"]["values"], 12);
    assert_eq!(f["registry"]["walk"]["keys_with_invalid_time"], 1);

    let ev = reg_events(&out);
    assert_eq!(ev.len(), 7);
    let paths: Vec<&str> = ev
        .iter()
        .map(|e| e["registry"]["key_path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        [
            "",
            "Select",
            "ControlSet001",
            "ControlSet001\\Control",
            "ControlSet001\\Services",
            "ControlSet001\\Control\\TimeZoneInformation",
            "Setup"
        ],
        "sorted by UTC time; the key with no usable time last"
    );
    for e in &ev {
        assert_eq!(e["source"]["relative_path"], rel);
        assert_eq!(e["source"]["evidence_instance"], "host-a");
        assert_eq!(e["source"]["source_id"], f["source_id"]);
        assert_eq!(e["registry"]["event_type"], "key_last_write");
        assert_eq!(e["registry"]["root_key_name"], "ROOT");
        let lo = &e["locator"];
        assert_eq!(lo["image"], "primary");
        assert_eq!(
            lo["file_offset"].as_u64().unwrap(),
            lo["cell_offset"].as_u64().unwrap() + 4096
        );
    }
    assert_eq!(ev[1]["time"]["value"], "2024-01-17T21:20:00.0000001Z");
    assert_eq!(ev[1]["registry"]["values"][0]["name"], "Current");
    assert_eq!(ev[1]["registry"]["values"][0]["data"], 1);
    assert_eq!(ev[6]["time"]["status"], "invalid");
    assert_eq!(ev[6]["time"]["raw"], "0");
    let tz_ev = &ev[5]["registry"]["values"];
    let key_name = tz_ev
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "TimeZoneKeyName")
        .unwrap();
    assert_eq!(key_name["data"], "Eastern Standard Time");

    let tz = &m["time_zone"];
    assert_eq!(tz["evidence_instance"], "host-a");
    assert_eq!(tz["status"], "derived");
    let s = &tz["settings"];
    assert_eq!(s["time_zone_key_name"], "Eastern Standard Time");
    assert_eq!(s["utc_offset_standard"], "-05:00");
    assert_eq!(s["utc_offset_daylight"], "-04:00");
    assert_eq!(s["active_utc_offset"], "-04:00");
    assert_eq!(
        s["standard_start"]["description"],
        "first Sunday of November at 02:00:00.000 local time"
    );
    assert_eq!(
        s["daylight_start"]["description"],
        "second Sunday of March at 02:00:00.000 local time"
    );
    let src = &tz["sources"][0];
    assert_eq!(src["relative_path"], rel);
    assert_eq!(src["control_set"], "ControlSet001");
    assert_eq!(
        src["key_path"],
        "ControlSet001\\Control\\TimeZoneInformation"
    );
    assert_eq!(src["key_file_offset"], ev[5]["locator"]["file_offset"]);

    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("## Registry hives"), "{report}");
    assert!(report.contains("## Evidence time zone"), "{report}");
    assert!(report.contains("Eastern Standard Time"), "{report}");
    assert_eq!(m["verification"]["readback"], "passed");
    assert_eq!(before, snapshot(&inp), "inputs must be unchanged");
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn time_zone_follows_select_current_and_reports_conflicts() {
    let base = tmp("reg-tz");
    // Select\Current = 2: ControlSet002 (Tokyo) is the one in use.
    let root = key("ROOT", T0)
        .child(key("Select", T0).dword("Current", 2))
        .child(key("ControlSet001", T0).child(key("Control", T0).child(eastern(T0))))
        .child(key("ControlSet002", T0).child(key("Control", T0).child(tokyo(T0 + 9))));
    let inp = base.join("in");
    write(&inp.join("one/SYSTEM"), &hive(&root, (3, 3), "SYSTEM"));
    let out = base.join("out1");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let tz = &manifest(&out)["time_zone"];
    assert_eq!(tz["status"], "derived");
    assert_eq!(tz["settings"]["time_zone_key_name"], "Tokyo Standard Time");
    assert_eq!(tz["settings"]["utc_offset_standard"], "+09:00");
    assert_eq!(tz["settings"]["standard_start"]["kind"], "none");
    assert_eq!(tz["sources"][0]["control_set"], "ControlSet002");
    assert_eq!(tz["sources"][0]["control_set_basis"], "Select\\Current = 2");
    assert_eq!(
        tz["sources"][0]["other_control_sets_differ"][0],
        "ControlSet001"
    );

    // A second SYSTEM hive in the same evidence with another zone: conflicting.
    write(
        &inp.join("two/SYSTEM"),
        &hive(&system_root(eastern(T0)), (3, 3), "SYSTEM"),
    );
    let out = base.join("out2");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let tz = &manifest(&out)["time_zone"];
    assert_eq!(tz["status"], "conflicting");
    assert!(tz["settings"].is_null(), "no single zone is chosen");
    assert_eq!(tz["sources"].as_array().unwrap().len(), 2);
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("conflicting"), "{report}");

    // No SYSTEM hive at all: not_found, never the analysis host's zone.
    let inp2 = base.join("in2");
    write(
        &inp2.join("NTUSER.DAT"),
        &hive(
            &key("ROOT", T0).child(key("Software", T0)),
            (1, 1),
            "NTUSER.DAT",
        ),
    );
    let out = base.join("out3");
    let o = run(&inp2, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let tz = &manifest(&out)["time_zone"];
    assert_eq!(tz["status"], "not_found");
    assert!(tz["settings"].is_null());
    fs::remove_dir_all(&base).unwrap();
}

/// A dirty hive and a new-format log written from two hive states: WLP must
/// replay the log in memory, produce the same keys as the newer state, and
/// leave both input files byte-for-byte unchanged.
fn dirty_pair() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let old_root = system_root(eastern(T0 + 5));
    let new_root = key("ROOT", T0)
        .child(
            key("Select", T0 + 1)
                .dword("Current", 1)
                .dword("Default", 1),
        )
        .child(
            key("ControlSet001", T0 + 2)
                .child(key("Control", T0 + 3).child(eastern(T0 + 5)))
                .child(
                    key("Services", T0 + 50)
                        .child(key("EvilSvc", T0 + 51).sz("ImagePath", "C:\\x.exe")),
                ),
        )
        .child(key("Setup", 0));
    let newer = hive(&new_root, (9, 9), "SYSTEM");
    // on disk: the old bins, base block saying a write of sequence 9 never finished
    let mut on_disk = hive(&old_root, (9, 8), "SYSTEM");
    on_disk[40..44].copy_from_slice(&newer[40..44]);
    fix_checksum(&mut on_disk);
    let log = new_format_log(&on_disk, &newer, 8);
    (on_disk, log, newer)
}

fn key_view(ev: &[Value]) -> Vec<(String, Value, Value)> {
    let mut v: Vec<_> = ev
        .iter()
        .map(|e| {
            (
                e["registry"]["key_path"].as_str().unwrap().to_string(),
                e["time"].clone(),
                e["registry"]["values"].clone(),
            )
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

#[test]
fn new_format_log_is_replayed_in_memory_only() {
    let base = tmp("reg-replay");
    let (on_disk, log, newer) = dirty_pair();
    let inp = base.join("in");
    write(&inp.join("config/SYSTEM"), &on_disk);
    write(&inp.join("config/SYSTEM.LOG1"), &log);
    write(&inp.join("config/SYSTEM.LOG2"), &[]);
    let before = snapshot(&inp);
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(before, snapshot(&inp), "hive and logs must be unchanged");
    let m = manifest(&out);
    assert_eq!(m["verification"]["inputs_unchanged"], true);
    let h = &file(&m, "config/SYSTEM")["registry"];
    assert_eq!(h["dirty"], true);
    assert_eq!(h["image"], "recovered");
    assert_eq!(h["log_replay"], "applied");
    assert_eq!(h["log_entries_applied"], 1);
    let l1 = file(&m, "config/SYSTEM.LOG1");
    assert_eq!(l1["artifact"], "registry_transaction_log");
    assert_eq!(l1["disposition"], "parsed_no_events");
    assert_eq!(l1["registry"]["role"], "transaction_log");
    assert_eq!(l1["registry"]["replay"]["status"], "applied", "{l1}");
    assert_eq!(
        file(&m, "config/SYSTEM.LOG2")["disposition"],
        "parsed_no_events"
    );

    let ev = reg_events(&out);
    assert_eq!(ev.len(), 8);
    for e in &ev {
        assert_eq!(e["locator"]["image"], "recovered");
    }
    assert!(ev
        .iter()
        .any(|e| e["registry"]["key_path"] == "ControlSet001\\Services\\EvilSvc"));

    // the same keys, times and values as the hive state the log describes
    let clean = base.join("clean");
    write(&clean.join("SYSTEM"), &newer);
    let out2 = base.join("out2");
    let o = run(&clean, &out2, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(key_view(&ev), key_view(&reg_events(&out2)));
    fs::remove_dir_all(&base).unwrap();
}

/// Three hive states; the file on disk holds the first, two log entries
/// (sequence 8 and 9) lead to the third.
fn three_states() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (on_disk, _, b) = dirty_pair();
    let c_root = key("ROOT", T0)
        .child(
            key("Select", T0 + 1)
                .dword("Current", 1)
                .dword("Default", 1),
        )
        .child(
            key("ControlSet001", T0 + 2)
                .child(key("Control", T0 + 3).child(eastern(T0 + 5)))
                .child(
                    key("Services", T0 + 60)
                        .child(key("EvilSvc", T0 + 51).sz("ImagePath", "C:\\x.exe"))
                        .child(key("Second", T0 + 61).dword("Start", 2)),
                ),
        )
        .child(key("Setup", 0));
    let c = hive(&c_root, (10, 10), "SYSTEM");
    let mut on_disk = on_disk;
    on_disk[4..8].copy_from_slice(&10u32.to_le_bytes());
    fix_checksum(&mut on_disk);
    (on_disk, b, c)
}

#[test]
fn entries_in_both_logs_are_applied_in_sequence_and_replay_stops_at_a_bad_one() {
    let base = tmp("reg-twologs");
    let (on_disk, b, c) = three_states();
    let mut log1 = log_base_block(&b, 8);
    log1.extend(log_entry(&on_disk, &b, 8));
    let mut log2 = log_base_block(&c, 9);
    log2.extend(log_entry(&b, &c, 9));

    let reference = |state: &[u8], name: &str| {
        let d = base.join(format!("ref-{name}"));
        write(&d.join("SYSTEM"), state);
        let o = base.join(format!("ref-out-{name}"));
        assert_eq!(code(&run(&d, &o, &[])), 0);
        key_view(&reg_events(&o))
    };

    let inp = base.join("good");
    write(&inp.join("SYSTEM"), &on_disk);
    write(&inp.join("SYSTEM.LOG1"), &log1);
    write(&inp.join("SYSTEM.LOG2"), &log2);
    let before = snapshot(&inp);
    let out = base.join("out-good");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(before, snapshot(&inp));
    let m = manifest(&out);
    let h = &file(&m, "SYSTEM")["registry"];
    assert_eq!(h["log_replay"], "applied");
    assert_eq!(h["log_entries_applied"], 2);
    assert_eq!(key_view(&reg_events(&out)), reference(&c, "c"));

    // The second log's only entry is damaged: replay stops after the first, as
    // Windows would. A torn last entry is normal after a crash, so this is a
    // warning and the hive is still the state Windows would load.
    let mut bad2 = log2.clone();
    let n = bad2.len();
    bad2[n - 200] ^= 0x01;
    let inp = base.join("bad");
    write(&inp.join("SYSTEM"), &on_disk);
    write(&inp.join("SYSTEM.LOG1"), &log1);
    write(&inp.join("SYSTEM.LOG2"), &bad2);
    let out = base.join("out-bad");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    let h = &file(&m, "SYSTEM")["registry"];
    assert_eq!(h["log_replay"], "partly_applied", "{h}");
    assert_eq!(h["log_entries_applied"], 1);
    assert_eq!(h["image"], "recovered");
    assert_eq!(key_view(&reg_events(&out)), reference(&b, "b"));
    let errs = lines(&out.join("errors.jsonl"));
    let hm = errs
        .iter()
        .find(|e| e["code"] == "registry.log_entry_hash_mismatch")
        .expect("hash mismatch reported");
    assert_eq!(hm["source"]["relative_path"], "SYSTEM.LOG2");
    assert_eq!(hm["severity"], "warning");
    assert_eq!(hm["locator"]["file_offset"], 512, "{hm}");
    assert_eq!(m["totals"]["warning_lines"], 1);
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn damaged_logs_are_not_applied_and_say_so() {
    let base = tmp("reg-badlog");
    let (on_disk, log, _) = dirty_pair();
    // 1: one byte of page data changed, so the entry hash does not match
    let mut bad_hash = log.clone();
    let n = bad_hash.len();
    bad_hash[n - 100] ^= 0x55;
    // 2: base block checksum wrong
    let mut bad_sum = log.clone();
    bad_sum[508] ^= 1;
    for (name, bytes, want_code) in [
        ("hash", bad_hash, "registry.log_entry_hash_mismatch"),
        ("checksum", bad_sum, "registry.log_invalid"),
    ] {
        let inp = base.join(format!("in-{name}"));
        write(&inp.join("SYSTEM"), &on_disk);
        write(&inp.join("SYSTEM.LOG1"), &bytes);
        let before = snapshot(&inp);
        let out = base.join(format!("out-{name}"));
        let o = run(&inp, &out, &[]);
        assert_eq!(
            code(&o),
            3,
            "{name}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(before, snapshot(&inp));
        let m = manifest(&out);
        let h = file(&m, "SYSTEM");
        assert_eq!(h["registry"]["dirty"], true, "{name}");
        assert_eq!(h["registry"]["image"], "primary", "{name}");
        assert_ne!(h["registry"]["log_replay"], "applied", "{name}");
        assert_eq!(h["disposition"], "partial", "{name}: {h}");
        let c = codes(&out);
        assert!(c.contains(&want_code.to_string()), "{name}: {c:?}");
        assert!(
            c.contains(&"registry.dirty_hive_not_recovered".to_string()),
            "{name}: {c:?}"
        );
        for e in lines(&out.join("errors.jsonl")) {
            assert!(e["source"]["source_id"].is_string());
            assert!(e["source"]["relative_path"].is_string());
            assert!(e["source"]["evidence_instance"].is_string());
        }
        // every key event is from the primary file as it is on disk
        let ev = reg_events(&out);
        assert_eq!(ev.len(), 7, "{name}");
        assert!(ev.iter().all(|e| e["locator"]["image"] == "primary"));
    }
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn old_format_logs_are_reported_not_applied() {
    let base = tmp("reg-oldlog");
    let (on_disk, _, _) = dirty_pair();
    let inp = base.join("dirty");
    write(&inp.join("SYSTEM"), &on_disk);
    write(&inp.join("SYSTEM.LOG"), &old_format_log(&on_disk, 8));
    let out = base.join("out-dirty");
    let o = run(&inp, &out, &[]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 3, "{stderr}");
    let m = manifest(&out);
    let l = file(&m, "SYSTEM.LOG");
    assert_eq!(l["disposition"], "unsupported", "{l}");
    assert_eq!(l["registry"]["regf_kind"], "log_old_format");
    assert_eq!(l["registry"]["replay"]["status"], "old_format_not_replayed");
    let h = file(&m, "SYSTEM");
    assert_eq!(h["registry"]["log_replay"], "not_applied");
    assert_ne!(
        h["disposition"], "parsed_with_events",
        "a dirty hive is never a clean success"
    );
    let c = codes(&out);
    assert!(
        c.contains(&"registry.log_old_format_not_applied".to_string()),
        "{c:?}"
    );
    assert!(
        c.contains(&"registry.dirty_hive_not_recovered".to_string()),
        "{c:?}"
    );
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("old-format transaction log"), "{report}");

    // the same log beside a clean hive: nothing to apply, no warning
    let clean_hive = hive(&system_root(eastern(T0)), (4, 4), "SYSTEM");
    let inp = base.join("clean");
    write(&inp.join("SYSTEM"), &clean_hive);
    write(&inp.join("SYSTEM.LOG"), &old_format_log(&clean_hive, 4));
    let out = base.join("out-clean");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(file(&m, "SYSTEM")["disposition"], "parsed_with_events");
    assert_eq!(file(&m, "SYSTEM.LOG")["disposition"], "unsupported");
    assert!(codes(&out).is_empty());
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn damaged_and_orphan_registry_files() {
    let base = tmp("reg-damaged");
    let inp = base.join("in");
    let good = hive(&system_root(eastern(T0)), (2, 2), "SYSTEM");
    // log with no hive beside it
    write(
        &inp.join("orphan/SOFTWARE.LOG1"),
        &new_format_log(&good, &good, 2),
    );
    // truncated in the middle of the hive bin
    write(&inp.join("trunc/SYSTEM"), &good[..4096 + 1500]);
    // only a few bytes past the signature
    write(&inp.join("tiny/SAM"), b"regf\x01\x00\x00\x00\x01");
    // base block checksum wrong, otherwise intact
    let mut sum = good.clone();
    sum[508] ^= 0xFF;
    write(&inp.join("sum/SYSTEM"), &sum);
    // a subkey list entry that points past the end of the hive bins
    let mut list = good.clone();
    let li = cells(&list)
        .into_iter()
        .find(|&c| &list[c + 4..c + 6] == b"li")
        .unwrap()
        + 4;
    list[li + 4..li + 8].copy_from_slice(&0x0FFF_FFF0u32.to_le_bytes());
    write(&inp.join("list/SYSTEM"), &list);
    let before = snapshot(&inp);
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 3, "{stderr}");
    assert_eq!(before, snapshot(&inp));
    let m = manifest(&out);
    let errs = lines(&out.join("errors.jsonl"));
    let codes_for = |rel: &str| -> Vec<String> {
        errs.iter()
            .filter(|e| e["source"]["relative_path"] == rel)
            .map(|e| e["code"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        file(&m, "orphan/SOFTWARE.LOG1")["disposition"],
        "unsupported"
    );
    assert_eq!(file(&m, "tiny/SAM")["disposition"], "failed");
    assert!(codes_for("tiny/SAM").contains(&"registry.base_block_unreadable".to_string()));
    assert_eq!(
        file(&m, "trunc/SYSTEM")["disposition"],
        "partial",
        "{}",
        file(&m, "trunc/SYSTEM")
    );
    assert!(
        codes_for("trunc/SYSTEM").contains(&"registry.hive_truncated".to_string()),
        "{:?}",
        codes_for("trunc/SYSTEM")
    );
    let c = codes_for("sum/SYSTEM");
    assert!(
        c.contains(&"registry.base_block_checksum_mismatch".to_string()),
        "{c:?}"
    );
    let c = codes_for("list/SYSTEM");
    assert!(
        c.contains(&"registry.subkeys_unreadable".to_string()),
        "{c:?}"
    );
    assert_eq!(file(&m, "list/SYSTEM")["disposition"], "partial");
    for e in &errs {
        assert!(e["source"]["source_id"]
            .as_str()
            .unwrap()
            .starts_with("wlp-src-"));
        assert_eq!(e["source"]["evidence_instance"], "in");
    }
    assert_eq!(m["verification"]["readback"], "passed");
    fs::remove_dir_all(&base).unwrap();
}

#[test]
fn output_is_identical_across_workers_and_working_directories() {
    let base = tmp("reg-determinism");
    let (on_disk, log, _) = dirty_pair();
    let inp = base.join("in");
    for i in 0..6 {
        write(&inp.join(format!("h{i}/SYSTEM")), &on_disk);
        write(&inp.join(format!("h{i}/SYSTEM.LOG1")), &log);
        write(
            &inp.join(format!("c{i}/SYSTEM")),
            &hive(&system_root(eastern(T0 + i)), (1, 1), "SYSTEM"),
        );
    }
    let out1 = base.join("o1");
    let o = run(&inp, &out1, &["--workers", "1"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let elsewhere = base.join("cwd");
    fs::create_dir_all(&elsewhere).unwrap();
    let out2 = base.join("o2");
    let o = wlp()
        .current_dir(&elsewhere)
        .args([
            "timeline",
            "../in",
            "--out",
            "../o2",
            "--workers",
            "8",
            "--evidence-instance",
            "in",
        ])
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot_text(&out1), snapshot_text(&out2));
    fs::remove_dir_all(&base).unwrap();
}

/// A hive is recognised by its `regf` signature before any name-based rule,
/// so names that other inputs use ($MFT, *.mft, $J) do not misroute it.
#[test]
fn hive_signature_wins_over_other_artifact_names() {
    let base = tmp("reg-names");
    let inp = base.join("in");
    let h = hive(&system_root(eastern(T0)), (1, 1), "SYSTEM");
    for name in ["$MFT", "copy.mft", "$J", "$UsnJrnl_$J"] {
        write(&inp.join(name), &h);
    }
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    for name in ["$MFT", "copy.mft", "$J", "$UsnJrnl_$J"] {
        let f = file(&m, name);
        assert_eq!(f["artifact"], "registry_hive", "{name}: {f}");
        assert_eq!(f["disposition"], "parsed_with_events", "{name}");
    }
    assert_eq!(reg_events(&out).len(), 4 * 7);
    fs::remove_dir_all(&base).unwrap();
}

/// A key whose name runs past its cell: the event says its name is unreliable,
/// and every key below it says its path is.
#[test]
fn key_name_past_its_cell_is_marked_on_the_events() {
    let base = tmp("reg-namepast");
    let inp = base.join("in");
    let mut h = hive(&system_root(eastern(T0)), (1, 1), "SYSTEM");
    // the nk cell of "ControlSet001": name length raised past the end of its cell
    let c = cells(&h)
        .into_iter()
        .find(|&c| &h[c + 4..c + 6] == b"nk" && &h[c + 80..c + 93] == b"ControlSet001")
        .unwrap();
    let cell_len = i32::from_le_bytes(h[c..c + 4].try_into().unwrap()).unsigned_abs() as usize;
    let long = (cell_len - 80 + 12) as u16;
    h[c + 76..c + 78].copy_from_slice(&long.to_le_bytes());
    write(&inp.join("SYSTEM"), &h);
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let ev = reg_events(&out);
    let status = |e: &Value| {
        (
            e["registry"]["name_status"].as_str().unwrap().to_string(),
            e["registry"]["path_status"].as_str().unwrap().to_string(),
        )
    };
    let bad = ev
        .iter()
        .find(|e| e["locator"]["file_offset"] == c as u64)
        .expect("the key is still in the timeline");
    assert_ne!(
        bad["registry"]["key_name"], "Control",
        "the decoder returns a garbled name"
    );
    assert_eq!(status(bad), ("past_cell".into(), "name_past_cell".into()));
    // Control, Services and TimeZoneInformation sit below it
    let below: Vec<&Value> = ev
        .iter()
        .filter(|e| e["locator"]["file_offset"] != c as u64)
        .filter(|e| {
            e["registry"]["key_path"]
                .as_str()
                .unwrap()
                .starts_with("ControlSet001")
        })
        .collect();
    assert_eq!(below.len(), 3);
    for e in &below {
        assert_eq!(
            status(e),
            ("valid".into(), "ancestor_name_past_cell".into())
        );
    }
    for e in &ev {
        let p = e["registry"]["key_path"].as_str().unwrap();
        if !p.starts_with("ControlSet001") {
            assert_eq!(status(e), ("valid".into(), "valid".into()), "{p}");
        }
    }
    let err = lines(&out.join("errors.jsonl"))
        .into_iter()
        .find(|e| e["code"] == "registry.key_name_past_cell")
        .expect("error reported");
    assert_eq!(err["locator"]["file_offset"], c as u64);
    fs::remove_dir_all(&base).unwrap();
}

/// A value with no data has size 0 and, as Windows writes it, data offset
/// 0xFFFFFFFF. That is not damage, so it gives no decoder warning. A REG_DWORD
/// declared 8 bytes long keeps all 8 bytes, gives no number and says what was
/// declared.
#[test]
fn empty_value_is_quiet_and_a_wide_dword_says_its_size() {
    let base = tmp("reg-emptyval");
    let inp = base.join("in");
    let mut k = key("Values", T0 + 9).bin("Empty", &[]);
    k.values
        .push(("Wide".into(), 4, vec![1, 0, 0, 0, 2, 0, 0, 0]));
    let root = system_root(eastern(T0)).child(k);
    let mut h = hive(&root, (1, 1), "SYSTEM");
    // the builder stores empty data resident; rewrite the vk as size 0, offset
    // 0xFFFFFFFF, type REG_NONE
    let c = cells(&h)
        .into_iter()
        .find(|&c| &h[c + 4..c + 6] == b"vk" && &h[c + 24..c + 29] == b"Empty")
        .unwrap();
    h[c + 8..c + 12].copy_from_slice(&0u32.to_le_bytes());
    h[c + 12..c + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    h[c + 16..c + 20].copy_from_slice(&0u32.to_le_bytes());
    write(&inp.join("SYSTEM"), &h);
    let out = base.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(codes(&out).is_empty(), "{:?}", codes(&out));
    let ev = reg_events(&out);
    let vals = ev
        .iter()
        .find(|e| e["registry"]["key_name"] == "Values")
        .unwrap()["registry"]["values"]
        .as_array()
        .unwrap()
        .clone();
    let empty = vals.iter().find(|v| v["name"] == "Empty").unwrap();
    assert_eq!(empty["type_code"], 0);
    assert_eq!(empty["size"], 0);
    assert_eq!(empty["data_length"], 0);
    assert!(empty
        .get("notes")
        .is_none_or(|n| n.as_array().unwrap().is_empty()));
    let wide = vals.iter().find(|v| v["name"] == "Wide").unwrap();
    assert!(wide.get("data").is_none_or(|d| d.is_null()), "{wide}");
    assert_eq!(wide["size"], 8, "{wide}");
    assert_eq!(wide["data_length"], 8, "{wide}");
    assert_eq!(wide["data_hex"], "0100000002000000", "{wide}");
    assert_eq!(
        wide["data_sha256"],
        // sha256 of 01 00 00 00 02 00 00 00
        "34fb5c825de7ca4aea6e712f19d439c1da0c92c37b423936c5f618545ca4fa1f",
        "{wide}"
    );
    let notes = wide["notes"].to_string();
    assert!(
        notes.contains("REG_DWORD declared as 8 byte(s), not the 4 its type needs"),
        "{notes}"
    );
    assert!(!notes.contains("the decoder returned"), "{notes}");
    fs::remove_dir_all(&base).unwrap();
}
