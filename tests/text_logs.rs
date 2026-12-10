//! PCA, SetupAPI, firewall log, PowerShell transcript and Defender
//! DetectionHistory on small inputs written here: impossible dates, layouts
//! the public samples lack (PowerShell 7, a firewall `pid` column, a
//! `#Time Format: UTC` log, the SetupAPI section form Microsoft's page
//! shows), damage, and detection by content.

mod common;
use common::*;
use serde_json::Value;
use std::fs;

fn events_of(out: &std::path::Path, artifact: &str) -> Vec<Value> {
    lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["artifact"] == artifact)
        .collect()
}

#[test]
fn impossible_dates_are_invalid_with_the_text_kept_never_rolled_over() {
    let root = tmp("text-dates");
    let inp = root.join("in");
    fs::create_dir_all(inp.join("pca")).unwrap();
    fs::write(
        inp.join("pca/PcaAppLaunchDic.txt"),
        "C:\\x\\a.exe|2023-02-30 10:00:00.000\r\nC:\\x\\b.exe|2023-02-28 23:59:60.000\r\nC:\\x\\c.exe|2023-02-28 23:59:59.123\r\n",
    )
    .unwrap();
    fs::write(
        inp.join("setupapi.dev.log"),
        "[Device Install Log]\r\n     OS Version = 10.0.19041\r\n[BeginLog]\r\n>>>  [Device Install - X]\r\n>>>  Section start 2016/02/30 11:15:58.981\r\n<<<  Section end 2016/03/01 11:16:04.247\r\n<<<  [Exit status: SUCCESS]\r\n",
    )
    .unwrap();
    fs::write(
        inp.join("pfirewall.log"),
        "#Version: 1.5\r\n#Software: Microsoft Windows Firewall\r\n#Time Format: Local\r\n#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid\r\n2005-02-30 08:05:57 DROP UDP 10.0.0.1 10.0.0.2 137 137 78 - - - - - - - RECEIVE 4\r\n",
    )
    .unwrap();
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let mut pca = events_of(&out, "pca");
    pca.sort_by_key(|e| e["locator"]["line"].as_u64());
    assert_eq!(pca.len(), 3);
    for (e, raw, reason) in [
        (
            &pca[0],
            "2023-02-30 10:00:00.000",
            "2023-02-30 is not a date",
        ),
        (
            &pca[1],
            "2023-02-28 23:59:60.000",
            "23:59:60 is not a time of day",
        ),
    ] {
        let t = &e["time"];
        assert_eq!(t["status"], "invalid", "{e}");
        assert_eq!(t["raw"], raw);
        assert_eq!(t["reason"], reason);
        assert!(t["value"].is_null());
    }
    assert_eq!(pca[2]["time"]["value"], "2023-02-28T23:59:59.1230000Z");
    let s = events_of(&out, "setupapi");
    assert_eq!(s.len(), 2);
    let start = s
        .iter()
        .find(|e| e["setupapi"]["kind"] == "section_start")
        .unwrap();
    assert_eq!(start["time"]["status"], "invalid");
    assert_eq!(start["time"]["raw"], "2016/02/30 11:15:58.981");
    let end = s
        .iter()
        .find(|e| e["setupapi"]["kind"] == "section_end")
        .unwrap();
    // No SYSTEM hive in this input: a real local time stays local.
    assert_eq!(end["time"]["status"], "local");
    assert_eq!(end["time"]["raw"], "2016/03/01 11:16:04.247");
    assert_eq!(end["setupapi"]["exit_status"], "SUCCESS");
    assert_eq!(end["setupapi"]["title"], "Device Install - X");
    let f = events_of(&out, "firewall_log");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0]["time"]["status"], "invalid");
    assert_eq!(f[0]["time"]["raw"], "2005-02-30 08:05:57");
    // A column the 1.5 layout lacks is read by its #Fields name.
    assert_eq!(f[0]["firewall_log"]["record"]["pid"], "4");
    assert_eq!(f[0]["firewall_log"]["record"]["path"], "RECEIVE");
    assert!(f[0]["firewall_log"]["record"]["tcpflags"].is_null());
}

/// The section form of Microsoft's "Format of a Text Log Section" page
/// (its example, with the header of "Format of a Text Log Header"): no
/// public sample has it. No SYSTEM hive, so the times stay local.
#[test]
fn setupapi_section_form_from_microsofts_page() {
    let root = tmp("text-setupapi-ms");
    let inp = root.join("in");
    fs::create_dir_all(&inp).unwrap();
    fs::write(
        inp.join("setupapi.dev.log"),
        "[Device Install Log]\r\n     OS Version = 6.0.5033\r\n     Service Pack = 0.0\r\n     \
         Suite = 0x0100\r\n     ProductType = 1\r\n     Architecture = x86\r\n\r\n[BeginLog]\r\n\r\n\
         >>>  [Device Install - PCI\\VEN_104C&DEV_8019&SUBSYS_8010104C&REV_00\\3&61aaa01&0&38]\r\n\
         >>>  2005/02/13 22:06:20.000: Section start\r\n     ndv: x\r\n\
         <<<  [2005/02/13 22:06:28.109: Section end]\r\n<<<  [Exit Status(0x00000000)]\r\n",
    )
    .unwrap();
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(lines(&out.join("errors.jsonl")).is_empty());
    let ev = events_of(&out, "setupapi");
    assert_eq!(ev.len(), 2);
    let raw: Vec<&str> = ev
        .iter()
        .map(|e| e["time"]["raw"].as_str().unwrap())
        .collect();
    assert_eq!(raw, ["2005/02/13 22:06:20.000", "2005/02/13 22:06:28.109"]);
    for e in &ev {
        assert_eq!(e["time"]["status"], "local");
        assert_eq!(e["setupapi"]["exit_status"], "0x00000000");
        assert_eq!(
            e["setupapi"]["title"],
            "Device Install - PCI\\VEN_104C&DEV_8019&SUBSYS_8010104C&REV_00\\3&61aaa01&0&38"
        );
        assert_eq!(e["setupapi"]["body_lines"], 1);
    }
    assert_eq!(ev[0]["setupapi"]["kind"], "section_start");
    assert_eq!(ev[0]["locator"]["line"], 11);
    assert_eq!(ev[1]["locator"]["line"], 13);
}

#[test]
fn firewall_time_format_utc_is_utc_and_a_missing_one_is_not_guessed() {
    let root = tmp("text-fw-tz");
    let inp = root.join("in");
    fs::create_dir_all(&inp).unwrap();
    let body = "#Fields: date time action\r\n2024-01-02 03:04:05 ALLOW\r\n";
    fs::write(
        inp.join("utc.log"),
        format!(
            "#Version: 1.5\r\n#Software: Microsoft Windows Firewall\r\n#Time Format: UTC\r\n{body}"
        ),
    )
    .unwrap();
    fs::write(
        inp.join("none.log"),
        format!("#Software: Microsoft Windows Firewall\r\n{body}2024-01-02 03:04 ALLOW x\r\n"),
    )
    .unwrap();
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    // A record that cannot be read makes its file partial (exit status 3).
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(disposition_of(&manifest(&out), "none.log"), "partial");
    assert_eq!(
        disposition_of(&manifest(&out), "utc.log"),
        "parsed_with_events"
    );
    let f = events_of(&out, "firewall_log");
    let utc = f
        .iter()
        .find(|e| e["source"]["relative_path"] == "utc.log")
        .unwrap();
    assert_eq!(utc["time"]["status"], "valid");
    assert_eq!(utc["time"]["value"], "2024-01-02T03:04:05.0000000Z");
    assert!(utc["time"]["local"].is_null());
    let none = f
        .iter()
        .find(|e| e["source"]["relative_path"] == "none.log")
        .unwrap();
    assert_eq!(none["time"]["status"], "local");
    assert!(none["time"]["reason"]
        .as_str()
        .unwrap()
        .contains("does not say what its times are"));
    // A record with the wrong number of values is an error with its offset.
    let errs = lines(&out.join("errors.jsonl"));
    let e = errs
        .iter()
        .find(|e| e["code"] == "firewall.malformed_line")
        .unwrap();
    assert_eq!(e["source"]["relative_path"], "none.log");
    // 39 + 27 + 27 bytes of earlier lines.
    assert_eq!(e["locator"]["file_offset"], 93);
}

#[test]
fn powershell_7_and_minimal_transcripts_and_a_truncated_one() {
    let root = tmp("text-ps");
    let inp = root.join("in");
    fs::create_dir_all(&inp).unwrap();
    let sep = "**********************";
    // PowerShell 7's prologue (TranscriptPrologue in
    // InternalHostUserInterfaceStrings.resx), a command with
    // -IncludeInvocationHeader, and the epilogue.
    fs::write(
        inp.join("PowerShell_transcript.HOST.abc.20240102030405.txt"),
        format!(
            "\u{feff}{sep}\nPowerShell transcript start\nStart time: 20240102030405\nUsername: D\\u\nRunAs User: D\\admin\nConfiguration Name: \nMachine: HOST (Microsoft Windows NT 10.0.22631.0)\nHost Application: C:\\Program Files\\PowerShell\\7\\pwsh.dll\nProcess ID: 4242\nPSVersion: 7.4.1\nPSEdition: Core\nGitCommitId: 7.4.1\nOS: Microsoft Windows 10.0.22631\nPlatform: Win32NT\n{sep}\n{sep}\nCommand start time: 20240102030410\n{sep}\nPS C:\\> whoami\nd\\u\n{sep}\nPowerShell transcript end\nEnd time: 20240102030420\n{sep}\n"
        ),
    )
    .unwrap();
    fs::write(
        inp.join("min.txt"),
        format!("{sep}\r\nPowerShell transcript start\r\nStart time: 20240230000000\r\n{sep}\r\nPS C:\\> Get-Date\r\n"),
    )
    .unwrap();
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let ev = events_of(&out, "powershell_transcript");
    let full: Vec<&Value> = ev
        .iter()
        .filter(|e| e["source"]["relative_path"] != "min.txt")
        .collect();
    let kinds: Vec<&str> = full
        .iter()
        .map(|e| e["powershell_transcript"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        ["transcript_start", "command_start", "transcript_end"]
    );
    let s = &full[0]["powershell_transcript"];
    assert_eq!(s["header"], "full");
    assert_eq!(s["runas_user"], "D\\admin");
    assert_eq!(s["process_id"], "4242");
    assert!(s["configuration_name"].is_null());
    assert_eq!(s["version_table"]["PSEdition"], "Core");
    assert_eq!(full[0]["time"]["raw"], "20240102030405");
    let c = &full[1]["powershell_transcript"];
    assert_eq!(c["output"]["prompt_lines"][0], "PS C:\\> whoami");
    assert_eq!(c["runas_user"], "D\\admin");
    let min: Vec<&Value> = ev
        .iter()
        .filter(|e| e["source"]["relative_path"] == "min.txt")
        .collect();
    assert_eq!(min.len(), 1);
    assert_eq!(min[0]["powershell_transcript"]["header"], "minimal");
    assert_eq!(min[0]["time"]["status"], "invalid");
    assert_eq!(min[0]["time"]["raw"], "20240230000000");
    assert_eq!(
        min[0]["powershell_transcript"]["output"]["prompt_lines"][0],
        "PS C:\\> Get-Date"
    );
}

/// A DetectionHistory file: values (size, type, data, padding to 8).
fn dh(values: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut d = Vec::new();
    for (kind, data) in values {
        d.extend((data.len() as u32).to_le_bytes());
        d.extend(kind.to_le_bytes());
        d.extend(data);
        while d.len() % 8 != 0 {
            d.push(0);
        }
    }
    d
}

fn u16s(s: &str) -> Vec<u8> {
    format!("{s}\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect()
}

#[test]
fn defender_detection_history_built_here_and_cut_short() {
    let sep = (0x15, u16s("Magic.Version:1.2"));
    let mut tracking = Vec::new();
    let key = u16s("ThreatTrackingStartTime");
    tracking.extend((key.len() as u32).to_le_bytes());
    tracking.extend(&key);
    tracking.extend(4u32.to_le_bytes());
    tracking.extend(133_000_000_000_000_000u64.to_le_bytes());
    let mut blob = ((tracking.len() + 4) as u32).to_le_bytes().to_vec();
    blob.extend(&tracking);
    let mut set3: Vec<(u32, Vec<u8>)> = vec![
        sep.clone(),
        (0x15, u16s("file")),
        (0x15, u16s("C:\\x\\evil.exe")),
        (0x06, 0u32.to_le_bytes().to_vec()),
        (0x06, (blob.len() as u32).to_le_bytes().to_vec()),
        (0x28, blob),
        (0x0A, 133_000_000_100_000_000u64.to_le_bytes().to_vec()),
    ];
    for _ in 7..18 {
        set3.push((0x06, 0u32.to_le_bytes().to_vec()));
    }
    set3.push((0x0A, 133_000_000_200_000_000u64.to_le_bytes().to_vec()));
    set3.push((0x06, 0u32.to_le_bytes().to_vec()));
    set3.push((0x0A, 0u64.to_le_bytes().to_vec()));
    let mut vals = vec![
        (0x08, 7u64.to_le_bytes().to_vec()),
        (0x1E, (1..=16).collect::<Vec<u8>>()),
        sep.clone(),
        (0x15, u16s("Virus:DOS/EICAR_Test_File")),
        (0x06, 0u32.to_le_bytes().to_vec()),
        (0x06, 5u32.to_le_bytes().to_vec()),
        (0x06, 42u32.to_le_bytes().to_vec()),
    ];
    vals.extend(set3);
    let data = dh(&vals);
    // The separator is at 0x30, where detection looks for it.
    assert_eq!(&data[0x30..0x32], &[b'M', 0]);
    let root = tmp("text-defender");
    let inp = root.join("in");
    fs::create_dir_all(&inp).unwrap();
    fs::write(inp.join("04030201-0605-0807-090A-0B0C0D0E0F10"), &data).unwrap();
    // 22 bytes: the last value (16) and 6 of the one before, into its data.
    fs::write(inp.join("cut"), &data[..data.len() - 22]).unwrap();
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    // A damaged file makes the run partial: exit code 3.
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let ev = events_of(&out, "defender_detection");
    let whole: Vec<&Value> = ev
        .iter()
        .filter(|e| e["source"]["relative_path"] != "cut")
        .collect();
    let mut kinds: Vec<&str> = whole
        .iter()
        .map(|e| e["defender_detection"]["kind"].as_str().unwrap())
        .collect();
    kinds.sort();
    // The remediation time is zero: no event for it.
    assert_eq!(
        kinds,
        ["initial_detection", "last_status_change", "tracking_start"]
    );
    let d = &whole[0]["defender_detection"];
    assert_eq!(d["threat_name"], "Virus:DOS/EICAR_Test_File");
    assert_eq!(d["category"], 42);
    assert_eq!(d["category_name"], "VIRUS");
    assert_eq!(d["detection_id"], "04030201-0605-0807-090A-0B0C0D0E0F10");
    assert_eq!(d["resources"][0]["location"], "C:\\x\\evil.exe");
    // The cut file: what precedes the damage is read, and the damage is an error.
    let errs = lines(&out.join("errors.jsonl"));
    assert!(errs
        .iter()
        .any(|e| e["code"] == "defender.damaged" && e["source"]["relative_path"] == "cut"));
    let m = manifest(&out);
    let f = m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == "cut")
        .unwrap();
    assert_eq!(f["artifact"], "defender_detection");
    assert_eq!(disposition_of(&m, "cut"), "partial");
    assert_eq!(
        disposition_of(&m, "04030201-0605-0807-090A-0B0C0D0E0F10"),
        "parsed_with_events"
    );
}

#[test]
fn a_pca_name_with_other_content_is_unsupported_and_text_files_are_not_claimed() {
    let root = tmp("text-detect");
    let inp = root.join("in");
    fs::create_dir_all(&inp).unwrap();
    fs::write(inp.join("PcaAppLaunchDic.txt"), "hello\r\n").unwrap();
    fs::write(inp.join("notes.log"), "#Software: something else\r\nx\r\n").unwrap();
    fs::write(
        inp.join("readme.txt"),
        "**********************\r\nnot a transcript\r\n",
    )
    .unwrap();
    let out = root.join("out");
    let o = run(&inp, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    for rel in ["PcaAppLaunchDic.txt", "notes.log", "readme.txt"] {
        assert_eq!(disposition_of(&m, rel), "unsupported", "{rel}");
    }
}
