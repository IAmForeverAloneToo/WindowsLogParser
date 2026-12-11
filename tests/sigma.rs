//! Sigma rules (`--sigma`): how timeline events become Sigma fields, rule
//! dispositions and the output files on a tree with no event logs, the run
//! without `--sigma` (no Sigma output at all), and (with the pinned samples)
//! synthetic rules whose hits are counted independently from the timeline.
//!
//! The comparison with Zircolite, Chainsaw and Hayabusa on SigmaHQ's rules
//! is tools/sigma-eval/run-references.sh (CI job `sigma-reference`).

mod common;
use common::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::{json, Value};
use wlp::sigma::event::Event;
use wlp::sigma::rule::{compile, Outcome};

/// A timeline line shaped as WLP writes EVTX events.
fn evtx_line(
    channel: &str,
    provider: &str,
    eid: &str,
    payload: &[(Option<&str>, &str, &str)],
) -> Value {
    let payload: Vec<Value> = payload
        .iter()
        .map(|(name, path, value)| json!({"path": path, "name": name, "value": value}))
        .collect();
    json!({
        "source": {"artifact": "evtx", "relative_path": "x.evtx"},
        "event": {
            "provider": provider,
            "channel": channel,
            "event_id": eid,
            "payload": payload,
            "elements": [
                ["Event", {}, ""],
                ["Event/System", {}, ""],
                ["Event/System/Provider", {"Name": provider, "Guid": "{00000000-0000-0000-0000-000000000000}"}, ""],
                ["Event/System/EventID", {}, eid],
                ["Event/System/Channel", {}, channel],
                ["Event/System/Computer", {}, "HOST1"],
                ["Event/System/Execution", {"ProcessID": "4", "ThreadID": "8"}, ""],
            ]
        }
    })
}

fn hits(rule: &str, line: &Value) -> Vec<&'static str> {
    let docs = yaml_rust2::YamlLoader::load_from_str(rule).unwrap();
    let (_, o, _) = compile(&docs[0]);
    let Outcome::Rule(r) = o else { panic!("{o:?}") };
    let ev = Event::from_line(line).unwrap();
    r.branches
        .iter()
        .filter(|b| b.selects(&ev) && b.matches(&ev))
        .map(|b| b.branch.name)
        .collect()
}

const SYSMON: &str = "Microsoft-Windows-Sysmon/Operational";

#[test]
fn timeline_events_become_sigma_fields() {
    let sysmon1 = evtx_line(
        SYSMON,
        "Microsoft-Windows-Sysmon",
        "1",
        &[
            (
                Some("Image"),
                "EventData/Data",
                "C:\\Windows\\System32\\cmd.exe",
            ),
            (
                Some("ParentImage"),
                "EventData/Data",
                "C:\\Windows\\explorer.exe",
            ),
            (Some("CommandLine"), "EventData/Data", "cmd.exe /c whoami"),
            (Some("User"), "EventData/Data", "HOST1\\alice"),
        ],
    );
    let sec4688 = evtx_line(
        "Security",
        "Microsoft-Windows-Security-Auditing",
        "4688",
        &[
            (
                Some("NewProcessName"),
                "EventData/Data",
                "C:\\Windows\\System32\\cmd.exe",
            ),
            (
                Some("ParentProcessName"),
                "EventData/Data",
                "C:\\Windows\\explorer.exe",
            ),
            (Some("CommandLine"), "EventData/Data", "cmd.exe /c whoami"),
            (Some("TargetUserName"), "EventData/Data", "alice"),
            (Some("TargetDomainName"), "EventData/Data", "HOST1"),
            (Some("MandatoryLabel"), "EventData/Data", "S-1-16-12288"),
        ],
    );
    let pc = "title: t\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n";
    let r = format!("{pc}  s:\n    Image|endswith: '\\cmd.exe'\n    ParentImage|endswith: '\\explorer.exe'\n  condition: s\n");
    assert_eq!(hits(&r, &sysmon1), ["sysmon"]);
    assert_eq!(hits(&r, &sec4688), ["security_4688"]);
    // User and IntegrityLevel on 4688 (pySigma windows-audit rewrites)
    let r = format!(
        "{pc}  s:\n    User|endswith: '\\alice'\n    IntegrityLevel: High\n  condition: s\n"
    );
    assert_eq!(hits(&r, &sec4688), ["security_4688"]);
    // a field reference is mapped like a field
    let r = format!("{pc}  s:\n    Image|fieldref: Image\n    ParentImage|fieldref: ParentImage\n  condition: s\n");
    assert_eq!(hits(&r, &sec4688), ["security_4688"]);
    // System attributes: Provider_Name, Execution_ProcessID
    let r = "title: t\nlogsource:\n  product: windows\n  service: sysmon\ndetection:\n  s:\n    Provider_Name: Microsoft-Windows-Sysmon\n    Execution_ProcessID: 4\n    Computer: host1\n  condition: s\n";
    assert_eq!(hits(r, &sysmon1), ["channel"]);

    // UserData leaves are fields by element name; the log-cleared event 1102
    let cleared = evtx_line(
        "Security",
        "Microsoft-Windows-Eventlog",
        "1102",
        &[(None, "UserData/LogFileCleared/SubjectUserName", "alice")],
    );
    let r = "title: t\nlogsource:\n  product: windows\n  service: security\ndetection:\n  s:\n    EventID: 1102\n    Provider_Name: Microsoft-Windows-Eventlog\n    SubjectUserName: ALICE\n  condition: s\n";
    assert_eq!(hits(r, &cleared), ["channel"]);

    // unnamed EventData/Data values are the field Data, each separately
    let app = evtx_line(
        "Application",
        "MSSQLSERVER",
        "15457",
        &[
            (None, "EventData/Data", "xp_cmdshell"),
            (None, "EventData/Data", "1"),
            (None, "EventData/Binary", "613C"),
        ],
    );
    let r = "title: t\nlogsource:\n  product: windows\n  service: application\ndetection:\n  s:\n    Provider_Name|contains: MSSQL\n    Data: xp_cmdshell\n  condition: s\n";
    assert_eq!(hits(r, &app), ["channel"]);
    let r = "title: t\nlogsource:\n  product: windows\n  service: application\ndetection:\n  s:\n    Data|all:\n      - xp_cmdshell\n      - '1'\n  condition: s\n";
    assert_eq!(hits(r, &app), ["channel"]);
    // keywords search every value
    let r = "title: t\nlogsource:\n  product: windows\n  service: application\ndetection:\n  k:\n    - 'CMDSHELL'\n  condition: k\n";
    assert_eq!(hits(r, &app), ["channel"]);
    // null is an absent field, '' an empty one
    let empty = evtx_line(
        SYSMON,
        "Microsoft-Windows-Sysmon",
        "8",
        &[(Some("StartModule"), "EventData/Data", "")],
    );
    let ct =
        "title: t\nlogsource:\n  product: windows\n  category: create_remote_thread\ndetection:\n";
    assert!(hits(
        &format!("{ct}  s:\n    StartModule: null\n  condition: s\n"),
        &empty
    )
    .is_empty());
    assert_eq!(
        hits(
            &format!("{ct}  s:\n    StartModule: ''\n  condition: s\n"),
            &empty
        ),
        ["sysmon"]
    );
    assert_eq!(
        hits(
            &format!("{ct}  s:\n    StartFunction: null\n  condition: s\n"),
            &empty
        ),
        ["sysmon"]
    );
    // `not` of a filter on an absent field holds (pySigma semantics)
    assert_eq!(
        hits(&format!("{ct}  s:\n    EventID: 8\n  f:\n    SourceUser|contains: AUTHORI\n  condition: s and not f\n"), &empty),
        ["sysmon"]
    );

    // a non-EVTX timeline line is not an event-log record
    let mut other = sysmon1.clone();
    other["source"]["artifact"] = json!("prefetch");
    assert!(Event::from_line(&other).is_none());
}

fn write(dir: &Path, name: &str, text: &str) {
    let p = dir.join(name);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
}

#[test]
fn rule_dispositions_and_outputs_on_a_tree_without_event_logs() {
    let base = tmp("sigma-dispositions");
    let input = base.join("in");
    let rules = base.join("rules");
    fs::create_dir_all(&input).unwrap();
    write(&rules, "a_valid.yml", "title: Logon\nid: 00000000-0000-0000-0000-000000000001\nlevel: low\nlogsource:\n  product: windows\n  service: security\ndetection:\n  s:\n    EventID: 4624\n  condition: s\n");
    write(&rules, "b_bad.yml", "title: [unterminated\n");
    write(&rules, "c_expand.yml", "title: Expand\nlogsource:\n  product: windows\n  service: security\ndetection:\n  s:\n    TargetUserName|expand: '%admins%'\n  condition: s\n");
    write(&rules, "d_linux.yaml", "title: Linux\nlogsource:\n  product: linux\n  service: auditd\ndetection:\n  s:\n    type: EXECVE\n  condition: s\n");
    write(&rules, "e_multi.yml", "title: One\nlogsource:\n  product: windows\n  service: system\ndetection:\n  s:\n    EventID: 7045\n  condition: s\n---\ntitle: Two\nlogsource:\n  product: windows\n  service: system\ndetection:\n  s:\n    EventID: 7036\n  condition: s\n---\n");
    write(&rules, "f_correlation.yml", "title: Many\ncorrelation:\n  type: event_count\n  rules:\n    - x\n  group-by:\n    - Computer\n  timespan: 1h\n  condition:\n    gte: 10\n");
    write(&rules, "g_empty.yml", "");
    write(&rules, "sub/h_unknown_modifier.yml", "title: Bad modifier\nlogsource:\n  product: windows\n  service: security\ndetection:\n  s:\n    F|nosuch: x\n  condition: s\n");
    write(&rules, "README.md", "not a rule\n");
    let out = base.join("out");
    let o = run(&input, &out, &["--sigma", rules.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 3, "{stderr}");
    assert!(
        stderr.contains("Sigma rule document(s) could not be read or are not valid Sigma"),
        "{stderr}"
    );

    let rows = lines(&out.join("sigma/rules.jsonl"));
    let got: Vec<(String, u64, String)> = rows
        .iter()
        .map(|r| {
            let p = r["path"].as_str().unwrap();
            (
                p.rsplit('/').next().unwrap().to_string(),
                r["doc"].as_u64().unwrap(),
                r["disposition"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let want: Vec<(String, u64, String)> = [
        ("a_valid.yml", 1, "evaluated"),
        ("b_bad.yml", 1, "invalid"),
        ("c_expand.yml", 1, "unsupported"),
        ("d_linux.yaml", 1, "not_applicable"),
        ("e_multi.yml", 1, "evaluated"),
        ("e_multi.yml", 2, "evaluated"),
        ("f_correlation.yml", 1, "unsupported"),
        ("g_empty.yml", 1, "invalid"),
        ("h_unknown_modifier.yml", 1, "invalid"),
    ]
    .iter()
    .map(|(a, b, c)| (a.to_string(), *b, c.to_string()))
    .collect();
    assert_eq!(got, want);
    for r in &rows {
        assert_eq!(r["wlp_schema"], "wlp.sigma.rule/1");
        assert_eq!(r["matches"], 0);
        if r["disposition"] != "evaluated" {
            assert!(!r["reasons"].as_array().unwrap().is_empty(), "{r}");
        }
    }
    assert_eq!(fs::read(out.join("sigma/hits.jsonl")).unwrap(), b"");

    let m = manifest(&out);
    let s = &m["sigma"];
    assert_eq!(s["rule_documents"], 9, "{s}");
    assert_eq!(s["by_disposition"]["evaluated"], 3, "{s}");
    assert_eq!(s["by_disposition"]["invalid"], 3, "{s}");
    assert_eq!(s["by_disposition"]["unsupported"], 2, "{s}");
    assert_eq!(s["by_disposition"]["not_applicable"], 1, "{s}");
    assert_eq!(s["rule_files"], 8, "{s}");
    assert_eq!(s["hits"], 0);
    assert_eq!(m["verification"]["sigma_readback"], "passed");
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("## Sigma rules"), "{report}");
    assert!(report.contains("modifier `expand`"), "{report}");
    assert_eq!(m["outputs"]["sigma/hits.jsonl"]["lines"], 0);
    assert_eq!(m["outputs"]["sigma/rules.jsonl"]["lines"], 9);
}

#[test]
fn without_sigma_there_is_no_sigma_output() {
    let base = tmp("sigma-none");
    let input = base.join("in");
    fs::create_dir_all(&input).unwrap();
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!out.join("sigma").exists());
    let m = manifest(&out);
    assert!(m.get("sigma").is_none());
    assert!(m["verification"].get("sigma_readback").is_none());
    assert!(!fs::read_to_string(out.join("report.md"))
        .unwrap()
        .contains("Sigma"));
}

#[test]
fn an_unreadable_rules_path_stops_the_run_before_it_starts() {
    let base = tmp("sigma-missing");
    let input = base.join("in");
    fs::create_dir_all(&input).unwrap();
    let out = base.join("out");
    let o = run(
        &input,
        &out,
        &["--sigma", base.join("no-such-rules").to_str().unwrap()],
    );
    assert_eq!(code(&o), 64);
    assert!(String::from_utf8_lossy(&o.stderr).contains("cannot read Sigma rules"));
    assert!(!out.exists());
}

/// With the pinned EVTX samples: rules whose hits can be counted from the
/// timeline itself, two worker counts with identical Sigma output, and every
/// hit pointing at the timeline line it names.
#[test]
#[ignore = "needs WLP_SAMPLES (scripts/fetch-samples.sh)"]
fn synthetic_rules_on_the_pinned_samples() {
    let samples = std::env::var("WLP_SAMPLES").expect("WLP_SAMPLES");
    let base = tmp("sigma-samples");
    let rules = base.join("rules");
    write(&rules, "logon.yml", "title: Logon\nid: 10000000-0000-0000-0000-000000000001\nlogsource:\n  product: windows\n  service: security\ndetection:\n  s:\n    EventID: 4624\n  condition: s\n");
    write(&rules, "logon_type.yml", "title: Network logon\nid: 10000000-0000-0000-0000-000000000002\nlogsource:\n  product: windows\n  service: security\ndetection:\n  s:\n    EventID: 4624\n    LogonType: 3\n  condition: s\n");
    write(&rules, "system.yml", "title: System 7036\nid: 10000000-0000-0000-0000-000000000003\nlogsource:\n  product: windows\n  service: system\ndetection:\n  s:\n    EventID: 7036\n  condition: s\n");
    let out1 = base.join("out1");
    let out2 = base.join("out2");
    let mut codes = Vec::new();
    for (out, w) in [(&out1, "1"), (&out2, "4")] {
        let o = run(
            Path::new(&samples),
            out,
            &["--sigma", rules.to_str().unwrap(), "--workers", w],
        );
        codes.push(code(&o));
    }
    assert_eq!(codes[0], codes[1]);
    for f in ["sigma/hits.jsonl", "sigma/rules.jsonl", "timeline.jsonl"] {
        assert_eq!(
            fs::read(out1.join(f)).unwrap(),
            fs::read(out2.join(f)).unwrap(),
            "{f} differs between worker counts"
        );
    }

    // independent count from the timeline
    let tl = fs::read_to_string(out1.join("timeline.jsonl")).unwrap();
    let tl: Vec<&str> = tl.lines().collect();
    let mut want: BTreeMap<&str, u64> = BTreeMap::new();
    for l in &tl {
        let v: Value = serde_json::from_str(l).unwrap();
        if v["source"]["artifact"] != "evtx" {
            continue;
        }
        let e = &v["event"];
        let data = |n: &str| {
            e["payload"]
                .as_array()
                .unwrap()
                .iter()
                .find(|p| p["name"] == n)
                .and_then(|p| p["value"].as_str())
                .map(str::to_string)
        };
        let ch = e["channel"].as_str().unwrap_or("").to_ascii_lowercase();
        let id = e["event_id"].as_str().unwrap_or("");
        if ch == "security" && id == "4624" {
            *want
                .entry("10000000-0000-0000-0000-000000000001")
                .or_default() += 1;
            if data("LogonType").as_deref() == Some("3") {
                *want
                    .entry("10000000-0000-0000-0000-000000000002")
                    .or_default() += 1;
            }
        }
        if ch == "system" && id == "7036" {
            *want
                .entry("10000000-0000-0000-0000-000000000003")
                .or_default() += 1;
        }
    }
    assert!(
        want.len() == 3 && want.values().all(|n| *n > 0),
        "samples lack the events: {want:?}"
    );
    let mut got: BTreeMap<String, u64> = BTreeMap::new();
    for h in lines(&out1.join("sigma/hits.jsonl")) {
        *got.entry(h["rule"]["id"].as_str().unwrap().to_string())
            .or_default() += 1;
        let n = h["timeline_line"].as_u64().unwrap() as usize;
        let line = tl[n - 1];
        assert_eq!(
            h["timeline_line_sha256"],
            wlp::discover::hex(&sha2::Sha256::digest(line.as_bytes()))
        );
        let v: Value = serde_json::from_str(line).unwrap();
        assert_eq!(h["source"], v["source"]);
        assert_eq!(h["locator"], v["locator"]);
    }
    let want: BTreeMap<String, u64> = want.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    assert_eq!(got, want);
    let m = manifest(&out1);
    assert_eq!(m["verification"]["sigma_readback"], "passed");
}

use sha2::Digest as _;
