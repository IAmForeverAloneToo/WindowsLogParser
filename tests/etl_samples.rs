//! ETL tests on the pinned public samples (tests/fixtures/etl-samples.lock:
//! Airbus CERT etl-parser's test traces, two PerfView TraceEvent test inputs
//! and krabsetw's PowerShell trace).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. Record by record comparisons are in
//! tools/etl-eval: compare_dissect.py (dissect.etl: every record's header and
//! time), compare_etlparser.py (etl-parser: every decoded value) and
//! compare_tracerpt.py (Windows' tracerpt, in the Windows CI job);
//! tools/verify_output.py re-reads every record at its locator.

mod common;
use common::*;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn tree() -> PathBuf {
    let p = std::env::var_os("WLP_ETL_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-etl"));
    assert!(
        p.join("etl-parser/AMSITrace.etl").is_file(),
        "ETL samples missing in {}: run scripts/fetch-samples.sh .samples-etl tests/fixtures/etl-samples.lock",
        p.display()
    );
    p
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

fn field<'a>(e: &'a Value, name: &str) -> &'a Value {
    &e["etl"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == name)
        .unwrap_or_else(|| panic!("no field {name} in {e}"))["value"]
}

#[test]
#[ignore = "needs the ETL samples (scripts/fetch-samples.sh .samples-etl tests/fixtures/etl-samples.lock)"]
fn public_etl_samples_decode_with_exact_counts() {
    let t = tree();
    let before = snapshot(&t);
    let base = tmp("etl-samples");
    let out = base.join("out");
    let o = run(&t, &out, &["--evidence-instance", "etl-samples"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(snapshot(&t), before, "inputs changed");
    let m = manifest(&out);

    // events = records (dissect.etl's count) + 1 for the trace end in the
    // log file header; warnings = providers whose payloads stay hex.
    #[rustfmt::skip]
    let want = [
        ("etl-parser/AMSITrace.etl", 22, 1, "2020-02-17T12:48:30.4203138Z", "2020-02-17T12:50:00.0260662Z",
         json!({"logfile_header": 1, "none": 1, "tracelogging": 19}), "AMSITraceSession", 18362),
        ("etl-parser/BootPerfDiagLogger.etl", 143_822, 7, "2020-03-02T12:47:50.7466623Z", "2020-03-02T12:49:47.2763515Z",
         json!({"kernel": 24106, "logfile_header": 1, "none": 119_714}), "PerfDiag Logger", 18362),
        ("etl-parser/NetTrace.etl", 43_335, 5, "2020-02-27T17:36:51.0500131Z", "2020-02-27T17:39:27.4293185Z",
         json!({"logfile_header": 1, "none": 43_333}), "Relogger", 18362),
        ("etl-parser/ShutdownPerfDiagLogger.etl", 17_079, 4, "2020-02-28T09:03:47.7445790Z", "2020-02-28T17:15:53.4159885Z",
         json!({"kernel": 13949, "logfile_header": 1, "none": 3128}), "PerfDiag Logger", 18362),
        ("etl-parser/lxcore_kernel.etl", 5, 1, "2020-07-14T12:04:31.1387363Z", "2020-07-14T12:04:43.2816874Z",
         json!({"logfile_header": 1, "none": 1, "tracelogging": 2}), "lxcore_kernel", 19041),
        ("krabsetw/powershell.etl", 115, 2, "2023-03-29T15:12:38.0175449Z", "2023-03-29T15:14:55.4543828Z",
         json!({"logfile_header": 1, "none": 113}), "usermode_trace", 22623),
        ("perfview/SelfDescribingSingleEvent.etl", 24, 3, "2022-04-20T21:27:15.2722435Z", "2022-04-20T21:27:18.6377035Z",
         json!({"logfile_header": 1, "none": 21, "tracelogging": 1}), "Relogger", 22000),
        ("perfview/primitive-types.etl", 8, 1, "2021-09-09T14:59:32.8578510Z", "2021-09-09T14:59:42.0557985Z",
         json!({"logfile_header": 1, "none": 1, "tracelogging": 5}), "solar_system", 19043),
    ];
    for (rel, events, warnings, first, last, by_decoder, logger, build) in want {
        let f = file(&m, rel);
        assert_eq!(f["artifact"], "etl", "{rel}");
        assert_eq!(f["disposition"], "parsed_with_events", "{rel}");
        assert_eq!(f["events"], events, "{rel}");
        assert_eq!(f["errors"], 0, "{rel}");
        assert_eq!(f["warnings"], warnings, "{rel}");
        assert_eq!(f["first_event_time"], first, "{rel}");
        assert_eq!(f["last_event_time"], last, "{rel}");
        let d = &f["details"]["etl"];
        assert_eq!(d["records_by_decoder"], by_decoder, "{rel}");
        assert_eq!(d["logger_name"], logger, "{rel}");
        assert_eq!(d["os_build"], build, "{rel}");
        assert_eq!(d["clock"], "qpc", "{rel}");
        assert_eq!(d["buffers_not_decoded"], 0, "{rel}");
    }
    // SelfDescribingSingleEvent.etl is written in compressed buffers.
    let d = &file(&m, "perfview/SelfDescribingSingleEvent.etl")["details"]["etl"];
    assert_eq!(d["buffers_compressed"], 2);
    // Every provider is listed with what was decoded.
    let p = file(&m, "krabsetw/powershell.etl")["details"]["etl"]["providers"][0].clone();
    assert_eq!(p["guid"], "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}");
    assert_eq!(p["records"], 112);
    assert_eq!(p["not_decoded"], 112);
    assert!(p["not_decoded_reason"]
        .as_str()
        .unwrap()
        .starts_with("manifest-based event"));

    let ev = lines(&out.join("timeline.jsonl"));
    let of = |rel: &str| -> Vec<&Value> {
        let mut v: Vec<&Value> = ev
            .iter()
            .filter(|e| e["source"]["relative_path"] == rel)
            .collect();
        v.sort_by_key(|e| e["locator"]["item"].as_u64());
        v
    };
    // AMSI: the script PowerShell handed to the antimalware scan interface.
    let amsi = of("etl-parser/AMSITrace.etl");
    let mut get_alias: Vec<&&Value> = amsi
        .iter()
        .filter(|e| e["etl"].get("fields").is_some() && field(e, "Script") == "Get-Alias")
        .collect();
    assert_eq!(get_alias.len(), 3);
    get_alias.sort_by_key(|e| e["time"]["filetime"].as_i64());
    let get_alias = get_alias[0];
    assert_eq!(get_alias["time"]["value"], "2020-02-17T12:48:57.6493899Z");
    assert_eq!(get_alias["etl"]["provider"], "AmsiTrace");
    assert_eq!(get_alias["etl"]["event_name"], "AmsiScript");
    assert_eq!(get_alias["etl"]["process_id"], 29868);
    assert_eq!(field(get_alias, "Raw Script"), "Get-Alias");
    // The boot trace's process rundown starts with the idle process.
    let boot = of("etl-parser/BootPerfDiagLogger.etl");
    let idle = boot
        .iter()
        .find(|e| e["etl"]["event_name"] == "Process/DCStart")
        .unwrap();
    assert_eq!(field(idle, "ImageFileName"), "Idle");
    assert_eq!(field(idle, "UserSID"), "S-1-5-18");
    let loads = boot
        .iter()
        .filter(|e| e["etl"]["event_name"] == "Image/Load")
        .count();
    assert_eq!(loads, 9596);
    // Process/Defunct version 5 carries the exit time.
    let shutdown = of("etl-parser/ShutdownPerfDiagLogger.etl");
    let defunct = shutdown
        .iter()
        .find(|e| e["etl"]["event_name"] == "Process/Defunct")
        .unwrap();
    assert_eq!(field(defunct, "ImageFileName"), "svchost.exe");
    assert_eq!(field(defunct, "ExitTime"), "2020-02-28T17:15:51.4816615Z");
    // TraceLogging types (PerfView's primitive-types test).
    let prim = of("perfview/primitive-types.etl");
    let mercury = prim
        .iter()
        .find(|e| e["etl"].get("fields").is_some() && field(e, "string_type") == "Mercury")
        .unwrap();
    assert_eq!(mercury["etl"]["provider"], "solar_system");
    assert_eq!(field(mercury, "int16_type"), "-51");
    assert_eq!(field(mercury, "boolean_type"), "false");
    assert_eq!(field(mercury, "char_type"), "M");
    assert_eq!(
        field(mercury, "guid_type"),
        "{0AD614C4-0EF4-4225-8013-F44F37CB0397}"
    );
    // A struct's members are named with dots.
    let sd = of("perfview/SelfDescribingSingleEvent.etl");
    let te = sd
        .iter()
        .find(|e| e["etl"]["event_name"] == "TestEvent")
        .unwrap();
    assert_eq!(te["etl"]["provider"], "MySource");
    assert_eq!(field(te, "a.b"), "Hello");
    assert_eq!(field(te, "a.c"), "World!");
    assert_eq!(te["locator"]["compressed"], true);
}
