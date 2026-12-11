//! ETL trace logs built byte by byte: the container, the clock, a
//! TraceLogging event, a kernel process start, a compressed buffer and the
//! ways a file can be damaged. The public samples are tested in
//! tests/etl_samples.rs.

mod common;
use common::*;
use serde_json::Value;
use std::fs;

const START: u64 = 133_000_000_000_000_000; // 2022-06-18T04:26:40Z
const HEADER_RAW: u64 = 1_000;
const FREQ: u64 = 10_000_000;

fn pad8(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(8) {
        v.push(0);
    }
}

fn utf16z(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

/// The first record: a 64-bit system header with hook 0x0000 and a
/// TRACE_LOGFILE_HEADER.
fn header_record(end_time: u64) -> Vec<u8> {
    let mut p = vec![0u8; 0x118];
    p[0..4].copy_from_slice(&65536u32.to_le_bytes()); // BufferSize
    p[4..8].copy_from_slice(&0x0000_000Au32.to_le_bytes()); // Version 10.0
    p[8..12].copy_from_slice(&19045u32.to_le_bytes()); // ProviderVersion (build)
    p[0x0C..0x10].copy_from_slice(&2u32.to_le_bytes()); // processors
    p[0x10..0x18].copy_from_slice(&end_time.to_le_bytes());
    p[0x24..0x28].copy_from_slice(&3u32.to_le_bytes()); // BuffersWritten
    p[0x2C..0x30].copy_from_slice(&8u32.to_le_bytes()); // PointerSize
    p[0x34..0x38].copy_from_slice(&2400u32.to_le_bytes()); // CpuSpeedInMHz
    let tz = 0x48;
    p[tz..tz + 4].copy_from_slice(&(-60i32).to_le_bytes());
    for (i, u) in "W. Europe Standard Time".encode_utf16().enumerate() {
        p[tz + 4 + 2 * i..tz + 6 + 2 * i].copy_from_slice(&u.to_le_bytes());
    }
    let after = tz + 0xB0;
    p[after..after + 8].copy_from_slice(&(START - 1_000_000_000).to_le_bytes()); // boot
    p[after + 8..after + 16].copy_from_slice(&FREQ.to_le_bytes());
    p[after + 16..after + 24].copy_from_slice(&START.to_le_bytes());
    p[after + 24..after + 28].copy_from_slice(&1u32.to_le_bytes()); // QPC
    p.extend(utf16z("WLP Test Logger"));
    p.extend(utf16z("C:\\Windows\\Temp\\wlp-test.etl"));
    let mut r = Vec::new();
    r.extend_from_slice(&2u16.to_le_bytes());
    r.push(0x02);
    r.push(0xC0);
    r.extend_from_slice(&((0x20 + p.len()) as u16).to_le_bytes());
    r.extend_from_slice(&0u16.to_le_bytes()); // hook 0x0000
    r.extend_from_slice(&11u32.to_le_bytes()); // tid
    r.extend_from_slice(&22u32.to_le_bytes()); // pid
    r.extend_from_slice(&HEADER_RAW.to_le_bytes());
    r.extend_from_slice(&[0; 8]);
    r.extend(p);
    r
}

/// A TraceLogging event: EVENT_HEADER, provider traits and event schema
/// extended items, then the payload.
fn tracelogging_record(raw: u64) -> Vec<u8> {
    let mut traits = vec![0, 0];
    traits.extend_from_slice(b"WlpTestProvider\0");
    let n = traits.len() as u16;
    traits[0..2].copy_from_slice(&n.to_le_bytes());
    let mut schema = vec![0, 0, 0]; // size, tag 0
    schema.extend_from_slice(b"Login\0");
    schema.extend_from_slice(b"User\0");
    schema.push(2); // InType ANSISTRING (NUL-terminated)
    schema.extend_from_slice(b"Count\0");
    schema.push(8); // UINT32
    schema.extend_from_slice(b"Flags\0");
    schema.push(0x88); // UINT32 with an OutType
    schema.push(4); // HEX
    let n = schema.len() as u16;
    schema[0..2].copy_from_slice(&n.to_le_bytes());
    let mut payload = b"alice\0".to_vec();
    payload.extend_from_slice(&42u32.to_le_bytes());
    payload.extend_from_slice(&0x1Fu32.to_le_bytes());

    let mut ext = Vec::new();
    for (i, (t, d)) in [(12u16, &traits), (11u16, &schema)].into_iter().enumerate() {
        let size = (8 + d.len()).div_ceil(8) * 8;
        ext.extend_from_slice(&(size as u16).to_le_bytes());
        ext.extend_from_slice(&t.to_le_bytes());
        ext.extend_from_slice(&(if i == 0 { 1u16 } else { 0 }).to_le_bytes());
        ext.extend_from_slice(&(d.len() as u16).to_le_bytes());
        ext.extend_from_slice(d);
        pad8(&mut ext);
    }
    let mut r = Vec::new();
    let size = 0x50 + ext.len() + payload.len();
    r.extend_from_slice(&(size as u16).to_le_bytes());
    r.push(0x13);
    r.push(0xC0);
    r.extend_from_slice(&1u16.to_le_bytes()); // EXTENDED_INFO
    r.extend_from_slice(&0u16.to_le_bytes());
    r.extend_from_slice(&333u32.to_le_bytes()); // tid
    r.extend_from_slice(&444u32.to_le_bytes()); // pid
    r.extend_from_slice(&raw.to_le_bytes());
    // {A0C1853B-5C40-4B15-8766-3CF1C58F985A} in Windows byte order
    r.extend_from_slice(&[
        0x3b, 0x85, 0xc1, 0xa0, 0x40, 0x5c, 0x15, 0x4b, 0x87, 0x66, 0x3c, 0xf1, 0xc5, 0x8f, 0x98,
        0x5a,
    ]);
    r.extend_from_slice(&7u16.to_le_bytes()); // id
    r.extend_from_slice(&[1, 11, 4, 0]); // version, channel, level, opcode
    r.extend_from_slice(&9u16.to_le_bytes()); // task
    r.extend_from_slice(&0x8000_0000_0000_0001u64.to_le_bytes());
    r.extend_from_slice(&[0; 8]);
    r.extend_from_slice(&[0; 16]); // activity id
    r.extend(ext);
    r.extend(payload);
    r
}

/// A kernel Process/Start (group 3, type 1, version 4) with a perfinfo
/// header.
fn process_start_record(raw: u64) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&0xFFFF_9000_0000_1000u64.to_le_bytes());
    p.extend_from_slice(&4321u32.to_le_bytes());
    p.extend_from_slice(&1234u32.to_le_bytes());
    p.extend_from_slice(&1u32.to_le_bytes());
    p.extend_from_slice(&259u32.to_le_bytes());
    p.extend_from_slice(&0x1AAu64.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes());
    p.extend_from_slice(&[0xAA; 16]);
    p.extend_from_slice(&[
        1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0,
    ]);
    p.extend_from_slice(&[0xE9, 0x03, 0, 0]); // RID 1001
    p.extend_from_slice(b"powershell.exe\0");
    p.extend(utf16z("powershell.exe -enc AAAA"));
    p.extend(utf16z(""));
    p.extend(utf16z(""));
    let mut r = Vec::new();
    r.extend_from_slice(&4u16.to_le_bytes());
    r.push(0x11);
    r.push(0xC0);
    r.extend_from_slice(&((0x10 + p.len()) as u16).to_le_bytes());
    r.extend_from_slice(&0x0301u16.to_le_bytes());
    r.extend_from_slice(&raw.to_le_bytes());
    r.extend(p);
    r
}

/// A buffer holding `records`; `size` bytes on disk.
fn buffer(records: &[Vec<u8>], size: usize) -> Vec<u8> {
    let mut data = Vec::new();
    for r in records {
        data.extend_from_slice(r);
        pad8(&mut data);
    }
    let filled = 0x48 + data.len();
    assert!(filled <= size);
    let mut b = vec![0u8; 0x48];
    b[0..4].copy_from_slice(&(size as u32).to_le_bytes());
    b[4..8].copy_from_slice(&(filled as u32).to_le_bytes());
    b[0x30..0x34].copy_from_slice(&(filled as u32).to_le_bytes());
    b[0x34..0x36].copy_from_slice(&1u16.to_le_bytes());
    b[0x36..0x38].copy_from_slice(&1u16.to_le_bytes());
    b.extend(data);
    b.resize(size, 0xFF);
    b
}

/// The same, compressed with [MS-XCA] Plain LZ77 using literals only (a
/// zero flag word before every 32 bytes).
fn compressed_buffer(records: &[Vec<u8>]) -> Vec<u8> {
    let mut data = Vec::new();
    for r in records {
        data.extend_from_slice(r);
        pad8(&mut data);
    }
    let mut packed = Vec::new();
    for chunk in data.chunks(32) {
        packed.extend_from_slice(&0u32.to_le_bytes());
        packed.extend_from_slice(chunk);
    }
    let mut b = vec![0u8; 0x48];
    b[0..4].copy_from_slice(&((0x48 + packed.len()) as u32).to_le_bytes());
    b[0x30..0x34].copy_from_slice(&((0x48 + data.len()) as u32).to_le_bytes());
    b[0x34..0x36].copy_from_slice(&0x41u16.to_le_bytes());
    b.extend(packed);
    b
}

fn sample_file() -> Vec<u8> {
    let mut f = buffer(&[header_record(START + 600_000_000)], 4096);
    f.extend(buffer(
        &[tracelogging_record(HEADER_RAW + 12_345_678)],
        4096,
    ));
    f.extend(compressed_buffer(&[process_start_record(
        HEADER_RAW + 20_000_000,
    )]));
    f
}

fn events_of(out: &std::path::Path, rel: &str) -> Vec<Value> {
    let mut v: Vec<Value> = lines(&out.join("timeline.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["relative_path"] == rel)
        .collect();
    v.sort_by_key(|e| e["locator"]["item"].as_u64());
    v
}

fn errors_of(out: &std::path::Path, rel: &str) -> Vec<Value> {
    lines(&out.join("errors.jsonl"))
        .into_iter()
        .filter(|e| e["source"]["relative_path"] == rel)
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

#[test]
fn etl_records_become_events_at_their_own_time() {
    let base = tmp("etl-good");
    let input = base.join("in");
    fs::create_dir_all(input.join("ReadyBoot")).unwrap();
    // Detected by its content, whatever the name.
    fs::write(input.join("ReadyBoot/trace.bin"), sample_file()).unwrap();
    let out = base.join("out");
    let o = run(&input, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    let f = file(&m, "ReadyBoot/trace.bin");
    assert_eq!(f["artifact"], "etl");
    assert_eq!(f["disposition"], "parsed_with_events");
    assert_eq!(f["events"], 4);
    assert_eq!(f["errors"], 0);
    let d = &f["details"]["etl"];
    assert_eq!(d["logger_name"], "WLP Test Logger");
    assert_eq!(d["log_file_name"], "C:\\Windows\\Temp\\wlp-test.etl");
    assert_eq!(d["os_version"], "10.0");
    assert_eq!(d["os_build"], 19045);
    assert_eq!(d["clock"], "qpc");
    assert_eq!(d["start_time"], "2022-06-18T04:26:40.0000000Z");
    assert_eq!(d["end_time"], "2022-06-18T04:27:40.0000000Z");
    assert_eq!(d["time_zone"]["standard_name"], "W. Europe Standard Time");
    assert_eq!(d["time_zone"]["bias_minutes"], -60);
    assert_eq!(d["buffers_read"], 3);
    assert_eq!(d["buffers_compressed"], 1);
    assert_eq!(d["records_by_decoder"]["tracelogging"], 1);
    assert_eq!(d["records_by_decoder"]["kernel"], 1);

    let ev = events_of(&out, "ReadyBoot/trace.bin");
    let kinds: Vec<&str> = ev
        .iter()
        .map(|e| e["etl"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        ["trace_start", "trace_end", "provider_event", "kernel_event"]
    );
    assert_eq!(ev[0]["time"]["value"], "2022-06-18T04:26:40.0000000Z");
    assert_eq!(ev[0]["etl"]["logger"], "WLP Test Logger");

    // 12,345,678 QPC ticks at 10 MHz after the header record.
    let tl = &ev[2];
    assert_eq!(tl["time"]["value"], "2022-06-18T04:26:41.2345678Z");
    assert_eq!(tl["time"]["field"], "ETL record timestamp");
    assert_eq!(tl["locator"]["buffer"], 1);
    assert_eq!(tl["locator"]["buffer_offset"], 4096);
    assert_eq!(tl["locator"]["record_offset"], 0x48);
    assert_eq!(tl["locator"]["file_offset"], 4096 + 0x48);
    let b = &tl["etl"];
    assert_eq!(b["provider"], "WlpTestProvider");
    assert_eq!(b["provider_guid"], "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}");
    assert_eq!(b["event_name"], "Login");
    assert_eq!(b["event_id"], 7);
    assert_eq!(b["level"], 4);
    assert_eq!(b["task"], 9);
    assert_eq!(b["keywords"], "0x8000000000000001");
    assert_eq!(b["process_id"], 444);
    assert_eq!(b["thread_id"], 333);
    let fields = b["fields"].as_array().unwrap();
    assert_eq!(
        fields[0],
        serde_json::json!({"name": "User", "type": "AnsiString", "value": "alice"})
    );
    assert_eq!(fields[1]["value"], "42");
    assert_eq!(fields[2]["value"], "0x1F");
    assert!(b.get("payload_hex").is_none());

    // The compressed buffer: no file offset, the record's place once
    // decompressed.
    let k = &ev[3];
    assert_eq!(k["time"]["value"], "2022-06-18T04:26:42.0000000Z");
    assert_eq!(k["locator"]["compressed"], true);
    assert!(k["locator"].get("file_offset").is_none());
    assert_eq!(k["etl"]["event_name"], "Process/Start");
    assert_eq!(k["etl"]["provider"], "Process");
    let get = |n: &str| {
        k["etl"]["fields"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == n)
            .unwrap()["value"]
            .clone()
    };
    assert_eq!(get("ProcessId"), "4321");
    assert_eq!(get("ParentId"), "1234");
    assert_eq!(get("UserSID"), "S-1-5-21-1-2-3-1001");
    assert_eq!(get("ImageFileName"), "powershell.exe");
    assert_eq!(get("CommandLine"), "powershell.exe -enc AAAA");
}

#[test]
fn damaged_and_empty_etl_files_are_reported() {
    let base = tmp("etl-damaged");
    let input = base.join("in");
    fs::create_dir_all(&input).unwrap();
    let good = sample_file();
    // A garbage record in the second buffer: the rest of that buffer is
    // lost, the third buffer is still read.
    let mut bad_record = good.clone();
    bad_record[4096 + 0x48..4096 + 0x50].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    fs::write(input.join("bad-record.etl"), &bad_record).unwrap();
    // Cut inside the second buffer: the first is read, the rest reported.
    fs::write(input.join("truncated.etl"), &good[..5000]).unwrap();
    // Preallocated and never written.
    fs::write(input.join("zeros.etl"), vec![0u8; 65536]).unwrap();
    fs::write(input.join("empty.etl"), b"").unwrap();
    // Named like an ETL file, but not one.
    fs::write(input.join("text.etl"), b"this is not a trace".repeat(20)).unwrap();
    // A compressed buffer that does not decompress.
    let mut bad_lz = good.clone();
    let third = 8192;
    bad_lz[third + 0x48..third + 0x4C].copy_from_slice(&0x8000_0000u32.to_le_bytes());
    bad_lz[third + 0x4C..third + 0x4E].copy_from_slice(&0xFFFFu16.to_le_bytes());
    fs::write(input.join("bad-lz.etl"), &bad_lz).unwrap();
    // No log file header: a buffer of zeros where the header record should be.
    let mut no_header = good.clone();
    no_header[0x48..0x50].copy_from_slice(&[0; 8]);
    fs::write(input.join("no-header.etl"), &no_header).unwrap();

    let out = base.join("out");
    let o = run(&input, &out, &[]);
    assert_ne!(code(&o), 0);
    let m = manifest(&out);

    let f = file(&m, "bad-record.etl");
    assert_eq!(f["disposition"], "partial");
    assert_eq!(f["events"], 3);
    let e = errors_of(&out, "bad-record.etl");
    assert!(e.iter().any(|x| x["code"] == "etl.bad_record"
        && x["locator"]["file_offset"] == 4096 + 0x48
        && x["message"].as_str().unwrap().contains("no record header")));

    let f = file(&m, "truncated.etl");
    assert_eq!(f["disposition"], "partial");
    assert_eq!(f["events"], 2);
    assert!(errors_of(&out, "truncated.etl")
        .iter()
        .any(|x| x["code"] == "etl.bad_buffer" && x["locator"]["file_offset"] == 4096));

    for z in ["zeros.etl", "empty.etl"] {
        let f = file(&m, z);
        assert_eq!(f["disposition"], "parsed_no_events", "{z}");
        assert!(f["reason"].as_str().unwrap().contains("never wrote"), "{z}");
    }

    let f = file(&m, "text.etl");
    assert_eq!(f["disposition"], "failed");
    assert!(f["reason"]
        .as_str()
        .unwrap()
        .contains("named like an ETL trace log"));
    assert!(errors_of(&out, "text.etl")
        .iter()
        .any(|x| x["code"] == "etl.not_etl"));

    let f = file(&m, "bad-lz.etl");
    assert_eq!(f["disposition"], "partial");
    assert_eq!(f["events"], 3);
    assert!(errors_of(&out, "bad-lz.etl")
        .iter()
        .any(|x| x["code"] == "etl.bad_buffer"
            && x["message"]
                .as_str()
                .unwrap()
                .contains("cannot be decompressed")));

    // Without the header there is no clock: the file is not recognised by
    // its content, and its name makes it a failed ETL file.
    let f = file(&m, "no-header.etl");
    assert_eq!(f["disposition"], "failed");
}

#[test]
fn a_file_without_a_clock_keeps_raw_times() {
    // A valid header record whose clock type is unknown: events keep their
    // raw clock value, marked invalid, and the file is partial.
    let base = tmp("etl-noclock");
    let input = base.join("in");
    fs::create_dir_all(&input).unwrap();
    let mut f = sample_file();
    // ReservedFlags (clock type) of the header: record at 0x48, payload
    // after its 0x20-byte header, field at 0xF8 + 0x18.
    let at = 0x48 + 0x20 + 0xF8 + 0x18;
    f[at..at + 4].copy_from_slice(&9u32.to_le_bytes());
    fs::write(input.join("odd-clock.etl"), &f).unwrap();
    let out = base.join("out");
    let _ = run(&input, &out, &[]);
    let m = manifest(&out);
    let fe = file(&m, "odd-clock.etl");
    assert_eq!(fe["disposition"], "partial");
    let ev = events_of(&out, "odd-clock.etl");
    let tl = ev
        .iter()
        .find(|e| e["etl"]["kind"] == "provider_event")
        .unwrap();
    assert_eq!(tl["time"]["status"], "invalid");
    assert_eq!(tl["time"]["raw"], (HEADER_RAW + 12_345_678).to_string());
    assert!(tl["time"]["reason"]
        .as_str()
        .unwrap()
        .contains("unknown clock type 9"));
    assert!(errors_of(&out, "odd-clock.etl")
        .iter()
        .any(|x| x["code"] == "etl.no_clock"));
}
