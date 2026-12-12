//! One export row per `timeline.jsonl` event, independent of the output
//! format. Built from the event as it was written to disk (a JSON object), so
//! the exports never see anything the JSONL timeline does not hold.
//!
//! The mapping of WLP artifacts onto Plaso's vocabulary (source, source type,
//! timestamp descriptions and MACB) follows Plaso's own definitions for the
//! equivalent Plaso data types; see docs/exports.md for the table and the
//! Plaso revision it was taken from.

use serde_json::{Map, Value};

use crate::timefmt::FILETIME_UNIX_DIFF_TICKS;

/// Plaso timestamp descriptions (plaso/lib/definitions.py).
pub const DESC_MODIFICATION: &str = "Content Modification Time";
pub const DESC_ACCESS: &str = "Last Access Time";
pub const DESC_METADATA: &str = "Metadata Modification Time";
pub const DESC_CREATION: &str = "Creation Time";
pub const DESC_NOT_A_TIME: &str = "Not a time";
pub const DESC_LAST_RUN: &str = "Last Time Executed";
pub const DESC_PREVIOUS_RUN: &str = "Previous Last Time Executed";
pub const DESC_DELETED: &str = "Content Deletion Time";
pub const DESC_ADDED: &str = "Added Time";
pub const DESC_START: &str = "Start Time";
pub const DESC_END: &str = "End Time";
pub const DESC_RECORDED: &str = "Recorded Time";
pub const DESC_LAST_CONNECTED: &str = "Last Connection Time";
pub const DESC_LAST_VISITED: &str = "Last Visited Time";
pub const DESC_EXPIRATION: &str = "Expiration Time";
pub const DESC_LAST_USED: &str = "Last Used Time";
pub const DESC_LAST_UPDATED: &str = "Last Update Time";
pub const DESC_SENT: &str = "Sent Time";
pub const DESC_SCHEDULED_START: &str = "Scheduled to start";
pub const DESC_SCHEDULED_END: &str = "Scheduled to end";

/// The event's time as recorded in `timeline.jsonl`.
#[derive(Debug, Clone)]
pub struct RowTime {
    /// `valid`, `missing` or `invalid`.
    pub status: String,
    /// Canonical UTC text at full 100 ns precision (valid times only).
    pub value: Option<String>,
    /// FILETIME ticks (valid times only).
    pub filetime: Option<i64>,
    pub raw: Option<String>,
    pub reason: Option<String>,
    /// Where the time comes from (`time.field`).
    pub field: String,
}

impl RowTime {
    pub fn is_valid(&self) -> bool {
        self.status == "valid" && self.filetime.is_some() && self.value.is_some()
    }

    /// Whole seconds since 1970-01-01 UTC, rounded toward the past (so the
    /// second shown is the one the instant falls in, also before 1970).
    pub fn unix_seconds(&self) -> Option<i64> {
        if !self.is_valid() {
            return None;
        }
        let t = self.filetime? as i128 - FILETIME_UNIX_DIFF_TICKS as i128;
        Some(t.div_euclid(10_000_000) as i64)
    }

    /// UTC calendar date and time of day, truncated to whole seconds.
    /// Computed from the FILETIME ticks (not from the text).
    pub fn utc_fields(&self) -> Option<(i16, i8, i8, i8, i8, i8)> {
        let secs = self.unix_seconds()?;
        let ts = jiff::Timestamp::from_second(secs).ok()?;
        let dt = ts.to_zoned(jiff::tz::TimeZone::UTC).datetime();
        Some((
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second(),
        ))
    }
}

#[derive(Debug, Clone)]
pub struct Row {
    pub source_id: String,
    pub relative_path: String,
    pub evidence_instance: String,
    pub artifact: String,
    /// `locator` as `key=value` pairs, in the order WLP wrote them.
    pub locator: Vec<(String, String)>,
    pub time: RowTime,
    /// Which of Modified, Accessed, Changed (metadata), Born this time is.
    pub macb: [bool; 4],
    /// Plaso timestamp descriptions for this row, in M, A, C, B order (or the
    /// time's field name when it maps to none of them).
    pub descriptions: Vec<String>,
    /// Plaso `source` (short) and `sourcetype` (long) names.
    pub source_short: &'static str,
    pub source_long: String,
    pub user: Option<String>,
    pub host: Option<String>,
    pub short: String,
    pub desc: String,
    pub inode: Option<u64>,
    pub size: Option<u64>,
    /// What the row is about, for the bodyfile `name` column.
    pub label: String,
    pub notes: Vec<String>,
    /// Further attributes (after the provenance ones, which every format
    /// writes first).
    pub extra: Vec<(String, String)>,
}

impl Row {
    pub fn macb_string(&self) -> String {
        let l = ['M', 'A', 'C', 'B'];
        (0..4)
            .map(|i| if self.macb[i] { l[i] } else { '.' })
            .collect()
    }

    /// Provenance first (source ID, path, evidence instance, artifact,
    /// locator), then the time at full precision, then the rest.
    pub fn provenance(&self) -> Vec<(String, String)> {
        let mut v = vec![
            ("source_id".to_string(), self.source_id.clone()),
            ("relative_path".to_string(), self.relative_path.clone()),
            (
                "evidence_instance".to_string(),
                self.evidence_instance.clone(),
            ),
            ("artifact".to_string(), self.artifact.clone()),
            ("locator".to_string(), self.locator_text()),
        ];
        v.push(("time_field".into(), self.time.field.clone()));
        v.push(("time_status".into(), self.time.status.clone()));
        if let Some(t) = &self.time.value {
            v.push(("time_utc".into(), t.clone()));
        }
        if let Some(t) = self.time.filetime {
            v.push(("time_filetime".into(), t.to_string()));
        }
        if let Some(r) = &self.time.reason {
            v.push(("time_reason".into(), r.clone()));
        }
        if let Some(r) = &self.time.raw {
            v.push(("time_raw".into(), r.clone()));
        }
        v
    }

    pub fn locator_text(&self) -> String {
        self.locator
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn s(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(x) => Some(x.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        other => Some(other.to_string()),
    }
}

fn scalar_text(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        Value::Null => "null".into(),
        Value::Array(a) if a.iter().all(|x| !x.is_object() && !x.is_array()) => {
            a.iter().map(scalar_text).collect::<Vec<_>>().join(" ")
        }
        other => other.to_string(),
    }
}

/// Every field of an artifact's body as `dotted.key: value`, skipping `skip`.
/// Nested objects are flattened, arrays of scalars joined with spaces, other
/// arrays written as compact JSON. Nulls are left out.
fn flatten(prefix: &str, obj: &Map<String, Value>, skip: &[&str], out: &mut Vec<(String, String)>) {
    for (k, v) in obj {
        if prefix.is_empty() && skip.contains(&k.as_str()) {
            continue;
        }
        let key = if prefix.is_empty() {
            k.clone()
        } else {
            format!("{prefix}.{k}")
        };
        match v {
            Value::Null => {}
            Value::Object(o) => flatten(&key, o, &[], out),
            other => out.push((key, scalar_text(other))),
        }
    }
}

fn reference(v: &Value) -> Option<String> {
    match (v["entry"].as_u64(), v["sequence"].as_u64()) {
        (Some(e), Some(q)) => Some(format!("{e}-{q}")),
        _ => v["raw"].as_str().map(str::to_string),
    }
}

fn time_from(v: &Value) -> RowTime {
    RowTime {
        status: v["status"].as_str().unwrap_or("").to_string(),
        value: v["value"].as_str().map(str::to_string),
        filetime: v["filetime"].as_i64(),
        raw: v["raw"].as_str().map(str::to_string),
        reason: v["reason"].as_str().map(str::to_string),
        field: v["field"].as_str().unwrap_or("").to_string(),
    }
}

/// Plaso's MACB letters for a row. A row of one description takes the
/// letters Plaso gives that single description (`GetMACBRepresentation` in
/// plaso/output/mediator.py, among the descriptions WLP writes: "Last Access
/// Time", "Last Time Executed" and "Last Connection Time" are `.A..`,
/// "Content Modification Time" and "Content Deletion Time" `M...`); a row
/// grouping several takes them from the four file-system descriptions only
/// (`GetMACBRepresentationFromDescriptions`, used by plaso/output/l2t_csv.py
/// for a group).
fn macb_from_descriptions(d: &[String]) -> [bool; 4] {
    if let [one] = d {
        // Plaso's output mediator (GetMACBRepresentation) for one
        // description: these count as an access, a modification or a birth.
        match one.as_str() {
            DESC_ACCESS | DESC_LAST_RUN | DESC_LAST_CONNECTED | DESC_START | DESC_LAST_VISITED => {
                return [false, true, false, false]
            }
            DESC_DELETED => return [true, false, false, false],
            DESC_ADDED => return [false, false, false, true],
            _ => {}
        }
    }
    [
        d.iter().any(|x| x == DESC_MODIFICATION),
        d.iter().any(|x| x == DESC_ACCESS),
        d.iter().any(|x| x == DESC_METADATA),
        d.iter().any(|x| x == DESC_CREATION),
    ]
}

/// Build the export row for one `timeline.jsonl` line.
pub fn from_event(v: &Value) -> Result<Row, String> {
    let src = &v["source"];
    let need = |x: &Value, what: &str| -> Result<String, String> {
        x.as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("event has no {what}"))
    };
    let source_id = need(&src["source_id"], "source.source_id")?;
    let relative_path = need(&src["relative_path"], "source.relative_path")?;
    let evidence_instance = need(&src["evidence_instance"], "source.evidence_instance")?;
    let artifact = need(&src["artifact"], "source.artifact")?;
    let locator: Vec<(String, String)> = v["locator"]
        .as_object()
        .ok_or("event has no locator")?
        .iter()
        .filter_map(|(k, x)| s(x).map(|t| (k.clone(), t)))
        .collect();
    if locator.is_empty() {
        return Err("event has an empty locator".into());
    }
    let time = time_from(&v["time"]);
    let notes: Vec<String> = v["notes"]
        .as_array()
        .map(|a| a.iter().map(scalar_text).collect())
        .unwrap_or_default();
    let mut row = Row {
        source_id,
        relative_path,
        evidence_instance,
        artifact: artifact.clone(),
        locator,
        time,
        macb: [false; 4],
        descriptions: Vec::new(),
        source_short: "WLP",
        source_long: artifact.clone(),
        user: None,
        host: None,
        short: String::new(),
        desc: String::new(),
        inode: None,
        size: None,
        label: String::new(),
        notes,
        extra: Vec::new(),
    };
    match artifact.as_str() {
        "evtx" => evtx(v, &mut row),
        "mft" => mft(v, &mut row),
        "usn" => usn(v, &mut row),
        "registry_hive" => match v["registry"]["event_type"].as_str() {
            Some("key_last_write") | None => registry(v, &mut row),
            Some(t) => registry_artifact(v, t, &mut row),
        },
        "prefetch" => prefetch(v, &mut row),
        "lnk" => lnk(&v["lnk"], &mut row),
        "jump_list" => jump_list(v, &mut row),
        "recycle_bin" => recycle_bin(v, &mut row),
        "pca" => pca(v, &mut row),
        "setupapi" => setupapi(v, &mut row),
        "firewall_log" => firewall_log(v, &mut row),
        "powershell_transcript" => powershell_transcript(v, &mut row),
        "defender_detection" => defender_detection(v, &mut row),
        "srum" => srum(v, &mut row),
        "etl" => etl(v, &mut row),
        crate::pst::ARTIFACT => outlook_pst(v, &mut row),
        crate::browser::WINDOWS_TIMELINE => windows_timeline(v, &mut row),
        crate::browser::PUSH_NOTIFICATIONS => push_notification(v, &mut row),
        crate::webcache::ARTIFACT => webcache(v, &mut row),
        a if crate::browser::ARTIFACTS.contains(&a) => webhist(v, a, &mut row),
        _ => generic(v, &mut row),
    }
    if !row.time.is_valid() {
        // As Plaso writes an event without a time: MACB "....", type
        // "Not a time". What the time would have been stays in `extra`.
        let was = std::mem::replace(&mut row.descriptions, vec![DESC_NOT_A_TIME.into()]);
        row.extra
            .insert(0, ("time_descriptions".into(), was.join("; ")));
    }
    row.macb = macb_from_descriptions(&row.descriptions);
    Ok(row)
}

/// EVTX: Plaso data type `windows:evtx:record`. Plaso's `creation_time` is the
/// record's `TimeCreated`, which is WLP's event time.
fn evtx(v: &Value, row: &mut Row) {
    let e = &v["event"];
    row.source_short = "EVT";
    row.source_long = "WinEVTX".into();
    row.descriptions = vec![DESC_CREATION.into()];
    row.user = e["user_id"].as_str().map(str::to_string);
    row.host = e["computer"].as_str().map(str::to_string);
    let eid = e["event_id"].as_str().unwrap_or("");
    let id = match eid.parse::<u32>() {
        Ok(n) => format!("[{eid} / 0x{n:04x}]"),
        Err(_) => format!("[{eid}]"),
    };
    let provider = e["provider"]
        .as_str()
        .or(e["event_source_name"].as_str())
        .unwrap_or("");
    let strings: Vec<String> = e["payload"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|p| {
                    let val = p["value"].as_str().unwrap_or("");
                    match p["name"].as_str() {
                        Some(n) => format!("{n}={val}"),
                        None => val.to_string(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let strings = format!("[{}]", strings.join(" | "));
    row.short = format!("{id} Source Name: {provider} Strings: {strings}");
    let mut d = format!("{id} Source Name: {provider}");
    for (label, key) in [
        ("Channel", "channel"),
        ("Computer", "computer"),
        ("Record Number", "event_record_id"),
        ("Event Level", "level"),
        ("User", "user_id"),
    ] {
        if let Some(x) = e[key].as_str() {
            d.push_str(&format!(" {label}: {x}"));
        }
    }
    d.push_str(&format!(" Strings: {strings}"));
    row.desc = d;
    row.label = format!(
        "EVTX {} {eid} {provider} record {}",
        e["channel"].as_str().unwrap_or("-"),
        e["event_record_id"].as_str().unwrap_or("-")
    );
    if let Some(w) = v.get("written_time") {
        let w = time_from(w);
        // Plaso writes the written time as its own event and, when it equals
        // the creation time, groups both into one row ("M..B"). WLP does the
        // same when the two are equal to the 100 ns; otherwise the written
        // time stays on this row as an attribute.
        if w.is_valid() && w.filetime == row.time.filetime && row.time.is_valid() {
            row.descriptions.insert(0, DESC_MODIFICATION.into());
        }
        row.extra.push((
            "written_time".into(),
            w.value.clone().unwrap_or_else(|| {
                format!("{} ({})", w.status, w.reason.clone().unwrap_or_default())
            }),
        ));
    }
    if let Some(o) = e.as_object() {
        flatten("", o, &["payload", "elements"], &mut row.extra);
    }
}

/// $MFT: Plaso data type `fs:stat:ntfs`. One WLP event already groups the
/// attribute's times that share a value; `event.macb` says which.
fn mft(v: &Value, row: &mut Row) {
    let e = &v["event"];
    row.source_short = "FILE";
    row.source_long = "NTFS file stat".into();
    let macb = e["macb"].as_str().unwrap_or("....").as_bytes();
    let names = [DESC_MODIFICATION, DESC_ACCESS, DESC_METADATA, DESC_CREATION];
    row.descriptions = (0..4)
        .filter(|&i| macb.get(i).is_some_and(|c| *c != b'.'))
        .map(|i| names[i].to_string())
        .collect();
    let path = e["path"].as_str().unwrap_or("");
    let attr = e["attribute"].as_str().unwrap_or("");
    let fref = reference(&serde_json::json!({
        "entry": v["locator"]["mft_entry"], "sequence": v["locator"]["mft_sequence"]
    }))
    .unwrap_or_default();
    row.inode = v["locator"]["mft_entry"].as_u64();
    row.size = e["logical_size"].as_u64();
    row.short = format!("{path} {fref} {attr}");
    let mut d = format!("{path} File reference: {fref} Attribute name: {attr}");
    if let Some(n) = e["name"].as_str() {
        d.push_str(&format!(" Name: {n}"));
    }
    if let Some(p) = reference(&e["parent"]) {
        d.push_str(&format!(" Parent file reference: {p}"));
    }
    if e["in_use"] == false {
        d.push_str(" (unallocated)");
    }
    if let Some(ps) = e["path_status"].as_str() {
        if ps != "resolved" {
            d.push_str(&format!(" Path status: {ps}"));
        }
    }
    row.desc = d;
    // As The Sleuth Kit's `fls -m` names $FILE_NAME times.
    row.label = if attr == "$FILE_NAME" {
        format!("{path} ($FILE_NAME)")
    } else {
        path.to_string()
    };
    if let Some(o) = e.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

/// USN change journal: Plaso data type `fs:ntfs:usn_change`.
fn usn(v: &Value, row: &mut Row) {
    let u = &v["usn"];
    row.source_short = "FILE";
    row.source_long = "NTFS USN change".into();
    row.descriptions = vec![DESC_METADATA.into()];
    let name = u["file_name"].as_str().unwrap_or("");
    let shown = u["path"]["full_path"].as_str().unwrap_or(name);
    let fref = reference(&u["file_reference"]).unwrap_or_default();
    let pref = reference(&u["parent_reference"]).unwrap_or_default();
    let reasons = scalar_text(&u["reasons"]);
    let sources = scalar_text(&u["source_info"]);
    row.inode = u["file_reference"]["entry"].as_u64();
    row.short = format!("{name} {fref} {reasons}");
    row.desc = format!(
        "{shown} File reference: {fref} Parent file reference: {pref} Update source: {sources} Update reason: {reasons}"
    );
    row.label = format!("{shown} (USN: {reasons})");
    if let Some(o) = u.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

/// Registry key: Plaso data type `windows:registry:key_value`.
fn registry(v: &Value, row: &mut Row) {
    let r = &v["registry"];
    row.source_short = "REG";
    row.source_long = "Registry Key".into();
    row.descriptions = vec![DESC_MODIFICATION.into()];
    let root = r["root_key_name"].as_str().unwrap_or("");
    let kp = r["key_path"].as_str().unwrap_or("");
    let key = if kp.is_empty() {
        root.to_string()
    } else {
        format!("{root}\\{kp}")
    };
    let mut values = Vec::new();
    for x in r["values"].as_array().into_iter().flatten() {
        let name = match x["name"].as_str() {
            Some("") | None => "(default)",
            Some(n) => n,
        };
        let data = match &x["data"] {
            Value::Null => match x["data_hex"].as_str() {
                Some(h) => format!("hex:{h}"),
                None => "(no data)".into(),
            },
            d => scalar_text(d),
        };
        values.push(format!(
            "{name}: [{}] {data}",
            x["type"].as_str().unwrap_or("?")
        ));
    }
    let values = if values.is_empty() {
        "(empty)".to_string()
    } else {
        values.join(" ")
    };
    row.short = format!("[{key}]");
    row.desc = format!("[{key}] {values}");
    row.label = format!("REG {key}");
    if let Some(o) = r.as_object() {
        flatten("", o, &["values"], &mut row.extra);
    }
}

/// Plaso's timestamp description for a registry value parser's time field
/// (Plaso `plaso/data/timeliner.yaml` for the equivalent data type). A field
/// Plaso has no equivalent for keeps its own name, with no MACB letter.
fn registry_artifact_description(field: &str) -> &str {
    use crate::registry::artifacts::{
        amcache, appcompat, devices, shellitem, simple, KEY_LW_FIELD,
    };
    match field {
        f if f == KEY_LW_FIELD => DESC_MODIFICATION,
        f if f == appcompat::FIELD_MTIME => "File Last Modification Time",
        f if f == appcompat::FIELD_UPDATE => "Update Time",
        f if f == simple::FIELD_BAM || f == simple::FIELD_USERASSIST => "Last Time Executed",
        f if f == amcache::FIELD_LINK => "Link Time",
        f if f == amcache::FIELD_FILE_MTIME || f == shellitem::FIELD_MTIME => DESC_MODIFICATION,
        f if f == amcache::FIELD_FILE_CTIME || f == shellitem::FIELD_CTIME => DESC_CREATION,
        f if f == shellitem::FIELD_ATIME => DESC_ACCESS,
        f if f == amcache::FIELD_INSTALL
            || f == devices::FIELD_INSTALL
            || f == devices::FIELD_FIRST_INSTALL =>
        {
            "Installation Time"
        }
        f if f == devices::FIELD_LAST_ARRIVAL => DESC_LAST_CONNECTED,
        f if f == devices::FIELD_LAST_REMOVAL => "Last Disconnect Time",
        f => f,
    }
}

/// Registry value parsers (`registry::artifacts`): Plaso's source and source
/// type for the equivalent data type (`plaso/data/formatters/windows.yaml`).
fn registry_artifact(v: &Value, event_type: &str, row: &mut Row) {
    let r = &v["registry"];
    let p = &r["parsed"];
    let root = r["root_key_name"].as_str().unwrap_or("");
    let kp = r["key_path"].as_str().unwrap_or("");
    let key = format!("{root}\\{kp}");
    let text = |k: &str| p[k].as_str().unwrap_or("").to_string();
    let (short, long, summary): (&'static str, &str, String) = match event_type {
        "appcompatcache_entry" => (
            "REG",
            "AppCompatCache Registry Key",
            format!("Cached entry: {} Path: {}", p["entry_index"], text("path")),
        ),
        "amcache_file" => (
            "AMCACHE",
            "Amcache Registry Entry",
            format!("path: {}", text("path")),
        ),
        "amcache_program" => (
            "AMCACHEPROGRAM",
            "Amcache Programs Registry Entry",
            format!("name: {}", text("name")),
        ),
        "bam_entry" => (
            "REG",
            "Background Activity Moderator Registry Key",
            format!("{}: {}", text("sid"), text("path")),
        ),
        "userassist_entry" => (
            "REG",
            "UserAssist Registry Key",
            format!("Value name: {} Count: {}", text("name"), p["run_count"]),
        ),
        "autostart_entry" => (
            "REG",
            if text("location").starts_with("run") {
                "Run/Run Once Registry Key"
            } else if text("location").starts_with("winlogon") {
                "Winlogon Registry Key"
            } else {
                "Registry Key"
            },
            format!("{}: {}", text("name"), scalar_text(&p["command"])),
        ),
        "shellbag_entry" => {
            let from_item = row.time.is_valid() && row.time.field.starts_with("shell item");
            (
                if from_item { "FILE" } else { "REG" },
                if from_item {
                    "File entry shell item"
                } else {
                    "BagMRU Registry Key"
                },
                format!("Shell item path: {}", text("path")),
            )
        }
        "service" => (
            "REG",
            "Service/Driver Configuration Registry Key",
            format!(
                "Type: {} Start: {} Image path: {}",
                p["service_type"],
                p["start_type"],
                text("image_path")
            ),
        ),
        "usb_device" => (
            "REG",
            if text("bus") == "usbstor" {
                "USBStor Registry Key"
            } else {
                "USB Registry Key"
            },
            format!("Device: {} Instance: {}", text("device"), text("instance")),
        ),
        _ => ("REG", "Registry Key", String::new()),
    };
    row.source_short = short;
    row.source_long = long.to_string();
    row.descriptions = vec![registry_artifact_description(&row.time.field).to_string()];
    row.short = summary.clone();
    row.desc = format!("[{key}] {summary}");
    row.label = format!("REG {key} {summary}");
    if let Some(o) = r.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

/// Prefetch: Plaso data types `windows:prefetch:execution` (a run time; the
/// first slot is "Last Time Executed", the others "Previous Last Time
/// Executed") and `windows:volume:creation`.
fn prefetch(v: &Value, row: &mut Row) {
    let p = &v["prefetch"];
    let exe = p["executable"].as_str().unwrap_or("");
    let hash = p["prefetch_hash"].as_str().unwrap_or("");
    row.source_short = "LOG";
    if p["kind"] == "volume_created" {
        let vol = &p["volume"];
        let dev = vol["device_path"].as_str().unwrap_or("");
        row.source_long = "System".into();
        row.descriptions = vec![DESC_CREATION.into()];
        row.short = format!("{dev} Origin: {exe}");
        row.desc = format!(
            "{dev} Serial number: {} Origin: {exe}",
            vol["serial_number"].as_str().unwrap_or("")
        );
        row.label = format!("Prefetch {exe} volume {dev} created");
    } else {
        row.source_long = "WinPrefetch".into();
        row.descriptions = vec![if p["run_slot"].as_u64() == Some(0) {
            DESC_LAST_RUN.into()
        } else {
            DESC_PREVIOUS_RUN.into()
        }];
        let runs = scalar_text(&p["run_count"]);
        row.short = format!("{exe} was run {runs} time(s)");
        let vols: Vec<String> = p["volumes"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| {
                format!(
                    "volume: {} [serial number: {}, device path: {}]",
                    x["created"].as_str().unwrap_or("-"),
                    x["serial_number"].as_str().unwrap_or("-"),
                    x["device_path"].as_str().unwrap_or("-")
                )
            })
            .collect();
        row.desc = format!(
            "Prefetch [{exe}] was executed - run count {runs} hash: {hash} {}",
            vols.join(", ")
        )
        .trim_end()
        .to_string();
        row.label = format!("Prefetch {exe} ({hash}) run");
    }
    if let Some(o) = p.as_object() {
        flatten("", o, &["volumes", "loaded_files"], &mut row.extra);
    }
}

/// The MACB letters of a grouped time (`M A . B`) as Plaso descriptions.
fn descriptions_from_macb(macb: &str) -> Vec<String> {
    let b = macb.as_bytes();
    let mut d = Vec::new();
    for (i, name) in [DESC_MODIFICATION, DESC_ACCESS, DESC_METADATA, DESC_CREATION]
        .iter()
        .enumerate()
    {
        if b.get(i).is_some_and(|c| *c != b'.') {
            d.push(name.to_string());
        }
    }
    d
}

/// LNK (also the links inside jump lists): Plaso data types
/// `windows:lnk:link` (the header's target times),
/// `windows:distributed_link_tracking:creation` (the time in a version 1
/// tracker UUID) and `windows:shell_item:file_entry` (a shell item's FAT
/// times). `l` is the event body that holds the link's fields.
fn lnk(l: &Value, row: &mut Row) {
    let kind = l["kind"].as_str().unwrap_or("");
    let target = l["local_path"]
        .as_str()
        .or(l["network_path"].as_str())
        .or(l["link_target"].as_str())
        .unwrap_or("")
        .to_string();
    let descr = l["description"].as_str().unwrap_or("");
    match kind {
        "tracker_created" | "destlist_tracker_created" => {
            let uuid = l["uuid"].as_str().unwrap_or("");
            row.source_short = "LOG";
            row.source_long = "System".into();
            row.descriptions = vec![DESC_CREATION.into()];
            row.short = format!("{uuid} Origin: {target}");
            row.desc = format!(
                "{uuid} MAC address: {} Origin: {target}",
                l["uuid_mac_address"].as_str().unwrap_or("")
            );
            row.label = format!("Tracker UUID {uuid} created ({target})");
        }
        "shell_item_times" => {
            let si = &l["shell_item"];
            let name = si["name"].as_str().unwrap_or("");
            row.source_short = "FILE";
            row.source_long = "File entry shell item".into();
            row.descriptions = descriptions_from_macb(l["macb"].as_str().unwrap_or("...."));
            let fref = reference(&si["file_reference"]);
            let fr = fref
                .as_ref()
                .map(|f| format!(" NTFS file reference: {f}"))
                .unwrap_or_default();
            row.short = format!("Name: {name}{fr} Origin: {target}");
            row.desc = format!(
                "Name: {name}{fr} Shell item path: {} Origin: {target}",
                si["path"].as_str().unwrap_or("")
            );
            row.label = format!("{} (shell item)", si["path"].as_str().unwrap_or(name));
        }
        _ => {
            row.source_short = "LNK";
            row.source_long = "Windows Shortcut".into();
            row.descriptions = descriptions_from_macb(l["macb"].as_str().unwrap_or("...."));
            let args = l["arguments"].as_str().unwrap_or("");
            let bracket = if descr.is_empty() {
                String::new()
            } else {
                format!("[{descr}] ")
            };
            row.short = format!("{bracket}{target} {args}").trim().to_string();
            let mut d = bracket.trim_end().to_string();
            for (label, key) in [
                ("File size", "file_size"),
                ("File attribute flags", "file_attributes"),
                ("Drive type", "drive_type"),
                ("Drive serial number", "drive_serial_number"),
                ("Volume label", "volume_label"),
                ("Local path", "local_path"),
                ("Network path", "network_path"),
                ("cmd arguments", "arguments"),
                ("env location", "environment_target"),
                ("Relative path", "relative_path"),
                ("Working dir", "working_directory"),
                ("Icon location", "icon_location"),
                ("Link target", "link_target"),
            ] {
                if !l[key].is_null() {
                    d.push_str(&format!(" {label}: {}", scalar_text(&l[key])));
                }
            }
            row.desc = d.trim_start().to_string();
            row.size = l["file_size"].as_u64();
            row.label = format!("LNK {target}");
        }
    }
    if let Some(o) = l.as_object() {
        flatten("", o, &["kind"], &mut row.extra);
    }
}

/// Jump lists: a DestList entry is Plaso's `olecf:dest_list:entry` ("Content
/// Modification Time", the entry's last-used time); a DestList tracker UUID
/// is `windows:distributed_link_tracking:creation`; the links the list holds
/// are written as LNK rows.
fn jump_list(v: &Value, row: &mut Row) {
    let j = &v["jump_list"];
    match j["kind"].as_str().unwrap_or("") {
        "destlist_entry" => {
            row.source_short = "OLECF";
            row.source_long = "OLECF Dest list entry".into();
            row.descriptions = vec![DESC_MODIFICATION.into()];
            let pin = if j["pinned"] == true {
                "Pinned"
            } else {
                "Unpinned"
            };
            let path = j["path"].as_str().unwrap_or("");
            let n = scalar_text(&j["entry_number"]);
            row.short = format!("Entry: {n} Pin status: {pin} Path: {path}");
            let t = &j["tracker"];
            row.desc = format!(
                "Entry: {n} Pin status: {pin} Hostname: {} Path: {path} Droid volume identifier: {} Droid file identifier: {} Birth droid volume identifier: {} Birth droid file identifier: {}",
                j["hostname"].as_str().unwrap_or(""),
                t["droid_volume"].as_str().unwrap_or(""),
                t["droid_file"].as_str().unwrap_or(""),
                t["birth_droid_volume"].as_str().unwrap_or(""),
                t["birth_droid_file"].as_str().unwrap_or(""),
            );
            row.label = format!("Jump list entry {n} {path}");
            if let Some(o) = j.as_object() {
                flatten("", o, &[], &mut row.extra);
            }
        }
        "destlist_tracker_created" => {
            let mut l = j.clone();
            l["local_path"] = j["path"].clone();
            lnk(&l, row);
        }
        kind => {
            let mut l = j["link"].clone();
            if let Some(o) = l.as_object_mut() {
                o.insert("kind".into(), Value::from(kind));
            }
            lnk(&l, row);
            for k in [
                "entry_number",
                "destlist_path",
                "category_index",
                "category_type",
            ] {
                if !j[k].is_null() {
                    row.extra.push((k.into(), scalar_text(&j[k])));
                }
            }
        }
    }
}

/// Recycle Bin `$I` and INFO2 records: Plaso data type
/// `windows:metadata:deleted_item` ("Content Deletion Time").
fn recycle_bin(v: &Value, row: &mut Row) {
    let r = &v["recycle_bin"];
    row.source_short = "RECBIN";
    row.source_long = "Recycle Bin".into();
    row.descriptions = vec![DESC_DELETED.into()];
    let path = r["original_path"].as_str().unwrap_or("");
    row.size = r["file_size"].as_u64();
    row.short = format!("Deleted file: {path}");
    row.desc = match (r["record_index"].as_u64(), r["drive_letter"].as_str()) {
        (Some(i), Some(d)) => format!("DC{i} -> {path} (from drive: {d})"),
        _ => path.to_string(),
    };
    row.label = format!("{path} (deleted)");
    if let Some(o) = r.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(t) if t.is_empty() => None,
        other => Some(scalar_text(other)),
    }
}

/// PCA: Plaso data type `windows:pca_log:entry` ("Last Time Executed").
fn pca(v: &Value, row: &mut Row) {
    let p = &v["pca"];
    row.source_short = "LOG";
    row.source_long = "Program Compatibility Assistant (PCA) Log".into();
    row.descriptions = vec![DESC_LAST_RUN.into()];
    let path = p["path"].as_str().unwrap_or("");
    row.short = format!("{path} was run");
    let mut desc = format!("[{path}] was executed - ");
    for (label, key) in [
        ("Description", "description"),
        ("Version", "version"),
        ("Vendor", "vendor"),
        ("Exit code", "exit_code"),
    ] {
        if let Some(t) = text_of(&p[key]) {
            desc.push_str(&format!(" {label}: {t}"));
        }
    }
    row.desc = desc.trim_end().to_string();
    row.label = format!("PCA {path}");
    if let Some(o) = p.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

/// SetupAPI: Plaso data type `windows:setupapi:log:line` (the section start
/// "Added Time", its end "End Time"). Boot session lines are not in Plaso.
fn setupapi(v: &Value, row: &mut Row) {
    let p = &v["setupapi"];
    row.source_short = "LOG";
    row.source_long = "Setup API Log".into();
    let title = p["title"].as_str().unwrap_or("");
    let status = text_of(&p["exit_status"]);
    match p["kind"].as_str() {
        Some("boot_session") => {
            row.descriptions = vec!["Boot Session Time".into()];
            row.short = "Boot session".into();
            row.desc = "Boot session".into();
            row.label = "SetupAPI boot session".into();
        }
        k => {
            row.descriptions = vec![if k == Some("section_end") {
                DESC_END.into()
            } else {
                DESC_ADDED.into()
            }];
            // Plaso: message "{entry_type} - {exit_status}", short message
            // "{exit_status} - {entry_type}".
            row.desc = [Some(title.to_string()), status.clone()]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" - ");
            row.short = [status, Some(title.to_string())]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" - ");
            row.label = format!("SetupAPI {title}");
        }
    }
    if let Some(o) = p.as_object() {
        flatten("", o, &["log_header"], &mut row.extra);
    }
}

/// Windows Firewall log: Plaso data type `windows:firewall_log:entry`
/// ("Content Modification Time"), with Plaso's short message.
fn firewall_log(v: &Value, row: &mut Row) {
    let p = &v["firewall_log"];
    let r = &p["record"];
    row.source_short = "LOG";
    row.source_long = "Windows Firewall Log".into();
    row.descriptions = vec![DESC_MODIFICATION.into()];
    let f = |k: &str| text_of(&r[k]);
    let mut parts: Vec<String> = Vec::new();
    parts.extend(f("action"));
    parts.extend(f("protocol").map(|x| format!("[{x}]")));
    parts.extend(f("src_ip"));
    parts.extend(f("src_port").map(|x| format!(": {x}")));
    parts.push(">".into());
    parts.extend(f("dst_ip"));
    parts.extend(f("dst_port").map(|x| format!(": {x}")));
    row.short = parts.join(" ");
    let mut desc = row.short.clone();
    for (label, key) in [
        ("Size (bytes)", "size"),
        ("TCP flags", "tcpflags"),
        ("TCP sequence number", "tcpsyn"),
        ("TCP ACK number", "tcpack"),
        ("TCP window size (bytes)", "tcpwin"),
        ("ICMP type", "icmptype"),
        ("ICMP code", "icmpcode"),
        ("Additional information", "info"),
        ("Direction", "path"),
        ("Process ID", "pid"),
    ] {
        if let Some(t) = f(key) {
            desc.push_str(&format!(" {label}: {t}"));
        }
    }
    row.desc = desc;
    row.size = f("size").and_then(|x| x.parse().ok());
    row.label = format!("Firewall {}", row.short);
    if let Some(o) = p.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

/// PowerShell transcripts: Plaso data type `powershell:transcript_log:entry`
/// ("Start Time" for the transcript and for each command block). The end of
/// a transcript is "End Time" (Plaso does not read it).
fn powershell_transcript(v: &Value, row: &mut Row) {
    let p = &v["powershell_transcript"];
    row.source_short = "LOG";
    row.source_long = "PowerShell Transcript Event".into();
    let kind = p["kind"].as_str().unwrap_or("");
    row.descriptions = vec![if kind == "transcript_end" {
        DESC_END.into()
    } else {
        DESC_START.into()
    }];
    row.user = text_of(&p["runas_user"]);
    let prompts: Vec<String> = p["output"]["prompt_lines"]
        .as_array()
        .into_iter()
        .flatten()
        .map(scalar_text)
        .collect();
    row.short = match kind {
        "transcript_end" => "PowerShell transcript end".to_string(),
        _ => format!("{} {}", kind.replace('_', " "), prompts.join("; "))
            .trim_end()
            .to_string(),
    };
    row.desc = format!(
        "{} session {}{}",
        kind.replace('_', " "),
        scalar_text(&p["session"]),
        if prompts.is_empty() {
            String::new()
        } else {
            format!(": {}", prompts.join("; "))
        }
    );
    row.label = format!("PowerShell transcript {kind}");
    if let Some(o) = p.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

/// Defender DetectionHistory: Plaso data type `av:defender:detection_history`
/// (the tracking start time is Plaso's "Recorded Time").
fn defender_detection(v: &Value, row: &mut Row) {
    let p = &v["defender_detection"];
    row.source_short = "LOG";
    row.source_long = "Windows Defender Detection History Log".into();
    row.descriptions = vec![match p["kind"].as_str() {
        Some("tracking_start") => DESC_RECORDED.into(),
        Some("initial_detection") => "Initial Detection Time".into(),
        Some("last_status_change") => "Last Threat Status Change Time".into(),
        Some("remediation") => "Remediation Time".into(),
        _ => row.time.field.clone(),
    }];
    let threat = p["threat_name"].as_str().unwrap_or("");
    let res = p["resource"]
        .as_u64()
        .and_then(|i| p["resources"].get(i as usize))
        .cloned()
        .unwrap_or(Value::Null);
    let location = res["location"].as_str().unwrap_or("");
    row.user = text_of(&res["user"]);
    row.short = format!("{threat} {location}").trim().to_string();
    let mut desc = format!(
        "{threat} [{}] {location}",
        res["type"].as_str().unwrap_or("")
    );
    if let Some(h) = text_of(&res["tracking"]["ThreatTrackingSha256"]) {
        desc.push_str(&format!(" Hash: {h}"));
    }
    if let Some(u) = &row.user {
        desc.push_str(&format!(" User: {u}"));
    }
    if let Some(pr) = text_of(&res["process"]) {
        desc.push_str(&format!(" Process: {pr}"));
    }
    row.desc = desc;
    row.label = format!("Defender {threat}");
    if let Some(o) = p.as_object() {
        flatten("", o, &["resources", "threat_values"], &mut row.extra);
    }
    if let Some(o) = res.as_object() {
        flatten("resource", o, &[], &mut row.extra);
    }
}

/// SRUM: Plaso's `windows:srum:*` data types (source "System Resource Usage
/// Monitor", short source LOG). The row's TimeStamp is Plaso's "Recorded
/// Time" and the network connectivity table's ConnectStartTime its "Last
/// Connection Time". Plaso reads no other SRUM table; for the other FILETIME
/// columns WLP uses Plaso's "Start Time" and "End Time" where the column says
/// so, and the column's own field name (no MACB letter) for EventTimestamp.
fn srum(v: &Value, row: &mut Row) {
    let p = &v["srum"];
    row.source_short = "LOG";
    row.source_long = "System Resource Usage Monitor".into();
    row.descriptions = vec![match p["event"].as_str() {
        Some("recorded") => DESC_RECORDED.into(),
        Some("ConnectStartTime") => DESC_LAST_CONNECTED.into(),
        Some("StartTime") => DESC_START.into(),
        Some("EndTime") => DESC_END.into(),
        _ => row.time.field.clone(),
    }];
    let app = text_of(&p["app"]).unwrap_or_else(|| format!("AppId {}", scalar_text(&p["app_id"])));
    row.user = text_of(&p["user_name"]).or_else(|| text_of(&p["user_sid"]));
    row.short = app.clone();
    let mut desc = format!(
        "{} ({}) Application: {app}",
        p["provider"].as_str().unwrap_or("unknown provider"),
        p["kind"].as_str().unwrap_or("")
    );
    match (text_of(&p["user_sid"]), text_of(&p["user_name"])) {
        (Some(s), Some(n)) => desc.push_str(&format!(" User: {s} ({n})")),
        (Some(s), None) => desc.push_str(&format!(" User: {s}")),
        _ => desc.push_str(&format!(" UserId: {}", scalar_text(&p["user_id"]))),
    }
    if let Some(cols) = p["columns"].as_object() {
        for (k, x) in cols {
            if !k.ends_with("_utc") && !x.is_null() {
                desc.push_str(&format!(" {k}: {}", scalar_text(x)));
            }
        }
    }
    row.desc = desc;
    row.label = format!("SRUM {}", p["kind"].as_str().unwrap_or(""));
    if let Some(o) = p.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

/// ETL trace logs (docs/etl.md). Plaso has no ETL parser, so there is no
/// Plaso row to match: the source is `LOG` / `ETW Trace Log`, the record's
/// time is its "Recorded Time" and the log file header gives the trace's
/// "Start Time" and "End Time".
fn etl(v: &Value, row: &mut Row) {
    let b = &v["etl"];
    let kind = b["kind"].as_str().unwrap_or("");
    row.source_short = "LOG";
    row.source_long = "ETW Trace Log".into();
    row.descriptions = vec![match kind {
        "trace_start" => DESC_START.into(),
        "trace_end" => DESC_END.into(),
        _ => DESC_RECORDED.into(),
    }];
    row.user = text_of(&b["user_sid"]);
    let provider = text_of(&b["provider"])
        .or_else(|| text_of(&b["provider_guid"]))
        .unwrap_or_else(|| "unknown provider".into());
    let what = match (text_of(&b["event_name"]), &b["event_id"]) {
        (Some(n), _) => n,
        (None, Value::Number(n)) => format!("event {n}"),
        _ => format!("opcode {}", scalar_text(&b["opcode"])),
    };
    let mut desc = if kind == "trace_start" || kind == "trace_end" {
        row.short = format!(
            "Trace {}",
            if kind == "trace_start" {
                "started"
            } else {
                "ended"
            }
        );
        format!(
            "Logger: {} Log file: {}",
            b["logger"].as_str().unwrap_or(""),
            b["log_file_name"].as_str().unwrap_or("")
        )
    } else {
        row.short = format!("{provider} {what}");
        format!("{provider} {what}")
    };
    for k in ["provider_guid", "process_id", "thread_id"] {
        if let Some(x) = text_of(&b[k]) {
            desc.push_str(&format!(" {k}: {x}"));
        }
    }
    if let Some(fields) = b["fields"].as_array() {
        for f in fields {
            desc.push_str(&format!(
                " {}: {}",
                f["name"].as_str().unwrap_or(""),
                f["value"].as_str().unwrap_or("")
            ));
        }
    } else if let Some(m) = b["message"].as_str() {
        desc.push_str(&format!(" message: {m}"));
    } else if let Some(why) = b["not_decoded"].as_str() {
        desc.push_str(&format!(" (payload not decoded: {why})"));
    }
    row.desc = desc;
    row.label = format!("ETL {}", b["logger"].as_str().unwrap_or(""));
    if let Some(o) = b.as_object() {
        // The fields are in `desc`; an undecoded payload stays in the
        // timeline only.
        flatten("", o, &["fields", "payload_hex"], &mut row.extra);
    }
}

/// Outlook PST/OST messages. Plaso has no PST or OST parser, so there is no
/// Plaso data type to follow; the time descriptions are Plaso's own words
/// where one fits (plaso/lib/definitions.py: "Sent Time" for the client's
/// submit time, "Creation Time", "Content Modification Time", "Scheduled to
/// start" and "Scheduled to end" for an appointment) and the property name
/// for the delivery time, which has none. Source "Outlook PST/OST", short
/// source EMAIL (WLP's choice; Plaso has none for mail stores).
fn outlook_pst(v: &Value, row: &mut Row) {
    let p = &v["outlook_pst"];
    row.source_short = "EMAIL";
    row.source_long = "Outlook PST/OST".into();
    row.descriptions = vec![match p["kind"].as_str() {
        Some("submitted") => DESC_SENT.into(),
        Some("created") => DESC_CREATION.into(),
        Some("modified") => DESC_MODIFICATION.into(),
        Some("appointment_start") => DESC_SCHEDULED_START.into(),
        Some("appointment_end") => DESC_SCHEDULED_END.into(),
        _ => row.time.field.clone(),
    }];
    let class = p["message_class"].as_str().unwrap_or("");
    let subject = text_of(&p["subject"]).unwrap_or_default();
    row.short = format!("{class} {subject}").trim().to_string();
    let mut desc = format!("Outlook item ({class})");
    for (label, key) in [
        ("Folder", "folder"),
        ("Subject", "subject"),
        ("From", "sender_name"),
        ("From address", "sender_email_address"),
        ("On behalf of", "sent_representing_name"),
        ("To", "display_to"),
        ("Cc", "display_cc"),
        ("Bcc", "display_bcc"),
        ("Location", "location"),
        ("Message-ID", "internet_message_id"),
    ] {
        if let Some(t) = text_of(&p[key]) {
            desc.push_str(&format!(" {label}: {t}"));
        }
    }
    if let Some(n) = p["attachment_count"].as_u64().filter(|n| *n > 0) {
        let names: Vec<String> = p["attachments"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| {
                        text_of(&x["long_filename"]).or_else(|| text_of(&x["filename"]))
                    })
                    .collect()
            })
            .unwrap_or_default();
        desc.push_str(&format!(" Attachments: {n}"));
        if !names.is_empty() {
            desc.push_str(&format!(" ({})", names.join(", ")));
        }
    }
    row.desc = desc;
    row.label = format!("Outlook {class}").trim().to_string();
    if let Some(o) = p.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

/// An artifact this export does not know yet: written generically, so every
/// event is still exported and the counts still reconcile.
fn generic(v: &Value, row: &mut Row) {
    row.source_short = "WLP";
    row.descriptions = vec![row.time.field.clone()];
    if let Some(o) = v.as_object() {
        for (k, x) in o {
            if matches!(
                k.as_str(),
                "wlp_schema" | "time" | "source" | "locator" | "notes"
            ) {
                continue;
            }
            match x {
                Value::Object(m) => flatten(k, m, &[], &mut row.extra),
                Value::Null => {}
                other => row.extra.push((k.clone(), scalar_text(other))),
            }
        }
    }
    row.short = format!("{} event", row.artifact);
    row.desc = row
        .extra
        .iter()
        .map(|(k, x)| format!("{k}: {x}"))
        .collect::<Vec<_>>()
        .join(" ");
    row.label = format!("{} {}", row.artifact, row.locator_text());
}

/// Browser databases: Plaso's `WEBHIST` rows (sourcetype and time meaning as
/// Plaso's Chrome and Firefox SQLite plugins write them, docs/browser.md).
/// One row per WLP event: psort groups a record's times that fall in the
/// same second into one row ("Creation Time; Last Access Time"), WLP does not.
/// Windows Timeline (ActivitiesCache.db): Plaso's `windows:timeline:generic`
/// and `windows:timeline:user_engaged` (formatters/windows.yaml: source
/// "Windows Timeline", sourcetype "Windows Timeline" or "User Engaged Windows
/// Timeline", which Plaso picks by "UserEngaged" in the Payload). Plaso places
/// an activity only at its StartTime; WLP's other times keep their own
/// field names as the type.
fn windows_timeline(v: &Value, row: &mut Row) {
    let b = &v[crate::browser::WINDOWS_TIMELINE];
    let t = |k: &str| text_of(&b[k]).unwrap_or_default();
    let engaged = b["Payload"]
        .as_str()
        .is_some_and(|p| p.contains("UserEngaged"));
    row.source_short = "Windows Timeline";
    row.source_long = if engaged {
        "User Engaged Windows Timeline"
    } else {
        "Windows Timeline"
    }
    .into();
    row.descriptions = vec![match b["kind"].as_str().unwrap_or("") {
        // Plaso's descriptions for the Activity table (it reads no
        // ActivityOperation rows; WLP gives them the same descriptions)
        "activity_started" | "operation_activity_started" => DESC_START.into(),
        "activity_ended" | "operation_activity_ended" => DESC_END.into(),
        "activity_expires" | "operation_activity_expires" | "operation_expires" => {
            DESC_EXPIRATION.into()
        }
        "operation_created" => DESC_CREATION.into(),
        _ => row.time.field.clone(),
    }];
    row.user = text_of(&b["profile"]["user"]);
    let pay = &b["payload_json"];
    let package = if engaged {
        b["PackageIds"]
            .as_array()
            .and_then(|a| a.iter().find(|x| x["Platform"] == "packageid"))
            .and_then(|x| text_of(&x["PackageName"]))
            .unwrap_or_default()
    } else {
        t("application")
    };
    row.short = package.clone();
    let mut desc = if engaged {
        format!(
            "Package Identifier: {package} Active Duration (seconds): {} Reporting App: {}",
            text_of(&pay["activeDurationSeconds"]).unwrap_or_default(),
            text_of(&pay["reportingApp"]).unwrap_or_default()
        )
    } else {
        let name = text_of(&pay["appDisplayName"])
            .or_else(|| text_of(&pay["displayText"]))
            .unwrap_or_default();
        let mut d = format!("Application Display Name: {name} Package Identifier: {package}");
        if let Some(x) = text_of(&pay["description"]) {
            d.push_str(&format!(" Description: {x}"));
        }
        d
    };
    desc.push_str(&format!(
        " Activity type: {} ({})",
        t("activity_type_name"),
        scalar_text(&b["ActivityType"])
    ));
    if let Some(x) = text_of(&b["clipboard_text"]) {
        desc.push_str(&format!(" Clipboard text: {x}"));
    }
    if b["record"] == "activity_operation" {
        desc.push_str(&format!(
            " Operation type: {}",
            scalar_text(&b["OperationType"])
        ));
    }
    row.desc = desc;
    row.label = format!("Windows Timeline {}", b["record"].as_str().unwrap_or(""));
    if let Some(o) = b.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

/// Windows push notifications (wpndatabase.db): Plaso's
/// `windows:push_notification:notification` and `..._handler`
/// (formatters/windows.yaml: source and sourcetype "Windows Push
/// Notification Database"; types from timeliner.yaml).
fn push_notification(v: &Value, row: &mut Row) {
    let b = &v[crate::browser::PUSH_NOTIFICATIONS];
    let t = |k: &str| text_of(&b[k]).unwrap_or_default();
    row.source_short = "Windows Push Notification Database";
    row.source_long = "Windows Push Notification Database".into();
    row.descriptions = vec![match b["kind"].as_str().unwrap_or("") {
        "notification_arrived" => "Arrival Time".into(),
        "notification_expires" => DESC_EXPIRATION.into(),
        "handler_created" => DESC_CREATION.into(),
        "handler_modified" => "Modification Time".into(),
        _ => row.time.field.clone(),
    }];
    row.user = text_of(&b["profile"]["user"]);
    if b["record"] == "notification" {
        let texts: Vec<String> = b["payload_texts"]
            .as_array()
            .map(|a| a.iter().filter_map(text_of).collect())
            .unwrap_or_default();
        row.short = if texts.is_empty() {
            t("Payload")
        } else {
            texts.join(" ")
        };
        row.desc = format!(
            "Payload: {} Handler: {} Type: {}",
            t("Payload"),
            t("HandlerPrimaryId"),
            t("Type")
        );
    } else {
        row.short = t("PrimaryId");
        row.desc = format!(
            "Identifier: {} Type: {} Service identifier: {}",
            t("PrimaryId"),
            t("HandlerType"),
            t("WNSId")
        );
    }
    row.label = format!(
        "Windows push notification {}",
        b["record"].as_str().unwrap_or("")
    );
    if let Some(o) = b.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

/// WebCache (WebCacheV01.dat): Plaso's `msie:webcache:*` (formatters/
/// browser.yaml: source "WEBHIST", sourcetype "MSIE WebCache ... record";
/// types from timeliner.yaml). Tables Plaso does not read get a sourcetype of
/// the same form.
fn webcache(v: &Value, row: &mut Row) {
    let b = &v[crate::webcache::ARTIFACT];
    let c = &b["columns"];
    let t = |k: &str| text_of(&c[k]).unwrap_or_default();
    let record = b["record"].as_str().unwrap_or("");
    row.source_short = "WEBHIST";
    row.source_long = format!(
        "MSIE WebCache {} record",
        match record {
            "containers" => "containers",
            "container_entry" => "container",
            "cookie" => "cookies",
            "leak_file" => "leak file",
            "partition" => "partitions",
            "blob_entry" => "blob",
            "app_cache_entry" => "app cache entry",
            "app_cache" => "app cache",
            "dependency_entry" => "dependency",
            "hsts_entry" => "HSTS",
            other => other,
        }
    );
    row.descriptions = vec![match (record, b["event"].as_str().unwrap_or("")) {
        (_, "AccessedTime" | "LastAccessTime" | "AccessTime") => DESC_ACCESS.into(),
        (_, "CreationTime") => DESC_CREATION.into(),
        (_, "ExpiryTime" | "Expires") => DESC_EXPIRATION.into(),
        ("cookie", "LastModified") => "Modification Time".into(),
        (_, "ModifiedTime") => DESC_MODIFICATION.into(),
        (_, "PostCheckTime") => "Post Check Time".into(),
        (_, "SyncTime") => "Synchronization Time".into(),
        (_, "LastScavengeTime") => "Last Scavenge Time".into(),
        (_, "LastTimeUsed") => DESC_LAST_USED.into(),
        _ => row.time.field.clone(),
    }];
    let (short, desc) = match record {
        "containers" => (
            format!("Directory: {}", t("Directory")),
            format!(
                "Name: {} Directory: {} Table: Container_{} Container identifier: {} Set identifier: {}",
                t("Name"),
                t("Directory"),
                t("ContainerId"),
                t("ContainerId"),
                t("SetId")
            ),
        ),
        "container_entry" => {
            let mut d = format!("URL: {}", t("Url"));
            for (label, k) in [
                ("Redirect URL", "RedirectUrl"),
                ("Access count", "AccessCount"),
                ("Synchronization count", "SyncCount"),
                ("Filename", "Filename"),
                ("File extension", "FileExtension"),
                ("Cached file size", "FileSize"),
                ("Request headers", "RequestHeaders"),
                ("Response headers", "ResponseHeaders"),
                ("Entry identifier", "EntryId"),
                ("Container identifier", "ContainerId"),
                ("Cache identifier", "CacheId"),
            ] {
                if let Some(x) = text_of(&c[k]) {
                    if k.ends_with("Headers") && c[format!("{k}_not_utf8")].is_null() {
                        // as Plaso writes HTTP headers: one line each, "; "
                        let lines: Vec<&str> =
                            x.split("\r\n").filter(|l| !l.is_empty()).map(str::trim).collect();
                        d.push_str(&format!(" {label}: [{}]", lines.join("; ")));
                    } else {
                        d.push_str(&format!(" {label}: {x}"));
                    }
                }
            }
            if let Some(n) = text_of(&b["container_name"]) {
                d.push_str(&format!(" Container: {n}"));
            }
            (format!("URL: {}", t("Url")), d)
        }
        "cookie" => (
            format!("{} ({})", t("RDomain"), t("Name")),
            format!(
                "{} <{}> ({}) Flags: {} Value: {}",
                t("RDomain"),
                t("Path"),
                t("Name"),
                t("Flags"),
                t("Value")
            ),
        ),
        "leak_file" => (
            format!("Filename: {}", t("Filename")),
            format!("Filename: {} Leak identifier: {}", t("Filename"), t("LeakId")),
        ),
        "partition" => (
            format!("Directory: {}", t("Directory")),
            format!(
                "Partition identifier: {} Partition type: {} Directory: {} Table identifier: {}",
                t("PartitionId"),
                t("PartitionType"),
                t("Directory"),
                t("TableId")
            ),
        ),
        "hsts_entry" => (
            t("RDomain"),
            format!("Domain: {} Include subdomains: {}", t("RDomain"), t("IncludeSubdomains")),
        ),
        _ => {
            let url = t("Url");
            (format!("URL: {url}"), format!("URL: {url} Table: {}", b["table"].as_str().unwrap_or("")))
        }
    };
    row.short = short;
    row.desc = desc;
    row.label = format!("WebCache {}", b["table"].as_str().unwrap_or(""));
    if let Some(o) = b.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

fn webhist(v: &Value, a: &str, row: &mut Row) {
    let b = &v[a];
    let t = |k: &str| text_of(&b[k]).unwrap_or_default();
    let kind = b["kind"].as_str().unwrap_or("");
    let record = b["record"].as_str().unwrap_or("");
    row.source_short = "WEBHIST";
    row.source_long = match (a, record) {
        ("chromium_history", _) => "Chrome History",
        ("chromium_cookies", _) => "Chrome Cookies",
        ("chromium_autofill", _) => "Chrome Autofill",
        ("chromium_extension_activity", _) => "Chrome Extension Activity",
        // Plaso's sourcetype for Firefox cookies is "Firefox Cache"
        ("firefox_cookies", _) => "Firefox Cookies",
        _ => "Firefox History",
    }
    .into();
    row.descriptions = vec![match kind {
        "page_visited" => DESC_LAST_VISITED,
        "download_started" => DESC_START,
        "download_finished" => DESC_END,
        "download_last_accessed" | "cookie_last_accessed" => DESC_ACCESS,
        "cookie_created" | "autofill_created" => DESC_CREATION,
        "cookie_expires" => DESC_EXPIRATION,
        "cookie_last_updated" => DESC_LAST_UPDATED,
        "autofill_last_used" => DESC_LAST_USED,
        "extension_activity" => DESC_RECORDED,
        "bookmark_added" | "bookmark_annotation_added" => DESC_ADDED,
        "bookmark_modified" | "bookmark_annotation_modified" => DESC_MODIFICATION,
        "bookmark_removed" => DESC_DELETED,
        _ => "",
    }
    .to_string()];
    if row.descriptions[0].is_empty() {
        row.descriptions = vec![row.time.field.clone()];
    }
    row.user = text_of(&b["profile"]["user"]);
    let titled = |url: String, title: String| {
        if title.is_empty() {
            url
        } else {
            format!("{url} ({title})")
        }
    };
    let flag = |k: &str, alt: &str| match (&b[k], &b[alt]) {
        (Value::Null, x) | (x, _) => x
            .as_i64()
            .map(|i| (i != 0).to_string())
            .unwrap_or_else(|| "-".into()),
    };
    let (short, desc) = match (a, record) {
        (_, "visit") => {
            let url = t("url");
            let mut d = format!("{} [count: {}]", titled(url.clone(), t("title")), t("visit_count"));
            if a == "firefox_places" {
                d.push_str(&format!(" Hostname: {}", t("host")));
            }
            if let Some(f) = text_of(&b["from_url"]) {
                d.push_str(&format!(" Visit from: {f}"));
            }
            if let Some(x) = text_of(&b["visit_source_name"]) {
                d.push_str(&format!(" Visit source: {x}"));
            }
            match a {
                "chromium_history" => d.push_str(&format!(
                    " Type: [{}{}]",
                    t("transition_core_name"),
                    text_of(&b["transition_qualifiers"]).map(|q| format!(" - {q}")).unwrap_or_default()
                )),
                _ => d.push_str(&format!(" Transition: {}", t("visit_type_name"))),
            }
            if let Some(x) = text_of(&b["search_terms"]).filter(|x| !x.is_empty()) {
                d.push_str(&format!(" Search terms: {x}"));
            }
            (titled(url, t("title")), d)
        }
        (_, "download") => {
            let target = [
                "target_path",
                "full_path",
                "destination_uri",
                "target",
            ]
            .iter()
            .find_map(|k| text_of(&b[k]))
            .unwrap_or_default();
            let url = b["url_chain"]
                .as_array()
                .and_then(|c| c.last())
                .and_then(text_of)
                .or_else(|| text_of(&b["url"]))
                .or_else(|| text_of(&b["source"]))
                .unwrap_or_default();
            let total = text_of(&b["total_bytes"])
                .or_else(|| text_of(&b["maxBytes"]))
                .or_else(|| text_of(&b["metadata"]["fileSize"]))
                .unwrap_or_else(|| "-".into());
            let state = ["state_name", "metadata_state_name", "state"]
                .iter()
                .find_map(|k| text_of(&b[k]))
                .unwrap_or_default();
            (
                format!("{target} downloaded ({total} bytes)"),
                format!("{url} ({target}). State: {state}. Total bytes: {total}"),
            )
        }
        (_, "cookie") => {
            let host = text_of(&b["host_key"]).or_else(|| text_of(&b["host"])).unwrap_or_default();
            let name = t("name");
            (
                format!("{} ({name})", host.trim_start_matches('.')),
                format!(
                    "{host}{} ({name}) Flags: [Secure] = {} [HTTP only] = {}",
                    t("path"),
                    flag("secure", "isSecure"),
                    flag("httponly", "isHttpOnly")
                ),
            )
        }
        (_, "autofill_entry") => (
            format!("{}: {} ({})", t("name"), t("value"), t("count")),
            format!("Form field name: {} Entered value: {} Times used: {}", t("name"), t("value"), t("count")),
        ),
        (_, "extension_activity") => (
            format!("{} {}", t("extension_id"), t("api_name")),
            format!(
                "Chrome extension: {} Action type: {} API name: {} Args: {} Page URL: {} Page title: {} Arg URL: {}",
                t("extension_id"),
                t("action_type"),
                t("api_name"),
                t("args"),
                t("page_url"),
                t("page_title"),
                t("arg_url")
            ),
        ),
        (_, "bookmark") => {
            let ty = t("type_name");
            let d = if b["type"].as_i64() == Some(1) {
                format!(
                    "Bookmark {} [folder: {}] visit count {}",
                    titled(t("url"), t("title")),
                    t("parent_title"),
                    t("visit_count")
                )
            } else {
                format!("Bookmark {ty}: {} [folder: {}]", t("title"), t("parent_title"))
            };
            (format!("{ty}: {}", t("title")), d)
        }
        (_, "bookmark_annotation") => (
            format!("Bookmark Annotation: {}", t("content")),
            format!(
                "Bookmark Annotation: [{}] {} to bookmark [{}] ({})",
                t("name"),
                t("content"),
                t("bookmark_title"),
                t("url")
            ),
        ),
        (_, "bookmark_deleted") => (
            format!("Bookmark removed: {}", t("guid")),
            format!("Bookmark removed (moz_bookmarks_deleted tombstone), GUID {}", t("guid")),
        ),
        _ => (kind.to_string(), kind.to_string()),
    };
    let view = t("sqlite_view");
    row.short = short;
    row.desc = if view.is_empty() || view == "file" {
        desc
    } else {
        format!("{desc} [SQLite view: {view}]")
    };
    row.label = format!("{} {kind}", row.source_long);
    if let Some(o) = b.as_object() {
        flatten("", o, &[], &mut row.extra);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(time: Value, extra: Value) -> Value {
        let mut v = serde_json::json!({
            "wlp_schema": "wlp.timeline.event/1",
            "time": time,
            "source": {"source_id": "wlp-src-0123456789abcdef", "relative_path": "a/b.evtx",
                       "evidence_instance": "case", "artifact": "evtx"},
            "locator": {"chunk_number": 0, "file_offset": 4608, "record_number": 1},
        });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    #[test]
    fn seconds_round_toward_the_past() {
        let t = |ft: i64| RowTime {
            status: "valid".into(),
            value: Some("x".into()),
            filetime: Some(ft),
            raw: None,
            reason: None,
            field: "f".into(),
        };
        // 1970-01-01T00:00:00.9999999Z
        assert_eq!(
            t(FILETIME_UNIX_DIFF_TICKS + 9_999_999).unix_seconds(),
            Some(0)
        );
        // 1969-12-31T23:59:59.9999999Z
        assert_eq!(t(FILETIME_UNIX_DIFF_TICKS - 1).unix_seconds(), Some(-1));
        assert_eq!(
            t(FILETIME_UNIX_DIFF_TICKS - 1).utc_fields(),
            Some((1969, 12, 31, 23, 59, 59))
        );
        // 1601-01-01T00:00:00.0000001Z
        assert_eq!(t(1).utc_fields(), Some((1601, 1, 1, 0, 0, 0)));
        let mut inv = t(5);
        inv.status = "invalid".into();
        assert_eq!(inv.unix_seconds(), None);
    }

    #[test]
    fn evtx_row() {
        let v = ev(
            serde_json::json!({"status":"valid","value":"2016-07-08T18:12:51.6816408Z","filetime":131124751716816408i64,"field":"System/TimeCreated/@SystemTime"}),
            serde_json::json!({
                "written_time": {"status":"invalid","value":null,"filetime":null,"raw":"0","reason":"FILETIME is zero (unset)","field":"record header FILETIME"},
                "event": {"provider":"P","event_id":"4624","channel":"Security","computer":"HOST","user_id":"S-1-5-18",
                          "event_record_id":"7","level":"0",
                          "payload":[{"path":"EventData/Data","name":null,"value":"x"},{"path":"EventData/Data","name":"N","value":"y"}],
                          "elements":[]}}),
        );
        let r = from_event(&v).unwrap();
        assert_eq!(r.macb_string(), "...B");
        assert_eq!(r.descriptions, ["Creation Time"]);
        assert_eq!(r.short, "[4624 / 0x1210] Source Name: P Strings: [x | N=y]");
        assert_eq!(r.host.as_deref(), Some("HOST"));
        assert_eq!(r.user.as_deref(), Some("S-1-5-18"));
        assert!(r.extra.contains(&(
            "written_time".into(),
            "invalid (FILETIME is zero (unset))".into()
        )));
        assert_eq!(
            r.locator_text(),
            "chunk_number=0 file_offset=4608 record_number=1"
        );
        assert_eq!(r.time.utc_fields(), Some((2016, 7, 8, 18, 12, 51)));
    }

    #[test]
    fn mft_row_uses_its_macb() {
        let mut v = ev(
            serde_json::json!({"status":"valid","value":"1950-06-01T00:00:00.0000001Z","filetime":110263680000000001i64,"field":"$FILE_NAME"}),
            serde_json::json!({"event": {"attribute":"$FILE_NAME","macb":"MA.B","path":"\\T\\x.txt","name":"x.txt",
                "parent":{"entry":5,"sequence":5},"in_use":false,"path_status":"resolved","logical_size":12}}),
        );
        v["source"]["artifact"] = "mft".into();
        v["locator"] = serde_json::json!({"file_offset": 1024, "mft_entry": 1, "mft_sequence": 2});
        let r = from_event(&v).unwrap();
        assert_eq!(r.macb_string(), "MA.B");
        assert_eq!(
            r.descriptions,
            [
                "Content Modification Time",
                "Last Access Time",
                "Creation Time"
            ]
        );
        assert_eq!(r.label, "\\T\\x.txt ($FILE_NAME)");
        assert_eq!(r.inode, Some(1));
        assert_eq!(r.size, Some(12));
        assert!(r.desc.contains("(unallocated)"));
        assert_eq!(r.time.unix_seconds(), Some(-618105600));
    }

    #[test]
    fn unknown_artifact_still_exports() {
        let mut v = ev(
            serde_json::json!({"status":"missing","value":null,"filetime":null,"field":"x"}),
            serde_json::json!({"thing": {"a": 1, "b": [1, 2]}}),
        );
        v["source"]["artifact"] = "future".into();
        let r = from_event(&v).unwrap();
        assert_eq!(r.macb_string(), "....");
        assert_eq!(r.descriptions, ["Not a time"]);
        assert_eq!(r.source_long, "future");
        assert!(r.extra.contains(&("thing.b".into(), "1 2".into())));
        assert!(!r.time.is_valid());
    }

    #[test]
    fn incomplete_provenance_is_refused() {
        let mut v = ev(serde_json::json!({}), serde_json::json!({}));
        v["source"].as_object_mut().unwrap().remove("source_id");
        assert!(from_event(&v).is_err());
        let mut v = ev(serde_json::json!({}), serde_json::json!({}));
        v["locator"] = serde_json::json!({});
        assert!(from_event(&v).is_err());
    }
}
