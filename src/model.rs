//! The records WLP writes: one timeline event per decoded EVTX record and one
//! error line per problem. Field order is fixed so identical inputs give
//! byte-identical output.

use serde::Serialize;

use crate::render::Element;
use crate::timefmt::{TimeField, TimeStatus};

pub const EVENT_SCHEMA: &str = "wlp.timeline.event/1";
pub const ERROR_SCHEMA: &str = "wlp.error/1";

/// Identifies one input file. Present on every event and every error.
#[derive(Debug, Clone, Serialize)]
pub struct SourceRef {
    /// `wlp-src-` + 16 hex digits of SHA-256 over the relative path and the
    /// file's SHA-256. Stable across runs, working directories and worker
    /// counts; changes if the file's path in the evidence tree or its bytes do.
    pub source_id: String,
    /// Path relative to the input directory, `/`-separated.
    pub relative_path: String,
    /// The evidence instance the input directory represents (see `--evidence-instance`).
    pub evidence_instance: String,
    /// The artifact type WLP treated the file as.
    pub artifact: &'static str,
}

/// Where a record is in its file.
#[derive(Debug, Clone, Copy, Serialize, Default)]
pub struct Locator {
    /// Chunk number counted from 0 after the 4096-byte file header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk_number: Option<u64>,
    /// Byte offset in the file of the record header (or of the chunk, for chunk errors;
    /// or of the first unreadable byte, for USN journal errors).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<u64>,
    /// The record number from the record header.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_number: Option<u64>,
    /// $MFT: the file's base record number (for an attribute held in an
    /// extension record, the base record it belongs to).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mft_entry: Option<u64>,
    /// $MFT: the sequence number of that base record reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mft_sequence: Option<u16>,
    /// USN journal: the record's update sequence number (its offset in the
    /// volume's `$J` stream, which equals `file_offset` in a whole `$J`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usn: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct System {
    pub provider: Option<String>,
    pub provider_guid: Option<String>,
    pub event_source_name: Option<String>,
    pub event_id: Option<String>,
    pub event_id_qualifiers: Option<String>,
    pub version: Option<String>,
    pub level: Option<String>,
    pub task: Option<String>,
    pub opcode: Option<String>,
    pub keywords: Option<String>,
    pub event_record_id: Option<String>,
    pub activity_id: Option<String>,
    pub related_activity_id: Option<String>,
    pub process_id: Option<String>,
    pub thread_id: Option<String>,
    pub channel: Option<String>,
    pub computer: Option<String>,
    pub user_id: Option<String>,
}

/// One value of the event's EventData or UserData, in document order.
#[derive(Debug, Clone, Serialize)]
pub struct PayloadValue {
    /// Element path below `Event/`, e.g. `EventData/Data`.
    pub path: String,
    /// The `Name` attribute, or null for unnamed values.
    pub name: Option<String>,
    pub value: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventBody {
    #[serde(flatten)]
    pub system: System,
    /// EventData/UserData leaf values in document order; repeated and unnamed
    /// values are kept as separate entries.
    pub payload: Vec<PayloadValue>,
    /// The complete decoded record: every element as `[path, {attributes}, text]`
    /// in document order.
    pub elements: Vec<Element>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventLine<'a> {
    pub wlp_schema: &'static str,
    /// The event's own time: `System/TimeCreated/@SystemTime`.
    pub time: TimeField,
    /// When the record was written: the FILETIME in the record header.
    pub written_time: TimeField,
    pub source: &'a SourceRef,
    pub locator: Locator,
    pub event: EventBody,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorLine<'a> {
    pub wlp_schema: &'static str,
    pub severity: Severity,
    /// discover, read, decode, verify
    pub stage: &'static str,
    pub code: &'static str,
    pub message: String,
    pub source: Option<&'a SourceRef>,
    pub locator: Locator,
}

pub fn system_from_elements(el: &[Element]) -> System {
    let mut s = System::default();
    let attr = |e: &Element, k: &str| e.attrs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    for e in el {
        match e.path.as_str() {
            "Event/System/Provider" => {
                s.provider = attr(e, "Name");
                s.provider_guid = attr(e, "Guid");
                s.event_source_name = attr(e, "EventSourceName");
            }
            "Event/System/EventID" => {
                s.event_id = Some(e.text.clone());
                s.event_id_qualifiers = attr(e, "Qualifiers");
            }
            "Event/System/Version" => s.version = Some(e.text.clone()),
            "Event/System/Level" => s.level = Some(e.text.clone()),
            "Event/System/Task" => s.task = Some(e.text.clone()),
            "Event/System/Opcode" => s.opcode = Some(e.text.clone()),
            "Event/System/Keywords" => s.keywords = Some(e.text.clone()),
            "Event/System/EventRecordID" => s.event_record_id = Some(e.text.clone()),
            "Event/System/Correlation" => {
                s.activity_id = attr(e, "ActivityID");
                s.related_activity_id = attr(e, "RelatedActivityID");
            }
            "Event/System/Execution" => {
                s.process_id = attr(e, "ProcessID");
                s.thread_id = attr(e, "ThreadID");
            }
            "Event/System/Channel" => s.channel = Some(e.text.clone()),
            "Event/System/Computer" => s.computer = Some(e.text.clone()),
            "Event/System/Security" => s.user_id = attr(e, "UserID"),
            _ => {}
        }
    }
    s
}

/// SystemTime attribute of TimeCreated: `None` when the element or attribute is absent.
pub fn system_time(el: &[Element]) -> Option<&str> {
    el.iter()
        .find(|e| e.path == "Event/System/TimeCreated")
        .and_then(|e| {
            e.attrs
                .iter()
                .find(|(n, _)| n == "SystemTime")
                .map(|(_, v)| v.as_str())
        })
}

pub fn payload_from_elements(el: &[Element]) -> Vec<PayloadValue> {
    let mut out = Vec::new();
    for (i, e) in el.iter().enumerate() {
        let rel = match e.path.strip_prefix("Event/") {
            Some(r) if r.starts_with("EventData/") || r.starts_with("UserData/") => r,
            _ => continue,
        };
        let prefix = format!("{}/", e.path);
        let is_leaf = el.get(i + 1).is_none_or(|n| !n.path.starts_with(&prefix));
        if !is_leaf {
            continue;
        }
        let name = e
            .attrs
            .iter()
            .find(|(n, _)| n == "Name")
            .map(|(_, v)| v.clone());
        out.push(PayloadValue {
            path: rel.to_string(),
            name,
            value: e.text.clone(),
        });
    }
    out
}

/// Byte key whose lexicographic order is the timeline order: events with a
/// valid time first, by time; then events whose time is missing or invalid;
/// ties broken by relative path and record offset, so the order is total and
/// independent of worker scheduling.
pub fn event_sort_key(time: &TimeField, relative_path: &str, file_offset: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(32 + relative_path.len());
    match (time.status == TimeStatus::Valid, time.filetime) {
        (true, Some(t)) => {
            k.push(0);
            k.extend_from_slice(&((t as u64) ^ (1u64 << 63)).to_be_bytes());
        }
        _ => {
            k.push(1);
            k.extend_from_slice(&0u64.to_be_bytes());
        }
    }
    k.extend_from_slice(relative_path.as_bytes());
    k.push(0);
    k.extend_from_slice(&file_offset.to_be_bytes());
    k
}

/// Errors sort by file, then position, then code and message.
pub fn error_sort_key(
    relative_path: Option<&str>,
    loc: &Locator,
    code: &str,
    message: &str,
) -> Vec<u8> {
    let mut k = Vec::new();
    k.extend_from_slice(relative_path.unwrap_or("").as_bytes());
    k.push(0);
    k.extend_from_slice(&loc.file_offset.map(|o| o + 1).unwrap_or(0).to_be_bytes());
    k.extend_from_slice(code.as_bytes());
    k.push(0);
    k.extend_from_slice(message.as_bytes());
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_key_orders_time_then_path_then_offset() {
        let t = |ticks| TimeField::from_ticks(ticks, "x");
        let missing = TimeField::from_rendered(None, "x");
        let mut keys = [
            (event_sort_key(&missing, "a", 1), "missing"),
            (event_sort_key(&t(20), "a", 1), "t20"),
            (event_sort_key(&t(10), "b", 1), "t10b"),
            (event_sort_key(&t(10), "a", 9), "t10a9"),
            (event_sort_key(&t(10), "a", 2), "t10a2"),
        ];
        keys.sort();
        let order: Vec<_> = keys.iter().map(|k| k.1).collect();
        assert_eq!(order, ["t10a2", "t10a9", "t10b", "t20", "missing"]);
    }

    #[test]
    fn payload_keeps_repeated_and_unnamed() {
        let el = crate::render::parse_xml(
            "<Event><EventData><Data>x</Data><Data>x</Data><Data Name=\"N\">y</Data></EventData><UserData><U a=\"1\"><V>v</V><W/></U></UserData></Event>",
        )
        .unwrap();
        let p = payload_from_elements(&el);
        let got: Vec<_> = p
            .iter()
            .map(|p| (p.path.as_str(), p.name.as_deref(), p.value.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("EventData/Data", None, "x"),
                ("EventData/Data", None, "x"),
                ("EventData/Data", Some("N"), "y"),
                ("UserData/U/V", None, "v"),
                ("UserData/U/W", None, ""),
            ]
        );
    }
}
