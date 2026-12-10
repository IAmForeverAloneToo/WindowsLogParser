//! Microsoft Defender detection history
//! (`ProgramData\Microsoft\Windows Defender\Scans\History\Service\
//! DetectionHistory\<n>\<GUID>`): one file per detection.
//!
//! The layout is libyal dtformats' "Windows Defender scan
//! DetectionHistory file format": a list of values (32-bit size, 32-bit
//! type, data, padding to 8 bytes), in sets separated by the UTF-16 string
//! `Magic.Version:1.2`. Set 1 holds the threat identifier and the
//! detection's GUID; set 2 the threat (value 1 its name, value 4 its
//! category); then one set per resource (value 1 its type, 2 its location,
//! 5 its threat tracking data, a list of typed key/value pairs).
//!
//! dtformats marks the meaning of several values as unconfirmed: the
//! three times in a resource set (values 6, 18 and 20, which it calls
//! LastThreatStatusChangeTime?, InitialDetectionTime? and
//! RemediationTime?) and most of the integers in set 2. WLP names the
//! three times as Plaso does and says on each event that the meaning is
//! dtformats' unconfirmed reading. Every value of set 2 is kept by index.

use std::io;

use serde_json::{json, Map, Value};

use super::{u32_at, u64_at, Emitter};
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::TimeField;

pub const SEPARATOR: &str = "Magic.Version:1.2";
pub const SIGNATURE_AT: usize = 0x30;

/// Whether `head` has the separator at offset 0x30, where it is in every
/// detection history file (after a 32-bit integer value and a GUID value).
pub fn head_fits(head: &[u8]) -> bool {
    let sig: Vec<u8> = SEPARATOR
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    head.get(SIGNATURE_AT..SIGNATURE_AT + sig.len()) == Some(&sig[..])
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Integer(u64),
    Filetime(u64),
    Text(String),
    Guid(String),
    Bytes(Vec<u8>),
}

impl Item {
    fn json(&self) -> Value {
        match self {
            Item::Integer(n) => json!(n),
            Item::Filetime(n) => json!({"filetime": n, "utc": super::filetime_text(*n)}),
            Item::Text(t) | Item::Guid(t) => json!(t),
            Item::Bytes(b) => json!({"bytes": b.len()}),
        }
    }
}

/// One value of the file and where it is.
#[derive(Debug, Clone)]
pub struct Value8 {
    pub offset: u64,
    pub kind: u32,
    pub item: Item,
}

fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn guid(b: &[u8]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Every value, up to the first that does not fit in the file (reported).
pub fn values(data: &[u8]) -> (Vec<Value8>, Option<String>) {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        let (Some(size), Some(kind)) = (u32_at(data, at), u32_at(data, at + 4)) else {
            return (
                out,
                Some(format!(
                    "offset {at}: {} bytes left, too few for a value header",
                    data.len() - at
                )),
            );
        };
        let size = size as usize;
        let Some(v) = data.get(at + 8..(at + 8).saturating_add(size)) else {
            return (
                out,
                Some(format!(
                    "offset {at}: a value of {size} bytes runs past the end of the file"
                )),
            );
        };
        let item = match (kind, size) {
            (0x00 | 0x05 | 0x06, 4) => Item::Integer(u64::from(u32_at(v, 0).unwrap_or(0))),
            (0x08, 8) => Item::Integer(u64_at(v, 0).unwrap_or(0)),
            (0x0A, 8) => Item::Filetime(u64_at(v, 0).unwrap_or(0)),
            (0x15, _) => Item::Text(utf16(v)),
            (0x1E, 16) => Item::Guid(guid(v)),
            _ => Item::Bytes(v.to_vec()),
        };
        out.push(Value8 {
            offset: at as u64,
            kind,
            item,
        });
        at = (at + 8 + size).next_multiple_of(8);
    }
    (out, None)
}

/// Threat tracking data: an optional header (first 32-bit value 1: header
/// size at 4, total size at 12), or a 32-bit values size; then key/value
/// pairs (key size, UTF-16 key, 32-bit type, value: 3 = 32-bit, 4 =
/// 64-bit, 5 = 8-bit, 6 = sized UTF-16 string, 7 = sized bytes).
pub fn tracking(data: &[u8]) -> Result<Vec<(String, Value)>, String> {
    let first = u32_at(data, 0).ok_or("shorter than 4 bytes")? as usize;
    let (mut at, end) = if first == 1 {
        let header = u32_at(data, 4).ok_or("header cut short")? as usize;
        let total = u32_at(data, 12).ok_or("header cut short")? as usize;
        (header.saturating_add(4), total)
    } else {
        (4, first)
    };
    if end > data.len() {
        return Err(format!(
            "declares {end} bytes of values in {} bytes",
            data.len()
        ));
    }
    let mut out = Vec::new();
    while at < end {
        let ks = u32_at(data, at).ok_or("a key size cut short")? as usize;
        let key = utf16(
            data.get(at + 4..(at + 4).saturating_add(ks))
                .ok_or("a key past the end")?,
        );
        at = at + 4 + ks;
        let kind = u32_at(data, at).ok_or("a value type cut short")?;
        at += 4;
        let (v, n) = match kind {
            3 => (u32_at(data, at).map(|x| json!(x)), 4),
            4 => (u64_at(data, at).map(|x| json!(x)), 8),
            5 => (data.get(at).map(|x| json!(x)), 1),
            6 => {
                let n = u32_at(data, at).ok_or("a string size cut short")? as usize;
                (
                    data.get(at + 4..(at + 4).saturating_add(n))
                        .map(|b| json!(utf16(b))),
                    4 + n,
                )
            }
            7 => {
                // dtformats and Plaso read 5 bytes here. The 4 bytes after
                // the type are a size: 1 gives their 5 bytes, and the
                // APTSimulator sample has 375 bytes of `TTData=...` text.
                let n = u32_at(data, at).ok_or("a byte string size cut short")? as usize;
                let v =
                    data.get(at + 4..(at + 4).saturating_add(n)).map(
                        |b| match std::str::from_utf8(b) {
                            Ok(t) if n > 1 && t.chars().all(|c| !c.is_control()) => json!(t),
                            _ => json!(b.iter().map(|x| format!("{x:02x}")).collect::<String>()),
                        },
                    );
                (v, 4 + n)
            }
            other => {
                return Err(format!(
                    "key {key:?}: value type {other} is not one dtformats describes"
                ))
            }
        };
        out.push((key, v.ok_or("a value past the end")?));
        at += n;
    }
    Ok(out)
}

/// dtformats' category names (from `Get-MpThreatCatalog` on Windows 11).
pub fn category_name(n: u64) -> Option<&'static str> {
    const NAMES: [&str; 52] = [
        "INVALID",
        "ADWARE",
        "SPYWARE",
        "PASSWORDSTEALER",
        "TROJANDOWNLOADER",
        "WORM",
        "BACKDOOR",
        "REMOTEACCESSTROJAN",
        "TROJAN",
        "EMAILFLOODER",
        "KEYLOGGER",
        "DIALER",
        "MONITORINGSOFTWARE",
        "BROWSERMODIFIER",
        "COOKIE",
        "BROWSERPLUGIN",
        "AOLEXPLOIT",
        "NUKER",
        "SECURITYDISABLER",
        "JOKEPROGRAM",
        "HOSTILEACTIVEXCONTROL",
        "SOFTWAREBUNDLER",
        "STEALTHNOTIFIER",
        "SETTINGSMODIFIER",
        "TOOLBAR",
        "REMOTECONTROLSOFTWARE",
        "TROJANFTP",
        "POTENTIALUNWANTEDSOFTWARE",
        "ICQEXPLOIT",
        "TROJANTELNET",
        "EXPLOIT",
        "FILESHARINGPROGRAM",
        "MALWARE_CREATION_TOOL",
        "REMOTE_CONTROL_SOFTWARE",
        "TOOL",
        "",
        "TROJAN_DENIALOFSERVICE",
        "TROJAN_DROPPER",
        "TROJAN_MASSMAILER",
        "TROJAN_MONITORINGSOFTWARE",
        "TROJAN_PROXYSERVER",
        "",
        "VIRUS",
        "KNOWN",
        "UNKNOWN",
        "SPP",
        "BEHAVIOR",
        "VULNERABILITY",
        "POLICY",
        "EUS",
        "RANSOM",
        "ASR",
    ];
    let name = *NAMES.get(usize::try_from(n).ok()?)?;
    (!name.is_empty()).then_some(name)
}

/// The three times of a resource set: (index, event kind, time field).
const RESOURCE_TIMES: [(usize, &str, &str); 3] = [
    (
        6,
        "last_status_change",
        "defender.last_threat_status_change_time",
    ),
    (18, "initial_detection", "defender.initial_detection_time"),
    (20, "remediation", "defender.remediation_time"),
];

pub fn decode<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    em.stats.format = "Defender DetectionHistory".into();
    let (vals, damage) = values(data);
    if let Some(why) = &damage {
        em.error(
            Severity::Error,
            "decode",
            "defender.damaged",
            format!("{why}; values after it are not read"),
            None,
        )?;
    }
    // Split into sets at each separator value.
    let mut sets: Vec<Vec<&Value8>> = vec![Vec::new()];
    for v in &vals {
        if matches!(&v.item, Item::Text(t) if t == SEPARATOR) {
            sets.push(Vec::new());
        }
        sets.last_mut().unwrap().push(v);
    }
    fn at<'a>(set: &[&'a Value8], i: usize) -> Option<&'a Item> {
        set.get(i).map(|v| &v.item)
    }
    let set1 = &sets[0];
    let detection_id = match at(set1, 1) {
        Some(Item::Guid(g)) => Some(g.clone()),
        _ => None,
    };
    let threat_identifier = at(set1, 0).map(Item::json);
    let empty = Vec::new();
    let set2 = sets.get(1).unwrap_or(&empty);
    let threat_name = match at(set2, 1) {
        Some(Item::Text(t)) => Some(t.clone()),
        _ => None,
    };
    let category = match at(set2, 4) {
        Some(Item::Integer(n)) => Some(*n),
        _ => None,
    };
    let threat_values: Vec<Value> = set2
        .iter()
        .enumerate()
        .skip(1)
        .map(|(i, v)| json!({"index": i, "type": v.kind, "value": v.item.json()}))
        .collect();
    let mut resources = Vec::new();
    for set in sets.iter().skip(2) {
        let kind = at(set, 1).map(|i| match i {
            Item::Text(t) => t.clone(),
            other => other.json().to_string(),
        });
        let location = at(set, 2).map(|i| match i {
            Item::Text(t) => t.clone(),
            other => other.json().to_string(),
        });
        let mut r = Map::new();
        r.insert("type".into(), json!(kind));
        r.insert("location".into(), json!(location));
        if let Some(Item::Bytes(b)) = at(set, 5) {
            match tracking(b) {
                Ok(pairs) => {
                    let mut m = Map::new();
                    for (k, v) in pairs {
                        m.insert(k, v);
                    }
                    r.insert("tracking".into(), Value::Object(m));
                }
                Err(why) => {
                    em.error(
                        Severity::Warning,
                        "decode",
                        "defender.tracking_unreadable",
                        format!(
                            "resource {:?}: threat tracking data: {why}",
                            location.as_deref().unwrap_or("")
                        ),
                        Some(set[5].offset),
                    )?;
                }
            }
        }
        for (i, name) in [(12, "user"), (14, "process"), (24, "user_2")] {
            if let Some(Item::Text(t)) = at(set, i) {
                r.insert(name.into(), json!(t));
            }
        }
        resources.push(r);
    }
    em.stats.records += 1;
    let body = |kind: &str, resource: Option<usize>| {
        json!({
            "kind": kind,
            "detection_id": detection_id,
            "threat_identifier": threat_identifier,
            "threat_name": threat_name,
            "category": category,
            "category_name": category.and_then(category_name),
            "resource": resource,
            "resources": resources,
            "threat_values": threat_values,
        })
    };
    let mut wrote = false;
    for (ri, set) in sets.iter().enumerate().skip(2) {
        let resource = ri - 2;
        for (i, kind, field) in RESOURCE_TIMES {
            let Some(v) = set.get(i) else { continue };
            let Item::Filetime(ft) = v.item else { continue };
            if ft == 0 {
                continue;
            }
            let mut loc = Map::new();
            loc.insert("file_offset".into(), json!(v.offset));
            loc.insert("set".into(), json!(ri + 1));
            loc.insert("value".into(), json!(i));
            em.event(
                TimeField::from_filetime(ft, field),
                loc,
                kind,
                body(kind, Some(resource)),
                vec![format!(
                    "dtformats marks the meaning of resource value {i} as unconfirmed; it is named as Plaso names it"
                )],
            )?;
            wrote = true;
        }
        if let Some(Item::Bytes(_)) = set.get(5).map(|v| &v.item) {
            let start = resources[resource]
                .get("tracking")
                .and_then(|t| t.get("ThreatTrackingStartTime"))
                .and_then(Value::as_u64);
            if let Some(ft) = start.filter(|&f| f != 0) {
                let mut loc = Map::new();
                loc.insert("file_offset".into(), json!(set[5].offset));
                loc.insert("set".into(), json!(ri + 1));
                loc.insert("value".into(), json!(5));
                em.event(
                    TimeField::from_filetime(ft, "defender.threat_tracking_start_time"),
                    loc,
                    "tracking_start",
                    body("tracking_start", Some(resource)),
                    vec![],
                )?;
                wrote = true;
            }
        }
    }
    if !wrote {
        let mut loc = Map::new();
        loc.insert("file_offset".into(), json!(0));
        em.event(
            TimeField::missing("the detection records no time", "defender.detection"),
            loc,
            "detection_without_time",
            body("detection_without_time", None),
            vec![],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracking_header_and_values() {
        let mut pairs = Vec::new();
        let mut put = |k: &str, kind: u32, v: &[u8]| {
            let key: Vec<u8> = format!("{k}\0")
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            pairs.extend((key.len() as u32).to_le_bytes());
            pairs.extend(key);
            pairs.extend(kind.to_le_bytes());
            pairs.extend(v);
        };
        put(
            "ThreatTrackingStartTime",
            4,
            &132_000_000_000_000_000u64.to_le_bytes(),
        );
        put("B", 5, &[7]);
        let mut blob = ((pairs.len() + 4) as u32).to_le_bytes().to_vec();
        blob.extend(&pairs);
        let t = tracking(&blob).unwrap();
        assert_eq!(
            t[0],
            (
                "ThreatTrackingStartTime".to_string(),
                json!(132_000_000_000_000_000u64)
            )
        );
        assert_eq!(t[1], ("B".to_string(), json!(7)));
        // A declared size past the data is an error, not a panic.
        let mut bad = 999u32.to_le_bytes().to_vec();
        bad.extend(&pairs);
        assert!(tracking(&bad).is_err());
    }
}
