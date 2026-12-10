//! Registry value parsers: timeline events decoded from the values of
//! well-known keys, beside the `key_last_write` event every key gets.
//!
//! | `event_type` | Keys | Module |
//! |---|---|---|
//! | `appcompatcache_entry` | SYSTEM `ControlSetNNN\Control\Session Manager\AppCompatCache` (and `AppCompatibility`) | `appcompat` |
//! | `amcache_file`, `amcache_program` | Amcache.hve `Root\InventoryApplicationFile`, `Root\InventoryApplication`, `Root\File`, `Root\Programs` | `amcache` |
//! | `bam_entry` | SYSTEM `ControlSetNNN\Services\{bam,dam}\[State\]UserSettings\<SID>` | `simple` |
//! | `userassist_entry` | NTUSER `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count` | `simple` |
//! | `autostart_entry` | Run, RunOnce and the other autostart locations listed in `simple::AUTOSTART` | `simple` |
//! | `shellbag_entry` | NTUSER and UsrClass `...\Shell\BagMRU` trees | `shellbags` |
//! | `service` | SYSTEM `ControlSetNNN\Services\<name>` with `Type` and `Start` | `devices` |
//! | `usb_device` | SYSTEM `ControlSetNNN\Enum\USBSTOR\<device>\<instance>` and `Enum\USB\<device>\<instance>` | `devices` |
//!
//! Every parsed entry is in the timeline at least once: one event per
//! timestamp the entry carries, or one event whose time is `missing` when it
//! carries none. The parsers never fail the hive: data they cannot read is a
//! `registry.artifact_*` warning at the value's offset, and the key itself is
//! still in the timeline as its `key_last_write` event with every value.
//!
//! The walk is depth first (a key before its subkeys), so a parser that needs a
//! key's subkeys (services, USB devices) keeps the key pending until the walk
//! leaves it (`on_close`).

pub mod amcache;
pub mod appcompat;
pub mod devices;
pub mod folders;
pub mod shellbags;
pub mod shellitem;
pub mod simple;

use std::collections::BTreeMap;

use serde_json::{Map, Value as Json};
use sha2::{Digest, Sha256};

use crate::timefmt::{TimeField, TimeStatus};

/// Field name for events placed at the key's own last-write time.
pub const KEY_LW_FIELD: &str = "key last-write time";

/// Value data longer than this is described by its SHA-256 only in `parsed`.
pub const MAX_RAW_HEX: usize = 512;

/// One value of the key being visited, as the decoder returned it.
pub struct ValueView<'a> {
    pub name: &'a str,
    pub type_code: u32,
    pub data: &'a [u8],
    /// Byte offset of the value's `vk` cell in the hive image.
    pub file_offset: u64,
}

/// The key being visited.
pub struct KeyView<'a> {
    /// Path below the root key (`\`-separated, original case).
    pub path: &'a str,
    /// The same, lower case (ASCII and Unicode), for matching.
    pub lower: &'a str,
    pub name: &'a str,
    pub last_write: u64,
    /// Byte offset of the key's `nk` cell in the hive image.
    pub file_offset: u64,
    pub values: &'a [ValueView<'a>],
    pub path_status: &'static str,
}

impl KeyView<'_> {
    pub fn value(&self, name: &str) -> Option<&ValueView<'_>> {
        self.values
            .iter()
            .find(|v| v.name.eq_ignore_ascii_case(name))
    }
}

/// A timeline event decoded from registry values.
#[derive(Debug, Clone)]
pub struct ArtifactEvent {
    pub event_type: &'static str,
    pub time: TimeField,
    pub key_path: String,
    pub key_last_write: u64,
    pub key_file_offset: u64,
    /// `vk` cell of the value the data came from, or the key's `nk` cell when
    /// the event describes the key as a whole.
    pub file_offset: u64,
    pub value_name: Option<String>,
    /// Byte offset of the entry inside the value's data.
    pub data_offset: Option<u64>,
    /// 1-based position of the entry in its list (cache entry, MRU slot).
    pub entry_index: Option<u64>,
    pub path_status: &'static str,
    pub parsed: Map<String, Json>,
    pub notes: Vec<String>,
}

/// A problem found while parsing a value: written as a warning.
#[derive(Debug, Clone)]
pub struct Problem {
    pub code: &'static str,
    pub message: String,
    pub file_offset: u64,
}

#[derive(Default)]
pub struct Emitted {
    pub events: Vec<ArtifactEvent>,
    pub problems: Vec<Problem>,
}

impl Emitted {
    pub fn warn(&mut self, code: &'static str, file_offset: u64, message: String) {
        self.problems.push(Problem {
            code,
            message,
            file_offset,
        });
    }
}

/// Builds the events of one parsed entry: one per valid time, or a single
/// placeholder whose time is missing (with the reason) when none is valid.
pub struct EntryBuilder {
    pub base: ArtifactEvent,
    /// Each time, and the value it was read from when that is not the
    /// entry's own value (name, `vk` file offset).
    times: Vec<(TimeField, Option<(String, u64)>)>,
}

impl EntryBuilder {
    pub fn new(event_type: &'static str, key: &KeyView, file_offset: u64) -> EntryBuilder {
        EntryBuilder {
            base: ArtifactEvent {
                event_type,
                time: TimeField::missing("", KEY_LW_FIELD),
                key_path: key.path.to_string(),
                key_last_write: key.last_write,
                key_file_offset: key.file_offset,
                file_offset,
                value_name: None,
                data_offset: None,
                entry_index: None,
                path_status: key.path_status,
                parsed: Map::new(),
                notes: Vec::new(),
            },
            times: Vec::new(),
        }
    }

    pub fn value(mut self, v: &ValueView) -> Self {
        self.base.value_name = Some(v.name.to_string());
        self.base.file_offset = v.file_offset;
        self
    }

    pub fn set(&mut self, k: &str, v: impl Into<Json>) {
        self.base.parsed.insert(k.to_string(), v.into());
    }

    pub fn set_opt<T: Into<Json>>(&mut self, k: &str, v: Option<T>) {
        if let Some(v) = v {
            self.set(k, v);
        }
    }

    /// Record a time under `parsed[name]` and make it an event when valid.
    pub fn time(&mut self, name: &str, t: TimeField) {
        self.base.parsed.insert(name.to_string(), time_json(&t));
        self.times.push((t, None));
    }

    /// The same, for a time read from another value than the entry's own:
    /// its event's `value_name` and `file_offset` name that value.
    pub fn time_from(&mut self, name: &str, t: TimeField, value_name: &str, file_offset: u64) {
        let mut j = time_json(&t);
        if let Json::Object(m) = &mut j {
            m.insert("value_name".into(), value_name.into());
            m.insert("value_file_offset".into(), file_offset.into());
        }
        self.base.parsed.insert(name.to_string(), j);
        self.times
            .push((t, Some((value_name.to_string(), file_offset))));
    }

    /// `time_from` for a value of the key being visited.
    pub fn time_of(&mut self, name: &str, t: TimeField, v: &ValueView) {
        self.time_from(name, t, v.name, v.file_offset);
    }

    /// Finish: `missing_reason` is used when no time is valid; the placeholder's
    /// field is `missing_field`.
    pub fn finish(self, out: &mut Emitted, missing_field: &'static str, missing_reason: &str) {
        let mut any = false;
        for (t, from) in &self.times {
            if t.status == TimeStatus::Valid {
                let mut e = self.base.clone();
                e.time = t.clone();
                if let Some((n, o)) = from {
                    e.value_name = Some(n.clone());
                    e.file_offset = *o;
                }
                out.events.push(e);
                any = true;
            }
        }
        if !any {
            let mut e = self.base;
            let reason = if self.times.is_empty() {
                missing_reason.to_string()
            } else {
                format!(
                    "{missing_reason}; no time of this entry is valid ({})",
                    self.times
                        .iter()
                        .map(|(t, _)| format!("{}: {:?}", t.field, t.status).to_lowercase())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            e.time = TimeField::missing(&reason, missing_field);
            out.events.push(e);
        }
    }
}

/// A time as it appears inside `parsed`: the same fields as the event's `time`.
pub fn time_json(t: &TimeField) -> Json {
    serde_json::to_value(t).unwrap_or(Json::Null)
}

pub fn filetime(raw: u64, field: &'static str) -> TimeField {
    TimeField::from_filetime(raw, field)
}

/// Seconds since 1970-01-01 UTC (a POSIX time) as a timeline time. 0 is unset.
pub fn posix_time(secs: u64, field: &'static str) -> TimeField {
    if secs == 0 {
        let mut t = TimeField::missing("POSIX time is zero (unset)", field);
        t.raw = Some("0".into());
        return t;
    }
    match i64::try_from(secs)
        .ok()
        .and_then(|s| s.checked_mul(10_000_000))
        .and_then(|s| s.checked_add(crate::timefmt::FILETIME_UNIX_DIFF_TICKS))
    {
        Some(t) => {
            let mut f = TimeField::from_ticks(t, field);
            f.raw = Some(secs.to_string());
            f
        }
        None => TimeField {
            status: TimeStatus::Invalid,
            value: None,
            filetime: None,
            raw: Some(secs.to_string()),
            reason: Some("POSIX time out of supported range".into()),
            local: None,
            field,
        },
    }
}

fn civil_ticks(y: i32, mo: i32, d: i32, h: i32, mi: i32, s: i32) -> Option<i64> {
    let dt = jiff::civil::DateTime::new(
        i16::try_from(y).ok()?,
        i8::try_from(mo).ok()?,
        i8::try_from(d).ok()?,
        i8::try_from(h).ok()?,
        i8::try_from(mi).ok()?,
        i8::try_from(s).ok()?,
        0,
    )
    .ok()?;
    let ts = dt.to_zoned(jiff::tz::TimeZone::UTC).ok()?.timestamp();
    Some(crate::timefmt::ticks_from_timestamp(ts))
}

/// A FAT (MS-DOS) date and time: date in the low 16 bits, time in the high 16
/// bits, two-second resolution. Shell items store it in UTC (libfwsi, "Windows
/// Shell Item format": "Contains a FAT date and time in UTC").
pub fn fat_time(v: u32, field: &'static str) -> TimeField {
    if v == 0 {
        let mut t = TimeField::missing("FAT date and time is zero (unset)", field);
        t.raw = Some("0x00000000".into());
        return t;
    }
    let date = v & 0xffff;
    let time = v >> 16;
    let day = (date & 0x1f) as i32;
    let month = ((date >> 5) & 0x0f) as i32;
    let year = 1980 + (date >> 9) as i32;
    let sec = ((time & 0x1f) * 2) as i32;
    let min = ((time >> 5) & 0x3f) as i32;
    let hour = (time >> 11) as i32;
    match civil_ticks(year, month, day, hour, min, sec) {
        Some(t) => {
            let mut f = TimeField::from_ticks(t, field);
            f.raw = Some(format!("0x{v:08x}"));
            f
        }
        None => TimeField {
            status: TimeStatus::Invalid,
            value: None,
            filetime: None,
            raw: Some(format!("0x{v:08x}")),
            reason: Some(format!(
                "not a valid FAT date and time ({year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02})"
            )),
            local: None,
            field,
        },
    }
}

/// `MM/DD/YYYY HH:MM:SS` as Amcache writes `LinkDate` and `InstallDate`, read
/// as UTC (see docs/registry-artifacts.md for why, and what is not verified).
pub fn amcache_date(s: &str, field: &'static str) -> TimeField {
    let b = s.as_bytes();
    let ok = b.len() == 19
        && b[2] == b'/'
        && b[5] == b'/'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':';
    let num = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<i32>().ok());
    let parsed = if ok {
        match (
            num(0..2),
            num(3..5),
            num(6..10),
            num(11..13),
            num(14..16),
            num(17..19),
        ) {
            (Some(mo), Some(d), Some(y), Some(h), Some(mi), Some(se)) => {
                civil_ticks(y, mo, d, h, mi, se)
            }
            _ => None,
        }
    } else {
        None
    };
    match parsed {
        Some(t) => {
            let mut f = TimeField::from_ticks(t, field);
            f.raw = Some(s.to_string());
            f
        }
        None => TimeField {
            status: TimeStatus::Invalid,
            value: None,
            filetime: None,
            raw: Some(s.to_string()),
            reason: Some("not a date in the form MM/DD/YYYY HH:MM:SS".into()),
            local: None,
            field,
        },
    }
}

pub fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
pub fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
pub fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// A GUID in its registry text form, lower case, without braces.
pub fn guid_at(b: &[u8], o: usize) -> Option<String> {
    let g = b.get(o..o + 16)?;
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes(g[0..4].try_into().ok()?),
        u16::from_le_bytes(g[4..6].try_into().ok()?),
        u16::from_le_bytes(g[6..8].try_into().ok()?),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    ))
}

/// UTF-16LE up to the first NUL (or the end). Unpaired surrogates become U+FFFD.
pub fn utf16z(b: &[u8]) -> (String, usize) {
    let mut units = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        let u = u16::from_le_bytes([b[i], b[i + 1]]);
        i += 2;
        if u == 0 {
            return (String::from_utf16_lossy(&units), i);
        }
        units.push(u);
    }
    (String::from_utf16_lossy(&units), i)
}

/// 8-bit text up to the first NUL, decoded as Windows-1252 (the codepage Plaso
/// and libfwsi default to; the evidence's own codepage is not known here).
pub fn ansiz(b: &[u8]) -> (String, usize) {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let s = b[..end].iter().map(|&c| cp1252(c)).collect();
    (s, (end + 1).min(b.len()))
}

fn cp1252(c: u8) -> char {
    const HI: [u16; 32] = [
        0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
        0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
        0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
    ];
    if (0x80..0xA0).contains(&c) {
        char::from_u32(HI[(c - 0x80) as usize] as u32).unwrap_or('\u{FFFD}')
    } else {
        c as char
    }
}

pub fn hex(b: &[u8]) -> String {
    crate::discover::hex(b)
}

pub fn sha256_hex(b: &[u8]) -> String {
    crate::discover::hex(&Sha256::digest(b))
}

/// Raw bytes for `parsed`: hex when short, always the size and SHA-256.
pub fn raw_json(b: &[u8]) -> Json {
    let mut m = Map::new();
    m.insert("size".into(), b.len().into());
    m.insert("sha256".into(), sha256_hex(b).into());
    if b.len() <= MAX_RAW_HEX {
        m.insert("hex".into(), hex(b).into());
    }
    Json::Object(m)
}

/// A value's data interpreted by its type: text, list of text or number; other
/// types as raw.
pub fn value_json(v: &ValueView) -> Json {
    match v.type_code {
        1 | 2 | 6 => Json::String(utf16z(v.data).0),
        7 => {
            let mut out = Vec::new();
            let mut rest = v.data;
            while rest.len() >= 2 {
                let (s, used) = utf16z(rest);
                if s.is_empty() {
                    break;
                }
                out.push(Json::String(s));
                rest = &rest[used.min(rest.len())..];
            }
            Json::Array(out)
        }
        4 if v.data.len() == 4 => u32_at(v.data, 0).into(),
        5 if v.data.len() == 4 => u32::from_be_bytes(v.data.try_into().unwrap()).into(),
        11 if v.data.len() == 8 => u64_at(v.data, 0).into(),
        _ => raw_json(v.data),
    }
}

pub fn value_text(v: &ValueView) -> Option<String> {
    match v.type_code {
        1 | 2 | 6 => Some(utf16z(v.data).0),
        _ => None,
    }
}

pub fn value_u32(v: &ValueView) -> Option<u32> {
    match (v.type_code, v.data.len()) {
        (4, 4) | (0, 4) | (3, 4) => u32_at(v.data, 0),
        (11, 8) => u64_at(v.data, 0).and_then(|x| u32::try_from(x).ok()),
        _ => None,
    }
}

/// `controlsetNNN\` prefix of a SYSTEM path: the number and the rest.
pub fn control_set(lower: &str) -> Option<(u32, &str)> {
    let rest = lower.strip_prefix("controlset")?;
    let num = rest.get(..3)?;
    if !num.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let tail = rest.get(3..)?.strip_prefix('\\')?;
    Some((num.parse().ok()?, tail))
}

/// All parser state for one hive.
#[derive(Default)]
pub struct Parsers {
    userassist_versions: BTreeMap<String, u32>,
    shellbags: shellbags::State,
    pending: devices::Pending,
}

impl Parsers {
    pub fn on_key(&mut self, k: &KeyView, out: &mut Emitted) {
        appcompat::on_key(k, out);
        amcache::on_key(k, out);
        simple::bam(k, out);
        simple::userassist(k, &mut self.userassist_versions, out);
        simple::autostart(k, out);
        self.shellbags.on_key(k, out);
        self.pending.on_key(k, out);
    }

    pub fn on_close(&mut self, lower: &str, out: &mut Emitted) {
        self.pending.on_close(lower, out);
        self.shellbags.on_close(lower);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fat_time_decodes_date_low_time_high() {
        // 2012-03-04 05:06:08: date = (32<<9)|(3<<5)|4, time = (5<<11)|(6<<5)|4
        let date = (32u32 << 9) | (3 << 5) | 4;
        let time = (5u32 << 11) | (6 << 5) | 4;
        let t = fat_time(date | (time << 16), "x");
        assert_eq!(t.value.as_deref(), Some("2012-03-04T05:06:08.0000000Z"));
        assert_eq!(fat_time(0, "x").status, TimeStatus::Missing);
        // day 1, month 0
        assert_eq!(fat_time(0x0000_0001, "x").status, TimeStatus::Invalid);
    }

    #[test]
    fn amcache_dates() {
        let t = amcache_date("08/22/2013 13:27:48", "x");
        assert_eq!(t.value.as_deref(), Some("2013-08-22T13:27:48.0000000Z"));
        assert_eq!(amcache_date("2013-08-22", "x").status, TimeStatus::Invalid);
        assert_eq!(
            amcache_date("13/22/2013 13:27:48", "x").status,
            TimeStatus::Invalid
        );
    }

    #[test]
    fn posix_and_control_set() {
        assert_eq!(
            posix_time(1, "x").value.as_deref(),
            Some("1970-01-01T00:00:01.0000000Z")
        );
        assert_eq!(
            control_set("controlset002\\services\\x"),
            Some((2, "services\\x"))
        );
        assert_eq!(control_set("controlset02\\services"), None);
    }

    #[test]
    fn guid_text() {
        let b = [
            0xe0, 0x4f, 0xd0, 0x20, 0xea, 0x3a, 0x69, 0x10, 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30,
            0x30, 0x9d,
        ];
        assert_eq!(
            guid_at(&b, 0).unwrap(),
            "20d04fe0-3aea-1069-a2d8-08002b30309d"
        );
    }
}
