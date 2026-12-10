//! Time-zone settings recorded in a collected SYSTEM hive
//! (`ControlSetNNN\Control\TimeZoneInformation`, with the current control set
//! taken from `Select\Current`). WLP keeps every timestamp in UTC; this is
//! recorded so an analyst (and later parsers of artifacts that store local
//! time) can interpret the evidence. The analysis host's time zone is never
//! consulted.
//!
//! Value meanings follow Microsoft's TIME_ZONE_INFORMATION /
//! DYNAMIC_TIME_ZONE_INFORMATION documentation: UTC = local time + bias, in
//! minutes; the standard offset is -(Bias + StandardBias) and the daylight
//! offset -(Bias + DaylightBias).
//!
//! StandardStart/DaylightStart in this key are 16-byte TIME_FIELDS structures
//! (Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday: wdm.h),
//! the layout of the kernel's RTL_TIME_ZONE_INFORMATION, not the SYSTEMTIME
//! (Year, Month, DayOfWeek, Day, ...) of the Win32 TIME_ZONE_INFORMATION or of
//! the `Time Zones\*\TZI` values. Every public SYSTEM hive WLP is tested on
//! decodes to its zone's real rule only with the TIME_FIELDS layout (for
//! example US Eastern: first Sunday of November and second Sunday of March at
//! 02:00), and to nonsense with SYSTEMTIME (see docs/registry.md). With Year 0
//! the rule is annual: Day 1..5 is the occurrence of Weekday in the month,
//! 5 meaning the last.

use serde::Serialize;

use crate::timefmt::TimeField;

/// One value as read from the hive.
#[derive(Debug, Clone, Serialize)]
pub struct RawValue {
    pub name: String,
    pub type_code: u32,
    pub size: u32,
    pub data_hex: String,
}

/// A captured value: (name, type code, size, data).
pub type CapturedValue = (String, u32, u32, Vec<u8>);
/// A captured TimeZoneInformation key: (control set number, key last-write
/// ticks, key file offset, values).
pub type CapturedKey = (u32, u64, u64, Vec<CapturedValue>);

/// What a single hive holds.
#[derive(Debug, Clone, Default)]
pub struct Capture {
    /// `Select` key values (Current, Default, LastKnownGood, Failed) as DWORDs.
    pub select: Vec<(String, Option<u32>)>,
    pub select_present: bool,
    pub tz_keys: Vec<CapturedKey>,
    /// SOFTWARE keys for SRUM (`ProfileList`, `SRUM\Extensions`).
    pub software: crate::srum::Software,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TransitionRule {
    /// The 16-byte TIME_FIELDS as stored.
    pub raw_hex: String,
    /// "none" (no daylight saving), "annual" (wYear 0) or "fixed_date".
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub month: Option<u16>,
    /// For annual rules: 1..4, or 5 for the last such weekday of the month.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub week_of_month: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub day_of_week: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    /// Local wall-clock time of the transition, HH:MM:SS.mmm.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_time: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HiveTimeZone {
    pub source_id: String,
    pub relative_path: String,
    /// derived | not_found | incomplete
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub select_current: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_set: Option<String>,
    /// How the control set was chosen.
    pub control_set_basis: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_last_write: Option<TimeField>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    /// Every value of the key, as stored.
    pub raw_values: Vec<RawValue>,
    /// Other control sets whose time-zone settings differ from the chosen one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_control_sets_differ: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Settings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_zone_key_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standard_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daylight_name: Option<String>,
    pub bias_minutes: Option<i32>,
    pub standard_bias_minutes: Option<i32>,
    pub daylight_bias_minutes: Option<i32>,
    /// UTC offset during standard time, e.g. "-05:00".
    pub utc_offset_standard: Option<String>,
    /// UTC offset during daylight saving time; null when the zone has no DST rule.
    pub utc_offset_daylight: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standard_start: Option<TransitionRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daylight_start: Option<TransitionRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dynamic_daylight_time_disabled: Option<u32>,
    /// ActiveTimeBias: the bias in effect when the system last updated the key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_time_bias_minutes: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_utc_offset: Option<String>,
    /// RealTimeIsUniversal: 1 means the hardware clock keeps UTC.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub real_time_is_universal: Option<u32>,
}

pub fn offset_string(minutes_east: i64) -> String {
    let sign = if minutes_east < 0 { '-' } else { '+' };
    let m = minutes_east.unsigned_abs();
    format!("{sign}{:02}:{:02}", m / 60, m % 60)
}

const DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// Decode a TIME_FIELDS transition rule (see the module documentation).
pub fn time_fields_rule(b: &[u8]) -> Result<TransitionRule, String> {
    if b.len() != 16 {
        return Err(format!("TIME_FIELDS must be 16 bytes, found {}", b.len()));
    }
    let w = |i: usize| u16::from_le_bytes([b[2 * i], b[2 * i + 1]]);
    let (year, month, day, h, mi, s, ms, dow) = (w(0), w(1), w(2), w(3), w(4), w(5), w(6), w(7));
    let raw_hex = crate::discover::hex(b);
    if month == 0 {
        return Ok(TransitionRule {
            raw_hex,
            kind: "none",
            month: None,
            week_of_month: None,
            day_of_week: None,
            date: None,
            local_time: None,
            description: "no transition (Month is 0)".into(),
        });
    }
    if !(1..=12).contains(&month) || h > 23 || mi > 59 || s > 59 || ms > 999 {
        return Err(format!("TIME_FIELDS out of range: {raw_hex}"));
    }
    let t = format!("{h:02}:{mi:02}:{s:02}.{ms:03}");
    if year == 0 {
        if dow > 6 || !(1..=5).contains(&day) {
            return Err(format!("annual transition rule out of range: {raw_hex}"));
        }
        let which = ["first", "second", "third", "fourth", "last"][day as usize - 1];
        Ok(TransitionRule {
            raw_hex,
            kind: "annual",
            month: Some(month),
            week_of_month: Some(day),
            day_of_week: Some(DAYS[dow as usize]),
            date: None,
            local_time: Some(t.clone()),
            description: format!(
                "{which} {} of {} at {t} local time",
                DAYS[dow as usize],
                MONTHS[month as usize - 1]
            ),
        })
    } else {
        if !(1..=31).contains(&day) {
            return Err(format!("fixed-date transition out of range: {raw_hex}"));
        }
        let date = format!("{year:04}-{month:02}-{day:02}");
        Ok(TransitionRule {
            raw_hex,
            kind: "fixed_date",
            month: Some(month),
            week_of_month: None,
            day_of_week: None,
            date: Some(date.clone()),
            local_time: Some(t.clone()),
            description: format!("{date} at {t} local time"),
        })
    }
}

/// REG_SZ text up to the first NUL. Returns (text, bytes after the terminator that are not zero).
pub fn utf16_string(b: &[u8]) -> (String, usize) {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let after = if end < units.len() {
        units[end + 1..].iter().filter(|&&u| u != 0).count() * 2
    } else {
        0
    };
    (String::from_utf16_lossy(&units[..end]), after + b.len() % 2)
}

fn dword(v: &(String, u32, u32, Vec<u8>)) -> Result<u32, String> {
    if v.3.len() == 4 && (v.1 == 4 || v.1 == 0) {
        Ok(u32::from_le_bytes(v.3[..4].try_into().unwrap()))
    } else {
        Err(format!(
            "{} is not a 4-byte REG_DWORD (type {}, {} bytes)",
            v.0,
            v.1,
            v.3.len()
        ))
    }
}

fn settings_from(values: &[(String, u32, u32, Vec<u8>)], notes: &mut Vec<String>) -> Settings {
    let get = |n: &str| values.iter().find(|v| v.0.eq_ignore_ascii_case(n));
    let mut d = |n: &str| -> Option<u32> {
        let v = get(n)?;
        match dword(v) {
            Ok(x) => Some(x),
            Err(e) => {
                notes.push(e);
                None
            }
        }
    };
    let bias = d("Bias").map(|v| v as i32);
    let sbias = d("StandardBias").map(|v| v as i32);
    let dbias = d("DaylightBias").map(|v| v as i32);
    let ddtd = d("DynamicDaylightTimeDisabled");
    let atb = d("ActiveTimeBias").map(|v| v as i32);
    let rtu = d("RealTimeIsUniversal");
    let mut s = |n: &str| -> Option<String> {
        let v = get(n)?;
        if v.1 != 1 && v.1 != 2 {
            notes.push(format!("{n} is not a string value (type {})", v.1));
            return None;
        }
        let (t, extra) = utf16_string(&v.3);
        if extra > 0 {
            notes.push(format!(
                "{n} holds {extra} non-zero byte(s) after its string terminator (ignored)"
            ));
        }
        Some(t)
    };
    let tzkn = s("TimeZoneKeyName");
    let sn = s("StandardName");
    let dn = s("DaylightName");
    let mut rule = |n: &str| -> Option<TransitionRule> {
        let v = get(n)?;
        match time_fields_rule(&v.3) {
            Ok(r) => Some(r),
            Err(e) => {
                notes.push(format!("{n}: {e}"));
                None
            }
        }
    };
    let ss = rule("StandardStart");
    let ds = rule("DaylightStart");
    let std_off = match (bias, sbias) {
        (Some(b), sb) => Some(offset_string(-(b as i64 + sb.unwrap_or(0) as i64))),
        _ => None,
    };
    let has_dst = ds.as_ref().is_some_and(|r| r.kind != "none")
        && ss.as_ref().is_some_and(|r| r.kind != "none");
    let dl_off = match (bias, dbias, has_dst) {
        (Some(b), Some(db), true) => Some(offset_string(-(b as i64 + db as i64))),
        _ => None,
    };
    Settings {
        time_zone_key_name: tzkn,
        standard_name: sn,
        daylight_name: dn,
        bias_minutes: bias,
        standard_bias_minutes: sbias,
        daylight_bias_minutes: dbias,
        utc_offset_standard: std_off,
        utc_offset_daylight: dl_off,
        standard_start: ss,
        daylight_start: ds,
        dynamic_daylight_time_disabled: ddtd,
        active_time_bias_minutes: atb,
        active_utc_offset: atb.map(|a| offset_string(-(a as i64))),
        real_time_is_universal: rtu,
    }
}

/// Derive the time zone of one hive. `None` when the hive has neither a
/// `Select` key nor any `ControlSetNNN\Control\TimeZoneInformation` key.
pub fn derive(source_id: &str, rel: &str, c: &Capture) -> Option<HiveTimeZone> {
    if !c.select_present && c.tz_keys.is_empty() {
        return None;
    }
    let mut notes = Vec::new();
    let current = c
        .select
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("Current"))
        .and_then(|(_, v)| *v);
    let mut tz_keys = c.tz_keys.clone();
    tz_keys.sort_by_key(|k| k.0);
    let (chosen, basis) = match current {
        Some(n) => match tz_keys.iter().find(|k| k.0 == n) {
            Some(k) => (Some(k), format!("Select\\Current = {n}")),
            None => (
                None,
                format!("Select\\Current = {n}, but ControlSet{n:03}\\Control\\TimeZoneInformation is not in the hive"),
            ),
        },
        None => {
            if c.select_present {
                notes.push("Select\\Current is missing or not a DWORD".into());
            }
            match tz_keys.len() {
                1 => (
                    Some(&tz_keys[0]),
                    format!(
                        "no usable Select\\Current; ControlSet{:03} is the only control set with time-zone settings",
                        tz_keys[0].0
                    ),
                ),
                0 => (None, "no usable Select\\Current and no time-zone key".into()),
                _ => (
                    None,
                    "no usable Select\\Current and several control sets: the current one cannot be determined".into(),
                ),
            }
        }
    };
    let mut out = HiveTimeZone {
        source_id: source_id.to_string(),
        relative_path: rel.to_string(),
        status: "not_found",
        select_current: current,
        control_set: None,
        control_set_basis: basis,
        key_path: None,
        key_last_write: None,
        key_file_offset: None,
        settings: None,
        raw_values: Vec::new(),
        other_control_sets_differ: Vec::new(),
        notes: Vec::new(),
    };
    if let Some(k) = chosen {
        let settings = settings_from(&k.3, &mut notes);
        out.control_set = Some(format!("ControlSet{:03}", k.0));
        out.key_path = Some(format!(
            "ControlSet{:03}\\Control\\TimeZoneInformation",
            k.0
        ));
        out.key_last_write = Some(super::time_from_filetime(
            k.1,
            "TimeZoneInformation key last-write time",
        ));
        out.key_file_offset = Some(k.2);
        out.raw_values =
            k.3.iter()
                .map(|v| RawValue {
                    name: v.0.clone(),
                    type_code: v.1,
                    size: v.2,
                    data_hex: crate::discover::hex(&v.3),
                })
                .collect();
        out.status = if settings.bias_minutes.is_some() && settings.utc_offset_standard.is_some() {
            "derived"
        } else {
            notes.push("Bias is missing or unreadable, so no UTC offset could be derived".into());
            "incomplete"
        };
        for other in tz_keys.iter().filter(|o| o.0 != k.0) {
            let mut scratch = Vec::new();
            if settings_from(&other.3, &mut scratch) != settings {
                out.other_control_sets_differ
                    .push(format!("ControlSet{:03}", other.0));
            }
        }
        out.settings = Some(settings);
    }
    out.notes = notes;
    Some(out)
}

/// The evidence instance's time zone, from every SYSTEM hive in it.
#[derive(Debug, Clone, Serialize)]
pub struct EvidenceTimeZone {
    pub evidence_instance: String,
    /// derived: one or more hives agree; conflicting: hives disagree;
    /// incomplete: a hive was found but no offset could be derived;
    /// not_found: no hive in the input holds time-zone settings.
    pub status: &'static str,
    pub note: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    pub sources: Vec<HiveTimeZone>,
}

pub const NOTE: &str = "Derived only from collected SYSTEM hive(s) in the input. All WLP timestamps stay in UTC; these settings are recorded for interpretation and are never replaced by the analysis host's time zone.";

pub fn summarize(ev: &str, mut sources: Vec<HiveTimeZone>) -> EvidenceTimeZone {
    sources.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    let derived: Vec<&Settings> = sources
        .iter()
        .filter(|s| s.status == "derived")
        .filter_map(|s| s.settings.as_ref())
        .collect();
    let comparable = |s: &Settings| {
        (
            s.time_zone_key_name.clone(),
            s.bias_minutes,
            s.standard_bias_minutes,
            s.daylight_bias_minutes,
            s.standard_start.as_ref().map(|r| r.raw_hex.clone()),
            s.daylight_start.as_ref().map(|r| r.raw_hex.clone()),
            s.dynamic_daylight_time_disabled,
        )
    };
    let (status, settings) = if derived.is_empty() {
        (
            if sources.is_empty() {
                "not_found"
            } else {
                "incomplete"
            },
            None,
        )
    } else if derived
        .iter()
        .all(|s| comparable(s) == comparable(derived[0]))
    {
        let mut s = derived[0].clone();
        // ActiveTimeBias legitimately differs between copies taken at different times
        if !derived
            .iter()
            .all(|d| d.active_time_bias_minutes == s.active_time_bias_minutes)
        {
            s.active_time_bias_minutes = None;
            s.active_utc_offset = None;
        }
        ("derived", Some(s))
    } else {
        ("conflicting", None)
    };
    EvidenceTimeZone {
        evidence_instance: ev.to_string(),
        status,
        note: NOTE,
        settings,
        sources,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn eastern_time_rules_from_regipy_reference_values() {
        // values published in regipy's timezone_data validation test (SYSTEM.xz)
        let r = time_fields_rule(&hex("00000b00010002000000000000000000")).unwrap();
        assert_eq!(
            r.description,
            "first Sunday of November at 02:00:00.000 local time"
        );
        let r = time_fields_rule(&hex("00000300020002000000000000000000")).unwrap();
        assert_eq!(
            r.description,
            "second Sunday of March at 02:00:00.000 local time"
        );
        let dw = |v: u32| v.to_le_bytes().to_vec();
        let utf16 = |s: &str| {
            s.encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .chain([0, 0])
                .collect::<Vec<u8>>()
        };
        let mut tzkn = utf16("Eastern Standard Time");
        tzkn.extend_from_slice(&[0x19, 0x63, 0x74, 0x76]); // garbage after the terminator
        let vals = vec![
            ("Bias".to_string(), 4, 4, dw(300)),
            ("StandardBias".to_string(), 4, 4, dw(0)),
            ("DaylightBias".to_string(), 4, 4, dw(4294967236)),
            ("ActiveTimeBias".to_string(), 4, 4, dw(240)),
            (
                "StandardStart".to_string(),
                3,
                16,
                hex("00000b00010002000000000000000000"),
            ),
            (
                "DaylightStart".to_string(),
                3,
                16,
                hex("00000300020002000000000000000000"),
            ),
            ("TimeZoneKeyName".to_string(), 1, tzkn.len() as u32, tzkn),
            ("StandardName".to_string(), 1, 32, utf16("@tzres.dll,-112")),
        ];
        let mut notes = vec![];
        let s = settings_from(&vals, &mut notes);
        assert_eq!(
            s.time_zone_key_name.as_deref(),
            Some("Eastern Standard Time")
        );
        assert_eq!(s.utc_offset_standard.as_deref(), Some("-05:00"));
        assert_eq!(s.utc_offset_daylight.as_deref(), Some("-04:00"));
        assert_eq!(s.active_utc_offset.as_deref(), Some("-04:00"));
        assert_eq!(s.daylight_bias_minutes, Some(-60));
        assert_eq!(notes.len(), 1, "{notes:?}");
    }

    #[test]
    fn offsets_east_and_half_hours() {
        assert_eq!(offset_string(330), "+05:30");
        assert_eq!(offset_string(0), "+00:00");
        assert_eq!(offset_string(-570), "-09:30");
    }

    #[test]
    fn no_dst_and_bad_rules() {
        assert_eq!(time_fields_rule(&[0u8; 16]).unwrap().kind, "none");
        assert!(time_fields_rule(&[0u8; 15]).is_err());
        let mut b = hex("00000d00010002000000000000000000"); // month 13
        assert!(time_fields_rule(&b).is_err());
        b = hex("e5070300140002000000000000000600"); // 2021-03-20 02:00 fixed date
        assert_eq!(
            time_fields_rule(&b).unwrap().date.as_deref(),
            Some("2021-03-20")
        );
    }
}
