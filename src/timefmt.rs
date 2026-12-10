//! UTC-only timestamp handling. WLP never consults the analysis host's time zone:
//! every value here is a count of 100-nanosecond ticks since 1601-01-01 UTC (the
//! Windows FILETIME epoch) or an RFC 3339 string with a literal `Z`.

use serde::Serialize;

/// FILETIME ticks between 1601-01-01 and 1970-01-01.
pub const FILETIME_UNIX_DIFF_TICKS: i64 = 116_444_736_000_000_000;

/// Ticks for a `jiff::Timestamp` decoded from a FILETIME (exact: FILETIME has
/// 100 ns resolution and the decoder converts it without loss).
pub fn ticks_from_timestamp(ts: jiff::Timestamp) -> i64 {
    let ns = ts.as_nanosecond();
    (ns.div_euclid(100) as i64) + FILETIME_UNIX_DIFF_TICKS
}

/// `YYYY-MM-DDTHH:MM:SS.fffffffZ` (always seven fractional digits, always UTC).
/// `None` when the instant is outside the range this formatter supports.
pub fn format_ticks(ticks: i64) -> Option<String> {
    let ns = (ticks as i128 - FILETIME_UNIX_DIFF_TICKS as i128) * 100;
    let ts = jiff::Timestamp::from_nanosecond(ns).ok()?;
    let dt = ts.to_zoned(jiff::tz::TimeZone::UTC).datetime();
    let frac = ticks.rem_euclid(10_000_000);
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        frac
    ))
}

/// Parse an RFC 3339 UTC time as the decoder renders it. Requires a `Z` suffix:
/// a value with any other offset, or none, is reported as invalid rather than
/// interpreted in some time zone.
pub fn parse_utc(s: &str) -> Result<i64, String> {
    if !s.ends_with('Z') {
        return Err("not a UTC (Z) timestamp".to_string());
    }
    let ts: jiff::Timestamp = s.parse().map_err(|e: jiff::Error| e.to_string())?;
    let ns = ts.as_nanosecond();
    if ns.rem_euclid(100) != 0 {
        return Err("finer than 100 ns".to_string());
    }
    Ok(ticks_from_timestamp(ts))
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TimeStatus {
    /// A real timestamp.
    Valid,
    /// The record carries no value for this time.
    Missing,
    /// A value is present but is not a usable timestamp (unparsable, out of
    /// range, or the all-zero FILETIME that means "unset").
    Invalid,
    /// A local wall-clock time that could not be converted to UTC (no time
    /// zone in the input); `raw` holds it and `reason` says why.
    Local,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimeField {
    pub status: TimeStatus,
    /// Canonical UTC rendering at full 100 ns precision; null unless valid.
    pub value: Option<String>,
    /// 100 ns ticks since 1601-01-01 UTC; null unless valid.
    pub filetime: Option<i64>,
    /// The value exactly as the decoder rendered it, when it differs from
    /// `value` or the time is invalid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Where the time comes from.
    pub field: &'static str,
    /// For a time the source wrote in local time: the wall-clock value and how
    /// it was converted (see `crate::localtime`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<crate::localtime::LocalTime>,
}

impl TimeField {
    pub fn from_ticks(ticks: i64, field: &'static str) -> TimeField {
        if ticks == 0 {
            return TimeField {
                status: TimeStatus::Invalid,
                value: None,
                filetime: None,
                raw: Some("0".into()),
                reason: Some("FILETIME is zero (unset)".into()),
                field,
                local: None,
            };
        }
        match format_ticks(ticks) {
            Some(v) => TimeField {
                status: TimeStatus::Valid,
                value: Some(v),
                filetime: Some(ticks),
                raw: None,
                reason: None,
                field,
                local: None,
            },
            None => TimeField {
                status: TimeStatus::Invalid,
                value: None,
                filetime: None,
                raw: Some(ticks.to_string()),
                reason: Some("FILETIME out of supported range".into()),
                field,
                local: None,
            },
        }
    }

    /// A raw FILETIME as stored on disk (unsigned). Zero is "unset" and values
    /// above `i64::MAX` or past year 9999 are invalid; both keep `raw`.
    pub fn from_filetime(raw: u64, field: &'static str) -> TimeField {
        let mut f = match i64::try_from(raw) {
            Ok(t) => TimeField::from_ticks(t, field),
            Err(_) => TimeField {
                status: TimeStatus::Invalid,
                value: None,
                filetime: None,
                raw: None,
                reason: Some("FILETIME out of supported range".into()),
                field,
                local: None,
            },
        };
        if f.status == TimeStatus::Invalid {
            f.raw = Some(raw.to_string());
        }
        f
    }

    /// A wall-clock time (ticks counted as if the wall clock were UTC),
    /// converted with the input's time zone when there is one.
    pub fn from_local(
        local_ticks: i64,
        field: &'static str,
        zone: &Result<crate::localtime::Zone, String>,
    ) -> TimeField {
        let Some(wall) = crate::localtime::wall_clock(local_ticks) else {
            return TimeField {
                status: TimeStatus::Invalid,
                value: None,
                filetime: None,
                raw: Some(local_ticks.to_string()),
                reason: Some("local time out of supported range".into()),
                field,
                local: None,
            };
        };
        let unconverted = |why: String| TimeField {
            status: TimeStatus::Local,
            value: None,
            filetime: None,
            raw: Some(wall.clone()),
            reason: Some(format!("local time, not converted to UTC: {why}")),
            field,
            local: Some(crate::localtime::LocalTime {
                wall_clock: wall.clone(),
                utc_offset: None,
                daylight_saving: None,
                zone: None,
                note: None,
            }),
        };
        let z = match zone {
            Ok(z) => z,
            Err(why) => return unconverted(why.clone()),
        };
        let c = match z.to_utc(local_ticks) {
            Ok(c) => c,
            Err(why) => return unconverted(why),
        };
        let mut f = TimeField::from_ticks(c.utc_ticks, field);
        if f.status != TimeStatus::Valid {
            return unconverted("the converted time is out of supported range".into());
        }
        f.raw = Some(wall.clone());
        f.local = Some(crate::localtime::LocalTime {
            wall_clock: wall,
            utc_offset: Some(crate::localtime::offset_text(c.offset_minutes)),
            daylight_saving: Some(c.daylight),
            zone: Some(z.name.clone()),
            note: c.note,
        });
        f
    }

    /// The value is absent by design (for example a record type without a time).
    pub fn missing(reason: &str, field: &'static str) -> TimeField {
        TimeField {
            status: TimeStatus::Missing,
            value: None,
            filetime: None,
            raw: None,
            reason: Some(reason.to_string()),
            field,
            local: None,
        }
    }

    pub fn from_rendered(raw: Option<&str>, field: &'static str) -> TimeField {
        let raw = match raw {
            None => {
                return TimeField {
                    status: TimeStatus::Missing,
                    value: None,
                    filetime: None,
                    raw: None,
                    reason: None,
                    field,
                    local: None,
                }
            }
            Some("") => {
                return TimeField {
                    status: TimeStatus::Missing,
                    value: None,
                    filetime: None,
                    raw: Some(String::new()),
                    reason: Some("empty value".into()),
                    field,
                    local: None,
                }
            }
            Some(r) => r,
        };
        match parse_utc(raw) {
            Ok(ticks) => {
                let mut f = TimeField::from_ticks(ticks, field);
                if f.status == TimeStatus::Valid && f.value.as_deref() != Some(raw) {
                    f.raw = Some(raw.to_string());
                }
                if f.status == TimeStatus::Invalid {
                    f.raw = Some(raw.to_string());
                }
                f
            }
            Err(reason) => TimeField {
                status: TimeStatus::Invalid,
                value: None,
                filetime: None,
                raw: Some(raw.to_string()),
                reason: Some(reason),
                field,
                local: None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_keeps_100ns() {
        let t = parse_utc("2016-07-08T18:12:51.6816408Z").unwrap();
        assert_eq!(t, 131124751716816408);
        assert_eq!(format_ticks(t).unwrap(), "2016-07-08T18:12:51.6816408Z");
    }

    #[test]
    fn epoch_and_pre_1970() {
        assert_eq!(
            format_ticks(FILETIME_UNIX_DIFF_TICKS).unwrap(),
            "1970-01-01T00:00:00.0000000Z"
        );
        assert_eq!(format_ticks(1).unwrap(), "1601-01-01T00:00:00.0000001Z");
    }

    #[test]
    fn rejects_non_utc_and_garbage() {
        assert!(parse_utc("2016-07-08T18:12:51.6816408+02:00").is_err());
        assert!(parse_utc("2016-07-08 18:12:51").is_err());
        assert!(parse_utc("SysTimeParsingError").is_err());
        assert!(parse_utc("2016-07-08T18:12:51.123456789Z").is_err());
    }

    #[test]
    fn statuses() {
        assert_eq!(
            TimeField::from_rendered(None, "x").status,
            TimeStatus::Missing
        );
        assert_eq!(
            TimeField::from_rendered(Some(""), "x").status,
            TimeStatus::Missing
        );
        assert_eq!(
            TimeField::from_rendered(Some("nope"), "x").status,
            TimeStatus::Invalid
        );
        assert_eq!(TimeField::from_ticks(0, "x").status, TimeStatus::Invalid);
        let v = TimeField::from_rendered(Some("2016-07-08T18:12:51.68Z"), "x");
        assert_eq!(v.status, TimeStatus::Valid);
        assert_eq!(v.value.as_deref(), Some("2016-07-08T18:12:51.6800000Z"));
        assert_eq!(v.raw.as_deref(), Some("2016-07-08T18:12:51.68Z"));
        let u = TimeField::from_filetime(u64::MAX, "x");
        assert_eq!(
            (u.status, u.raw.as_deref()),
            (TimeStatus::Invalid, Some("18446744073709551615"))
        );
        let z = TimeField::from_filetime(0, "x");
        assert_eq!(
            (z.status, z.raw.as_deref()),
            (TimeStatus::Invalid, Some("0"))
        );
        let v = TimeField::from_filetime(131124751716816408, "x");
        assert_eq!(v.value.as_deref(), Some("2016-07-08T18:12:51.6816408Z"));
        assert_eq!(v.raw, None);
        // FILETIME maximum is far past year 9999: reported invalid, not clamped
        assert_eq!(
            TimeField::from_ticks(i64::MAX, "x").status,
            TimeStatus::Invalid
        );
    }
}
