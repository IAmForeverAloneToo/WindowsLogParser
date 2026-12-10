//! Local wall-clock times (SetupAPI logs, the Windows Firewall log,
//! PowerShell transcripts) converted to UTC with the time zone recorded in the
//! same collection's SYSTEM hive (`TimeZoneInformation`, see
//! [`crate::registry::timezone`]). The analysis host's zone is never used and
//! no zone is guessed: without a derived zone the time stays a local time.
//!
//! The rule is the one `TimeZoneInformation` holds when the hive was
//! collected. Microsoft's TIME_ZONE_INFORMATION documentation defines it:
//! UTC = local time + bias, with Bias + StandardBias in standard time and
//! Bias + DaylightBias in daylight saving time; DaylightDate is the local
//! (standard) time daylight saving time begins and StandardDate the local
//! (daylight) time it ends, as an annual "nth weekday of the month" rule when
//! the year is 0. Years in which the zone followed another rule (for example
//! US zones before 2007) are converted with the collected rule; the
//! `Time Zones\...\Dynamic DST` history in SOFTWARE is not read. The hour
//! skipped when daylight saving time starts and the hour repeated when it ends
//! are converted and carry a note.

use jiff::civil::{Date, DateTime, Time, Weekday};
use serde::Serialize;

use crate::registry::timezone::EvidenceTimeZone;
use crate::timefmt::FILETIME_UNIX_DIFF_TICKS;

const TICKS_PER_MINUTE: i64 = 600_000_000;

/// A TIME_FIELDS transition: (year, month, day, hour, minute, second, ms, weekday).
type Fields = [u16; 8];

/// The collection's time zone, ready to convert with.
#[derive(Debug, Clone)]
pub struct Zone {
    bias: i32,
    standard_bias: i32,
    daylight_bias: i32,
    /// (DaylightStart, StandardStart) when the zone has daylight saving time.
    rule: Option<(Fields, Fields)>,
    /// TimeZoneKeyName (or StandardName), for the record on each event.
    pub name: String,
    /// The SYSTEM hive(s) it comes from.
    pub sources: Vec<String>,
}

/// Where a converted local time came from, kept on the event.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LocalTime {
    /// The wall-clock time as the log wrote it, `YYYY-MM-DDTHH:MM:SS.fffffff`.
    pub wall_clock: String,
    /// The offset applied (east of UTC), when converted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utc_offset: Option<String>,
    /// Whether daylight saving time applied, when converted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daylight_saving: Option<bool>,
    /// The time zone used, when converted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A local time converted to UTC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Converted {
    pub utc_ticks: i64,
    pub offset_minutes: i32,
    pub daylight: bool,
    pub note: Option<String>,
}

fn fields_from_hex(hex: &str) -> Option<Fields> {
    if hex.len() != 32 {
        return None;
    }
    let b: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16))
        .collect::<Result<_, _>>()
        .ok()?;
    let mut f = [0u16; 8];
    for (i, v) in f.iter_mut().enumerate() {
        *v = u16::from_le_bytes([b[2 * i], b[2 * i + 1]]);
    }
    Some(f)
}

impl Zone {
    /// The zone of an evidence instance, or why there is none to use.
    pub fn from_evidence(tz: &EvidenceTimeZone) -> Result<Zone, String> {
        match tz.status {
            "derived" => {}
            "conflicting" => {
                return Err("the SYSTEM hives in this input record different time zones".into())
            }
            "incomplete" => {
                return Err(
                    "a SYSTEM hive was found, but no UTC offset could be derived from it".into(),
                )
            }
            _ => return Err("no SYSTEM hive with time-zone settings in this input".into()),
        }
        let s = tz
            .settings
            .as_ref()
            .ok_or("the time zone has no settings")?;
        let bias = s.bias_minutes.ok_or("Bias is missing")?;
        let rule = match (&s.daylight_start, &s.standard_start) {
            (Some(d), Some(st)) if d.kind != "none" && st.kind != "none" => Some((
                fields_from_hex(&d.raw_hex).ok_or("DaylightStart is unreadable")?,
                fields_from_hex(&st.raw_hex).ok_or("StandardStart is unreadable")?,
            )),
            _ => None,
        };
        let name = s
            .time_zone_key_name
            .clone()
            .or_else(|| s.standard_name.clone())
            .unwrap_or_else(|| "(unnamed)".into());
        Ok(Zone {
            bias,
            standard_bias: s.standard_bias_minutes.unwrap_or(0),
            daylight_bias: s.daylight_bias_minutes.unwrap_or(0),
            rule,
            name,
            sources: tz
                .sources
                .iter()
                .filter(|h| h.status == "derived")
                .map(|h| h.relative_path.clone())
                .collect(),
        })
    }

    /// A zone from raw values, for tests.
    pub fn new(
        bias: i32,
        standard_bias: i32,
        daylight_bias: i32,
        rule: Option<(Fields, Fields)>,
        name: &str,
    ) -> Zone {
        Zone {
            bias,
            standard_bias,
            daylight_bias,
            rule,
            name: name.into(),
            sources: Vec::new(),
        }
    }

    fn standard_offset(&self) -> i32 {
        -(self.bias + self.standard_bias)
    }

    fn daylight_offset(&self) -> i32 {
        -(self.bias + self.daylight_bias)
    }

    /// Convert a wall-clock time, given as ticks counted as if the wall clock
    /// were UTC.
    pub fn to_utc(&self, local_ticks: i64) -> Result<Converted, String> {
        let local = civil(local_ticks).ok_or("the local time is out of range")?;
        let std = self.standard_offset();
        let mut daylight = false;
        let mut note = None;
        if let Some((dl, st)) = self.rule {
            let year = local.year();
            let d = transition(&dl, year)?;
            let s = transition(&st, year)?;
            daylight = if d < s {
                d <= local && local < s
            } else {
                local >= d || local < s
            };
            let delta = i64::from(self.daylight_offset() - std);
            if delta > 0 {
                let span = jiff::SignedDuration::from_mins(delta);
                if local >= d && local < d.checked_add(span).map_err(|e| e.to_string())? {
                    note = Some(format!(
                        "this local time does not exist in {}: the clock skips it when daylight saving time starts; converted with the daylight offset",
                        self.name
                    ));
                } else if local < s && local >= s.checked_sub(span).map_err(|e| e.to_string())? {
                    note = Some(format!(
                        "this local time occurs twice in {}, when daylight saving time ends; converted as the first (daylight) occurrence, the second is {delta} minutes later",
                        self.name
                    ));
                }
            }
        }
        let offset = if daylight {
            self.daylight_offset()
        } else {
            std
        };
        Ok(Converted {
            utc_ticks: local_ticks - i64::from(offset) * TICKS_PER_MINUTE,
            offset_minutes: offset,
            daylight,
            note,
        })
    }
}

/// The civil date and time of ticks counted from 1601 as if UTC.
fn civil(ticks: i64) -> Option<DateTime> {
    let ns = (i128::from(ticks) - i128::from(FILETIME_UNIX_DIFF_TICKS)) * 100;
    let ts = jiff::Timestamp::from_nanosecond(ns).ok()?;
    Some(ts.to_zoned(jiff::tz::TimeZone::UTC).datetime())
}

/// `YYYY-MM-DDTHH:MM:SS.fffffff` of local ticks.
pub fn wall_clock(ticks: i64) -> Option<String> {
    crate::timefmt::format_ticks(ticks).map(|s| s.trim_end_matches('Z').to_string())
}

/// When a transition rule falls in `year`, as a local civil time.
fn transition(f: &Fields, year: i16) -> Result<DateTime, String> {
    let [y, month, day, hour, minute, second, ms, weekday] = *f;
    let time = Time::new(
        hour as i8,
        minute as i8,
        second as i8,
        i32::from(ms) * 1_000_000,
    )
    .map_err(|e| format!("transition time out of range: {e}"))?;
    let date = if y == 0 {
        let wd = match weekday {
            0 => Weekday::Sunday,
            1 => Weekday::Monday,
            2 => Weekday::Tuesday,
            3 => Weekday::Wednesday,
            4 => Weekday::Thursday,
            5 => Weekday::Friday,
            6 => Weekday::Saturday,
            _ => return Err(format!("transition weekday {weekday} out of range")),
        };
        let first = Date::new(year, month as i8, 1).map_err(|e| e.to_string())?;
        let nth: i8 = if day >= 5 { -1 } else { day as i8 };
        first
            .nth_weekday_of_month(nth, wd)
            .map_err(|e| e.to_string())?
    } else if i32::from(y) == i32::from(year) {
        Date::new(year, month as i8, day as i8).map_err(|e| e.to_string())?
    } else {
        return Err(format!(
            "the time zone's daylight saving rule is for {y} only, and this time is in {year}"
        ));
    };
    Ok(date.to_datetime(time))
}

/// `+HH:MM` / `-HH:MM`.
pub fn offset_text(minutes_east: i32) -> String {
    crate::registry::timezone::offset_string(i64::from(minutes_east))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticks(s: &str) -> i64 {
        crate::timefmt::parse_utc(s).unwrap()
    }

    /// US Eastern as Windows records it: Bias 300, DaylightBias -60, daylight
    /// from the second Sunday of March 02:00, standard from the first Sunday
    /// of November 02:00.
    fn eastern() -> Zone {
        Zone::new(
            300,
            0,
            -60,
            Some(([0, 3, 2, 2, 0, 0, 0, 0], [0, 11, 1, 2, 0, 0, 0, 0])),
            "Eastern Standard Time",
        )
    }

    fn utc_of(z: &Zone, local: &str) -> (String, i32, Option<String>) {
        let c = z.to_utc(ticks(local)).unwrap();
        (
            crate::timefmt::format_ticks(c.utc_ticks).unwrap(),
            c.offset_minutes,
            c.note,
        )
    }

    #[test]
    fn eastern_winter_and_summer() {
        let z = eastern();
        let (u, o, n) = utc_of(&z, "2016-01-13T16:50:34.0000000Z");
        assert_eq!(
            (u.as_str(), o, n),
            ("2016-01-13T21:50:34.0000000Z", -300, None)
        );
        let (u, o, n) = utc_of(&z, "2016-07-04T12:00:00.0000000Z");
        assert_eq!(
            (u.as_str(), o, n),
            ("2016-07-04T16:00:00.0000000Z", -240, None)
        );
    }

    #[test]
    fn eastern_transitions_2016() {
        // 2016: DST from 13 March 02:00 to 6 November 02:00.
        let z = eastern();
        assert_eq!(utc_of(&z, "2016-03-13T01:59:59.0000000Z").1, -300);
        let (u, o, n) = utc_of(&z, "2016-03-13T02:30:00.0000000Z");
        assert_eq!((u.as_str(), o), ("2016-03-13T06:30:00.0000000Z", -240));
        assert!(n.unwrap().contains("does not exist"));
        assert_eq!(utc_of(&z, "2016-03-13T03:00:00.0000000Z").2, None);
        let (u, o, n) = utc_of(&z, "2016-11-06T01:30:00.0000000Z");
        assert_eq!((u.as_str(), o), ("2016-11-06T05:30:00.0000000Z", -240));
        assert!(n.unwrap().contains("occurs twice"));
        assert_eq!(utc_of(&z, "2016-11-06T00:59:59.0000000Z").2, None);
        assert_eq!(utc_of(&z, "2016-11-06T02:00:00.0000000Z").1, -300);
    }

    #[test]
    fn southern_hemisphere_and_no_dst() {
        // AUS Eastern: Bias -600, daylight from the first Sunday of October
        // 02:00 to the first Sunday of April 03:00.
        let z = Zone::new(
            -600,
            0,
            -60,
            Some(([0, 10, 1, 2, 0, 0, 0, 0], [0, 4, 1, 3, 0, 0, 0, 0])),
            "AUS Eastern Standard Time",
        );
        assert_eq!(
            utc_of(&z, "2020-01-15T12:00:00.0000000Z"),
            ("2020-01-15T01:00:00.0000000Z".into(), 660, None)
        );
        assert_eq!(
            utc_of(&z, "2020-06-15T12:00:00.0000000Z"),
            ("2020-06-15T02:00:00.0000000Z".into(), 600, None)
        );
        let none = Zone::new(-330, 0, -60, None, "India Standard Time");
        assert_eq!(
            utc_of(&none, "2020-06-15T12:00:00.0000000Z"),
            ("2020-06-15T06:30:00.0000000Z".into(), 330, None)
        );
    }

    #[test]
    fn last_weekday_rule() {
        // W. Europe: last Sunday of March 02:00 to last Sunday of October 03:00.
        let z = Zone::new(
            -60,
            0,
            -60,
            Some(([0, 3, 5, 2, 0, 0, 0, 0], [0, 10, 5, 3, 0, 0, 0, 0])),
            "W. Europe Standard Time",
        );
        // 2021: 28 March and 31 October.
        assert_eq!(utc_of(&z, "2021-03-28T01:59:00.0000000Z").1, 60);
        assert_eq!(utc_of(&z, "2021-03-28T03:00:00.0000000Z").1, 120);
        assert_eq!(utc_of(&z, "2021-10-31T03:00:00.0000000Z").1, 60);
        assert!(utc_of(&z, "2021-10-31T02:30:00.0000000Z")
            .2
            .unwrap()
            .contains("occurs twice"));
    }

    #[test]
    fn fixed_date_rule_applies_to_its_year_only() {
        let z = Zone::new(
            300,
            0,
            -60,
            Some(([2016, 3, 13, 2, 0, 0, 0, 0], [2016, 11, 6, 2, 0, 0, 0, 0])),
            "x",
        );
        assert_eq!(utc_of(&z, "2016-07-01T00:00:00.0000000Z").1, -240);
        assert!(z.to_utc(ticks("2017-07-01T00:00:00.0000000Z")).is_err());
    }
}
