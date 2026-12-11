//! The fields of one timeline event as Sigma rules name them.
//!
//! Field names follow the Sigma specification ("Field Usage", item 3):
//! - `System` elements are fields by their element name (`EventID`,
//!   `Channel`, `Computer`), and their attributes are the element name and the
//!   attribute name joined with `_` (`Provider_Name`, `Execution_ProcessID`,
//!   `Security_UserID`, `TimeCreated_SystemTime`);
//! - an `EventData/Data` value is the field its `Name` attribute names;
//! - an `EventData/Data` value without a name is the field `Data` (repeated
//!   values stay separate), which is how SigmaHQ's rules for classic
//!   application logs address them;
//! - every other `EventData` or `UserData` leaf is the field its element name
//!   names (`UserData/LogFileCleared/SubjectUserName` is `SubjectUserName`).
//!
//! Field names are matched case-insensitively (SQLite column names, which
//! Zircolite and pySigma's SQLite backend use, are case-insensitive too). A
//! field can hold several values; a rule value matches when any of them does.

use std::collections::HashMap;

use serde_json::Value;

use super::value::fold;

pub struct Event {
    /// (as written, folded)
    vals: Vec<(String, String)>,
    /// folded field name -> indexes into `vals`
    idx: HashMap<String, Vec<u32>>,
    pub channel: String,
    pub event_id: String,
}

impl Event {
    /// The Sigma view of a timeline line; `None` unless it is an `evtx` event.
    pub fn from_line(line: &Value) -> Option<Event> {
        if line["source"]["artifact"] != "evtx" {
            return None;
        }
        let ev = &line["event"];
        let mut e = Event {
            vals: Vec::new(),
            idx: HashMap::new(),
            channel: String::new(),
            event_id: String::new(),
        };
        if let Some(els) = ev["elements"].as_array() {
            for el in els {
                let (Some(path), Some(text)) = (el[0].as_str(), el[2].as_str()) else {
                    continue;
                };
                let Some(name) = path.strip_prefix("Event/System/") else {
                    continue;
                };
                if name.contains('/') {
                    continue;
                }
                let attrs = el[1].as_object();
                if !text.is_empty() || attrs.is_none_or(|a| a.is_empty()) {
                    e.add(name, text);
                }
                if let Some(a) = attrs {
                    for (k, v) in a {
                        if let Some(v) = v.as_str() {
                            e.add(&format!("{name}_{k}"), v);
                        }
                    }
                }
            }
        }
        if let Some(p) = ev["payload"].as_array() {
            for v in p {
                let path = v["path"].as_str().unwrap_or("");
                let value = v["value"].as_str().unwrap_or("");
                let name = match v["name"].as_str() {
                    Some(n) => n,
                    None if path == "EventData/Data" => "Data",
                    None => path.rsplit('/').next().unwrap_or(path),
                };
                e.add(name, value);
            }
        }
        e.channel = e.first("channel").unwrap_or("").to_string();
        e.event_id = e.first("eventid").unwrap_or("").trim().to_string();
        Some(e)
    }

    /// For tests and the keyword search: an event from (field, value) pairs.
    pub fn from_pairs(pairs: &[(&str, &str)]) -> Event {
        let mut e = Event {
            vals: Vec::new(),
            idx: HashMap::new(),
            channel: String::new(),
            event_id: String::new(),
        };
        for (k, v) in pairs {
            e.add(k, v);
        }
        e.channel = e.first("channel").unwrap_or("").to_string();
        e.event_id = e.first("eventid").unwrap_or("").trim().to_string();
        e
    }

    fn add(&mut self, name: &str, value: &str) {
        let k = self.vals.len() as u32;
        self.vals.push((value.to_string(), fold(value)));
        self.idx.entry(fold(name)).or_default().push(k);
    }

    fn first(&self, key: &str) -> Option<&str> {
        self.idx
            .get(key)
            .and_then(|v| v.first())
            .map(|&k| self.vals[k as usize].0.as_str())
    }

    /// Whether the event has the field (folded name), even with an empty value.
    pub fn has(&self, key: &str) -> bool {
        self.idx.contains_key(key)
    }

    /// The values of a field (folded name): (as written, folded).
    pub fn values<'a>(&'a self, key: &str) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        self.idx
            .get(key)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
            .iter()
            .map(|&k| {
                let (o, f) = &self.vals[k as usize];
                (o.as_str(), f.as_str())
            })
    }

    /// Every value of the event, for keyword searches.
    pub fn all_values(&self) -> impl Iterator<Item = (&str, &str)> {
        self.vals.iter().map(|(o, f)| (o.as_str(), f.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_from_a_timeline_line() {
        let line: Value = serde_json::from_str(
            r#"{"source":{"artifact":"evtx"},"event":{
              "elements":[["Event",{},""],["Event/System",{},""],
                ["Event/System/Provider",{"Name":"Microsoft-Windows-Sysmon","Guid":"{x}"},""],
                ["Event/System/EventID",{},"1"],["Event/System/Channel",{},"Microsoft-Windows-Sysmon/Operational"],
                ["Event/System/Execution",{"ProcessID":"4","ThreadID":"8"},""],
                ["Event/System/Security",{},""],
                ["Event/EventData",{},""],["Event/EventData/Data",{"Name":"Image"},"C:\\x.exe"]],
              "payload":[{"path":"EventData/Data","name":"Image","value":"C:\\x.exe"},
                         {"path":"EventData/Data","name":null,"value":"a"},
                         {"path":"EventData/Data","name":null,"value":"b"},
                         {"path":"UserData/LogFileCleared/SubjectUserName","name":null,"value":"bob"}]}}"#,
        )
        .unwrap();
        let e = Event::from_line(&line).unwrap();
        let get = |k: &str| e.values(k).map(|v| v.0.to_string()).collect::<Vec<_>>();
        assert_eq!(get("provider_name"), ["Microsoft-Windows-Sysmon"]);
        assert_eq!(get("execution_processid"), ["4"]);
        assert_eq!(get("image"), ["C:\\x.exe"]);
        assert_eq!(get("data"), ["a", "b"]);
        assert_eq!(get("subjectusername"), ["bob"]);
        assert!(e.has("security"));
        assert!(!e.has("provider"));
        assert_eq!(e.channel, "Microsoft-Windows-Sysmon/Operational");
        assert_eq!(e.event_id, "1");
        let mut other = line.clone();
        other["source"]["artifact"] = "mft".into();
        assert!(Event::from_line(&other).is_none());
    }
}
