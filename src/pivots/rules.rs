//! The pivot rule set: a declarative JSON file (`rules.json`, compiled into the
//! binary) and the code that evaluates one rule against one timeline event.
//!
//! The rule semantics are kept small on purpose so that an independent checker
//! (`tools/verify_pivots.py`) can implement them again from the documentation in
//! `docs/pivots.md` and compare every row:
//!
//! - A rule applies to one artifact type (`source.artifact` of the event).
//! - For `evtx` rules, `provider` and `channel` are compared with the event's
//!   `System/Provider/@Name` and `System/Channel`, ASCII case-insensitively.
//!   An event that passes both is a *candidate* of the rule (its log was
//!   collected). `event_id` is compared exactly with `System/EventID` text.
//!   An empty list means "any".
//! - Every condition in `where` must hold (AND). A condition holds when any
//!   value of its field satisfies any of its values (OR); `negate` inverts the
//!   result, so a negated condition on a missing field holds.
//! - Text comparisons fold ASCII letters only (`A`-`Z` to `a`-`z`).

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::discover::hex;

pub const RULES_JSON: &str = include_str!("rules.json");
pub const RULES_SCHEMA: &str = "wlp.pivot-rules/1";

/// The six pivots, in output order.
pub const PIVOT_NAMES: [&str; 6] = [
    "execution",
    "logon",
    "persistence",
    "lateral_movement",
    "powershell",
    "network",
];

const ARTIFACTS: [&str; 15] = [
    "evtx",
    "mft",
    "usn",
    "registry_hive",
    "prefetch",
    "lnk",
    "jump_list",
    "recycle_bin",
    "pca",
    "powershell_transcript",
    "firewall_log",
    "chromium_history",
    "firefox_places",
    "firefox_downloads",
    "srum",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PivotDef {
    pub name: String,
    pub title: String,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub title: String,
    pub url: String,
    /// What the reference was used for, and any limits of what it says.
    pub used_for: String,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Equals,
    StartsWith,
    EndsWith,
    Contains,
    /// `\`-separated path ends with the value (which starts with `\`), or equals
    /// the value without its leading `\` (a path rooted at a hive root key).
    PathSuffix,
    /// `PathSuffix`, or the path continues below the value: it contains
    /// `value + "\"`, or starts with that when the value's leading `\` is removed.
    PathWithin,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cond {
    pub field: String,
    pub op: Op,
    pub values: Vec<String>,
    #[serde(default)]
    pub negate: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub pivot: String,
    pub title: String,
    pub artifact: String,
    #[serde(default)]
    pub provider: Vec<String>,
    #[serde(default)]
    pub channel: Vec<String>,
    #[serde(default)]
    pub event_id: Vec<String>,
    #[serde(default, rename = "where")]
    pub conditions: Vec<Cond>,
    /// Fields copied onto each row, for review without opening the timeline.
    pub fields: Vec<String>,
    pub refs: Vec<String>,
    /// Caveats an analyst should know (audit policy needed, noise, limits).
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    schema: String,
    version: String,
    pivots: Vec<PivotDef>,
    references: BTreeMap<String, Reference>,
    rules: Vec<Rule>,
}

#[derive(Debug, Clone)]
pub struct RuleSet {
    pub version: String,
    pub sha256: String,
    pub pivots: Vec<PivotDef>,
    pub references: BTreeMap<String, Reference>,
    pub rules: Vec<Rule>,
}

pub fn fold(s: &str) -> String {
    s.to_ascii_lowercase()
}

impl RuleSet {
    /// The rule set compiled into this binary.
    pub fn builtin() -> Result<RuleSet, String> {
        RuleSet::parse(RULES_JSON)
    }

    pub fn parse(text: &str) -> Result<RuleSet, String> {
        let f: RuleFile =
            serde_json::from_str(text).map_err(|e| format!("pivot rules: not valid: {e}"))?;
        if f.schema != RULES_SCHEMA {
            return Err(format!("pivot rules: schema {:?}", f.schema));
        }
        let names: Vec<&str> = f.pivots.iter().map(|p| p.name.as_str()).collect();
        if names != PIVOT_NAMES {
            return Err(format!(
                "pivot rules: pivots must be {PIVOT_NAMES:?}, got {names:?}"
            ));
        }
        let mut ids = BTreeSet::new();
        let mut used_refs = BTreeSet::new();
        for r in &f.rules {
            let bad = |m: &str| Err(format!("pivot rule {}: {m}", r.id));
            if !ids.insert(r.id.as_str()) {
                return bad("duplicate id");
            }
            if !r.id.starts_with(&format!("{}.", r.pivot)) {
                return bad("id must start with its pivot name and a dot");
            }
            if !PIVOT_NAMES.contains(&r.pivot.as_str()) {
                return bad("unknown pivot");
            }
            if !ARTIFACTS.contains(&r.artifact.as_str()) {
                return bad("unknown artifact");
            }
            let evtx = r.artifact == "evtx";
            if evtx && (r.provider.is_empty() || r.channel.is_empty()) {
                return bad("an evtx rule needs provider and channel");
            }
            if !evtx && (!r.provider.is_empty() || !r.channel.is_empty() || !r.event_id.is_empty())
            {
                return bad("provider/channel/event_id apply to evtx rules only");
            }
            if r.event_id.iter().any(|e| e.parse::<u16>().is_err()) {
                return bad("event_id must be decimal 0..65535");
            }
            if !evtx && r.conditions.is_empty() {
                return bad("a non-evtx rule needs at least one condition");
            }
            for c in &r.conditions {
                if c.values.is_empty() {
                    return bad("condition without values");
                }
                if let Err(e) = check_field(&c.field, evtx) {
                    return bad(&e);
                }
                if matches!(c.op, Op::PathSuffix | Op::PathWithin)
                    && c.values.iter().any(|v| !v.starts_with('\\') || v.len() < 2)
                {
                    return bad("path_suffix/path_within values must start with \\");
                }
            }
            if r.fields.is_empty() {
                return bad("no fields");
            }
            let mut labels = BTreeSet::new();
            for fl in &r.fields {
                if let Err(e) = check_field(fl, evtx) {
                    return bad(&e);
                }
                if !labels.insert(field_label(fl)) {
                    return bad("two fields have the same label");
                }
            }
            if r.refs.is_empty() {
                return bad("no reference");
            }
            for rf in &r.refs {
                if !f.references.contains_key(rf) {
                    return bad(&format!("unknown reference {rf}"));
                }
                used_refs.insert(rf.as_str());
            }
        }
        for k in f.references.keys() {
            if !used_refs.contains(k.as_str()) {
                return Err(format!("pivot rules: reference {k} is not used"));
            }
        }
        for p in PIVOT_NAMES {
            if !f.rules.iter().any(|r| r.pivot == p) {
                return Err(format!("pivot rules: pivot {p} has no rule"));
            }
        }
        Ok(RuleSet {
            version: f.version,
            sha256: hex(&Sha256::digest(text.as_bytes())),
            pivots: f.pivots,
            references: f.references,
            rules: f.rules,
        })
    }
}

fn check_field(f: &str, evtx: bool) -> Result<(), String> {
    if let Some(p) = f.strip_prefix('/') {
        if p.is_empty() {
            return Err("empty JSON pointer".into());
        }
        Ok(())
    } else if !evtx {
        Err(format!(
            "field {f:?}: non-evtx rules name fields by JSON pointer"
        ))
    } else if let Some(n) = f.strip_prefix('#') {
        match n.parse::<usize>() {
            Ok(i) if i >= 1 => Ok(()),
            _ => Err(format!("field {f:?}: #N needs N >= 1")),
        }
    } else if f.is_empty() || f.contains('/') {
        Err(format!("field {f:?}: bad payload name"))
    } else {
        Ok(())
    }
}

/// The key a field is shown under on a pivot row: the payload name, `#N` as
/// given, or the last segment of a JSON pointer.
pub fn field_label(f: &str) -> &str {
    if f.starts_with('/') {
        f.rsplit('/').next().unwrap_or(f)
    } else {
        f
    }
}

/// Values of one field of a timeline event, in document order.
///
/// - `/a/b`: JSON pointer into the event line. A string gives itself, a number
///   or boolean its JSON text, an array each such element; anything else
///   (missing, null, object) gives nothing.
/// - `#N`: the Nth entry (from 1) of `event.payload`.
/// - `Name`: every `event.payload` entry whose `name` is `Name`, and every
///   unnamed entry whose path's last segment is `Name` (UserData elements and
///   unnamed `EventData/Data`).
pub fn field_values(v: &Value, field: &str) -> Vec<String> {
    fn scalar(x: &Value) -> Option<String> {
        match x {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }
    if field.starts_with('/') {
        return match v.pointer(field) {
            Some(Value::Array(a)) => a.iter().filter_map(scalar).collect(),
            Some(x) => scalar(x).into_iter().collect(),
            None => Vec::new(),
        };
    }
    let payload = match v["event"]["payload"].as_array() {
        Some(p) => p,
        None => return Vec::new(),
    };
    if let Some(n) = field.strip_prefix('#') {
        let i: usize = n.parse().unwrap_or(0);
        return payload
            .get(i.wrapping_sub(1))
            .and_then(|e| e["value"].as_str())
            .map(|s| vec![s.to_string()])
            .unwrap_or_default();
    }
    payload
        .iter()
        .filter(|e| match e["name"].as_str() {
            Some(n) => n == field,
            None => e["path"]
                .as_str()
                .and_then(|p| p.rsplit('/').next())
                .is_some_and(|last| last == field),
        })
        .filter_map(|e| e["value"].as_str().map(str::to_string))
        .collect()
}

fn op_holds(op: Op, s: &str, v: &str) -> bool {
    match op {
        Op::Equals => s == v,
        Op::StartsWith => s.starts_with(v),
        Op::EndsWith => s.ends_with(v),
        Op::Contains => s.contains(v),
        Op::PathSuffix => s.ends_with(v) || s == &v[1..],
        Op::PathWithin => {
            op_holds(Op::PathSuffix, s, v)
                || s.contains(&format!("{v}\\"))
                || s.starts_with(&format!("{}\\", &v[1..]))
        }
    }
}

impl Cond {
    pub fn holds(&self, ev: &Value) -> bool {
        let vals = field_values(ev, &self.field);
        let any = vals.iter().any(|s| {
            let s = fold(s);
            self.values.iter().any(|v| op_holds(self.op, &s, &fold(v)))
        });
        any != self.negate
    }
}

/// What the rule says about one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Not from the rule's artifact type or log.
    NotCandidate,
    /// From the rule's log, but the event ID or a condition does not match.
    Candidate,
    Match,
}

/// The parts of an event line a rule looks at, extracted once per line.
pub struct EventView<'a> {
    pub line: &'a Value,
    pub artifact: &'a str,
    pub provider: String,
    pub channel: String,
    pub event_id: &'a str,
}

impl<'a> EventView<'a> {
    pub fn new(line: &'a Value) -> EventView<'a> {
        EventView {
            line,
            artifact: line["source"]["artifact"].as_str().unwrap_or(""),
            provider: fold(line["event"]["provider"].as_str().unwrap_or("")),
            channel: fold(line["event"]["channel"].as_str().unwrap_or("")),
            event_id: line["event"]["event_id"].as_str().unwrap_or(""),
        }
    }
}

impl Rule {
    pub fn evaluate(&self, e: &EventView) -> Verdict {
        if e.artifact != self.artifact {
            return Verdict::NotCandidate;
        }
        if self.artifact == "evtx" {
            // A record without a provider or channel is never a candidate.
            if e.provider.is_empty() || !self.provider.iter().any(|p| fold(p) == e.provider) {
                return Verdict::NotCandidate;
            }
            if e.channel.is_empty() || !self.channel.iter().any(|c| fold(c) == e.channel) {
                return Verdict::NotCandidate;
            }
            if !self.event_id.is_empty() && !self.event_id.iter().any(|i| i == e.event_id) {
                return Verdict::Candidate;
            }
        }
        if self.conditions.iter().all(|c| c.holds(e.line)) {
            Verdict::Match
        } else {
            Verdict::Candidate
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_are_valid() {
        let rs = RuleSet::builtin().unwrap();
        assert!(rs.rules.len() >= 30);
        assert_eq!(rs.sha256.len(), 64);
    }

    #[test]
    fn path_ops() {
        let ps = |s, v| op_holds(Op::PathSuffix, s, v);
        let pw = |s, v| op_holds(Op::PathWithin, s, v);
        assert!(ps(
            r"software\microsoft\windows\currentversion\run",
            r"\microsoft\windows\currentversion\run"
        ));
        assert!(ps(
            r"microsoft\windows\currentversion\run",
            r"\microsoft\windows\currentversion\run"
        ));
        assert!(!ps(
            r"xmicrosoft\windows\currentversion\run",
            r"\microsoft\windows\currentversion\run"
        ));
        assert!(!ps(
            r"microsoft\windows\currentversion\runonce",
            r"\microsoft\windows\currentversion\run"
        ));
        assert!(pw(
            r"hklm\software\microsoft\windows\currentversion\run\evil",
            r"\currentversion\run"
        ));
        assert!(pw(
            r"hklm\software\microsoft\windows\currentversion\run",
            r"\currentversion\run"
        ));
        assert!(!pw(
            r"hklm\software\microsoft\windows\currentversion\runtime\x",
            r"\currentversion\run"
        ));
        assert!(pw(r"windows\prefetch\a.pf", r"\windows\prefetch"));
        assert!(!pw(r"windows\prefetchx\a.pf", r"\windows\prefetch"));
    }

    #[test]
    fn field_values_by_name_index_and_pointer() {
        let v: Value = serde_json::from_str(
            r#"{"event":{"payload":[
                {"path":"EventData/Data","name":"A","value":"1"},
                {"path":"EventData/Data","name":"A","value":"2"},
                {"path":"EventData/Data","name":null,"value":"u"},
                {"path":"UserData/EventXML/Address","name":null,"value":"10.0.0.1"}]},
               "usn":{"reasons":["FILE_CREATE","CLOSE"],"n":5}}"#,
        )
        .unwrap();
        assert_eq!(field_values(&v, "A"), ["1", "2"]);
        assert_eq!(field_values(&v, "Data"), ["u"]);
        assert_eq!(field_values(&v, "Address"), ["10.0.0.1"]);
        assert_eq!(field_values(&v, "#3"), ["u"]);
        assert!(field_values(&v, "#9").is_empty());
        assert_eq!(field_values(&v, "/usn/reasons"), ["FILE_CREATE", "CLOSE"]);
        assert_eq!(field_values(&v, "/usn/n"), ["5"]);
        assert!(field_values(&v, "/usn/none").is_empty());
    }
}
