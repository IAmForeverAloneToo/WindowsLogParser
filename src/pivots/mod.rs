//! Analyst pivots: six filtered views of `timeline.jsonl` (execution,
//! logon/authentication, persistence, lateral movement, PowerShell, network),
//! written as `pivots/<name>.jsonl` once the timeline is on disk and verified.
//!
//! A pivot row points back at its timeline line by number and SHA-256, and
//! carries the event's time, source and record locator unchanged, the IDs of
//! the rules that matched it, and a few fields named by the rules. Rules are
//! data (`rules.json`), each citing public references; see `docs/pivots.md`.
//!
//! Memory stays bounded: the timeline is read one line at a time, and rows
//! are written in timeline order as they are found, so nothing is sorted or
//! buffered beyond one line. Afterwards every pivot file is read back and
//! reconciled line by line against the timeline (see [`reconcile`]).

pub mod rules;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::discover::hex;
use crate::output::{self, OutFile, Written};
use rules::{field_label, field_values, EventView, RuleSet, Verdict, PIVOT_NAMES};

pub const PIVOT_SCHEMA: &str = "wlp.pivot/1";
pub const DIR: &str = "pivots";

/// Counts for one rule.
#[derive(Debug, Clone, Default, serde::Serialize, PartialEq, Eq)]
pub struct RuleCount {
    /// Timeline events the rule matched.
    pub matches: u64,
    /// Timeline events from the rule's artifact type and log (provider and
    /// channel), matched or not: 0 means the source was not in the timeline.
    pub candidates: u64,
}

#[derive(Debug, Clone, Default)]
pub struct PivotResult {
    pub rows: u64,
    pub by_rule: BTreeMap<String, RuleCount>,
    /// Rows per source ID.
    pub by_source: BTreeMap<String, u64>,
    pub written: Option<Written>,
}

pub struct Pivots {
    pub rules: RuleSet,
    pub timeline_lines: u64,
    /// In `PIVOT_NAMES` order.
    pub pivots: Vec<(&'static str, PivotResult)>,
}

impl Pivots {
    pub fn file_name(p: &str) -> String {
        format!("{DIR}/{p}.jsonl")
    }

    /// The manifest's `pivots` block.
    pub fn manifest(&self) -> Value {
        let mut ps = Map::new();
        for (name, r) in &self.pivots {
            ps.insert(
                name.to_string(),
                serde_json::json!({
                    "file": Pivots::file_name(name),
                    "rows": r.rows,
                    "rules": r.by_rule,
                    "rows_by_source": r.by_source,
                }),
            );
        }
        serde_json::json!({
            "note": "Each pivot is a filtered view of timeline.jsonl. A row is a lead for review, not a detection or verdict. A rule with 0 candidates had no event from its log or artifact in the timeline, so its 0 matches say nothing about activity.",
            "ruleset": {
                "schema": rules::RULES_SCHEMA,
                "version": self.rules.version,
                "sha256": self.rules.sha256,
                "rules": self.rules.rules.len(),
                "documentation": "docs/pivots.md",
            },
            "timeline_lines_read": self.timeline_lines,
            "pivots": ps,
        })
    }

    /// Output entries (`pivots/<name>.jsonl` -> lines, bytes, SHA-256).
    pub fn outputs(&self) -> Vec<(String, Written)> {
        self.pivots
            .iter()
            .filter_map(|(n, r)| r.written.clone().map(|w| (Pivots::file_name(n), w)))
            .collect()
    }
}

/// Rule IDs that matched one event, per pivot (index into `PIVOT_NAMES`).
pub fn classify(rs: &RuleSet, line: &Value, counts: Option<&mut [PivotResult]>) -> [Vec<usize>; 6] {
    let view = EventView::new(line);
    let mut hits: [Vec<usize>; 6] = Default::default();
    let mut counts = counts;
    for (i, r) in rs.rules.iter().enumerate() {
        let v = r.evaluate(&view);
        let p = PIVOT_NAMES.iter().position(|n| *n == r.pivot).unwrap_or(0);
        if let Some(c) = counts.as_deref_mut() {
            let e = c[p].by_rule.get_mut(&r.id);
            if let Some(e) = e {
                if v != Verdict::NotCandidate {
                    e.candidates += 1;
                }
                if v == Verdict::Match {
                    e.matches += 1;
                }
            }
        }
        if v == Verdict::Match {
            hits[p].push(i);
        }
    }
    hits
}

/// The fields a row shows: each rule's fields, in rule order, without repeats.
/// A field with one value is a string, with several an array; a field with
/// no value is left out.
fn row_fields(rs: &RuleSet, rule_idx: &[usize], line: &Value) -> Map<String, Value> {
    let mut m = Map::new();
    for &i in rule_idx {
        for f in &rs.rules[i].fields {
            let label = field_label(f);
            if m.contains_key(label) {
                continue;
            }
            let mut vals = field_values(line, f);
            match vals.len() {
                0 => {}
                1 => {
                    m.insert(label.to_string(), Value::String(vals.remove(0)));
                }
                _ => {
                    m.insert(
                        label.to_string(),
                        Value::Array(vals.into_iter().map(Value::String).collect()),
                    );
                }
            }
        }
    }
    m
}

/// The row for one timeline line in one pivot.
pub fn make_row(
    rs: &RuleSet,
    pivot: &str,
    rule_idx: &[usize],
    line_no: u64,
    line_sha: &str,
    line: &Value,
) -> Value {
    let mut row = Map::new();
    row.insert("wlp_schema".into(), PIVOT_SCHEMA.into());
    row.insert("pivot".into(), pivot.into());
    row.insert(
        "rules".into(),
        Value::Array(
            rule_idx
                .iter()
                .map(|&i| rs.rules[i].id.clone().into())
                .collect(),
        ),
    );
    row.insert("timeline_line".into(), line_no.into());
    row.insert("timeline_line_sha256".into(), line_sha.into());
    for k in ["time", "source", "locator"] {
        row.insert(k.into(), line[k].clone());
    }
    if line["source"]["artifact"] == "evtx" {
        let e = &line["event"];
        let mut s = Map::new();
        for k in [
            "provider",
            "channel",
            "event_id",
            "event_record_id",
            "computer",
        ] {
            s.insert(k.into(), e[k].clone());
        }
        row.insert("summary".into(), Value::Object(s));
    }
    row.insert(
        "fields".into(),
        Value::Object(row_fields(rs, rule_idx, line)),
    );
    Value::Object(row)
}

fn sha_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// Read `timeline.jsonl` back from disk and write the six pivot files.
/// `expected` is what the timeline writer recorded; the bytes pivoted must
/// hash to it, so the pivots derive from the verified timeline.
pub fn build(out: &Path, expected: &Written) -> Result<Pivots, String> {
    let rs = RuleSet::builtin()?;
    let dir = out.join(DIR);
    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut writers = Vec::new();
    let mut results: Vec<PivotResult> = Vec::new();
    for p in PIVOT_NAMES {
        writers.push(
            OutFile::create(&dir, &format!("{p}.jsonl"))
                .map_err(|e| format!("{}: {e}", Pivots::file_name(p)))?,
        );
        let mut r = PivotResult::default();
        for rule in rs.rules.iter().filter(|r| r.pivot == p) {
            r.by_rule.insert(rule.id.clone(), RuleCount::default());
        }
        results.push(r);
    }
    let mut write_err: Option<String> = None;
    let read = output::read_lines(&out.join("timeline.jsonl"), |n, line| {
        let v: Value = serde_json::from_slice(line)
            .map_err(|e| format!("timeline.jsonl line {n}: not JSON: {e}"))?;
        let hits = classify(&rs, &v, Some(&mut results));
        if hits.iter().all(Vec::is_empty) {
            return Ok(());
        }
        let sha = sha_hex(line);
        let sid = v["source"]["source_id"].as_str().unwrap_or("").to_string();
        for (p, idx) in hits.iter().enumerate() {
            if idx.is_empty() {
                continue;
            }
            let row = make_row(&rs, PIVOT_NAMES[p], idx, n, &sha, &v);
            let bytes = serde_json::to_vec(&row).map_err(|e| e.to_string())?;
            if let Err(e) = writers[p].line(&bytes) {
                write_err = Some(format!("{}: {e}", Pivots::file_name(PIVOT_NAMES[p])));
                return Err(write_err.clone().unwrap());
            }
            results[p].rows += 1;
            *results[p].by_source.entry(sid.clone()).or_default() += 1;
        }
        Ok(())
    });
    if let Some(e) = write_err {
        return Err(e);
    }
    let read = read.map_err(|e| format!("reading timeline.jsonl for pivots: {e}"))?;
    if read.sha256 != expected.sha256 || read.lines != expected.lines {
        return Err(
            "timeline.jsonl changed between writing and pivoting (SHA-256 or line count differs)"
                .into(),
        );
    }
    for (k, (w, r)) in writers.into_iter().zip(results.iter_mut()).enumerate() {
        let w = w
            .finish()
            .map_err(|e| format!("{}: {e}", Pivots::file_name(PIVOT_NAMES[k])))?;
        r.written = Some(w);
    }
    Ok(Pivots {
        rules: rs,
        timeline_lines: read.lines,
        pivots: PIVOT_NAMES.iter().copied().zip(results).collect(),
    })
}

/// Pull reader over a JSON-lines file.
struct Lines {
    r: BufReader<File>,
    buf: Vec<u8>,
    n: u64,
    h: Sha256,
    bytes: u64,
}

impl Lines {
    fn open(p: &Path) -> io::Result<Lines> {
        Ok(Lines {
            r: BufReader::with_capacity(1 << 20, File::open(p)?),
            buf: Vec::new(),
            n: 0,
            h: Sha256::new(),
            bytes: 0,
        })
    }
    /// The next line without its newline, or None at the end.
    fn next(&mut self) -> Result<Option<&[u8]>, String> {
        self.buf.clear();
        let k = self
            .r
            .read_until(b'\n', &mut self.buf)
            .map_err(|e| e.to_string())?;
        if k == 0 {
            return Ok(None);
        }
        self.h.update(&self.buf);
        self.bytes += k as u64;
        self.n += 1;
        if self.buf.last() != Some(&b'\n') {
            return Err(format!("line {} is not newline-terminated", self.n));
        }
        Ok(Some(&self.buf[..k - 1]))
    }
}

/// Read every pivot file back from disk, independently of the writer, and
/// reconcile it with the timeline and with the recorded counts:
/// - each row is valid JSON with the pivot schema, this pivot's name, and
///   known rule IDs of this pivot;
/// - rows are in strictly increasing timeline line order, and each names a
///   timeline line that exists, whose SHA-256 is the row's
///   `timeline_line_sha256`, and whose time, source and locator equal the row's;
/// - rows per rule, per source and in total equal the recorded counts, and
///   each file's line count and SHA-256 equal what was written.
///
/// Returns the problems found (empty when everything reconciles).
pub fn reconcile(out: &Path, pv: &Pivots) -> Vec<String> {
    let mut problems = Vec::new();
    let mut readers = Vec::new();
    for (name, _) in &pv.pivots {
        match Lines::open(&out.join(Pivots::file_name(name))) {
            Ok(l) => readers.push(Some(l)),
            Err(e) => {
                problems.push(format!("{}: {e}", Pivots::file_name(name)));
                readers.push(None);
            }
        }
    }
    if !problems.is_empty() {
        return problems;
    }
    // The next unconsumed row of each pivot file, parsed.
    struct Pending {
        line: u64,
        sha: String,
        time: Value,
        source: Value,
        locator: Value,
    }
    let mut pending: Vec<Option<Pending>> = Vec::new();
    let mut seen: Vec<PivotResult> = pv.pivots.iter().map(|_| PivotResult::default()).collect();
    let mut last_line = vec![0u64; pv.pivots.len()];
    let mut fail: Vec<Option<String>> = vec![None; pv.pivots.len()];

    let mut advance = |k: usize,
                       readers: &mut Vec<Option<Lines>>,
                       seen: &mut Vec<PivotResult>,
                       fail: &mut Vec<Option<String>>|
     -> Option<Pending> {
        if fail[k].is_some() {
            return None;
        }
        let name = pv.pivots[k].0;
        let fname = Pivots::file_name(name);
        let rd = readers[k].as_mut().unwrap();
        let parsed = match rd.next() {
            Ok(Some(l)) => serde_json::from_slice::<Value>(l),
            Ok(None) => return None,
            Err(e) => {
                fail[k] = Some(format!("{fname}: {e}"));
                return None;
            }
        };
        let n = rd.n;
        let bad = |m: String| Some(format!("{fname} line {n}: {m}"));
        let v: Value = match parsed {
            Ok(v) => v,
            Err(e) => {
                fail[k] = bad(format!("not JSON: {e}"));
                return None;
            }
        };
        if v["wlp_schema"] != PIVOT_SCHEMA || v["pivot"] != name {
            fail[k] = bad("wrong schema or pivot name".into());
            return None;
        }
        let ids = v["rules"].as_array().cloned().unwrap_or_default();
        if ids.is_empty() {
            fail[k] = bad("no rule IDs".into());
            return None;
        }
        for id in &ids {
            let id = id.as_str().unwrap_or("");
            match seen[k].by_rule.get_mut(id) {
                Some(c) => c.matches += 1,
                None => {
                    if pv.pivots[k].1.by_rule.contains_key(id) {
                        seen[k].by_rule.insert(
                            id.to_string(),
                            RuleCount {
                                matches: 1,
                                candidates: 0,
                            },
                        );
                    } else {
                        fail[k] = bad(format!("rule {id:?} is not a rule of this pivot"));
                        return None;
                    }
                }
            }
        }
        let tl = v["timeline_line"].as_u64().unwrap_or(0);
        if tl == 0 || tl <= last_line[k] {
            fail[k] = bad("timeline_line missing or not increasing".into());
            return None;
        }
        last_line[k] = tl;
        let sid = v["source"]["source_id"].as_str().unwrap_or("").to_string();
        seen[k].rows += 1;
        *seen[k].by_source.entry(sid).or_default() += 1;
        Some(Pending {
            line: tl,
            sha: v["timeline_line_sha256"].as_str().unwrap_or("").to_string(),
            time: v["time"].clone(),
            source: v["source"].clone(),
            locator: v["locator"].clone(),
        })
    };

    for k in 0..pv.pivots.len() {
        let p = advance(k, &mut readers, &mut seen, &mut fail);
        pending.push(p);
    }
    let tl = output::read_lines(&out.join("timeline.jsonl"), |n, line| {
        if pending
            .iter()
            .all(|p| p.as_ref().is_none_or(|p| p.line != n))
        {
            return Ok(());
        }
        let sha = sha_hex(line);
        let v: Value = serde_json::from_slice(line)
            .map_err(|e| format!("timeline.jsonl line {n}: not JSON: {e}"))?;
        for k in 0..pending.len() {
            let hit = matches!(&pending[k], Some(p) if p.line == n);
            if !hit {
                continue;
            }
            let p = pending[k].take().unwrap();
            let fname = Pivots::file_name(pv.pivots[k].0);
            if p.sha != sha {
                fail[k].get_or_insert(format!(
                    "{fname}: row for timeline line {n} has a different line SHA-256"
                ));
            } else if p.time != v["time"] || p.source != v["source"] || p.locator != v["locator"] {
                fail[k].get_or_insert(format!(
                    "{fname}: row for timeline line {n} differs in time, source or locator"
                ));
            }
            pending[k] = advance(k, &mut readers, &mut seen, &mut fail);
            if let Some(q) = &pending[k] {
                if q.line <= n {
                    fail[k].get_or_insert(format!("{fname}: rows out of timeline order"));
                    pending[k] = None;
                }
            }
        }
        Ok(())
    });
    if let Err(e) = tl {
        problems.push(format!("pivot reconciliation: timeline.jsonl: {e}"));
    }
    for (k, (name, want)) in pv.pivots.iter().enumerate() {
        let fname = Pivots::file_name(name);
        if let Some(p) = &pending[k] {
            fail[k].get_or_insert(format!(
                "{fname}: row names timeline line {} which does not exist",
                p.line
            ));
        }
        if let Some(e) = fail[k].take() {
            problems.push(e);
            continue;
        }
        let rd = readers[k].as_mut().unwrap();
        // drain (there should be nothing left)
        if let Ok(Some(_)) = rd.next() {
            problems.push(format!("{fname}: rows left after the timeline ended"));
            continue;
        }
        let got_sha = hex(&rd.h.clone().finalize());
        match &want.written {
            Some(w) if w.lines == rd.n && w.sha256 == got_sha && w.bytes == rd.bytes => {}
            _ => problems.push(format!(
                "{fname}: file on disk differs from what was written"
            )),
        }
        let s = &seen[k];
        if s.rows != want.rows {
            problems.push(format!("{fname}: {} rows, recorded {}", s.rows, want.rows));
        }
        if s.by_source != want.by_source {
            problems.push(format!(
                "{fname}: rows per source differ from the recorded counts"
            ));
        }
        for (id, c) in &want.by_rule {
            let got = s.by_rule.get(id).map(|c| c.matches).unwrap_or(0);
            if got != c.matches {
                problems.push(format!(
                    "{fname}: rule {id}: {got} row(s) name it, recorded {} match(es)",
                    c.matches
                ));
            }
        }
    }
    problems
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// The report section (Markdown). No run metadata.
pub fn report_section(pv: &Pivots) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "## Analyst pivots\n");
    let _ = writeln!(
        o,
        "Six filtered views of `timeline.jsonl`, one file each under `pivots/`. Rules are WLP's own, defined from public references (Microsoft documentation, JPCERT/CC's lateral-movement research, MITRE ATT&CK and public DFIR write-ups) and listed with their sources in `docs/pivots.md`; rule set version {}, SHA-256 `{}`. They are not, and do not claim to be, compatible with any other tool's filters.\n",
        pv.rules.version, pv.rules.sha256
    );
    let _ = writeln!(
        o,
        "A row is a lead for review, not a detection or a verdict. Each row names its timeline line and carries the event's time, source ID, relative path and record locator. *Candidates* are timeline events from the rule's log (or artifact type), matched or not: a rule with 0 candidates had nothing to look at, so its 0 matches say nothing about whether the activity happened.\n"
    );
    let _ = writeln!(o, "| Pivot | Rows | File | Rules with candidates |");
    let _ = writeln!(o, "|---|---:|---|---:|");
    for (name, r) in &pv.pivots {
        let with = r.by_rule.values().filter(|c| c.candidates > 0).count();
        let _ = writeln!(
            o,
            "| {} | {} | `{}` | {} of {} |",
            name,
            r.rows,
            Pivots::file_name(name),
            with,
            r.by_rule.len()
        );
    }
    let _ = writeln!(o);
    for (name, r) in &pv.pivots {
        let title = pv
            .rules
            .pivots
            .iter()
            .find(|p| p.name == *name)
            .map(|p| p.title.as_str())
            .unwrap_or(name);
        let _ = writeln!(o, "### {title} (`{name}`)\n");
        let _ = writeln!(o, "| Rule | What it selects | Matches | Candidates |");
        let _ = writeln!(o, "|---|---|---:|---:|");
        for rule in pv.rules.rules.iter().filter(|x| x.pivot == *name) {
            let c = r.by_rule.get(&rule.id).cloned().unwrap_or_default();
            let _ = writeln!(
                o,
                "| `{}` | {} | {} | {} |",
                rule.id,
                md(&rule.title),
                c.matches,
                if c.candidates == 0 {
                    "0 (source not in timeline)".to_string()
                } else {
                    c.candidates.to_string()
                }
            );
        }
        let _ = writeln!(o);
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_counts_candidates_and_matches() {
        let rs = RuleSet::builtin().unwrap();
        let line: Value = serde_json::from_str(
            r#"{"source":{"artifact":"evtx","source_id":"s"},"event":{"provider":"Microsoft-Windows-Security-Auditing","channel":"Security","event_id":"4624",
               "payload":[{"path":"EventData/Data","name":"LogonType","value":"10"}]}}"#,
        )
        .unwrap();
        let mut res: Vec<PivotResult> = PIVOT_NAMES
            .iter()
            .map(|p| PivotResult {
                by_rule: rs
                    .rules
                    .iter()
                    .filter(|r| r.pivot == *p)
                    .map(|r| (r.id.clone(), RuleCount::default()))
                    .collect(),
                ..Default::default()
            })
            .collect();
        let hits = classify(&rs, &line, Some(&mut res));
        let ids =
            |p: usize| -> Vec<&str> { hits[p].iter().map(|&i| rs.rules[i].id.as_str()).collect() };
        assert_eq!(ids(1), ["logon.success"]);
        assert_eq!(ids(3), ["lateral_movement.rdp_logon"]);
        assert!(ids(0).is_empty());
        assert_eq!(
            res[3].by_rule["lateral_movement.network_logon"],
            RuleCount {
                matches: 0,
                candidates: 1
            }
        );
        assert_eq!(
            res[3].by_rule["lateral_movement.rdp_logon"],
            RuleCount {
                matches: 1,
                candidates: 1
            }
        );
        // a Sysmon rule does not count a Security event as a candidate
        assert_eq!(
            res[0].by_rule["execution.process_created_sysmon"],
            RuleCount::default()
        );
    }
}
