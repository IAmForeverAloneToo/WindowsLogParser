//! Sigma rules over the timeline (`--sigma <rules>`).
//!
//! The user names one or more rule files or directories (read offline, YAML,
//! recursively for directories). Every rule document is reported in
//! `sigma/rules.jsonl` with what WLP did with it: evaluated, unsupported (with
//! the reason), invalid, or not applicable (a product other than Windows).
//! Evaluated rules run over `timeline.jsonl` once it is on disk and verified;
//! each match is a row in `sigma/hits.jsonl`, in timeline order, pointing back
//! at its timeline line by number and SHA-256. Afterwards both files are read
//! back and reconciled with the timeline and with each other.
//!
//! See `docs/sigma.md` for the semantics, the log source mapping and how the
//! results were checked against Zircolite, Chainsaw and Hayabusa.

pub mod cond;
pub mod event;
pub mod logsource;
pub mod rule;
pub mod value;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::discover::hex;
use crate::output::{self, OutFile, Written};
use event::Event;
use rule::{Meta, Outcome, Rule};

pub const HIT_SCHEMA: &str = "wlp.sigma.hit/1";
pub const RULE_SCHEMA: &str = "wlp.sigma.rule/1";
pub const DIR: &str = "sigma";
pub const HITS: &str = "sigma/hits.jsonl";
pub const RULES: &str = "sigma/rules.jsonl";

/// What WLP did with a rule document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Evaluated,
    Unsupported,
    Invalid,
    NotApplicable,
}

impl Disposition {
    pub const ALL: [Disposition; 4] = [
        Disposition::Evaluated,
        Disposition::Unsupported,
        Disposition::Invalid,
        Disposition::NotApplicable,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Disposition::Evaluated => "evaluated",
            Disposition::Unsupported => "unsupported",
            Disposition::Invalid => "invalid",
            Disposition::NotApplicable => "not_applicable",
        }
    }
}

/// One rule document (a file can hold several, separated by `---`).
pub struct RuleDoc {
    /// The rule source as given on the command line, then `/` and the path
    /// below it (for a directory).
    pub path: String,
    /// Document number in the file, from 1.
    pub doc: usize,
    pub file_sha256: String,
    pub meta: Meta,
    pub disposition: Disposition,
    pub reasons: Vec<String>,
    pub notes: Vec<String>,
    pub rule: Option<Rule>,
    pub matches: u64,
    pub candidates: u64,
}

pub struct RuleSet {
    pub sources: Vec<String>,
    pub files: usize,
    pub docs: Vec<RuleDoc>,
    /// SHA-256 over every file's path and SHA-256, in path order.
    pub sha256: String,
}

impl RuleSet {
    pub fn count(&self, d: Disposition) -> usize {
        self.docs.iter().filter(|r| r.disposition == d).count()
    }
}

fn is_rule_file(p: &Path) -> bool {
    p.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"))
}

/// Files under a directory, recursively; directory symlinks are not followed.
fn walk(dir: &Path, rel: &str, out: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
    let mut ents: Vec<_> = fs::read_dir(dir)?.collect::<Result<_, _>>()?;
    ents.sort_by_key(|e| e.file_name());
    for e in ents {
        let name = e.file_name().to_string_lossy().into_owned();
        let r = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let ft = e.file_type()?;
        if ft.is_dir() {
            walk(&e.path(), &r, out)?;
        } else if is_rule_file(&e.path()) && (ft.is_file() || e.path().is_file()) {
            out.push((r, e.path()));
        }
    }
    Ok(())
}

/// Read and compile every rule under the given paths. A path that cannot be
/// read at all is an error (the run does not start); a file that cannot be
/// read or parsed becomes an `invalid` entry.
pub fn load(paths: &[PathBuf]) -> Result<RuleSet, String> {
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut sources = Vec::new();
    for p in paths {
        let label = p.to_string_lossy().replace('\\', "/");
        sources.push(label.clone());
        let md = fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if md.is_dir() {
            let mut v = Vec::new();
            walk(p, "", &mut v).map_err(|e| format!("{}: {e}", p.display()))?;
            let base = label.trim_end_matches('/').to_string();
            files.extend(v.into_iter().map(|(r, a)| (format!("{base}/{r}"), a)));
        } else {
            files.push((label, p.clone()));
        }
    }
    let mut set_h = Sha256::new();
    let mut docs = Vec::new();
    let nfiles = files.len();
    for (path, abs) in files {
        let bytes = match fs::read(&abs) {
            Ok(b) => b,
            Err(e) => {
                set_h.update(format!("{path}\0unreadable\n"));
                docs.push(bad_doc(&path, 1, String::new(), format!("unreadable: {e}")));
                continue;
            }
        };
        let fh = hex(&Sha256::digest(&bytes));
        set_h.update(format!("{path}\0{fh}\n"));
        let text = match String::from_utf8(bytes) {
            Ok(t) => t,
            Err(_) => {
                docs.push(bad_doc(&path, 1, fh, "not UTF-8 text".into()));
                continue;
            }
        };
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let yd = match yaml_rust2::YamlLoader::load_from_str(text) {
            Ok(d) => d,
            Err(e) => {
                docs.push(bad_doc(&path, 1, fh, format!("YAML: {e}")));
                continue;
            }
        };
        let mut n = 0;
        for d in yd.iter() {
            if matches!(d, yaml_rust2::Yaml::Null) {
                continue; // an empty document (e.g. a trailing `---`)
            }
            n += 1;
            let (meta, outcome, notes) = rule::compile(d);
            let (disposition, reasons, rule) = match outcome {
                Outcome::Rule(r) => (Disposition::Evaluated, vec![], Some(r)),
                Outcome::Unsupported(v) => (Disposition::Unsupported, v, None),
                Outcome::Invalid(e) => (Disposition::Invalid, vec![e], None),
                Outcome::NotApplicable(e) => (Disposition::NotApplicable, vec![e], None),
            };
            docs.push(RuleDoc {
                path: path.clone(),
                doc: n,
                file_sha256: fh.clone(),
                meta,
                disposition,
                reasons,
                notes,
                rule,
                matches: 0,
                candidates: 0,
            });
        }
        if n == 0 {
            docs.push(bad_doc(
                &path,
                1,
                fh,
                "the file holds no YAML document".into(),
            ));
        }
    }
    Ok(RuleSet {
        sources,
        files: nfiles,
        docs,
        sha256: hex(&set_h.finalize()),
    })
}

fn bad_doc(path: &str, doc: usize, sha: String, why: String) -> RuleDoc {
    RuleDoc {
        path: path.to_string(),
        doc,
        file_sha256: sha,
        meta: Meta {
            kind: "rule",
            ..Meta::default()
        },
        disposition: Disposition::Invalid,
        reasons: vec![why],
        notes: vec![],
        rule: None,
        matches: 0,
        candidates: 0,
    }
}

/// The result of running the rules over the timeline.
pub struct SigmaRun {
    pub hits: u64,
    pub events_evaluated: u64,
    pub timeline_lines: u64,
    pub hits_written: Written,
    pub rules_written: Written,
}

/// Which (rule, branch) pairs can select an event of each channel.
struct Index {
    by_channel: HashMap<String, Vec<(usize, usize)>>,
    any: Vec<(usize, usize)>,
}

fn index(rs: &RuleSet) -> Index {
    let mut ix = Index {
        by_channel: HashMap::new(),
        any: Vec::new(),
    };
    for (ri, d) in rs.docs.iter().enumerate() {
        let Some(r) = &d.rule else { continue };
        for (bi, b) in r.branches.iter().enumerate() {
            if b.branch.channels.is_empty() {
                ix.any.push((ri, bi));
            }
            for c in &b.branch.channels {
                ix.by_channel
                    .entry(c.to_ascii_lowercase())
                    .or_default()
                    .push((ri, bi));
            }
        }
    }
    ix
}

fn sha_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn hit_row(d: &RuleDoc, branch: &str, line_no: u64, sha: &str, line: &Value) -> Value {
    let e = &line["event"];
    let mut summary = Map::new();
    for k in [
        "provider",
        "channel",
        "event_id",
        "event_record_id",
        "computer",
    ] {
        summary.insert(k.into(), e[k].clone());
    }
    json!({
        "wlp_schema": HIT_SCHEMA,
        "rule": {
            "id": d.meta.id,
            "title": d.meta.title,
            "level": d.meta.level,
            "status": d.meta.status,
            "path": d.path,
            "doc": d.doc,
            "tags": d.meta.tags,
        },
        "branch": branch,
        "timeline_line": line_no,
        "timeline_line_sha256": sha,
        "time": line["time"],
        "source": line["source"],
        "locator": line["locator"],
        "summary": summary,
    })
}

fn rule_row(d: &RuleDoc) -> Value {
    json!({
        "wlp_schema": RULE_SCHEMA,
        "path": d.path,
        "doc": d.doc,
        "file_sha256": d.file_sha256,
        "id": d.meta.id,
        "title": d.meta.title,
        "kind": d.meta.kind,
        "level": d.meta.level,
        "status": d.meta.status,
        "logsource": {
            "product": d.meta.product,
            "category": d.meta.category,
            "service": d.meta.service,
        },
        "disposition": d.disposition.as_str(),
        "reasons": d.reasons,
        "notes": d.notes,
        "branches": d.rule.as_ref().map(|r| r.branches.iter().map(|b| b.branch.name).collect::<Vec<_>>()).unwrap_or_default(),
        "matches": d.matches,
        "candidates": d.candidates,
    })
}

/// Run every evaluated rule over `timeline.jsonl` as written to disk.
/// `expected` is what the timeline writer recorded; the bytes evaluated must
/// hash to it.
pub fn build(out: &Path, expected: &Written, rs: &mut RuleSet) -> Result<SigmaRun, String> {
    let dir = out.join(DIR);
    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut hw = OutFile::create(&dir, "hits.jsonl").map_err(|e| format!("{HITS}: {e}"))?;
    let ix = index(rs);
    let mut hits = 0u64;
    let mut evaluated = 0u64;
    let mut cands: Vec<(usize, usize)> = Vec::new();
    let mut matched: Vec<(usize, usize)> = Vec::new();
    let mut write_err: Option<String> = None;
    let read = output::read_lines(&out.join("timeline.jsonl"), |n, line| {
        let v: Value = serde_json::from_slice(line)
            .map_err(|e| format!("timeline.jsonl line {n}: not JSON: {e}"))?;
        let Some(ev) = Event::from_line(&v) else {
            return Ok(());
        };
        evaluated += 1;
        cands.clear();
        cands.extend_from_slice(&ix.any);
        if let Some(v) = ix.by_channel.get(&ev.channel.to_ascii_lowercase()) {
            cands.extend_from_slice(v);
        }
        cands.sort_unstable();
        cands.dedup();
        matched.clear();
        let mut last_rule = usize::MAX;
        let mut counted = usize::MAX;
        for &(ri, bi) in &cands {
            let d = &rs.docs[ri];
            let b = &d.rule.as_ref().unwrap().branches[bi];
            if !b.selects(&ev) {
                continue;
            }
            if counted != ri {
                rs.docs[ri].candidates += 1;
                counted = ri;
            }
            let b = &rs.docs[ri].rule.as_ref().unwrap().branches[bi];
            if last_rule != ri && b.matches(&ev) {
                matched.push((ri, bi));
                last_rule = ri;
            }
        }
        if matched.is_empty() {
            return Ok(());
        }
        let sha = sha_hex(line);
        for &(ri, bi) in &matched {
            let d = &rs.docs[ri];
            let bname = d.rule.as_ref().unwrap().branches[bi].branch.name;
            let row = hit_row(d, bname, n, &sha, &v);
            let bytes = serde_json::to_vec(&row).map_err(|e| e.to_string())?;
            if let Err(e) = hw.line(&bytes) {
                write_err = Some(format!("{HITS}: {e}"));
                return Err(write_err.clone().unwrap());
            }
            rs.docs[ri].matches += 1;
            hits += 1;
        }
        Ok(())
    });
    if let Some(e) = write_err {
        return Err(e);
    }
    let read = read.map_err(|e| format!("reading timeline.jsonl for Sigma rules: {e}"))?;
    if read.sha256 != expected.sha256 || read.lines != expected.lines {
        return Err(
            "timeline.jsonl changed between writing and Sigma evaluation (SHA-256 or line count differs)"
                .into(),
        );
    }
    let hits_written = hw.finish().map_err(|e| format!("{HITS}: {e}"))?;
    let mut rw = OutFile::create(&dir, "rules.jsonl").map_err(|e| format!("{RULES}: {e}"))?;
    for d in &rs.docs {
        let b = serde_json::to_vec(&rule_row(d)).map_err(|e| e.to_string())?;
        rw.line(&b).map_err(|e| format!("{RULES}: {e}"))?;
    }
    let rules_written = rw.finish().map_err(|e| format!("{RULES}: {e}"))?;
    Ok(SigmaRun {
        hits,
        events_evaluated: evaluated,
        timeline_lines: read.lines,
        hits_written,
        rules_written,
    })
}

/// Read `sigma/hits.jsonl` and `sigma/rules.jsonl` back from disk and
/// reconcile them with the timeline and the recorded counts:
/// - every hit row has the hit schema, names a timeline line that exists,
///   whose SHA-256 is the row's, and whose time, source and locator equal the
///   row's; rows are in timeline order, and a rule appears once per line;
/// - each rule's hits on disk equal its recorded `matches`, and its rule row
///   carries the same count; hits name only evaluated rules;
/// - both files' line counts and SHA-256 equal what was written.
pub fn reconcile(out: &Path, rs: &RuleSet, run: &SigmaRun) -> Vec<String> {
    let mut problems = Vec::new();
    // rule rows
    let key = |p: &str, d: u64| format!("{p}\0{d}");
    let mut rule_counts: HashMap<String, (String, u64)> = HashMap::new();
    let rr = output::read_lines(&out.join(RULES), |n, line| {
        let v: Value =
            serde_json::from_slice(line).map_err(|e| format!("{RULES} line {n}: {e}"))?;
        if v["wlp_schema"] != RULE_SCHEMA {
            return Err(format!("{RULES} line {n}: wrong schema"));
        }
        let k = key(
            v["path"].as_str().unwrap_or(""),
            v["doc"].as_u64().unwrap_or(0),
        );
        let disp = v["disposition"].as_str().unwrap_or("").to_string();
        if rule_counts
            .insert(k, (disp, v["matches"].as_u64().unwrap_or(u64::MAX)))
            .is_some()
        {
            return Err(format!("{RULES} line {n}: the same rule document twice"));
        }
        Ok(())
    });
    match rr {
        Ok(r) => {
            if r.lines != run.rules_written.lines || r.sha256 != run.rules_written.sha256 {
                problems.push(format!(
                    "{RULES}: file on disk differs from what was written"
                ));
            }
        }
        Err(e) => problems.push(e),
    }
    if rule_counts.len() != rs.docs.len() {
        problems.push(format!(
            "{RULES}: {} rule documents on disk, {} loaded",
            rule_counts.len(),
            rs.docs.len()
        ));
    }
    for d in &rs.docs {
        match rule_counts.get(&key(&d.path, d.doc as u64)) {
            Some((disp, m)) if disp == d.disposition.as_str() && *m == d.matches => {}
            _ => problems.push(format!(
                "{RULES}: {} document {} differs from the recorded disposition or matches",
                d.path, d.doc
            )),
        }
    }
    // hit rows against the timeline, in one pass over each file
    let hf = match fs::File::open(out.join(HITS)) {
        Ok(f) => f,
        Err(e) => {
            problems.push(format!("{HITS}: {e}"));
            return problems;
        }
    };
    let mut hr = BufReader::with_capacity(1 << 20, hf);
    let mut hh = Sha256::new();
    let mut hlines = 0u64;
    let mut hbytes = 0u64;
    let mut buf = Vec::new();
    let mut seen: HashMap<String, u64> = HashMap::new();
    let mut pending: Option<Value> = None;
    let mut fail: Option<String> = None;
    let mut last: (u64, String) = (0, String::new());
    let mut next_row = |fail: &mut Option<String>| -> Option<Value> {
        buf.clear();
        match hr.read_until(b'\n', &mut buf) {
            Ok(0) => None,
            Ok(k) => {
                hh.update(&buf);
                hbytes += k as u64;
                hlines += 1;
                if buf.last() != Some(&b'\n') {
                    *fail = Some(format!("{HITS}: line {hlines} is not newline-terminated"));
                    return None;
                }
                match serde_json::from_slice::<Value>(&buf[..k - 1]) {
                    Ok(v) if v["wlp_schema"] == HIT_SCHEMA => Some(v),
                    _ => {
                        *fail = Some(format!("{HITS} line {hlines}: not a hit row"));
                        None
                    }
                }
            }
            Err(e) => {
                *fail = Some(format!("{HITS}: {e}"));
                None
            }
        }
    };
    pending = pending.or_else(|| next_row(&mut fail));
    let tl = output::read_lines(&out.join("timeline.jsonl"), |n, line| {
        let mut sha: Option<String> = None;
        let mut parsed: Option<Value> = None;
        while let Some(row) = &pending {
            let tl = row["timeline_line"].as_u64().unwrap_or(0);
            if tl != n {
                if tl < n && fail.is_none() {
                    fail = Some(format!("{HITS}: rows out of timeline order at line {n}"));
                }
                break;
            }
            let sha = sha.get_or_insert_with(|| sha_hex(line));
            if parsed.is_none() {
                parsed = Some(
                    serde_json::from_slice(line)
                        .map_err(|e| format!("timeline.jsonl line {n}: {e}"))?,
                );
            }
            let v = parsed.as_ref().unwrap();
            let k = key(
                row["rule"]["path"].as_str().unwrap_or(""),
                row["rule"]["doc"].as_u64().unwrap_or(0),
            );
            if row["timeline_line_sha256"].as_str() != Some(sha.as_str()) {
                fail.get_or_insert(format!(
                    "{HITS}: row for timeline line {n} has a different line SHA-256"
                ));
            } else if row["time"] != v["time"]
                || row["source"] != v["source"]
                || row["locator"] != v["locator"]
            {
                fail.get_or_insert(format!(
                    "{HITS}: row for timeline line {n} differs in time, source or locator"
                ));
            }
            if last.0 == n && last.1 == k {
                fail.get_or_insert(format!("{HITS}: rule named twice for timeline line {n}"));
            }
            last = (n, k.clone());
            match rule_counts.get(&k) {
                Some((disp, _)) if disp == "evaluated" => {}
                _ => {
                    fail.get_or_insert(format!(
                        "{HITS}: row for timeline line {n} names a rule that was not evaluated"
                    ));
                }
            }
            *seen.entry(k).or_default() += 1;
            pending = next_row(&mut fail);
        }
        Ok(())
    });
    if let Err(e) = tl {
        problems.push(format!("Sigma reconciliation: timeline.jsonl: {e}"));
    }
    if let Some(row) = &pending {
        fail.get_or_insert(format!(
            "{HITS}: row names timeline line {} which does not exist or is out of order",
            row["timeline_line"]
        ));
    }
    if let Some(f) = fail {
        problems.push(f);
    }
    let hsha = hex(&hh.finalize());
    if hlines != run.hits_written.lines
        || hsha != run.hits_written.sha256
        || hbytes != run.hits_written.bytes
    {
        problems.push(format!(
            "{HITS}: file on disk differs from what was written"
        ));
    }
    if hlines != run.hits {
        problems.push(format!("{HITS}: {hlines} rows, recorded {}", run.hits));
    }
    for d in &rs.docs {
        let got = seen.get(&key(&d.path, d.doc as u64)).copied().unwrap_or(0);
        if got != d.matches {
            problems.push(format!(
                "{HITS}: {} document {}: {got} row(s), recorded {} match(es)",
                d.path, d.doc, d.matches
            ));
        }
    }
    problems
}

/// The manifest's `sigma` block.
pub fn manifest(rs: &RuleSet, run: &SigmaRun) -> Value {
    let mut by: BTreeMap<&str, usize> = BTreeMap::new();
    for d in Disposition::ALL {
        by.insert(d.as_str(), rs.count(d));
    }
    json!({
        "note": "A hit is an event a Sigma rule selected: a lead for review, not a verdict. Rules are the user's; WLP reports what it did with each in sigma/rules.jsonl.",
        "rule_sources": rs.sources,
        "rule_files": rs.files,
        "rule_documents": rs.docs.len(),
        "rules_sha256": rs.sha256,
        "by_disposition": by,
        "events_evaluated": run.events_evaluated,
        "timeline_lines_read": run.timeline_lines,
        "hits": run.hits,
        "files": {
            "hits": HITS,
            "rules": RULES,
        },
        "documentation": "docs/sigma.md",
    })
}

pub fn outputs(run: &SigmaRun) -> Vec<(String, Written)> {
    vec![
        (HITS.to_string(), run.hits_written.clone()),
        (RULES.to_string(), run.rules_written.clone()),
    ]
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

const LEVELS: [&str; 6] = ["critical", "high", "medium", "low", "informational", ""];

fn level_rank(l: Option<&str>) -> usize {
    LEVELS
        .iter()
        .position(|x| Some(*x) == l)
        .unwrap_or(LEVELS.len() - 1)
}

/// The report section (Markdown).
/// The part of a reason that is the same for every rule it applies to: the
/// branch prefix and a quoted condition are rule specific, the rest is not.
fn reason_group(r: &str) -> String {
    let mut r = r;
    if let Some(rest) = r.strip_prefix("branch ") {
        if let Some(i) = rest.find(": ") {
            r = &rest[i + 2..];
        }
    }
    if r.starts_with("condition \"") {
        if let Some(i) = r.find("\": ") {
            return format!("condition: {}", &r[i + 3..]);
        }
    }
    r.to_string()
}

pub fn report_section(rs: &RuleSet, run: &SigmaRun) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "## Sigma rules\n");
    let _ = writeln!(
        o,
        "{} rule document(s) in {} file(s) from {}; rule set SHA-256 `{}`. {} event log record(s) evaluated; {} hit(s) in `{HITS}`. A hit is a lead for review, not a verdict. Every rule document is listed in `{RULES}` with what WLP did with it and why; `docs/sigma.md` gives the semantics and the log source mapping.\n",
        rs.docs.len(),
        rs.files,
        rs.sources.iter().map(|s| format!("`{}`", md(s))).collect::<Vec<_>>().join(", "),
        rs.sha256,
        run.events_evaluated,
        run.hits
    );
    let _ = writeln!(o, "| Rule documents | Count |");
    let _ = writeln!(o, "|---|---:|");
    for d in Disposition::ALL {
        let _ = writeln!(o, "| {} | {} |", d.as_str().replace('_', " "), rs.count(d));
    }
    let _ = writeln!(o);
    let with_cand = rs
        .docs
        .iter()
        .filter(|d| d.disposition == Disposition::Evaluated && d.candidates > 0)
        .count();
    let _ = writeln!(
        o,
        "{} of {} evaluated rule(s) had at least one event from their log source; a rule with no candidate events had nothing to look at, so its 0 hits say nothing about whether the activity happened.\n",
        with_cand,
        rs.count(Disposition::Evaluated)
    );
    // reasons
    let mut reasons: BTreeMap<(Disposition, String), usize> = BTreeMap::new();
    for d in &rs.docs {
        if matches!(
            d.disposition,
            Disposition::Unsupported | Disposition::Invalid
        ) {
            let groups: BTreeSet<String> = d.reasons.iter().map(|r| reason_group(r)).collect();
            for g in groups {
                *reasons.entry((d.disposition, g)).or_default() += 1;
            }
        }
    }
    if !reasons.is_empty() {
        let _ = writeln!(o, "### Rules not evaluated\n");
        let _ = writeln!(o, "| Disposition | Reason | Rules |");
        let _ = writeln!(o, "|---|---|---:|");
        for ((d, r), n) in &reasons {
            let _ = writeln!(o, "| {} | {} | {} |", d.as_str(), md(r), n);
        }
        let _ = writeln!(o);
    }
    let mut matched: Vec<&RuleDoc> = rs.docs.iter().filter(|d| d.matches > 0).collect();
    matched.sort_by(|a, b| {
        level_rank(a.meta.level.as_deref())
            .cmp(&level_rank(b.meta.level.as_deref()))
            .then(b.matches.cmp(&a.matches))
            .then(a.path.cmp(&b.path))
            .then(a.doc.cmp(&b.doc))
    });
    if !matched.is_empty() {
        let _ = writeln!(o, "### Rules with hits\n");
        let _ = writeln!(o, "| Level | Rule | Hits | Candidates |");
        let _ = writeln!(o, "|---|---|---:|---:|");
        for d in matched {
            let _ = writeln!(
                o,
                "| {} | {} (`{}`) | {} | {} |",
                d.meta.level.as_deref().unwrap_or("-"),
                md(d.meta.title.as_deref().unwrap_or("(untitled)")),
                md(d.meta.id.as_deref().unwrap_or(&d.path)),
                d.matches,
                d.candidates
            );
        }
        let _ = writeln!(o);
    }
    o
}
