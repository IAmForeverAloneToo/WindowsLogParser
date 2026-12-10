//! Collected registry hives and their transaction logs (`.LOG`, `.LOG1`,
//! `.LOG2`).
//!
//! A hive is processed together with the logs that sit next to it under the
//! same name. WLP reads the files only: replay happens in the decoder's
//! memory, never in the input. Each hive key becomes one `key_last_write`
//! timeline event; every file (hive and each log) gets its own manifest entry,
//! disposition and counts. Old-format logs (Windows XP to 8.0) are recognised
//! and reported as not replayed, and a dirty hive that could not be recovered
//! is reported as such, never as a clean decode.
//!
//! Decoder: `notatin` (pinned git revision, see Cargo.toml). WLP's own checks
//! are in `format` (file layout), `replay` (what is replayed) and `walk`
//! (tree structure).

pub mod artifacts;
pub mod format;
pub mod replay;
pub mod report;
pub mod timezone;
pub mod walk;

use std::collections::BTreeMap;
use std::io::{self, Cursor, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};

use serde::Serialize;

use crate::discover::{self, Discovered};
use crate::evtx_source::Sink;
use crate::model::*;
use crate::run::{Disposition, FileEntry};
use crate::timefmt::{format_ticks, TimeField, TimeStatus};

use format::{BaseBlock, RegfKind};
use replay::{LogCandidate, LogStatus};

pub const DECODER: &str = "notatin 1.0.1";
pub const DECODER_SOURCE: &str =
    "git+https://github.com/strozfriedberg/notatin?rev=ae3a70611bc37b2ca04637671ceb14ccab9d5a87";
pub const ARTIFACT_HIVE: &str = "registry_hive";
pub const ARTIFACT_LOG: &str = "registry_transaction_log";

/// A key's last-write FILETIME as a timeline time. 0 is "unset" (invalid);
/// values past the signed range are invalid, never wrapped.
pub fn time_from_filetime(ft: u64, field: &'static str) -> TimeField {
    if ft > i64::MAX as u64 {
        return TimeField {
            status: TimeStatus::Invalid,
            value: None,
            filetime: None,
            raw: Some(ft.to_string()),
            reason: Some("FILETIME out of supported range".into()),
            field,
            local: None,
        };
    }
    TimeField::from_ticks(ft as i64, field)
}

/// Lowercase suffixes that mark a transaction log of the hive named by the rest.
const LOG_SUFFIXES: [&str; 3] = [".log", ".log1", ".log2"];

/// Pair transaction logs with their hive by name: `<hive>.LOG`, `.LOG1`,
/// `.LOG2` in the same directory, compared without case. Returns, for each
/// hive candidate's index in `found`, the indices of its logs (sorted by path).
/// Whether the candidate is really a hive is decided when it is read.
pub fn pair_logs(found: &[Discovered]) -> BTreeMap<usize, Vec<usize>> {
    let mut by_name: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    let split = |rel: &str| -> (String, String) {
        match rel.rfind('/') {
            Some(i) => (rel[..i].to_string(), rel[i + 1..].to_string()),
            None => (String::new(), rel.to_string()),
        }
    };
    for (i, d) in found.iter().enumerate() {
        if d.kind == discover::Kind::File {
            let (dir, name) = split(&d.rel);
            by_name
                .entry((dir, name.to_lowercase()))
                .or_default()
                .push(i);
        }
    }
    let mut out: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, d) in found.iter().enumerate() {
        if d.kind != discover::Kind::File {
            continue;
        }
        let (dir, name) = split(&d.rel);
        let lower = name.to_lowercase();
        for suf in LOG_SUFFIXES {
            if let Some(base) = lower.strip_suffix(suf) {
                if base.is_empty() {
                    continue;
                }
                if let Some(cands) = by_name.get(&(dir.clone(), base.to_string())) {
                    // prefer the exact-case name, then the first by path
                    let exact = cands.iter().find(|&&c| {
                        let (_, n) = split(&found[c].rel);
                        n == name[..base.len()]
                    });
                    let h = *exact.unwrap_or(&cands[0]);
                    if h != i {
                        out.entry(h).or_default().push(i);
                    }
                }
                break;
            }
        }
    }
    // a file claimed as a log is not also a hive candidate with logs of its own
    let claimed: std::collections::BTreeSet<usize> = out.values().flatten().copied().collect();
    out.retain(|h, _| !claimed.contains(h));
    for v in out.values_mut() {
        v.sort_by(|&a, &b| found[a].rel.cmp(&found[b].rel));
    }
    out
}

/// Starts with the `regf` signature.
pub fn has_regf_magic(p: &std::path::Path) -> bool {
    format::read_head(p, 4).is_ok_and(|b| b == b"regf")
}

/// Per-file counters, kept outside any decoder call so they stay right if it panics.
#[derive(Debug, Default, Clone)]
pub struct Acc {
    pub events: u64,
    pub errors: u64,
    pub warnings: u64,
    pub first: Option<i64>,
    pub last: Option<i64>,
}

/// Writes one file's events and errors to the worker's sink.
pub struct Out<'a, S: Sink> {
    pub src: &'a SourceRef,
    pub sink: &'a mut S,
}

impl<S: Sink> Out<'_, S> {
    pub fn error(
        &mut self,
        acc: &mut Acc,
        severity: Severity,
        stage: &'static str,
        code: &'static str,
        message: String,
        file_offset: Option<u64>,
    ) -> io::Result<()> {
        let locator = Locator {
            file_offset,
            ..Default::default()
        };
        let key = error_sort_key(Some(&self.src.relative_path), &locator, code, &message);
        let line = ErrorLine {
            wlp_schema: ERROR_SCHEMA,
            severity,
            stage,
            code,
            message,
            source: Some(self.src),
            locator,
        };
        let bytes = serde_json::to_vec(&line).map_err(io::Error::other)?;
        match severity {
            Severity::Error => acc.errors += 1,
            Severity::Warning => acc.warnings += 1,
        }
        self.sink.error(severity, key, bytes)
    }

    pub fn event<T: Serialize>(
        &mut self,
        acc: &mut Acc,
        time: &TimeField,
        file_offset: u64,
        line: &T,
    ) -> io::Result<()> {
        let key = event_sort_key(time, &self.src.relative_path, file_offset);
        let bytes = serde_json::to_vec(line).map_err(io::Error::other)?;
        if let (TimeStatus::Valid, Some(t)) = (&time.status, time.filetime) {
            acc.first = Some(acc.first.map_or(t, |f| f.min(t)));
            acc.last = Some(acc.last.map_or(t, |l| l.max(t)));
        }
        acc.events += 1;
        self.sink.event(key, bytes)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LogRef {
    pub relative_path: String,
    pub status: LogStatus,
    pub entries_applied: usize,
}

/// The `registry` object of a hive's or log's manifest entry.
#[derive(Debug, Clone, Serialize)]
pub struct FileStats {
    /// hive | transaction_log | other
    pub role: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_block: Option<BaseBlock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regf_kind: Option<RegfKind>,
    // hive
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirty: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dirty_reason: Option<String>,
    /// Whether the keys come from the primary file as collected (`primary`)
    /// or from the hive after log replay (`recovered`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<&'static str>,
    /// none | not_needed | applied | not_applied | partly_applied
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_replay: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_entries_applied: Option<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<LogRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layout: Option<format::LayoutStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub walk: Option<walk::WalkStats>,
    // log
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay: Option<replay::LogOutcome>,
    /// Time-zone settings found in this hive (summarized in the manifest's `time_zone`).
    #[serde(skip)]
    pub time_zone: Option<timezone::HiveTimeZone>,
    /// SOFTWARE keys the SRUM reader uses (`crate::srum::Software`), when the
    /// hive has any.
    #[serde(skip)]
    pub srum_software: Option<std::sync::Arc<crate::srum::Software>>,
}

impl FileStats {
    fn new(role: &'static str) -> FileStats {
        FileStats {
            role,
            base_block: None,
            regf_kind: None,
            dirty: None,
            dirty_reason: None,
            image: None,
            log_replay: None,
            log_entries_applied: None,
            logs: Vec::new(),
            layout: None,
            walk: None,
            hive: None,
            replay: None,
            time_zone: None,
            srum_software: None,
        }
    }
}

/// The result for one input file.
pub struct Done {
    pub entry: FileEntry,
    pub input_changed: bool,
}

struct Input<'a> {
    d: &'a Discovered,
    sha: String,
    src: SourceRef,
    acc: Acc,
    head: Vec<u8>,
}

fn read_input<'a>(d: &'a Discovered, ev: &str) -> io::Result<Input<'a>> {
    let sha = discover::sha256_file(&d.abs)?;
    let head = format::read_head(&d.abs, format::BASE_BLOCK_LEN)?;
    Ok(Input {
        d,
        src: SourceRef {
            source_id: discover::source_id(&d.rel, &sha),
            relative_path: d.rel.clone(),
            evidence_instance: ev.to_string(),
            artifact: ARTIFACT_HIVE,
        },
        sha,
        acc: Acc::default(),
        head,
    })
}

fn entry(
    inp: &Input,
    ev: &str,
    artifact: &'static str,
    disposition: Disposition,
    reason: String,
    stats: FileStats,
) -> Done {
    let changed = discover::sha256_file(&inp.d.abs)
        .map(|h| h != inp.sha)
        .unwrap_or(true);
    Done {
        entry: FileEntry {
            source_id: inp.src.source_id.clone(),
            relative_path: inp.d.rel.clone(),
            evidence_instance: ev.to_string(),
            size: inp.d.size,
            sha256: Some(inp.sha.clone()),
            artifact: Some(artifact),
            disposition,
            reason,
            events: inp.acc.events,
            errors: inp.acc.errors,
            warnings: inp.acc.warnings,
            first_event_time: inp.acc.first.and_then(format_ticks),
            last_event_time: inp.acc.last.and_then(format_ticks),
            evtx: None,
            mft: None,
            usn: None,
            registry: Some(stats),
            details: None,
            path_not_unicode: inp.d.lossy_name,
        },
        input_changed: changed,
    }
}

fn panic_text(p: Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_else(|| "unknown panic".into())
}

/// Process a hive candidate and the logs paired with it by name. Returns
/// `None` when `hive` does not start with `regf` (the caller then treats every
/// file on its own). With no logs, `hive` may be any regf file (a hive, or a
/// transaction log whose hive is not in the input).
/// Hive and log bytes that workers may hold in the decoder at the same time.
/// The decoder keeps a whole hive (and the logs passed to it) in memory, about
/// 1.5 times its size; this gate keeps the sum across workers under the budget.
/// A single hive larger than the budget is decoded alone.
pub const LOAD_BUDGET_BYTES: u64 = 1 << 30;

static GATE: LoadGate = LoadGate::new(LOAD_BUDGET_BYTES);

struct LoadGate {
    budget: u64,
    used: std::sync::Mutex<u64>,
    freed: std::sync::Condvar,
}

struct LoadPermit<'a> {
    gate: &'a LoadGate,
    n: u64,
}

impl LoadGate {
    const fn new(budget: u64) -> LoadGate {
        LoadGate {
            budget,
            used: std::sync::Mutex::new(0),
            freed: std::sync::Condvar::new(),
        }
    }

    /// Waits until `n` more bytes fit in the budget, or nothing else is loaded.
    fn acquire(&self, n: u64) -> LoadPermit<'_> {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        while *used > 0 && used.saturating_add(n) > self.budget {
            used = self.freed.wait(used).unwrap_or_else(|e| e.into_inner());
        }
        *used += n;
        LoadPermit { gate: self, n }
    }
}

/// Hold `n` bytes of the shared load budget while another reader keeps a
/// whole file in memory (the SRUM database reader, `crate::srum`).
pub(crate) fn acquire_load(n: u64) -> impl Drop {
    GATE.acquire(n)
}

impl Drop for LoadPermit<'_> {
    fn drop(&mut self) {
        let mut used = self.gate.used.lock().unwrap_or_else(|e| e.into_inner());
        *used -= self.n;
        self.gate.freed.notify_all();
    }
}

pub fn process<S: Sink>(
    hive: &Discovered,
    logs: &[&Discovered],
    ev: &str,
    sink: &mut S,
) -> io::Result<Option<Vec<Done>>> {
    let mut h = read_input(hive, ev)?;
    let bb = format::parse_base_block(&h.head);
    if h.head.len() < 4 || &h.head[..4] != b"regf" {
        return Ok(None);
    }
    let sig512 = h.head.get(512..516).map(|s| [s[0], s[1], s[2], s[3]]);
    let (kind, kind_problem) = match &bb {
        Some(b) => {
            let (k, p) = format::classify(b, sig512);
            (Some(k), p)
        }
        None => (None, None),
    };
    if kind != Some(RegfKind::Primary) {
        // not a hive: a lone transaction log, or an unreadable / unknown regf file
        let mut out = vec![lone_regf(h, bb, kind, kind_problem, ev, sink)?];
        for l in logs {
            let li = read_input(l, ev)?;
            let (bb, kind, problem) = header_of(&li);
            out.push(lone_regf(li, bb, kind, problem, ev, sink)?);
        }
        return Ok(Some(out));
    }
    let bb = bb.unwrap();

    // ---- the logs: what each one is and what is in it ----
    let mut log_inputs: Vec<Input> = Vec::new();
    let mut cands: Vec<LogCandidate> = Vec::new();
    for l in logs {
        let mut li = read_input(l, ev)?;
        li.src.artifact = ARTIFACT_LOG;
        let (lbb, lkind, lproblem) = header_of(&li);
        let inventory = if lkind == Some(RegfKind::LogNewFormat) && lproblem.is_none() {
            Some(format::read_log_entries(&l.abs)?)
        } else {
            None
        };
        cands.push(LogCandidate {
            rel: l.rel.clone(),
            len: l.size.unwrap_or(0),
            base_block: lbb,
            kind: lkind,
            kind_problem: lproblem,
            inventory,
        });
        log_inputs.push(li);
    }
    let plan = replay::plan(&bb, &cands);

    // ---- decode the hive (with the accepted logs) and walk it ----
    let mut stats = FileStats::new("hive");
    stats.base_block = Some(bb.clone());
    stats.regf_kind = Some(RegfKind::Primary);
    stats.dirty = Some(plan.hive_dirty);
    stats.dirty_reason = plan.dirty_reason.clone();
    let image = if plan.entries_applied > 0 {
        "recovered"
    } else {
        "primary"
    };
    stats.image = Some(image);
    stats.log_entries_applied = Some(plan.entries_applied);
    let hive_src = h.src.clone();
    let mut hout = Out {
        src: &hive_src,
        sink,
    };
    let mut fatal: Option<String> = None;

    if !bb.checksum_ok {
        hout.error(
            &mut h.acc,
            Severity::Warning,
            "decode",
            "registry.base_block_checksum_mismatch",
            "the hive's base block checksum is wrong (the hive is dirty); keys are read from the primary file as collected".into(),
            Some(508),
        )?;
    }
    if bb.major_version != 1 || !(3..=6).contains(&bb.minor_version) {
        hout.error(
            &mut h.acc,
            Severity::Warning,
            "decode",
            "registry.unexpected_version",
            format!(
                "hive format version {}.{} is outside the 1.3 to 1.6 the specification describes",
                bb.major_version, bb.minor_version
            ),
            Some(20),
        )?;
    }
    if let Some(p) = &kind_problem {
        hout.error(
            &mut h.acc,
            Severity::Warning,
            "decode",
            "registry.header_inconsistent",
            p.clone(),
            Some(28),
        )?;
    }

    // structure of the primary file as collected
    let (layout, problems) = format::check_layout(
        &hive.abs,
        plan.hive_bins_data_size_after as u64,
        &plan.replaced,
    )?;
    for p in &problems {
        hout.error(
            &mut h.acc,
            Severity::Error,
            "decode",
            p.code,
            p.message.clone(),
            Some(p.file_offset),
        )?;
    }
    stats.layout = Some(layout);

    // the decoder
    let mut wctx = walk::WalkCtx {
        out: &mut hout,
        acc: &mut h.acc,
        image,
        hive_file_name: bb.file_name.clone(),
        capture: timezone::Capture::default(),
        stats: walk::WalkStats::default(),
        parsers: artifacts::Parsers::default(),
        root_name: String::new(),
    };
    let load: u64 = hive.size.unwrap_or(0)
        + plan
            .logs
            .iter()
            .filter(|o| o.passed)
            .map(|o| o.pass_len)
            .sum::<u64>();
    let _permit = GATE.acquire(load);
    let res = catch_unwind(AssertUnwindSafe(
        || -> io::Result<Result<Vec<String>, String>> {
            let mut b =
                notatin::parser_builder::ParserBuilder::from_file(std::fs::File::open(&hive.abs)?);
            b.recover_deleted(false);
            for (i, o) in plan.logs.iter().enumerate() {
                if o.passed {
                    let mut bytes = Vec::with_capacity(o.pass_len as usize);
                    std::fs::File::open(&logs[i].abs)?
                        .take(o.pass_len)
                        .read_to_end(&mut bytes)?;
                    b.with_transaction_log(Cursor::new(bytes));
                }
            }
            let parser = match b.build() {
                Ok(p) => p,
                Err(e) => return Ok(Err(e.to_string())),
            };
            let parse_logs: Vec<String> = parser
                .get_parse_logs()
                .get()
                .map(|v| {
                    v.iter()
                        .map(|l| format!("{:?}: {}", l.code, l.text))
                        .collect()
                })
                .unwrap_or_default();
            wctx.walk(&parser)?;
            Ok(Ok(parse_logs))
        },
    ));
    let walk_stats = wctx.stats.clone();
    let capture = std::mem::take(&mut wctx.capture);
    drop(wctx);
    let parse_logs = match res {
        Ok(Ok(Ok(l))) => l,
        Ok(Ok(Err(e))) => {
            fatal = Some(format!("the decoder could not open the hive: {e}"));
            hout.error(
                &mut h.acc,
                Severity::Error,
                "decode",
                "registry.hive_unreadable",
                fatal.clone().unwrap(),
                Some(0),
            )?;
            Vec::new()
        }
        Ok(Err(e)) => {
            // an output (sink) failure, or the input vanished: abort the run
            if e.kind() == io::ErrorKind::NotFound || e.kind() == io::ErrorKind::PermissionDenied {
                fatal = Some(format!("cannot read hive: {e}"));
                hout.error(
                    &mut h.acc,
                    Severity::Error,
                    "read",
                    "read.failed",
                    fatal.clone().unwrap(),
                    None,
                )?;
                Vec::new()
            } else {
                return Err(e);
            }
        }
        Err(p) => {
            let msg = format!(
                "decoder panicked; hive abandoned at this point: {}",
                panic_text(p)
            );
            hout.error(
                &mut h.acc,
                Severity::Error,
                "decode",
                "wlp.decoder_panic",
                msg.clone(),
                None,
            )?;
            fatal = Some(msg);
            Vec::new()
        }
    };
    stats.walk = Some(walk_stats);

    // ---- check the decoder did what the plan says ----
    let reported = parse_logs.iter().find_map(|l| {
        l.split("Sequence numbers have been updated to ")
            .nth(1)
            .and_then(|r| r.split('.').next())
            .and_then(|n| n.trim().parse::<u32>().ok())
    });
    if fatal.is_none() && reported != plan.expected_reported_sequence {
        hout.error(
            &mut h.acc,
            Severity::Error,
            "verify",
            "registry.replay_accounting_mismatch",
            format!(
                "the decoder reports replay up to sequence number {reported:?}, WLP expected {:?}; which log entries were applied is not certain",
                plan.expected_reported_sequence
            ),
            None,
        )?;
    }
    for l in &parse_logs {
        // already accounted for by WLP's own replay plan and checks
        let known = l.contains("Applied transaction log(s)")
            || l.contains("Hive requires recovery")
            || l.contains("Skipping log entry; the log entry sequence number")
            || l.contains("Stopping log entry processing; hash mismatch")
            || l.contains("Skipping transaction logs because")
            || l.contains("Skipping log file; the log's primary sequence number")
            || l.contains("Stopping log entry processing; the hive_bin_data_size")
            || l.contains("Stopping log entry processing; the sequence number");
        if !known {
            hout.error(
                &mut h.acc,
                Severity::Warning,
                "decode",
                "registry.decoder_warning",
                l.clone(),
                None,
            )?;
        }
    }

    // ---- the dirty state, honestly ----
    let not_applied_reasons: Vec<String> = cands
        .iter()
        .zip(&plan.logs)
        .filter(|(_, o)| o.status != LogStatus::Applied)
        .map(|(c, o)| format!("{}: {}", c.rel, o.detail))
        .collect();
    let replay_state = if !plan.hive_dirty {
        if logs.is_empty() {
            "none"
        } else {
            "not_needed"
        }
    } else if plan.entries_applied == 0 {
        "not_applied"
    } else if plan.logs.iter().any(|o| !o.entry_warnings.is_empty()) {
        "partly_applied"
    } else {
        "applied"
    };
    stats.log_replay = Some(replay_state);
    if plan.hive_dirty && plan.entries_applied == 0 && fatal.is_none() {
        let why = if logs.is_empty() {
            "no transaction logs (.LOG, .LOG1, .LOG2) were found next to it".to_string()
        } else {
            format!(
                "no log entry could be applied ({})",
                not_applied_reasons.join("; ")
            )
        };
        hout.error(
            &mut h.acc,
            Severity::Error,
            "decode",
            "registry.dirty_hive_not_recovered",
            format!(
                "the hive is dirty ({}) and was not recovered: {why}. Keys are read from the primary file as collected; changes that were only in the logs are missing",
                plan.dirty_reason.clone().unwrap_or_default()
            ),
            None,
        )?;
    }
    for (c, o) in cands.iter().zip(&plan.logs) {
        stats.logs.push(LogRef {
            relative_path: c.rel.clone(),
            status: o.status,
            entries_applied: o.entries_applied,
        });
    }

    // time zone
    stats.time_zone = timezone::derive(&hive_src.source_id, &hive_src.relative_path, &capture);
    if !capture.software.is_empty() {
        stats.srum_software = Some(std::sync::Arc::new(capture.software.clone()));
    }
    if let Some(tz) = &stats.time_zone {
        if tz.status != "derived" {
            hout.error(
                &mut h.acc,
                Severity::Warning,
                "decode",
                "registry.time_zone_not_derived",
                format!(
                    "SYSTEM hive time-zone settings could not be derived ({}): {}{}",
                    tz.status,
                    tz.control_set_basis,
                    if tz.notes.is_empty() {
                        String::new()
                    } else {
                        format!("; {}", tz.notes.join("; "))
                    }
                ),
                tz.key_file_offset,
            )?;
        }
    }

    let (disposition, reason) = match (h.acc.errors > 0, h.acc.events > 0) {
        (false, true) => (
            Disposition::ParsedWithEvents,
            match replay_state {
                "applied" => format!(
                    "decoded after replaying {} transaction-log entries in memory",
                    plan.entries_applied
                ),
                _ => "decoded".to_string(),
            },
        ),
        (false, false) => (Disposition::ParsedNoEvents, "decoded; no keys".to_string()),
        (true, true) => (
            Disposition::Partial,
            format!("decoded with {} error(s); see errors.jsonl", h.acc.errors),
        ),
        (true, false) => (
            Disposition::Failed,
            fatal
                .clone()
                .unwrap_or_else(|| format!("no key could be decoded; {} error(s)", h.acc.errors)),
        ),
    };
    let mut out = vec![entry(&h, ev, ARTIFACT_HIVE, disposition, reason, stats)];

    // ---- one entry per log ----
    for ((mut li, c), o) in log_inputs.into_iter().zip(cands).zip(plan.logs) {
        let lsrc = li.src.clone();
        let mut lo = Out { src: &lsrc, sink };
        for (off, code, msg) in &o.entry_warnings {
            lo.error(
                &mut li.acc,
                Severity::Warning,
                "decode",
                code,
                msg.clone(),
                Some(*off),
            )?;
        }
        let (disposition, reason) = match o.status {
            LogStatus::Applied | LogStatus::NotApplied | LogStatus::Empty => (
                Disposition::ParsedNoEvents,
                format!("transaction log of {}: {}", hive.rel, o.detail),
            ),
            LogStatus::OldFormatNotReplayed => {
                if plan.hive_dirty {
                    lo.error(
                        &mut li.acc,
                        Severity::Warning,
                        "decode",
                        "registry.log_old_format_not_applied",
                        format!("old-format transaction log of the dirty hive {}; not replayed (WLP does not replay this format)", hive.rel),
                        Some(512),
                    )?;
                }
                (
                    Disposition::Unsupported,
                    format!("transaction log of {}: {}", hive.rel, o.detail),
                )
            }
            LogStatus::Invalid => {
                lo.error(
                    &mut li.acc,
                    Severity::Error,
                    "decode",
                    "registry.log_invalid",
                    o.detail.clone(),
                    Some(0),
                )?;
                (
                    Disposition::Failed,
                    format!("transaction log of {}: {}", hive.rel, o.detail),
                )
            }
        };
        if let (Some(lbb), true) = (&c.base_block, o.status != LogStatus::Invalid) {
            if !lbb.file_name.is_empty()
                && !bb.file_name.is_empty()
                && lbb.file_name != bb.file_name
            {
                lo.error(
                    &mut li.acc,
                    Severity::Warning,
                    "decode",
                    "registry.log_name_mismatch",
                    format!(
                        "the log's base block names {:?} but the hive's names {:?}; it may belong to another hive",
                        lbb.file_name, bb.file_name
                    ),
                    Some(48),
                )?;
            }
        }
        let mut st = FileStats::new("transaction_log");
        st.base_block = c.base_block.clone();
        st.regf_kind = c.kind;
        st.hive = Some(hive.rel.clone());
        st.replay = Some(o);
        out.push(entry(&li, ev, ARTIFACT_LOG, disposition, reason, st));
    }
    Ok(Some(out))
}

fn header_of(i: &Input) -> (Option<BaseBlock>, Option<RegfKind>, Option<String>) {
    let bb = format::parse_base_block(&i.head);
    let sig512 = i.head.get(512..516).map(|s| [s[0], s[1], s[2], s[3]]);
    match &bb {
        Some(b) => {
            let (k, p) = format::classify(b, sig512);
            (bb.clone(), Some(k), p)
        }
        None => (None, None, None),
    }
}

/// A regf file that is not processed as a hive with logs.
fn lone_regf<S: Sink>(
    mut i: Input,
    bb: Option<BaseBlock>,
    kind: Option<RegfKind>,
    problem: Option<String>,
    ev: &str,
    sink: &mut S,
) -> io::Result<Done> {
    let is_log = matches!(
        kind,
        Some(RegfKind::LogNewFormat) | Some(RegfKind::LogOldFormat)
    );
    if is_log {
        i.src.artifact = ARTIFACT_LOG;
    }
    let src = i.src.clone();
    let mut o = Out { src: &src, sink };
    let mut st = FileStats::new(if is_log { "transaction_log" } else { "other" });
    st.base_block = bb.clone();
    st.regf_kind = kind;
    let (disp, reason, artifact) = match (bb.is_some(), kind) {
        (false, _) => {
            o.error(
                &mut i.acc,
                Severity::Error,
                "decode",
                "registry.base_block_unreadable",
                format!("starts with regf but is too short for a base block ({} bytes)", i.head.len()),
                Some(0),
            )?;
            (Disposition::Failed, "registry file too short for a base block".to_string(), ARTIFACT_HIVE)
        }
        (true, Some(RegfKind::LogOldFormat)) | (true, Some(RegfKind::LogNewFormat)) => (
            Disposition::Unsupported,
            format!(
                "{} transaction log without its primary hive under the same name in the same directory{}; not applied",
                if kind == Some(RegfKind::LogOldFormat) { "old-format" } else { "new-format" },
                problem.map(|p| format!(" ({p})")).unwrap_or_default()
            ),
            ARTIFACT_LOG,
        ),
        _ => (
            Disposition::Unsupported,
            format!(
                "registry file of unknown type {}; not decoded",
                bb.as_ref().map_or(0, |b| b.file_type)
            ),
            ARTIFACT_HIVE,
        ),
    };
    Ok(entry(&i, ev, artifact, disp, reason, st))
}

/// The evidence instance's time zone from every hive entry's findings.
pub fn time_zone_summary(ev: &str, files: &[FileEntry]) -> timezone::EvidenceTimeZone {
    let sources = files
        .iter()
        .filter_map(|f| f.registry.as_ref().and_then(|r| r.time_zone.clone()))
        .collect();
    timezone::summarize(ev, sources)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn d(rel: &str) -> Discovered {
        Discovered {
            rel: rel.into(),
            abs: PathBuf::from(rel),
            kind: discover::Kind::File,
            size: Some(1),
            lossy_name: false,
        }
    }

    #[test]
    fn pairs_logs_by_name_without_case() {
        let f = vec![
            d("a/NTUSER.DAT"),
            d("a/ntuser.dat.LOG1"),
            d("a/ntuser.dat.LOG2"),
            d("b/SYSTEM"),
            d("b/SYSTEM.LOG"),
            d("c/SYSTEM.LOG1"),
            d("d/x.log"),
        ];
        let p = pair_logs(&f);
        assert_eq!(p.get(&0), Some(&vec![1, 2]));
        assert_eq!(p.get(&3), Some(&vec![4]));
        assert_eq!(p.len(), 2, "{p:?}");
    }

    #[test]
    fn filetime_edges() {
        assert_eq!(time_from_filetime(0, "x").status, TimeStatus::Invalid);
        assert_eq!(
            time_from_filetime(u64::MAX, "x").status,
            TimeStatus::Invalid
        );
        assert_eq!(
            time_from_filetime(130_000_000_000_000_000, "x").status,
            TimeStatus::Valid
        );
    }

    #[test]
    fn load_gate_keeps_concurrent_bytes_under_budget() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let gate = LoadGate::new(100);
        let now = AtomicU64::new(0);
        let peak = AtomicU64::new(0);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..20 {
                        let _p = gate.acquire(40);
                        let v = now.fetch_add(40, Ordering::SeqCst) + 40;
                        peak.fetch_max(v, Ordering::SeqCst);
                        std::thread::sleep(std::time::Duration::from_micros(200));
                        now.fetch_sub(40, Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(
            peak.load(Ordering::SeqCst),
            80,
            "two 40-byte loads fit, a third never"
        );
        // a load larger than the whole budget still runs, alone
        let p = gate.acquire(500);
        assert_eq!(*gate.used.lock().unwrap(), 500);
        drop(p);
        assert_eq!(*gate.used.lock().unwrap(), 0);
    }
}
