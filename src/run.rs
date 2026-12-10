//! `wlp timeline`: discover, decode in parallel, sort, write, read back and
//! reconcile, then write the report and (last) the manifest.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use serde::Serialize;
use serde_json::Value;

use crate::discover::{self, Discovered, Kind};
use crate::evtx_source::{self, FileStats, Sink};
use crate::mft_source::{self, MftStats};
use crate::model::*;
use crate::output::{self, OutFile, Written};
use crate::report;
use crate::sorter::{self, SpillSorter};
use crate::timefmt::{format_ticks, TimeStatus};
use crate::usn_source::{self, MftChoice, UsnStats};

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DECODER: &str = "evtx 0.16.1";
pub const DECODER_SOURCE: &str =
    "git+https://github.com/omerbenamram/evtx?rev=b8f839c0e655d7b8235c846ca2e442c48e346abe";

pub const EXIT_OK: i32 = 0;
pub const EXIT_FATAL: i32 = 2;
pub const EXIT_INPUT_PROBLEMS: i32 = 3;
pub const EXIT_USAGE: i32 = 64;

#[derive(Debug, Clone)]
pub struct Options {
    pub input: PathBuf,
    pub out: PathBuf,
    pub workers: usize,
    pub evidence_instance: Option<String>,
    pub sort_memory_bytes: usize,
    /// Which exports to derive from timeline.jsonl (see `export`).
    pub exports: crate::export::Options,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    ParsedWithEvents,
    ParsedNoEvents,
    Partial,
    Failed,
    Unsupported,
    Excluded,
    NotRun,
}

impl Disposition {
    pub fn as_str(&self) -> &'static str {
        match self {
            Disposition::ParsedWithEvents => "parsed_with_events",
            Disposition::ParsedNoEvents => "parsed_no_events",
            Disposition::Partial => "partial",
            Disposition::Failed => "failed",
            Disposition::Unsupported => "unsupported",
            Disposition::Excluded => "excluded",
            Disposition::NotRun => "not_run",
        }
    }
    pub const ALL: [Disposition; 7] = [
        Disposition::ParsedWithEvents,
        Disposition::ParsedNoEvents,
        Disposition::Partial,
        Disposition::Failed,
        Disposition::Unsupported,
        Disposition::Excluded,
        Disposition::NotRun,
    ];
}

#[derive(Debug, Clone, Serialize)]
pub struct FileEntry {
    pub source_id: String,
    pub relative_path: String,
    pub evidence_instance: String,
    pub size: Option<u64>,
    pub sha256: Option<String>,
    pub artifact: Option<&'static str>,
    pub disposition: Disposition,
    pub reason: String,
    pub events: u64,
    pub errors: u64,
    pub warnings: u64,
    pub first_event_time: Option<String>,
    pub last_event_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evtx: Option<FileStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mft: Option<MftStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usn: Option<UsnStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry: Option<crate::registry::FileStats>,
    /// Prefetch, LNK, jump list and Recycle Bin decoder statistics.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<crate::artifacts::Stats>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub path_not_unicode: bool,
}

/// Per-worker sink: two spill sorters plus per-file counters kept by the sink
/// itself, so counts stay right even if the decoder panics mid-file.
struct WorkerSink {
    events: SpillSorter,
    errors: SpillSorter,
    n_events: u64,
    n_errors: u64,
    n_warnings: u64,
}

impl Sink for WorkerSink {
    fn event(&mut self, key: Vec<u8>, line: Vec<u8>) -> io::Result<()> {
        self.n_events += 1;
        self.events.push(key, line)
    }
    fn error(&mut self, severity: Severity, key: Vec<u8>, line: Vec<u8>) -> io::Result<()> {
        match severity {
            Severity::Error => self.n_errors += 1,
            Severity::Warning => self.n_warnings += 1,
        }
        self.errors.push(key, line)
    }
}

impl WorkerSink {
    fn reset(&mut self) {
        self.n_events = 0;
        self.n_errors = 0;
        self.n_warnings = 0;
    }
}

fn fatal(msg: impl std::fmt::Display) -> i32 {
    eprintln!("wlp: FAILED: {msg}");
    eprintln!("wlp: the output directory is incomplete and must not be used as a result");
    EXIT_FATAL
}

/// Entry point for `wlp timeline`. Returns the process exit code.
pub fn timeline(opts: &Options) -> i32 {
    let started = jiff::Timestamp::now();
    // ---- locations ----
    let input = match opts.input.canonicalize() {
        Ok(p) if p.is_dir() => p,
        Ok(p) => {
            eprintln!("wlp: input {} is not a directory", p.display());
            return EXIT_USAGE;
        }
        Err(e) => {
            eprintln!("wlp: cannot open input {}: {e}", opts.input.display());
            return EXIT_USAGE;
        }
    };
    if let Some(why) = crate::guard::live_source_reason(&input) {
        eprintln!("wlp: refusing input {}: {why}", input.display());
        return EXIT_USAGE;
    }
    let out = match crate::guard::canonical_future(&opts.out) {
        Ok(p) => p,
        Err(e) => return fatal(format!("cannot resolve output {}: {e}", opts.out.display())),
    };
    if let Some(why) = crate::guard::overlap_reason(&input, &out) {
        eprintln!("wlp: refusing: {why}");
        return EXIT_USAGE;
    }
    if out.exists() {
        match fs::read_dir(&out) {
            Ok(mut rd) => {
                if rd.next().is_some() {
                    eprintln!("wlp: output directory {} is not empty; WLP never overwrites earlier results", out.display());
                    return EXIT_USAGE;
                }
            }
            Err(e) => {
                return fatal(format!(
                    "output {} is not a usable directory: {e}",
                    out.display()
                ))
            }
        }
    } else if let Err(e) = fs::create_dir_all(&out) {
        return fatal(format!(
            "cannot create output directory {}: {e}",
            out.display()
        ));
    }
    let work = out.join(".wlp-work");
    if let Err(e) = fs::create_dir(&work) {
        return fatal(format!(
            "cannot create work directory {}: {e}",
            work.display()
        ));
    }
    let evidence_instance = opts.evidence_instance.clone().unwrap_or_else(|| {
        input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "input".into())
    });

    match run_inner(opts, &input, &out, &work, &evidence_instance, started) {
        Ok(code) => code,
        Err(e) => {
            // best effort: leave a manifest that says the run failed
            let _ = write_failed_manifest(&out, &evidence_instance, &e, started, opts);
            fatal(e)
        }
    }
}

fn write_failed_manifest(
    out: &Path,
    ev: &str,
    err: &str,
    started: jiff::Timestamp,
    opts: &Options,
) -> io::Result<()> {
    let _ = fs::remove_file(out.join("manifest.json.partial"));
    let v = serde_json::json!({
        "wlp_schema": "wlp.manifest/1",
        "status": "failed",
        "failure": err,
        "evidence_instance": ev,
        "tool": tool_meta(),
        "run": run_meta(started, opts),
    });
    let mut f = OutFile::create(out, "manifest.json")?;
    f.write_all(&serde_json::to_vec_pretty(&v).map_err(io::Error::other)?)?;
    f.write_all(b"\n")?;
    f.finish().map(|_| ())
}

/// `decoder`/`decoder_source` name the EVTX decoder (kept from the first
/// release); `decoders` names every decoder by artifact type.
fn tool_meta() -> Value {
    serde_json::json!({
        "name": "wlp", "version": TOOL_VERSION, "decoder": DECODER, "decoder_source": DECODER_SOURCE,
        "decoders": {
            "evtx": {"decoder": DECODER, "source": DECODER_SOURCE},
            "mft": {"decoder": mft_source::DECODER, "source": mft_source::DECODER_SOURCE},
            "usn": {
                "decoder": usn_source::DECODER,
                "source": usn_source::DECODER_SOURCE,
                "path_resolver": usn_source::PATH_RESOLVER,
            },
            "registry": {"decoder": crate::registry::DECODER, "source": crate::registry::DECODER_SOURCE},
            "prefetch": {"decoder": crate::artifacts::DECODERS[0].0, "source": crate::artifacts::DECODERS[0].1},
            "lnk": {"decoder": crate::artifacts::DECODERS[1].0, "source": crate::artifacts::DECODERS[1].1},
            "jump_list": {"decoder": crate::artifacts::DECODERS[1].0, "source": crate::artifacts::DECODERS[1].1},
            "recycle_bin": {"decoder": crate::artifacts::DECODERS[2].0, "source": crate::artifacts::DECODERS[2].1},
        },
    })
}

fn run_meta(started: jiff::Timestamp, opts: &Options) -> Value {
    serde_json::json!({
        "note": "run metadata; differs between runs and is excluded from output comparisons",
        "started_utc": format!("{started:.7}"),
        "finished_utc": format!("{:.7}", jiff::Timestamp::now()),
        "workers": opts.workers,
        "exports_requested": {"l2tcsv": opts.exports.l2tcsv, "bodyfile": opts.exports.bodyfile},
        "sort_memory_bytes": opts.sort_memory_bytes,
        "input_argument": opts.input.to_string_lossy(),
        "output_argument": opts.out.to_string_lossy(),
        "working_directory": std::env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
        "host_os": std::env::consts::OS,
        "host_arch": std::env::consts::ARCH,
    })
}

struct Job<'a> {
    /// Index in discovery order.
    i: usize,
    d: &'a Discovered,
    /// Registry transaction logs paired with this file by name (see `registry::pair_logs`).
    logs: Vec<usize>,
}

struct JobResult {
    entry: FileEntry,
    input_changed: bool,
}

fn run_inner(
    opts: &Options,
    input: &Path,
    out: &Path,
    work: &Path,
    ev: &str,
    started: jiff::Timestamp,
) -> Result<i32, String> {
    let (found, walk_errors) = discover::walk(input);
    let paired = crate::registry::pair_logs(&found);
    let claimed: std::collections::BTreeSet<usize> = paired.values().flatten().copied().collect();
    let jobs: Vec<Job> = found
        .iter()
        .enumerate()
        .filter(|(i, _)| !claimed.contains(i))
        .map(|(i, d)| Job {
            i,
            d,
            logs: paired.get(&i).cloned().unwrap_or_default(),
        })
        .collect();
    // Every regular file named like a $MFT, for pairing USN journals with
    // their volume's MFT (see usn_source::choose_mft).
    let mfts: Vec<(String, PathBuf)> = found
        .iter()
        .filter(|d| d.kind == Kind::File && mft_source::is_named_mft(&d.rel, &d.abs))
        .map(|d| (d.rel.clone(), d.abs.clone()))
        .collect();
    let workers = opts.workers.max(1).min(jobs.len().max(1));
    let per_worker = (opts.sort_memory_bytes / (2 * workers)).max(64 * 1024);

    let next = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let results: Mutex<Vec<Option<JobResult>>> =
        Mutex::new((0..found.len()).map(|_| None).collect());
    let fatal_err: Mutex<Option<String>> = Mutex::new(None);
    let mut runs_events = Vec::new();
    let mut runs_errors = Vec::new();

    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for w in 0..workers {
            let (next, abort, results, fatal_err, jobs, found, mfts) =
                (&next, &abort, &results, &fatal_err, &jobs, &found, &mfts);
            handles.push(
                scope.spawn(move || -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
                    let mut sink = WorkerSink {
                        events: SpillSorter::new(work, &format!("w{w}-ev"), per_worker),
                        errors: SpillSorter::new(work, &format!("w{w}-er"), per_worker),
                        n_events: 0,
                        n_errors: 0,
                        n_warnings: 0,
                    };
                    loop {
                        if abort.load(Ordering::SeqCst) {
                            break;
                        }
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        if i >= jobs.len() {
                            break;
                        }
                        match process_job(&jobs[i], found, ev, mfts, &mut sink) {
                            Ok(rs) => {
                                let mut g = results.lock().unwrap();
                                for (k, r) in rs {
                                    g[k] = Some(r);
                                }
                            }
                            Err(e) => {
                                abort.store(true, Ordering::SeqCst);
                                fatal_err
                                    .lock()
                                    .unwrap()
                                    .get_or_insert(format!("writing intermediate data: {e}"));
                                break;
                            }
                        }
                    }
                    let ev_runs = sink.events.finish().map_err(|e| e.to_string())?;
                    let er_runs = sink.errors.finish().map_err(|e| e.to_string())?;
                    Ok((ev_runs, er_runs))
                }),
            );
        }
        for h in handles {
            match h.join() {
                Ok(Ok((a, b))) => {
                    runs_events.extend(a);
                    runs_errors.extend(b);
                }
                Ok(Err(e)) => {
                    fatal_err
                        .lock()
                        .unwrap()
                        .get_or_insert(format!("writing intermediate data: {e}"));
                }
                Err(_) => {
                    fatal_err
                        .lock()
                        .unwrap()
                        .get_or_insert("a worker thread panicked".into());
                }
            }
        }
    });
    if let Some(e) = fatal_err.into_inner().unwrap() {
        return Err(e);
    }

    // ---- per-file entries (in discovery order, which is sorted by path) ----
    let results = results.into_inner().unwrap();
    let mut files: Vec<FileEntry> = Vec::with_capacity(jobs.len());
    let mut input_changed = Vec::new();
    for (i, r) in results.into_iter().enumerate() {
        match r {
            Some(r) => {
                if r.input_changed {
                    input_changed.push(r.entry.relative_path.clone());
                }
                files.push(r.entry);
            }
            None => {
                let d = &found[i];
                files.push(FileEntry {
                    source_id: discover::source_id(&d.rel, "not-run"),
                    relative_path: d.rel.clone(),
                    evidence_instance: ev.to_string(),
                    size: d.size,
                    sha256: None,
                    artifact: None,
                    disposition: Disposition::NotRun,
                    reason: "run stopped before this file was processed".into(),
                    events: 0,
                    errors: 0,
                    warnings: 0,
                    first_event_time: None,
                    last_event_time: None,
                    evtx: None,
                    mft: None,
                    usn: None,
                    registry: None,
                    details: None,
                    path_not_unicode: d.lossy_name,
                });
            }
        }
    }

    // ---- run-level errors (discovery) go through their own sorter ----
    let mut top = SpillSorter::new(work, "top-er", 1 << 20);
    let mut run_level_errors = 0u64;
    for de in &walk_errors {
        let loc = Locator::default();
        let line = ErrorLine {
            wlp_schema: ERROR_SCHEMA,
            severity: Severity::Error,
            stage: "discover",
            code: "discover.unreadable",
            message: format!(
                "{}: {}",
                if de.rel.is_empty() { "." } else { &de.rel },
                de.message
            ),
            source: None,
            locator: loc,
        };
        let key = error_sort_key(None, &loc, line.code, &line.message);
        top.push(key, serde_json::to_vec(&line).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        run_level_errors += 1;
    }
    runs_errors.extend(top.finish().map_err(|e| e.to_string())?);

    // ---- write timeline.jsonl and errors.jsonl ----
    let mut tl =
        OutFile::create(out, "timeline.jsonl").map_err(|e| format!("timeline.jsonl: {e}"))?;
    sorter::merge_runs(work, "m-ev", runs_events, &mut |l| tl.line(l))
        .map_err(|e| format!("timeline.jsonl: {e}"))?;
    let tl_w = tl.finish().map_err(|e| format!("timeline.jsonl: {e}"))?;
    let mut er = OutFile::create(out, "errors.jsonl").map_err(|e| format!("errors.jsonl: {e}"))?;
    sorter::merge_runs(work, "m-er", runs_errors, &mut |l| er.line(l))
        .map_err(|e| format!("errors.jsonl: {e}"))?;
    let er_w = er.finish().map_err(|e| format!("errors.jsonl: {e}"))?;
    fs::remove_dir(work).map_err(|e| format!("removing work directory: {e}"))?;

    // ---- exports derived from timeline.jsonl (l2tcsv, body file) ----
    let exported = crate::export::write(out, &tl_w, opts.exports)?;

    // ---- independent read-back and reconciliation ----
    let mut verification = reconcile(out, &files, &tl_w, &er_w, run_level_errors);
    verification
        .problems
        .extend(crate::export::reconcile(out, &files, &exported));
    let mut problems = verification.problems.clone();
    for p in &input_changed {
        problems.push(format!("input file changed while WLP was reading it: {p}"));
    }

    // ---- analyst pivots: filtered views of the timeline on disk, read back ----
    let pivots = crate::pivots::build(out, &tl_w).map_err(|e| format!("pivots: {e}"))?;
    let pivot_problems = crate::pivots::reconcile(out, &pivots);
    problems.extend(pivot_problems.iter().cloned());

    let status = if problems.is_empty() {
        "complete"
    } else {
        "failed"
    };
    let mut by_disp: BTreeMap<&'static str, u64> =
        Disposition::ALL.iter().map(|d| (d.as_str(), 0)).collect();
    for f in &files {
        *by_disp.get_mut(f.disposition.as_str()).unwrap() += 1;
    }
    let totals = serde_json::json!({
        "files_discovered": files.len(),
        "by_disposition": by_disp,
        "events": tl_w.lines,
        "error_lines": verification.error_lines,
        "warning_lines": verification.warning_lines,
        "run_level_errors": run_level_errors,
    });

    let time_zone = crate::registry::time_zone_summary(ev, &files);

    // ---- report.md, then manifest.json last ----
    let report_text = report::render(&report::ReportInput {
        evidence_instance: ev,
        tool_version: TOOL_VERSION,
        decoder: DECODER,
        decoder_source: DECODER_SOURCE,
        files: &files,
        timeline: &tl_w,
        errors: &er_w,
        error_codes: &verification.codes,
        problems: &problems,
        run_level_errors: &walk_errors,
        extra_sections: &[
            crate::registry::report::section(&files, &time_zone),
            crate::export::report_section(&exported),
            crate::pivots::report_section(&pivots),
        ],
    });
    let mut rp = OutFile::create(out, "report.md").map_err(|e| format!("report.md: {e}"))?;
    rp.write_all(report_text.as_bytes())
        .map_err(|e| format!("report.md: {e}"))?;
    let rp_w = rp.finish().map_err(|e| format!("report.md: {e}"))?;

    let mut outputs = serde_json::json!({
        "timeline.jsonl": tl_w,
        "errors.jsonl": er_w,
        "report.md": rp_w,
    });
    for ex in &exported {
        outputs[ex.file] = serde_json::to_value(&ex.written).map_err(|e| e.to_string())?;
    }
    for (name, w) in pivots.outputs() {
        outputs[name] = serde_json::to_value(w).map_err(|e| e.to_string())?;
    }
    let manifest = serde_json::json!({
        "wlp_schema": "wlp.manifest/1",
        "status": status,
        "tool": tool_meta(),
        "evidence_instance": ev,
        "artifact_types_decoded": [
            "evtx", "mft", "usn", crate::registry::ARTIFACT_HIVE, crate::registry::ARTIFACT_LOG,
            crate::artifacts::PREFETCH, crate::artifacts::LNK, crate::artifacts::JUMP_LIST, crate::artifacts::RECYCLE_BIN,
        ],
        "time_zone": &time_zone,
        "totals": totals,
        "files": files,
        "pivots": pivots.manifest(),
        "outputs": outputs,
        "exports": crate::export::manifest(&exported, &files),
        "verification": {
            "readback": if verification.problems.is_empty() { "passed" } else { "failed" },
            "pivot_readback": if pivot_problems.is_empty() { "passed" } else { "failed" },
            "inputs_unchanged": input_changed.is_empty(),
            "problems": problems,
        },
        "run": run_meta(started, opts),
    });
    let mut mf =
        OutFile::create(out, "manifest.json").map_err(|e| format!("manifest.json: {e}"))?;
    mf.write_all(&serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?)
        .and_then(|_| mf.write_all(b"\n"))
        .map_err(|e| format!("manifest.json: {e}"))?;
    mf.finish().map_err(|e| format!("manifest.json: {e}"))?;

    if !problems.is_empty() {
        for p in &problems {
            eprintln!("wlp: verification: {p}");
        }
        return Ok(fatal(
            "output verification failed (see manifest.json verification.problems)",
        ));
    }
    let bad = files
        .iter()
        .filter(|f| matches!(f.disposition, Disposition::Failed | Disposition::Partial))
        .count();
    eprintln!(
        "wlp: complete: {} file(s), {} event(s), {} error line(s), {} warning line(s); {} file(s) failed or partial",
        files.len(),
        tl_w.lines,
        verification.error_lines,
        verification.warning_lines,
        bad
    );
    Ok(if bad > 0 || run_level_errors > 0 {
        EXIT_INPUT_PROBLEMS
    } else {
        EXIT_OK
    })
}

fn process_job(
    job: &Job,
    found: &[Discovered],
    ev: &str,
    mfts: &[(String, PathBuf)],
    sink: &mut WorkerSink,
) -> io::Result<Vec<(usize, JobResult)>> {
    if !job.logs.is_empty() {
        let logs: Vec<&Discovered> = job.logs.iter().map(|&k| &found[k]).collect();
        sink.reset();
        if let Some(done) = crate::registry::process(job.d, &logs, ev, sink)? {
            let idx = std::iter::once(job.i).chain(job.logs.iter().copied());
            return Ok(idx
                .zip(done)
                .map(|(k, d)| {
                    (
                        k,
                        JobResult {
                            entry: d.entry,
                            input_changed: d.input_changed,
                        },
                    )
                })
                .collect());
        }
        // not a registry hive: every file on its own
        let mut out = vec![(job.i, process_one(job.d, ev, mfts, sink)?)];
        for &k in &job.logs {
            out.push((k, process_one(&found[k], ev, mfts, sink)?));
        }
        return Ok(out);
    }
    Ok(vec![(job.i, process_one(job.d, ev, mfts, sink)?)])
}

/// Per-artifact decoder statistics.
enum Stats {
    Evtx(FileStats),
    Mft(MftStats),
    Usn(UsnStats),
    Shell(crate::artifacts::Stats),
}

fn process_one(
    d: &Discovered,
    ev: &str,
    mfts: &[(String, PathBuf)],
    sink: &mut WorkerSink,
) -> io::Result<JobResult> {
    sink.reset();
    let base =
        |source_id: String, disposition, reason: String, sha: Option<String>, artifact| FileEntry {
            source_id,
            relative_path: d.rel.clone(),
            evidence_instance: ev.to_string(),
            size: d.size,
            sha256: sha,
            artifact,
            disposition,
            reason,
            events: 0,
            errors: 0,
            warnings: 0,
            first_event_time: None,
            last_event_time: None,
            evtx: None,
            mft: None,
            usn: None,
            registry: None,
            details: None,
            path_not_unicode: d.lossy_name,
        };
    match d.kind {
        Kind::Symlink => {
            return Ok(JobResult {
                entry: base(
                    discover::source_id(&d.rel, "symlink"),
                    Disposition::Excluded,
                    "symbolic link; not followed".into(),
                    None,
                    None,
                ),
                input_changed: false,
            })
        }
        Kind::Other => {
            return Ok(JobResult {
                entry: base(
                    discover::source_id(&d.rel, "special"),
                    Disposition::Excluded,
                    "not a regular file".into(),
                    None,
                    None,
                ),
                input_changed: false,
            })
        }
        Kind::File => {}
    }
    let sha_before = match discover::sha256_file(&d.abs) {
        Ok(h) => h,
        Err(e) => {
            let src = SourceRef {
                source_id: discover::source_id(&d.rel, "unreadable"),
                relative_path: d.rel.clone(),
                evidence_instance: ev.to_string(),
                artifact: "unknown",
            };
            let mut ctx = evtx_source::Ctx {
                src: &src,
                sink,
                stats: FileStats::default(),
            };
            ctx.emit_error(
                Severity::Error,
                "read",
                "read.failed",
                format!("cannot read file: {e}"),
                Locator::default(),
            )?;
            let mut entry = base(
                src.source_id.clone(),
                Disposition::Failed,
                format!("cannot read file: {e}"),
                None,
                None,
            );
            entry.errors = 1;
            return Ok(JobResult {
                entry,
                input_changed: false,
            });
        }
    };
    let source_id = discover::source_id(&d.rel, &sha_before);
    if discover::has_partial_copy_marker(&d.rel) {
        // A collector renamed a copy that failed part-way. Its signature may
        // still be intact, so without this rule a truncated EVTX, hive or
        // $MFT would be decoded as if whole. It is excluded, and the warning
        // puts it in errors.jsonl so the lost artifact is not silent.
        let why = format!(
            "the collector marked this copy as incomplete (name ends {}); not decoded, so a truncated copy cannot pass for a whole artifact",
            discover::PARTIAL_COPY_SUFFIX
        );
        let src = SourceRef {
            source_id: source_id.clone(),
            relative_path: d.rel.clone(),
            evidence_instance: ev.to_string(),
            artifact: "unknown",
        };
        let mut ctx = evtx_source::Ctx {
            src: &src,
            sink,
            stats: FileStats::default(),
        };
        ctx.emit_error(
            Severity::Warning,
            "discover",
            "input.partial_copy_excluded",
            why.clone(),
            Locator::default(),
        )?;
        let changed = discover::sha256_file(&d.abs)
            .map(|h| h != sha_before)
            .unwrap_or(true);
        let mut entry = base(
            source_id,
            Disposition::Excluded,
            why,
            Some(sha_before),
            None,
        );
        entry.warnings = 1;
        return Ok(JobResult {
            entry,
            input_changed: changed,
        });
    }
    if crate::registry::has_regf_magic(&d.abs) {
        if let Some(mut done) = crate::registry::process(d, &[], ev, sink)? {
            let d = done.remove(0);
            let changed = d.input_changed || d.entry.sha256.as_deref() != Some(&sha_before);
            return Ok(JobResult {
                entry: d.entry,
                input_changed: changed,
            });
        }
    }
    let is_evtx =
        discover::has_evtx_magic(&d.abs).unwrap_or(false) || discover::has_evtx_extension(&d.rel);
    let mut shell_kind = None;
    let artifact = if is_evtx {
        Ok("evtx")
    } else if usn_source::is_usn_journal_name(&d.rel) {
        Ok("usn")
    } else if usn_source::is_usn_max_name(&d.rel) {
        Err("USN journal $Max stream: the journal's ID and size limits, no change records; not decoded")
    } else if mft_source::has_mft_mirror_name(&d.rel) {
        Err("$MFTMirr holds copies of the first $MFT records; not decoded, so they are not duplicated")
    } else if mft_source::has_mft_magic(&d.abs).unwrap_or(false)
        || mft_source::has_exact_mft_name(&d.rel)
    {
        Ok("mft")
    } else if mft_source::has_mft_name(&d.rel) {
        if mft_source::has_mft_record_near_start(&d.abs).unwrap_or(false) {
            Ok("mft")
        } else {
            Err("named like an $MFT export (MFT or *.mft) but no FILE record header in its first 64 KiB; not decoded")
        }
    } else {
        match crate::artifacts::detect_file(&d.rel, &d.abs) {
            Ok(crate::artifacts::Detection::Found(k)) => {
                shell_kind = Some(k);
                Ok(k.artifact())
            }
            Ok(crate::artifacts::Detection::Unsupported(why)) => Err(why),
            _ => Err("not a recognised artifact (no EVTX, $MFT, registry, Prefetch, LNK, jump list or Recycle Bin signature, and not named like a USN journal); this release decodes EVTX, $MFT, USN journals, registry hives with their transaction logs, Prefetch, LNK, jump lists and Recycle Bin index files"),
        }
    };
    let artifact = match artifact {
        Ok(a) => a,
        Err(why) => {
            let changed = discover::sha256_file(&d.abs)
                .map(|h| h != sha_before)
                .unwrap_or(true);
            return Ok(JobResult {
                entry: base(
                    source_id,
                    Disposition::Unsupported,
                    why.into(),
                    Some(sha_before),
                    None,
                ),
                input_changed: changed,
            });
        }
    };
    let is_usn = artifact == "usn";
    let src = SourceRef {
        source_id: source_id.clone(),
        relative_path: d.rel.clone(),
        evidence_instance: ev.to_string(),
        artifact,
    };
    // The $MFT a journal is paired with, and its identity (hashed before
    // and after, like every input, so a change is caught).
    let mft_choice = if is_usn {
        usn_source::choose_mft(&d.rel, mfts)
    } else {
        MftChoice::None
    };
    let mft_identity = match &mft_choice {
        MftChoice::One { rel, abs } => discover::sha256_file(abs)
            .ok()
            .map(|h| (discover::source_id(rel, &h), h)),
        _ => None,
    };
    let res = catch_unwind(AssertUnwindSafe(|| match artifact {
        _ if shell_kind.is_some() => {
            crate::artifacts::process(shell_kind.unwrap(), &d.abs, &src, sink).map(Stats::Shell)
        }
        "mft" => mft_source::process(&d.abs, &src, sink).map(Stats::Mft),
        "usn" => usn_source::process(&d.abs, &src, &mft_choice, mft_identity.clone(), sink)
            .map(Stats::Usn),
        _ => evtx_source::process(&d.abs, &src, sink).map(Stats::Evtx),
    }));
    let stats = match res {
        Ok(Ok(s)) => Some(s),
        Ok(Err(e)) => return Err(e),
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown panic".into());
            let mut ctx = evtx_source::Ctx {
                src: &src,
                sink,
                stats: FileStats::default(),
            };
            ctx.emit_error(
                Severity::Error,
                "decode",
                "wlp.decoder_panic",
                format!("decoder panicked; file abandoned at this point: {msg}"),
                Locator::default(),
            )?;
            None
        }
    };
    let (events, errors, warnings) = (sink.n_events, sink.n_errors, sink.n_warnings);
    let mut changed = discover::sha256_file(&d.abs)
        .map(|h| h != sha_before)
        .unwrap_or(true);
    let mut stats = stats;
    if let (Some(Stats::Usn(u)), MftChoice::One { abs, .. }, Some((_, h))) =
        (&mut stats, &mft_choice, &mft_identity)
    {
        if discover::sha256_file(abs).map(|n| &n != h).unwrap_or(true) {
            u.mft.changed = true;
            changed = true;
        }
    }
    let unreadable = match &stats {
        Some(Stats::Evtx(s)) => s.unreadable,
        Some(Stats::Mft(s)) => s.unreadable,
        Some(Stats::Usn(s)) => s.unreadable,
        Some(Stats::Shell(s)) => s.unreadable,
        None => false,
    };
    let (disposition, reason) = match (errors > 0, events > 0) {
        (false, true) => (Disposition::ParsedWithEvents, "decoded".to_string()),
        (false, false) if shell_kind.is_some() => (
            Disposition::ParsedNoEvents,
            "decoded; the file records no times (no run time, entry or link)".to_string(),
        ),
        (true, false) if shell_kind.is_some() && unreadable => (
            Disposition::Failed,
            "the file could not be decoded as the format its signature declares; see errors.jsonl"
                .to_string(),
        ),
        (false, false) if artifact == "mft" => (
            Disposition::ParsedNoEvents,
            "decoded; no record holds a $STANDARD_INFORMATION or $FILE_NAME attribute".to_string(),
        ),
        (false, false) => (
            Disposition::ParsedNoEvents,
            if is_evtx {
                "decoded; the file holds no records".to_string()
            } else {
                "decoded; the journal holds no records (zeros only)".to_string()
            },
        ),
        (true, true) => (
            Disposition::Partial,
            format!("decoded with {errors} error(s); see errors.jsonl"),
        ),
        (true, false) if unreadable && artifact == "mft" => (
            Disposition::Failed,
            "$MFT could not be opened or no record size could be determined".to_string(),
        ),
        (true, false) if unreadable => (
            Disposition::Failed,
            if is_evtx {
                "EVTX file header could not be read".to_string()
            } else {
                "the journal could not be opened".to_string()
            },
        ),
        (true, false) => (
            Disposition::Failed,
            format!("no record could be decoded; {errors} error(s)"),
        ),
    };
    let mut entry = base(
        source_id,
        disposition,
        reason,
        Some(sha_before),
        Some(artifact),
    );
    entry.events = events;
    entry.errors = errors;
    entry.warnings = warnings;
    let (first, last) = match &stats {
        Some(Stats::Evtx(s)) => (s.first_time, s.last_time),
        Some(Stats::Mft(s)) => (s.first_time, s.last_time),
        Some(Stats::Usn(s)) => (s.first_time, s.last_time),
        Some(Stats::Shell(s)) => (s.first_time, s.last_time),
        None => (None, None),
    };
    entry.first_event_time = first.and_then(format_ticks);
    entry.last_event_time = last.and_then(format_ticks);
    match stats {
        Some(Stats::Evtx(s)) => entry.evtx = Some(s),
        Some(Stats::Mft(s)) => entry.mft = Some(s),
        Some(Stats::Usn(s)) => entry.usn = Some(s),
        Some(Stats::Shell(s)) => entry.details = Some(s),
        None => {}
    }
    Ok(JobResult {
        entry,
        input_changed: changed,
    })
}

pub struct Verification {
    pub problems: Vec<String>,
    pub error_lines: u64,
    pub warning_lines: u64,
    /// (code, severity) -> count
    pub codes: BTreeMap<(String, String), u64>,
}

/// Read both exports back from disk, independently of the code that wrote
/// them, and reconcile them with the per-file counts.
fn reconcile(
    out: &Path,
    files: &[FileEntry],
    tl: &Written,
    er: &Written,
    run_level_errors: u64,
) -> Verification {
    let mut problems = Vec::new();
    let mut ev_count: BTreeMap<String, u64> = BTreeMap::new();
    let mut prev_key: Option<Vec<u8>> = None;
    let known: BTreeMap<&str, &FileEntry> =
        files.iter().map(|f| (f.source_id.as_str(), f)).collect();
    let r = output::read_lines(&out.join("timeline.jsonl"), |n, line| {
        let v: Value = serde_json::from_slice(line)
            .map_err(|e| format!("timeline.jsonl line {n}: not JSON: {e}"))?;
        if v["wlp_schema"] != EVENT_SCHEMA {
            return Err(format!("timeline.jsonl line {n}: wrong schema"));
        }
        let sid = v["source"]["source_id"]
            .as_str()
            .ok_or(format!("timeline.jsonl line {n}: no source_id"))?;
        let rel = v["source"]["relative_path"]
            .as_str()
            .ok_or(format!("timeline.jsonl line {n}: no relative_path"))?;
        if v["source"]["evidence_instance"].as_str().is_none() {
            return Err(format!("timeline.jsonl line {n}: no evidence_instance"));
        }
        let f = known
            .get(sid)
            .ok_or(format!("timeline.jsonl line {n}: unknown source_id {sid}"))?;
        if f.relative_path != rel {
            return Err(format!(
                "timeline.jsonl line {n}: source_id/relative_path mismatch"
            ));
        }
        if v["source"]["artifact"].as_str() != f.artifact {
            return Err(format!(
                "timeline.jsonl line {n}: artifact differs from the manifest"
            ));
        }
        let mut off = v["locator"]["file_offset"].as_u64();
        // Each artifact type has its own record locator, and an event's
        // artifact must be the one the manifest gives its file.
        let artifact = v["source"]["artifact"].as_str().unwrap_or("");
        if f.artifact != Some(artifact) {
            return Err(format!(
                "timeline.jsonl line {n}: artifact {artifact:?} but the manifest says {:?}",
                f.artifact
            ));
        }
        let loc = &v["locator"];
        let located = match artifact {
            "evtx" => loc["record_number"].as_u64().is_some(),
            "usn" => loc["usn"].as_u64().is_some(),
            "mft" => loc["mft_entry"].as_u64().is_some() && loc["mft_sequence"].as_u64().is_some(),
            "registry_hive" => {
                loc["cell_offset"].as_u64().is_some() && loc["image"].as_str().is_some()
            }
            // The event's index in its file is the tie-breaker; a file
            // offset is given only where the record has one place.
            a if crate::artifacts::ARTIFACTS.contains(&a) => {
                off = loc["item"].as_u64();
                off.is_some()
            }
            _ => {
                return Err(format!(
                    "timeline.jsonl line {n}: unknown artifact {artifact:?}"
                ))
            }
        };
        if off.is_none() || !located {
            return Err(format!(
                "timeline.jsonl line {n}: incomplete record locator"
            ));
        }
        let status = v["time"]["status"].as_str().unwrap_or("");
        let tf = crate::timefmt::TimeField {
            status: if status == "valid" {
                TimeStatus::Valid
            } else {
                TimeStatus::Invalid
            },
            value: None,
            filetime: v["time"]["filetime"].as_i64(),
            raw: None,
            reason: None,
            field: "",
        };
        if status == "valid" && (tf.filetime.is_none() || v["time"]["value"].as_str().is_none()) {
            return Err(format!("timeline.jsonl line {n}: valid time without value"));
        }
        let key = event_sort_key(&tf, rel, off.unwrap());
        if let Some(p) = &prev_key {
            if &key < p {
                return Err(format!("timeline.jsonl line {n}: out of order"));
            }
        }
        prev_key = Some(key);
        *ev_count.entry(sid.to_string()).or_default() += 1;
        Ok(())
    });
    match r {
        Ok(w) => {
            if w.lines != tl.lines || w.sha256 != tl.sha256 {
                problems.push("timeline.jsonl on disk differs from what was written".into());
            }
        }
        Err(e) => problems.push(e),
    }

    let mut er_count: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut codes: BTreeMap<(String, String), u64> = BTreeMap::new();
    let (mut error_lines, mut warning_lines, mut sourceless) = (0u64, 0u64, 0u64);
    let r = output::read_lines(&out.join("errors.jsonl"), |n, line| {
        let v: Value = serde_json::from_slice(line)
            .map_err(|e| format!("errors.jsonl line {n}: not JSON: {e}"))?;
        if v["wlp_schema"] != ERROR_SCHEMA {
            return Err(format!("errors.jsonl line {n}: wrong schema"));
        }
        let sev = v["severity"].as_str().unwrap_or("").to_string();
        let code = v["code"].as_str().unwrap_or("").to_string();
        *codes.entry((code, sev.clone())).or_default() += 1;
        match sev.as_str() {
            "error" => error_lines += 1,
            "warning" => warning_lines += 1,
            _ => return Err(format!("errors.jsonl line {n}: bad severity")),
        }
        match v["source"]["source_id"].as_str() {
            Some(sid) => {
                if !known.contains_key(sid) {
                    return Err(format!("errors.jsonl line {n}: unknown source_id {sid}"));
                }
                if v["source"]["relative_path"].as_str().is_none()
                    || v["source"]["evidence_instance"].as_str().is_none()
                {
                    return Err(format!("errors.jsonl line {n}: incomplete source"));
                }
                let e = er_count.entry(sid.to_string()).or_default();
                if sev == "error" {
                    e.0 += 1
                } else {
                    e.1 += 1
                }
            }
            None => sourceless += 1,
        }
        Ok(())
    });
    match r {
        Ok(w) => {
            if w.lines != er.lines || w.sha256 != er.sha256 {
                problems.push("errors.jsonl on disk differs from what was written".into());
            }
        }
        Err(e) => problems.push(e),
    }
    if sourceless != run_level_errors {
        problems.push(format!(
            "errors.jsonl: {sourceless} run-level error line(s), expected {run_level_errors}"
        ));
    }
    for f in files {
        let got = ev_count.get(&f.source_id).copied().unwrap_or(0);
        if got != f.events {
            problems.push(format!(
                "{}: {} event line(s) in timeline.jsonl, manifest says {}",
                f.relative_path, got, f.events
            ));
        }
        let (e, w) = er_count.get(&f.source_id).copied().unwrap_or((0, 0));
        if e != f.errors || w != f.warnings {
            problems.push(format!(
                "{}: {e} error / {w} warning line(s) in errors.jsonl, manifest says {} / {}",
                f.relative_path, f.errors, f.warnings
            ));
        }
    }
    let total: u64 = files.iter().map(|f| f.events).sum();
    if total != tl.lines {
        problems.push(format!(
            "timeline.jsonl has {} lines, files account for {total}",
            tl.lines
        ));
    }
    Verification {
        problems,
        error_lines,
        warning_lines,
        codes,
    }
}
