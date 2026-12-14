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
    /// What to read from a disk image input (see `image`).
    pub image: crate::image::Options,
    /// Sigma rule files or directories to run over the timeline (see `sigma`).
    pub sigma: Vec<PathBuf>,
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
    // The path as given is checked before anything is opened: a live shadow
    // copy or device path may not even resolve, and an image's header is read
    // to detect its format, which must never happen to a live disk.
    if let Some(why) = crate::guard::live_source_reason(&opts.input) {
        eprintln!("wlp: refusing input {}: {why}", opts.input.display());
        return EXIT_USAGE;
    }
    // Sigma rules are read before anything is written, so a rules path that
    // cannot be read stops the run as a usage error.
    let sigma = if opts.sigma.is_empty() {
        None
    } else {
        match crate::sigma::load(&opts.sigma) {
            Ok(rs) => Some(rs),
            Err(e) => {
                eprintln!("wlp: cannot read Sigma rules: {e}");
                return EXIT_USAGE;
            }
        }
    };
    let input = match opts.input.canonicalize() {
        Ok(p) if p.is_dir() => p,
        Ok(p) if p.is_file() && forensicat_core::verify::looks_like_collection(&p) => p,
        Ok(p) if p.is_file() && crate::zip_input::looks_like_zip(&p) => {
            if discover::has_partial_copy_marker(&p.to_string_lossy()) {
                eprintln!(
                    "wlp: refusing input {}: the collector marked this archive as incomplete; use the collection directory it kept beside it",
                    p.display()
                );
                return EXIT_USAGE;
            }
            p
        }
        Ok(p) if p.is_file() => p,
        Ok(p) => {
            eprintln!(
                "wlp: input {} is neither a directory, a ZIP archive nor a disk image file",
                p.display()
            );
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
    let is_collection = input.is_file() && forensicat_core::verify::looks_like_collection(&input);
    if input.is_file() && !is_collection && !crate::zip_input::looks_like_zip(&input) {
        match crate::image::detect(&input) {
            Ok(Some(_)) => {}
            Ok(None) => {
                eprintln!(
                    "wlp: input {} is neither a directory, a ZIP archive nor a disk image (E01, raw, VHD, VHDX, VMDK)",
                    input.display()
                );
                return EXIT_USAGE;
            }
            Err(why) => {
                eprintln!("wlp: input {} is {why}", input.display());
                return EXIT_USAGE;
            }
        }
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
    let is_zip = !is_collection && input.is_file() && crate::zip_input::looks_like_zip(&input);
    let is_image = input.is_file() && !is_zip && !is_collection;
    // A ZIP's default label is its name without `.zip`, which is the name of
    // the directory it extracts to by default, so both give the same label.
    // A disk image's is its name without the extension.
    let evidence_instance = opts.evidence_instance.clone().unwrap_or_else(|| {
        if is_image {
            return crate::image::default_label(&input);
        }
        let name = input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "input".into());
        if is_collection {
            // a collection's label is its name: <name>.tar.zst without the extension
            if let Some(stem) = name
                .strip_suffix(".tar.zst")
                .or_else(|| name.strip_suffix(".tar.xz"))
            {
                return stem.to_string();
            }
        }
        match name.len().checked_sub(4) {
            Some(i)
                if is_zip
                    && i > 0
                    && name.is_char_boundary(i)
                    && name[i..].eq_ignore_ascii_case(".zip") =>
            {
                name[..i].to_string()
            }
            _ => name,
        }
    });

    match run_inner(
        opts,
        &input,
        &out,
        &work,
        &evidence_instance,
        started,
        sigma,
    ) {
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
            "pca": {"decoder": crate::artifacts::DECODERS[3].0, "source": crate::artifacts::DECODERS[3].1},
            "setupapi": {"decoder": crate::artifacts::DECODERS[3].0, "source": crate::artifacts::DECODERS[3].1},
            "firewall_log": {"decoder": crate::artifacts::DECODERS[3].0, "source": crate::artifacts::DECODERS[3].1},
            "powershell_transcript": {"decoder": crate::artifacts::DECODERS[3].0, "source": crate::artifacts::DECODERS[3].1},
            "defender_detection": {"decoder": crate::artifacts::DECODERS[4].0, "source": crate::artifacts::DECODERS[4].1},
            "zip": {"decoder": crate::zip_input::DECODER, "source": crate::zip_input::DECODER_SOURCE},
            "srum": {"decoder": crate::srum::DECODER, "source": crate::srum::DECODER_SOURCE},
            "webcache": {"decoder": crate::srum::DECODER, "source": crate::srum::DECODER_SOURCE},
            "etl": {"decoder": crate::etl::DECODER, "source": crate::etl::DECODER_SOURCE},
            "outlook_pst": {"decoder": crate::pst::DECODER, "source": crate::pst::DECODER_SOURCE},
            "browser_sqlite": {
                "decoder": crate::browser::DECODER,
                "source": crate::browser::DECODER_SOURCE,
                "artifacts": crate::browser::ARTIFACTS,
            },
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
        "sigma_rule_arguments": opts.sigma.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
        "sort_memory_bytes": opts.sort_memory_bytes,
        "input_argument": opts.input.to_string_lossy(),
        "output_argument": opts.out.to_string_lossy(),
        "working_directory": std::env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
        "host_os": std::env::consts::OS,
        "host_arch": std::env::consts::ARCH,
    })
}

/// Adds the ZIP spool figures to the run metadata (they depend on the worker
/// count and scheduling, so they are run metadata, not results).
fn run_meta_zip(mut run: Value, zip: Option<&ZipShared>) -> Value {
    if let Some(z) = zip {
        run["zip_spool"] = serde_json::json!({
            "note": "members decompressed to temporary files under the output's work directory and deleted after use; a member also read with another file (a journal's $MFT) is spooled again for it",
            "members_spooled": z.usage.members.load(Ordering::SeqCst),
            "bytes_spooled": z.usage.bytes.load(Ordering::SeqCst),
            "peak_bytes_on_disk": z.usage.peak.load(Ordering::SeqCst),
        });
    }
    run
}

/// Adds the disk image spool figures to the run metadata.
fn run_meta_image(mut run: Value, image: Option<&crate::image::Image>) -> Value {
    if let Some(i) = image {
        run["image_spool"] = serde_json::json!({
            "note": "files copied out of the disk image to temporary files under the output's work directory and deleted after use; runs of zeros are left as holes where the output's file system allows",
            "files_spooled": i.usage.members.load(Ordering::SeqCst),
            "bytes_spooled": i.usage.bytes.load(Ordering::SeqCst),
            "peak_bytes_on_disk": i.usage.peak.load(Ordering::SeqCst),
        });
    }
    run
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
    /// What a collector metadata or log file said (see `collector`).
    collector: Option<crate::collector::Part>,
}

/// What every job reads: the named $MFTs (for USN journals) and the input's
/// time zone (for local times), or why there is none.
pub struct JobCx<'a> {
    pub mfts: &'a [(String, PathBuf)],
    pub zone: Result<crate::localtime::Zone, String>,
    /// Where browser databases are copied with their WAL or journal
    /// (`<out>/.wlp-work/sqlite`), one subdirectory per job, removed after it.
    pub sqlite_work: &'a Path,
    /// SOFTWARE hives decoded in the first wave that hold the keys the SRUM
    /// reader uses (empty in the first wave).
    pub software: Vec<crate::srum::SoftwareHive>,
    /// How a file that cannot be copied out of a ZIP or disk image is
    /// described (the `$MFT` paired with a journal).
    pub unreadable: &'static str,
}

/// A ZIP input, shared by the workers.
struct ZipShared {
    archive: crate::zip_input::Archive,
    members: BTreeMap<String, crate::zip_input::Member>,
    notes: BTreeMap<String, Vec<crate::zip_input::MemberNote>>,
    spool_dir: PathBuf,
    usage: crate::zip_input::SpoolUsage,
}

/// Copies a job's files out of a ZIP or a disk image.
enum Spool<'s, 'a> {
    Zip(&'s mut crate::zip_input::Spooler<'a>),
    Image(&'s mut crate::image::Spooler<'a>),
}

impl Spool<'_, '_> {
    fn local(&mut self, d: &Discovered) -> Result<Discovered, crate::zip_input::SpoolError> {
        match self {
            Spool::Zip(s) => s.local(d),
            Spool::Image(s) => s.local(d),
        }
    }
    fn spool(&mut self, rel: &str) -> Result<PathBuf, crate::zip_input::SpoolError> {
        match self {
            Spool::Zip(s) => s.spool(rel),
            Spool::Image(s) => s.spool(rel),
        }
    }
    /// The error code and reason of a file that cannot be copied out.
    fn unreadable(&self) -> (&'static str, &'static str) {
        match self {
            Spool::Zip(_) => (
                "zip.member_unreadable",
                "ZIP member cannot be decompressed, so it is not read",
            ),
            Spool::Image(_) => (
                "image.file_unreadable",
                "file cannot be read from the disk image, so it is not read",
            ),
        }
    }
}

/// What a worker needs to decode a ZIP member or a file of a disk image: its
/// own spooler, and the notes about member names (ZIP only).
struct ZipJob<'s, 'a> {
    sp: Spool<'s, 'a>,
    notes: Option<&'a BTreeMap<String, Vec<crate::zip_input::MemberNote>>>,
}

/// Turns a discovered file's `abs` into a path that can be opened: itself for
/// a directory input, a spool file for a ZIP member.
type Materialize<'m> = dyn FnMut(&str, &Path) -> Result<PathBuf, crate::zip_input::SpoolError> + 'm;

fn run_inner(
    opts: &Options,
    input: &Path,
    out: &Path,
    work: &Path,
    ev: &str,
    started: jiff::Timestamp,
    mut sigma: Option<crate::sigma::RuleSet>,
) -> Result<i32, String> {
    let is_collection = input.is_file() && forensicat_core::verify::looks_like_collection(input);
    let is_zip = !is_collection && input.is_file() && crate::zip_input::looks_like_zip(input);
    let image_format = if input.is_file() && !is_zip && !is_collection {
        crate::image::detect(input).ok().flatten()
    } else {
        None
    };
    // ---- discovery: a directory walk, the ZIP's central directory, or the
    // disk image's volumes ----
    let mut zip: Option<ZipShared> = None;
    let mut image: Option<crate::image::Image> = None;
    let mut rejected: Vec<crate::zip_input::Rejected> = Vec::new();
    let mut input_meta = serde_json::json!({"kind": "directory"});
    let (found, walk_errors) = if is_collection {
        let (meta, found, errors) = crate::collection_input::open(input, &work.join("collection"));
        input_meta = meta;
        (found, errors)
    } else if is_zip {
        let sha = discover::sha256_file(input)
            .map_err(|e| format!("cannot read input {}: {e}", input.display()))?;
        let size = fs::metadata(input).map(|m| m.len()).ok();
        input_meta = serde_json::json!({
            "kind": "zip",
            "file_name": input.file_name().map(|n| n.to_string_lossy().into_owned()),
            "size": size,
            "sha256": sha,
            "reader": {"decoder": crate::zip_input::DECODER, "source": crate::zip_input::DECODER_SOURCE},
        });
        let spool_dir = work.join("zip");
        match crate::zip_input::open(input, &spool_dir) {
            Ok(o) => {
                fs::create_dir(&spool_dir)
                    .map_err(|e| format!("cannot create {}: {e}", spool_dir.display()))?;
                input_meta["summary"] =
                    serde_json::to_value(&o.summary).map_err(|e| e.to_string())?;
                rejected = o.rejected;
                zip = Some(ZipShared {
                    archive: o.archive,
                    members: o.members,
                    notes: o.notes,
                    spool_dir,
                    usage: Default::default(),
                });
                (o.found, o.run_level)
            }
            Err(why) => (
                Vec::new(),
                vec![discover::DiscoverError {
                    rel: String::new(),
                    code: "zip.unreadable",
                    severity: Severity::Error,
                    message: format!(
                        "the ZIP archive cannot be read, so nothing in it was processed: {why}"
                    ),
                }],
            ),
        }
    } else if let Some(fmt) = image_format {
        let size = fs::metadata(input).map(|m| m.len()).ok();
        input_meta = serde_json::json!({
            "kind": "disk_image",
            "file_name": input.file_name().map(|n| n.to_string_lossy().into_owned()),
            "size": size,
        });
        let spool_dir = work.join("image");
        fs::create_dir(&spool_dir)
            .map_err(|e| format!("cannot create {}: {e}", spool_dir.display()))?;
        match crate::image::open(input, fmt, ev, &spool_dir, opts.image) {
            Ok(o) => {
                if let (Value::Object(m), Value::Object(extra)) = (&mut input_meta, o.meta) {
                    m.extend(extra);
                }
                image = Some(o.image);
                (o.found, o.run_level)
            }
            Err(why) => {
                fs::remove_dir(&spool_dir)
                    .map_err(|e| format!("removing {}: {e}", spool_dir.display()))?;
                (
                    Vec::new(),
                    vec![discover::DiscoverError {
                        rel: String::new(),
                        code: "image.unreadable",
                        severity: Severity::Error,
                        message: format!(
                            "the disk image cannot be read, so nothing in it was processed: {why}"
                        ),
                    }],
                )
            }
        }
    } else {
        discover::walk(input)
    };
    let mut paired = crate::registry::pair_logs(&found);
    // SQLite -wal/-journal/-shm files go with the database of the same name
    for (db, sides) in crate::browser::pair_sidecars(&found) {
        let v = paired.entry(db).or_default();
        for k in sides {
            if !v.contains(&k) {
                v.push(k);
            }
        }
        v.sort_by(|&a, &b| found[a].rel.cmp(&found[b].rel));
    }
    // SRUM databases (one group: byte-identical copies are read once) and
    // the ESE logs beside them
    for (db, members) in crate::srum::pair(&found) {
        let v = paired.entry(db).or_default();
        for k in members {
            if !v.contains(&k) {
                v.push(k);
            }
        }
        v.sort_by(|&a, &b| found[a].rel.cmp(&found[b].rel));
    }
    // WebCache databases and the ESE logs of their instance
    for (db, members) in crate::webcache::pair(&found) {
        let v = paired.entry(db).or_default();
        for k in members {
            if !v.contains(&k) {
                v.push(k);
            }
        }
        v.sort_by(|&a, &b| found[a].rel.cmp(&found[b].rel));
    }
    // a jump list the collection holds twice (the profile's Recent folder
    // copied whole, and its jump list folders again on their own)
    for (first, copies) in crate::artifacts::pair_jump_list_copies(&found) {
        if paired.contains_key(&first) || copies.iter().any(|c| paired.contains_key(c)) {
            continue;
        }
        paired.insert(first, copies);
    }
    {
        // a file claimed by another is not also a database with sidecars
        let claimed: std::collections::BTreeSet<usize> =
            paired.values().flatten().copied().collect();
        paired.retain(|h, _| !claimed.contains(h));
    }
    let sqlite_work = work.join("sqlite");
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
    let mut named_mft = |d: &Discovered| -> bool {
        if let Some(img) = &image {
            return mft_source::has_exact_mft_name(&d.rel)
                || (mft_source::has_mft_name(&d.rel)
                    && img
                        .head(&d.rel, mft_source::MFT_PROBE_LEN)
                        .is_some_and(mft_source::has_mft_record_in));
        }
        match &mut zip {
            None => mft_source::is_named_mft(&d.rel, &d.abs),
            Some(z) => {
                mft_source::has_exact_mft_name(&d.rel)
                    || (mft_source::has_mft_name(&d.rel)
                        && z.members.get(&d.rel).is_some_and(|m| {
                            crate::zip_input::Spooler::prefix(
                                &mut z.archive,
                                *m,
                                mft_source::MFT_PROBE_LEN,
                            )
                            .is_some_and(|b| mft_source::has_mft_record_in(&b))
                        }))
            }
        }
    };
    let mfts: Vec<(String, PathBuf)> = found
        .iter()
        .filter(|d| d.kind == Kind::File && named_mft(d))
        .map(|d| (d.rel.clone(), d.abs.clone()))
        .collect();
    // Registry hives (regf) are decoded first, so the input's time zone,
    // from its SYSTEM hive(s), is known before any file that records local
    // time (see crate::localtime).
    let mut hive_head = |d: &Discovered| -> bool {
        if d.kind != Kind::File {
            return false;
        }
        if let Some(img) = &image {
            return img.head(&d.rel, 4).is_some_and(|b| b.starts_with(b"regf"));
        }
        match &mut zip {
            None => crate::registry::has_regf_magic(&d.abs),
            Some(z) => z.members.get(&d.rel).is_some_and(|m| {
                crate::zip_input::Spooler::prefix(&mut z.archive, *m, 4)
                    .is_some_and(|b| b.starts_with(b"regf"))
            }),
        }
    };
    let (wave_hives, wave_rest): (Vec<&Job>, Vec<&Job>) = jobs.iter().partition(|j| hive_head(j.d));
    let workers = opts.workers.max(1).min(jobs.len().max(1));
    let per_worker = (opts.sort_memory_bytes / (2 * workers)).max(64 * 1024);

    let next = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let results: Mutex<Vec<Option<JobResult>>> =
        Mutex::new((0..found.len()).map(|_| None).collect());
    let fatal_err: Mutex<Option<String>> = Mutex::new(None);
    let mut runs_events = Vec::new();
    let mut runs_errors = Vec::new();
    let zip_ref = zip.as_ref();
    let image_ref = image.as_ref();

    for (wave_no, jobs) in [wave_hives, wave_rest].into_iter().enumerate() {
        if abort.load(Ordering::SeqCst) {
            break;
        }
        next.store(0, Ordering::SeqCst);
        let mut software = Vec::new();
        let zone = if wave_no == 0 {
            Err("registry hives are decoded before the time zone is known".to_string())
        } else {
            for r in results.lock().unwrap().iter().flatten() {
                if let Some(sw) = r
                    .entry
                    .registry
                    .as_ref()
                    .and_then(|x| x.srum_software.clone())
                {
                    software.push((r.entry.relative_path.clone(), r.entry.source_id.clone(), sw));
                }
            }
            let done: Vec<FileEntry> = results
                .lock()
                .unwrap()
                .iter()
                .flatten()
                .map(|r| r.entry.clone())
                .collect();
            crate::localtime::Zone::from_evidence(&crate::registry::time_zone_summary(ev, &done))
        };
        let cx = JobCx {
            mfts: &mfts,
            zone,
            sqlite_work: &sqlite_work,
            software,
            unreadable: if image.is_some() {
                "file cannot be read from the disk image"
            } else {
                "ZIP member cannot be decompressed"
            },
        };
        if let Some(img) = &image {
            // a volume's file listing is kept only while jobs of this wave need it
            img.begin_wave(jobs.iter().map(|j| j.d.rel.as_str()));
        }
        let workers = workers.min(jobs.len().max(1));
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for w in 0..workers {
                let (next, abort, results, fatal_err, jobs, found, cx) =
                    (&next, &abort, &results, &fatal_err, &jobs, &found, &cx);
                handles.push(scope.spawn(
                    move || -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
                        let mut sink = WorkerSink {
                            events: SpillSorter::new(
                                work,
                                &format!("v{wave_no}w{w}-ev"),
                                per_worker,
                            ),
                            errors: SpillSorter::new(
                                work,
                                &format!("v{wave_no}w{w}-er"),
                                per_worker,
                            ),
                            n_events: 0,
                            n_errors: 0,
                            n_warnings: 0,
                        };
                        // each worker reads the archive through its own cursor
                        let mut archive = zip_ref.map(|z| z.archive.clone());
                        loop {
                            if abort.load(Ordering::SeqCst) {
                                break;
                            }
                            let i = next.fetch_add(1, Ordering::SeqCst);
                            if i >= jobs.len() {
                                break;
                            }
                            let r = match (zip_ref, archive.as_mut(), image_ref) {
                                (Some(z), Some(a), _) => {
                                    let mut sp = crate::zip_input::Spooler::new(
                                        a,
                                        &z.members,
                                        &z.spool_dir,
                                        w,
                                        &z.usage,
                                    );
                                    let r = process_job(
                                        jobs[i],
                                        found,
                                        ev,
                                        cx,
                                        &mut sink,
                                        Some(ZipJob {
                                            sp: Spool::Zip(&mut sp),
                                            notes: Some(&z.notes),
                                        }),
                                    );
                                    // spool files go before the next job starts
                                    let c = sp.cleanup();
                                    r.and_then(|x| c.map(|_| x))
                                }
                                (_, _, Some(img)) => {
                                    let mut sp = crate::image::Spooler::new(img, w);
                                    // a shadow copy's files are their own evidence instance
                                    let job_ev =
                                        img.evidence_instance(&jobs[i].d.rel).unwrap_or(ev);
                                    let r = process_job(
                                        jobs[i],
                                        found,
                                        job_ev,
                                        cx,
                                        &mut sink,
                                        Some(ZipJob {
                                            sp: Spool::Image(&mut sp),
                                            notes: None,
                                        }),
                                    );
                                    let c = sp.cleanup();
                                    img.job_done(&jobs[i].d.rel);
                                    r.and_then(|x| c.map(|_| x))
                                }
                                _ => process_job(jobs[i], found, ev, cx, &mut sink, None),
                            };
                            match r {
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
                    },
                ));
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
    }
    if let Some(e) = fatal_err.into_inner().unwrap() {
        return Err(e);
    }
    if sqlite_work.exists() {
        // every job removed its own copies
        fs::remove_dir(&sqlite_work).map_err(|e| {
            format!(
                "removing the SQLite work directory {}: {e}",
                sqlite_work.display()
            )
        })?;
    }
    if let Some(img) = &image {
        // every spool file is gone, so the spool directory removes cleanly
        fs::remove_dir(&img.spool_dir).map_err(|e| {
            format!(
                "removing the disk image spool directory {}: {e}",
                img.spool_dir.display()
            )
        })?;
    }
    if let Some(z) = &zip {
        // every spool file is gone, so the spool directory removes cleanly
        fs::remove_dir(&z.spool_dir).map_err(|e| {
            format!(
                "removing the ZIP spool directory {}: {e}",
                z.spool_dir.display()
            )
        })?;
    }

    // ---- per-file entries (in discovery order, which is sorted by path) ----
    let results = results.into_inner().unwrap();
    let mut files: Vec<FileEntry> = Vec::with_capacity(jobs.len());
    let mut input_changed = Vec::new();
    let mut collector_parts = Vec::new();
    for (i, r) in results.into_iter().enumerate() {
        match r {
            Some(r) => {
                if r.input_changed {
                    input_changed.push(r.entry.relative_path.clone());
                }
                if let Some(p) = r.collector {
                    collector_parts.push(p);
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
    // ZIP members that are not decoded: each is a file entry with one error.
    for r in &rejected {
        let content = format!("{}#{}", r.code, r.index);
        let src = SourceRef {
            source_id: discover::source_id(&r.rel, &content),
            relative_path: r.rel.clone(),
            evidence_instance: ev.to_string(),
            artifact: "unknown",
        };
        let loc = Locator::default();
        let line = ErrorLine {
            wlp_schema: ERROR_SCHEMA,
            severity: Severity::Error,
            stage: "discover",
            code: r.code,
            message: r.reason.clone(),
            source: Some(&src),
            locator: loc,
        };
        let key = error_sort_key(Some(&r.rel), &loc, line.code, &line.message);
        top.push(key, serde_json::to_vec(&line).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        files.push(FileEntry {
            source_id: src.source_id.clone(),
            relative_path: r.rel.clone(),
            evidence_instance: ev.to_string(),
            size: Some(r.size),
            sha256: None,
            artifact: None,
            disposition: if r.excluded {
                Disposition::Excluded
            } else {
                Disposition::Failed
            },
            reason: r.reason.clone(),
            events: 0,
            errors: 1,
            warnings: 0,
            first_event_time: None,
            last_event_time: None,
            evtx: None,
            mft: None,
            usn: None,
            registry: None,
            details: None,
            path_not_unicode: r.lossy_name,
        });
    }
    // the same order as a directory walk gives
    files.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    let collections = crate::collector::assemble(
        collector_parts,
        files.iter().map(|f| f.relative_path.as_str()),
    );
    // a disk image's container files must still have their size and
    // modification time (an image is not hashed: see docs/disk-images.md)
    if let Some(img) = &image {
        input_changed.extend(img.changed_files());
    }
    // the archive is hashed again now every member has been read
    if is_zip || is_collection {
        let after = discover::sha256_file(input).ok();
        if after.as_deref() != input_meta["sha256"].as_str() {
            input_changed.push(
                input
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            );
        }
    }
    let run_level_input_errors = walk_errors
        .iter()
        .filter(|e| e.severity == Severity::Error)
        .count()
        + rejected.len();
    for de in &walk_errors {
        let loc = Locator::default();
        let line = ErrorLine {
            wlp_schema: ERROR_SCHEMA,
            severity: de.severity,
            stage: "discover",
            code: de.code,
            // a directory walk's problem names its directory; an archive's
            // problem is about the whole archive
            message: if de.code == discover::UNREADABLE {
                format!(
                    "{}: {}",
                    if de.rel.is_empty() { "." } else { &de.rel },
                    de.message
                )
            } else {
                de.message.clone()
            },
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
    let unpacked = work.join("collection");
    if unpacked.exists() {
        fs::remove_dir_all(&unpacked)
            .map_err(|e| format!("removing {}: {e}", unpacked.display()))?;
    }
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

    // ---- Sigma rules over the timeline on disk, read back ----
    let mut sigma_problems = Vec::new();
    let sigma_run = match sigma.as_mut() {
        Some(rs) => {
            let r = crate::sigma::build(out, &tl_w, rs).map_err(|e| format!("sigma: {e}"))?;
            sigma_problems = crate::sigma::reconcile(out, rs, &r);
            problems.extend(sigma_problems.iter().cloned());
            Some(r)
        }
        None => None,
    };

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
            crate::image::report_section(&input_meta),
            crate::collection_input::report_section(&input_meta),
            crate::collector::report_section(&collections),
            crate::registry::report::section(&files, &time_zone),
            crate::export::report_section(&exported),
            crate::pivots::report_section(&pivots),
            match (&sigma, &sigma_run) {
                (Some(rs), Some(r)) => crate::sigma::report_section(rs, r),
                _ => String::new(),
            },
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
    if let Some(r) = &sigma_run {
        for (name, w) in crate::sigma::outputs(r) {
            outputs[name] = serde_json::to_value(w).map_err(|e| e.to_string())?;
        }
    }
    let mut manifest = serde_json::json!({
        "wlp_schema": "wlp.manifest/1",
        "status": status,
        "tool": tool_meta(),
        "evidence_instance": ev,
        "input": input_meta,
        "artifact_types_decoded": [
            "evtx", "mft", "usn", crate::registry::ARTIFACT_HIVE, crate::registry::ARTIFACT_LOG,
            crate::collector::ARTIFACT_METADATA, crate::collector::ARTIFACT_LOG,
            crate::artifacts::PREFETCH, crate::artifacts::LNK, crate::artifacts::JUMP_LIST, crate::artifacts::RECYCLE_BIN,
            crate::artifacts::PCA, crate::artifacts::SETUPAPI, crate::artifacts::FIREWALL_LOG,
            crate::artifacts::POWERSHELL_TRANSCRIPT, crate::artifacts::DEFENDER_DETECTION,
            crate::srum::ARTIFACT, crate::webcache::ARTIFACT, crate::etl::ARTIFACT,
        ],
        "collections": collections,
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
        "run": run_meta_image(run_meta_zip(run_meta(started, opts), zip.as_ref()), image.as_ref()),
    });
    if let (Some(rs), Some(r)) = (&sigma, &sigma_run) {
        manifest["sigma"] = crate::sigma::manifest(rs, r);
        manifest["verification"]["sigma_readback"] = if sigma_problems.is_empty() {
            "passed"
        } else {
            "failed"
        }
        .into();
    }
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
    let bad_rules = sigma
        .as_ref()
        .map(|rs| rs.count(crate::sigma::Disposition::Invalid))
        .unwrap_or(0);
    if bad_rules > 0 {
        eprintln!(
            "wlp: {bad_rules} Sigma rule document(s) could not be read or are not valid Sigma (see {})",
            crate::sigma::RULES
        );
    }
    Ok(if bad > 0 || run_level_input_errors > 0 || bad_rules > 0 {
        EXIT_INPUT_PROBLEMS
    } else {
        EXIT_OK
    })
}

fn process_job(
    job: &Job,
    found: &[Discovered],
    ev: &str,
    cx: &JobCx,
    sink: &mut WorkerSink,
    zip: Option<ZipJob>,
) -> io::Result<Vec<(usize, JobResult)>> {
    use crate::zip_input::SpoolError;
    let Some(mut z) = zip else {
        let logs: Vec<(usize, &Discovered)> = job.logs.iter().map(|&k| (k, &found[k])).collect();
        let mut same = |_: &str, abs: &Path| Ok(abs.to_path_buf());
        return process_group(job.i, job.d, &logs, ev, cx, sink, &mut same);
    };
    // ZIP: decompress the job's members first; one that cannot be read is
    // reported as failed and the rest go on without it.
    let mut out = Vec::new();
    let (code, what) = z.sp.unreadable();
    let main = match z.sp.local(job.d) {
        Ok(d) => Some(d),
        Err(SpoolError::Output(e)) => return Err(e),
        Err(SpoolError::Member(why)) => {
            out.push((job.i, member_failed(job.d, ev, code, what, &why, sink)?));
            None
        }
    };
    let mut ok_logs = Vec::new();
    for &k in &job.logs {
        match z.sp.local(&found[k]) {
            Ok(d) => ok_logs.push((k, d)),
            Err(SpoolError::Output(e)) => return Err(e),
            Err(SpoolError::Member(why)) => {
                out.push((k, member_failed(&found[k], ev, code, what, &why, sink)?))
            }
        }
    }
    let sp = &mut z.sp;
    let mut spool = |rel: &str, _: &Path| sp.spool(rel);
    match main {
        Some(d) => {
            let logs: Vec<(usize, &Discovered)> = ok_logs.iter().map(|(k, d)| (*k, d)).collect();
            out.extend(process_group(job.i, &d, &logs, ev, cx, sink, &mut spool)?);
        }
        None => {
            for (k, d) in &ok_logs {
                out.push((*k, process_one(d, ev, cx, sink, &mut spool)?));
            }
        }
    }
    // warnings about a member's name go on that member's file
    for (_, r) in out.iter_mut() {
        let Some(notes) = z.notes.and_then(|n| n.get(&r.entry.relative_path)) else {
            continue;
        };
        let src = SourceRef {
            source_id: r.entry.source_id.clone(),
            relative_path: r.entry.relative_path.clone(),
            evidence_instance: ev.to_string(),
            artifact: r.entry.artifact.unwrap_or("unknown"),
        };
        let mut ctx = evtx_source::Ctx {
            src: &src,
            sink: &mut *sink,
            stats: FileStats::default(),
        };
        for n in notes {
            ctx.emit_error(
                Severity::Warning,
                "discover",
                n.code,
                n.message.clone(),
                Locator::default(),
            )?;
            r.entry.warnings += 1;
        }
    }
    out.sort_by_key(|(k, _)| *k);
    Ok(out)
}

/// A ZIP member or a file of a disk image whose bytes could not be read:
/// failed, with one error (`code`; the reason starts with `what`).
fn member_failed(
    d: &Discovered,
    ev: &str,
    code: &'static str,
    what: &str,
    why: &str,
    sink: &mut WorkerSink,
) -> io::Result<JobResult> {
    sink.reset();
    let src = SourceRef {
        source_id: discover::source_id(&d.rel, "zip-member-unreadable"),
        relative_path: d.rel.clone(),
        evidence_instance: ev.to_string(),
        artifact: "unknown",
    };
    let mut ctx = evtx_source::Ctx {
        src: &src,
        sink: &mut *sink,
        stats: FileStats::default(),
    };
    let reason = format!("{what}: {why}");
    ctx.emit_error(
        Severity::Error,
        "read",
        code,
        reason.clone(),
        Locator::default(),
    )?;
    Ok(JobResult {
        entry: FileEntry {
            source_id: src.source_id.clone(),
            relative_path: d.rel.clone(),
            evidence_instance: ev.to_string(),
            size: d.size,
            sha256: None,
            artifact: None,
            disposition: Disposition::Failed,
            reason,
            events: 0,
            errors: 1,
            warnings: 0,
            first_event_time: None,
            last_event_time: None,
            evtx: None,
            mft: None,
            usn: None,
            registry: None,
            details: None,
            path_not_unicode: d.lossy_name,
        },
        input_changed: false,
        collector: None,
    })
}

/// One file and the transaction logs paired with it by name.
fn process_group(
    i: usize,
    d: &Discovered,
    logs: &[(usize, &Discovered)],
    ev: &str,
    cx: &JobCx,
    sink: &mut WorkerSink,
    mat: &mut Materialize,
) -> io::Result<Vec<(usize, JobResult)>> {
    type Pairs<'a> = Vec<(usize, &'a Discovered)>;
    let refs: Vec<&Discovered> = logs.iter().map(|(_, l)| *l).collect();
    if crate::artifacts::is_jump_list_copy_group(d, &refs) {
        return process_jump_list_copies(i, d, logs, ev, cx, sink, mat);
    }
    let (sides, logs): (Pairs, Pairs) = logs
        .iter()
        .partition(|(_, l)| crate::browser::sidecar_suffix(&l.rel).is_some());
    let logs = &logs[..];
    if crate::srum::is_database_name(&d.rel)
        && logs.iter().all(|(_, l)| {
            crate::srum::is_database_name(&l.rel) || crate::srum::sidecar_kind(&l.rel).is_some()
        })
    {
        return process_srum_group(i, d, logs, ev, cx, sink);
    }
    if crate::webcache::is_database_name(&d.rel)
        && logs
            .iter()
            .all(|(_, l)| crate::webcache::sidecar_kind(&l.rel).is_some())
    {
        return process_webcache_group(i, d, logs, ev, cx, sink);
    }
    if !sides.is_empty() {
        if sqlite_head(&d.abs) {
            let mut out = process_sqlite(i, d, &sides, ev, cx, sink)?;
            for (k, l) in logs {
                out.push((*k, process_one(l, ev, cx, sink, mat)?));
            }
            return Ok(out);
        }
        // not a SQLite database: every file on its own
        let mut out = vec![(i, process_one(d, ev, cx, sink, mat)?)];
        for (k, l) in sides.iter().chain(logs) {
            out.push((*k, process_one(l, ev, cx, sink, mat)?));
        }
        return Ok(out);
    }
    if !logs.is_empty() {
        let log_refs: Vec<&Discovered> = logs.iter().map(|(_, l)| *l).collect();
        sink.reset();
        if let Some(done) = crate::registry::process(d, &log_refs, ev, sink)? {
            let idx = std::iter::once(i).chain(logs.iter().map(|(k, _)| *k));
            return Ok(idx
                .zip(done)
                .map(|(k, d)| {
                    (
                        k,
                        JobResult {
                            entry: d.entry,
                            input_changed: d.input_changed,
                            collector: None,
                        },
                    )
                })
                .collect());
        }
        // not a registry hive: every file on its own
        let mut out = vec![(i, process_one(d, ev, cx, sink, mat)?)];
        for (k, l) in logs {
            out.push((*k, process_one(l, ev, cx, sink, mat)?));
        }
        return Ok(out);
    }
    Ok(vec![(i, process_one(d, ev, cx, sink, mat)?)])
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
    cx: &JobCx,
    sink: &mut WorkerSink,
    mat: &mut Materialize,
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
                collector: None,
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
                collector: None,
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
                collector: None,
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
            collector: None,
        });
    }
    if let Some(r) = process_collector(d, ev, &source_id, &sha_before, sink)? {
        return Ok(r);
    }
    if crate::registry::has_regf_magic(&d.abs) {
        if let Some(mut done) = crate::registry::process(d, &[], ev, sink)? {
            let d = done.remove(0);
            let changed = d.input_changed || d.entry.sha256.as_deref() != Some(&sha_before);
            return Ok(JobResult {
                entry: d.entry,
                input_changed: changed,
                collector: None,
            });
        }
    }
    if sqlite_head(&d.abs) {
        let mut done = process_sqlite(usize::MAX, d, &[], ev, cx, sink)?;
        let (_, mut r) = done.remove(0);
        r.input_changed |= r.entry.sha256.as_deref() != Some(&sha_before);
        return Ok(r);
    }
    if crate::srum::file_has_database_header(&d.abs)
        || crate::srum::is_database_name(&d.rel)
        || crate::webcache::is_database_name(&d.rel)
    {
        let mut r = process_srum(d, &[], ev, cx, sink)?;
        r.input_changed |= r.entry.sha256.as_deref() != Some(&sha_before);
        return Ok(r);
    }
    if crate::etl::has_etl_header(&d.abs) || crate::etl::has_etl_name(&d.rel) {
        let mut r = process_etl(d, ev, sink)?;
        r.input_changed |= r.entry.sha256.as_deref() != Some(&sha_before);
        return Ok(r);
    }
    if crate::pst::has_signature(&d.abs) || crate::pst::is_store_name(&d.rel) {
        let mut r = process_pst(d, ev, sink)?;
        r.input_changed |= r.entry.sha256.as_deref() != Some(&sha_before);
        return Ok(r);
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
    } else if crate::srum::sidecar_kind(&d.rel).is_some() {
        Err("named like an ESE transaction log, checkpoint or flush map of the SRUM database (SRU*.log, SRU.chk, SRUres*.jrs, SRUDB.jfm) with no SRUDB.dat beside it; ESE logs are not read")
    } else if crate::webcache::sidecar_kind(&d.rel).is_some() {
        Err("named like an ESE transaction log, checkpoint or flush map of a WebCache database (V01*.log, V01.chk, V01res*.jrs, WebCacheV01.jfm) with no WebCacheV01.dat beside it; ESE logs are not read")
    } else if let Some(why) = crate::browser::sidecar_suffix(&d.rel).and_then(|_| {
        crate::registry::format::read_head(&d.abs, 32)
            .ok()
            .and_then(|h| crate::browser::lone_sidecar_reason(&d.rel, &h))
    }) {
        Err(why)
    } else {
        match crate::artifacts::detect_file(&d.rel, &d.abs) {
            Ok(crate::artifacts::Detection::Found(k)) => {
                shell_kind = Some(k);
                Ok(k.artifact())
            }
            Ok(crate::artifacts::Detection::Unsupported(why)) => Err(why),
            _ => Err("not a recognised artifact (no EVTX, $MFT, registry, Prefetch, LNK, jump list, Recycle Bin, SetupAPI, Windows Firewall log, PowerShell transcript or Defender DetectionHistory signature, not named like a PCA database, and not named like a USN journal); this release decodes EVTX, $MFT, USN journals, registry hives with their transaction logs, Prefetch, LNK, jump lists, Recycle Bin index files, PCA databases, SetupAPI logs, Windows Firewall logs, PowerShell transcripts, Defender DetectionHistory files, Chromium and Firefox browser databases, Windows Timeline and push notification databases (SQLite, recognised by their tables), SRUM databases (ESE, recognised by SruDbIdMapTable), WebCache databases (ESE, recognised by their Containers table), Outlook PST and OST files (recognised by the !BDN header) and ETL trace logs"),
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
                collector: None,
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
        match usn_source::choose_mft(&d.rel, cx.mfts) {
            MftChoice::One { rel, abs } => match mat(&rel, &abs) {
                Ok(abs) => MftChoice::One { rel, abs },
                Err(crate::zip_input::SpoolError::Output(e)) => return Err(e),
                Err(crate::zip_input::SpoolError::Member(why)) => MftChoice::Unreadable {
                    rel,
                    why: format!("{}: {why}", cx.unreadable),
                },
            },
            c => c,
        }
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
            crate::artifacts::process(shell_kind.unwrap(), &d.abs, &src, &cx.zone, sink)
                .map(Stats::Shell)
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
        collector: None,
    })
}

/// The collector's own metadata or log, when `d` is one (`None`: not one,
/// so the file goes on to the artifact decoders).
fn process_collector(
    d: &Discovered,
    ev: &str,
    source_id: &str,
    sha_before: &str,
    sink: &mut WorkerSink,
) -> io::Result<Option<JobResult>> {
    use crate::collector::{self, MetadataRead, Part};
    let is_meta = collector::is_metadata_name(&d.rel);
    if !is_meta && !collector::is_log_name(&d.rel) {
        return Ok(None);
    }
    let src = SourceRef {
        source_id: source_id.to_string(),
        relative_path: d.rel.clone(),
        evidence_instance: ev.to_string(),
        artifact: if is_meta {
            collector::ARTIFACT_METADATA
        } else {
            collector::ARTIFACT_LOG
        },
    };
    let mut ctx = evtx_source::Ctx {
        src: &src,
        sink: &mut *sink,
        stats: FileStats::default(),
    };
    const DONE: &str =
        "read into manifest.json (collections) and report.md; it holds no timeline events";
    let outcome: Option<(Disposition, String, Option<Part>)> = if is_meta {
        match collector::read_metadata(&d.abs, &d.rel, source_id) {
            Err(e) => {
                ctx.emit_error(
                    Severity::Error,
                    "read",
                    "read.failed",
                    format!("cannot read file: {e}"),
                    Locator::default(),
                )?;
                Some((Disposition::Failed, format!("cannot read file: {e}"), None))
            }
            Ok(MetadataRead::NotCollector(_)) => None,
            Ok(MetadataRead::Invalid(why)) => {
                let msg = format!("collector metadata cannot be used: {why}");
                ctx.emit_error(
                    Severity::Error,
                    "decode",
                    "collector.metadata_invalid",
                    msg.clone(),
                    Locator::default(),
                )?;
                Some((Disposition::Failed, msg, None))
            }
            Ok(MetadataRead::Ok(m)) => {
                match m.complete {
                    Some(true) => {}
                    Some(false) => ctx.emit_error(
                        Severity::Warning,
                        "decode",
                        "collector.incomplete",
                        "CollectionComplete is False: the collector did not reach its end, so artifacts it would have taken later may be missing from this collection".into(),
                        Locator::default(),
                    )?,
                    None => ctx.emit_error(
                        Severity::Warning,
                        "decode",
                        "collector.completeness_unknown",
                        "CollectionComplete is absent or neither True nor False, so whether the collection finished is not recorded".into(),
                        Locator::default(),
                    )?,
                }
                if m.collection_time_utc.is_none() {
                    ctx.emit_error(
                        Severity::Warning,
                        "decode",
                        "collector.time_unreadable",
                        "CollectionTime is absent or carries no UTC offset, so it is not converted to UTC (no time zone is assumed)".into(),
                        Locator::default(),
                    )?;
                }
                Some((
                    Disposition::ParsedNoEvents,
                    format!("DFIR collector metadata; {DONE}"),
                    Some(Part::Metadata(m)),
                ))
            }
        }
    } else {
        match collector::read_log(&d.abs, &d.rel, source_id) {
            Err(e) => {
                ctx.emit_error(
                    Severity::Error,
                    "read",
                    "read.failed",
                    format!("cannot read file: {e}"),
                    Locator::default(),
                )?;
                Some((Disposition::Failed, format!("cannot read file: {e}"), None))
            }
            Ok(None) => None,
            Ok(Some(l)) => {
                let errs = l.by_level.get("ERROR").copied().unwrap_or(0);
                if errs > 0 {
                    ctx.emit_error(
                        Severity::Warning,
                        "decode",
                        "collector.log_errors",
                        format!(
                            "the collector logged ERROR entries: {errs}, WARN entries: {}; they are listed in report.md and manifest.json (collections)",
                            l.by_level.get("WARN").copied().unwrap_or(0)
                        ),
                        Locator::default(),
                    )?;
                }
                Some((
                    Disposition::ParsedNoEvents,
                    format!("DFIR collector log; {DONE}"),
                    Some(Part::Log(l)),
                ))
            }
        }
    };
    let Some((disposition, reason, part)) = outcome else {
        return Ok(None);
    };
    let changed = discover::sha256_file(&d.abs)
        .map(|h| h != sha_before)
        .unwrap_or(true);
    Ok(Some(JobResult {
        entry: FileEntry {
            source_id: source_id.to_string(),
            relative_path: d.rel.clone(),
            evidence_instance: ev.to_string(),
            size: d.size,
            sha256: Some(sha_before.to_string()),
            artifact: Some(src.artifact),
            disposition,
            reason,
            events: 0,
            errors: sink.n_errors,
            warnings: sink.n_warnings,
            first_event_time: None,
            last_event_time: None,
            evtx: None,
            mft: None,
            usn: None,
            registry: None,
            details: None,
            path_not_unicode: d.lossy_name,
        },
        input_changed: changed,
        collector: part,
    }))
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
            // SRUM and WebCache: the table, the row's position in it and
            // its leaf page
            crate::srum::ARTIFACT | crate::webcache::ARTIFACT => {
                off = loc["item"].as_u64();
                off.is_some()
                    && loc["table"].as_str().is_some()
                    && loc["row"].as_u64().is_some()
                    && loc["page"].as_u64().is_some()
            }
            // ETL: the buffer and the record's offset in it (and its file
            // offset when the buffer is not compressed)
            crate::etl::ARTIFACT => {
                off = loc["item"].as_u64();
                off.is_some()
                    && loc["buffer"].as_u64().is_some()
                    && loc["buffer_offset"].as_u64().is_some()
                    && loc["record_offset"].as_u64().is_some()
            }
            // Outlook PST/OST: the message's node ID (unique in its file)
            crate::pst::ARTIFACT => {
                off = loc["item"].as_u64();
                off.is_some() && loc["node_id"].as_str().is_some()
            }
            // browser databases: the table and rowid, and which view
            a if crate::browser::ARTIFACTS.contains(&a) => {
                off = loc["item"].as_u64();
                off.is_some()
                    && loc["table"].as_str().is_some()
                    && !loc["rowid"].is_null()
                    && loc["view"].as_str().is_some()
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
            local: None,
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

/// Starts with the SQLite 3 header string.
fn sqlite_head(p: &Path) -> bool {
    crate::registry::format::read_head(p, 16).is_ok_and(|h| crate::browser::has_sqlite_header(&h))
}

fn plain_entry(
    d: &Discovered,
    ev: &str,
    source_id: String,
    disposition: Disposition,
    reason: String,
    sha: Option<String>,
    artifact: Option<&'static str>,
) -> FileEntry {
    FileEntry {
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
    }
}

/// A SQLite database and the `-wal`, `-journal` and `-shm` files beside it
/// (see `crate::browser`). Returns the database's result first (index `i`),
/// then one per sidecar.
fn process_sqlite(
    i: usize,
    d: &Discovered,
    sides: &[(usize, &Discovered)],
    ev: &str,
    cx: &JobCx,
    sink: &mut WorkerSink,
) -> io::Result<Vec<(usize, JobResult)>> {
    use crate::browser::{self, sqlite};
    sink.reset();
    let hash = |p: &Path| discover::sha256_file(p).ok();
    let sha_db = hash(&d.abs);
    let side_sha: Vec<Option<String>> = sides.iter().map(|(_, s)| hash(&s.abs)).collect();
    let sid = |d: &Discovered, sha: &Option<String>| {
        discover::source_id(&d.rel, sha.as_deref().unwrap_or("unreadable"))
    };
    let db_sid = sid(d, &sha_db);

    // what each sidecar holds, from its bytes
    let mut wal: Option<(usize, sqlite::WalInfo)> = None;
    let mut journal: Option<(usize, sqlite::JournalInfo)> = None;
    let mut side_problem: Vec<Option<String>> = vec![None; sides.len()];
    for (n, (_, s)) in sides.iter().enumerate() {
        match browser::sidecar_suffix(&s.rel) {
            Some("-wal") => match sqlite::inspect_wal(&s.abs) {
                Ok(w) => wal = Some((n, w)),
                Err(e) => side_problem[n] = Some(format!("cannot read file: {e}")),
            },
            Some("-journal") => match sqlite::inspect_journal(&s.abs) {
                Ok(j) => journal = Some((n, j)),
                Err(e) => side_problem[n] = Some(format!("cannot read file: {e}")),
            },
            _ => {}
        }
    }
    // the sidecars SQLite would read: a WAL with a valid header, a journal
    // that starts with the journal magic
    let wal_applies = wal.as_ref().is_some_and(|(_, w)| w.header_valid);
    let journal_applies = journal.as_ref().is_some_and(|(_, j)| j.magic && j.size > 0);

    let mut src = SourceRef {
        source_id: db_sid.clone(),
        relative_path: d.rel.clone(),
        evidence_instance: ev.to_string(),
        artifact: "sqlite",
    };
    let mut db_entry: FileEntry;
    let mut db_stats: Option<crate::artifacts::Stats> = None;
    let mut applied_label: Option<&'static str> = None;
    let mut open_err = String::new();
    let file = match sqlite::open_file_view(&d.abs) {
        Ok(c) => Some(c),
        Err(e) => {
            open_err = e.clone();
            let mut ctx = evtx_source::Ctx {
                src: &src,
                sink: &mut *sink,
                stats: FileStats::default(),
            };
            ctx.emit_error(
                Severity::Error,
                "read",
                "sqlite.unreadable",
                format!("the SQLite database cannot be opened: {e}"),
                Locator::default(),
            )?;
            None
        }
    };
    let mut kind: Option<browser::Db> = None;
    if let Some(file) = file {
        let mut schema = sqlite::schema(&file).map_err(|e| e.to_string());
        kind = schema.as_ref().ok().and_then(browser::identify);
        // A database created recently can have its whole schema in the WAL
        // (or a hot journal over an empty file): the file alone then
        // matches nothing. Identify it from the current state instead, and
        // read it with the file alone counted as empty.
        let mut file_has_schema = true;
        if kind.is_none() && schema.is_ok() && (wal_applies || journal_applies) {
            let mut peek: Vec<(&Path, &str)> = Vec::new();
            if wal_applies {
                peek.push((&sides[wal.as_ref().unwrap().0].1.abs, "-wal"));
            } else {
                peek.push((&sides[journal.as_ref().unwrap().0].1.abs, "-journal"));
            }
            let dir = cx.sqlite_work.join(format!(
                "{}-schema",
                if i == usize::MAX { 0 } else { i + 1 }
            ));
            let copy = sqlite::WorkCopy::make(&dir, &d.abs, &peek)?;
            let found = copy
                .open()
                .ok()
                .and_then(|c| sqlite::schema(&c).ok())
                .and_then(|s| browser::identify(&s).map(|k| (k, s)));
            copy.remove()?;
            if let Some((k, s)) = found {
                kind = Some(k);
                schema = Ok(s);
                file_has_schema = false;
            }
        }
        match (&schema, kind) {
            (Ok(s), None) => {
                let mut names: Vec<&str> = s.keys().map(String::as_str).collect();
                let more = names.len().saturating_sub(12);
                names.truncate(12);
                db_entry = plain_entry(
                    d,
                    ev,
                    db_sid.clone(),
                    Disposition::Unsupported,
                    format!(
                        "SQLite database whose tables match none of the databases WLP reads (Chromium History, Cookies, Web Data autofill, Extension Activity; Firefox places, cookies, downloads; Windows Timeline ActivitiesCache.db; Windows push notifications wpndatabase.db); tables: {}{}",
                        if names.is_empty() { "none".to_string() } else { names.join(", ") },
                        if more > 0 { format!(" and {more} more") } else { String::new() }
                    ),
                    sha_db.clone(),
                    None,
                );
            }
            (Err(e), _) => {
                src.artifact = "sqlite";
                let mut ctx = evtx_source::Ctx {
                    src: &src,
                    sink: &mut *sink,
                    stats: FileStats::default(),
                };
                ctx.emit_error(
                    Severity::Error,
                    "read",
                    "sqlite.unreadable",
                    format!("the SQLite schema cannot be read: {e}"),
                    Locator::default(),
                )?;
                db_entry = plain_entry(
                    d,
                    ev,
                    db_sid.clone(),
                    Disposition::Failed,
                    format!("the SQLite schema cannot be read: {e}"),
                    sha_db.clone(),
                    None,
                );
                db_entry.errors = 1;
            }
            (Ok(s), Some(db)) => {
                src.artifact = db.artifact();
                let (uv, ps, meta) = browser::header_facts(&file, s);
                let qs = browser::queries(db, s, uv);
                let mut st = browser::DbStats {
                    database: format!("{db:?}"),
                    user_version: uv,
                    page_size: ps,
                    chromium_meta_version: meta,
                    profile: browser::path_hint_for(db, &d.rel),
                    ..Default::default()
                };
                let mut em = crate::artifacts::Emitter::new(&src, &mut *sink);
                em.stats.format = format!("{db:?} SQLite database");
                // the sidecars SQLite applies, on a copy in the work directory
                let mut copy_sides: Vec<(&Path, &str)> = Vec::new();
                if wal_applies {
                    copy_sides.push((&sides[wal.as_ref().unwrap().0].1.abs, "-wal"));
                }
                if journal_applies {
                    copy_sides.push((&sides[journal.as_ref().unwrap().0].1.abs, "-journal"));
                }
                let res = catch_unwind(AssertUnwindSafe(|| -> io::Result<()> {
                    if copy_sides.is_empty() {
                        return browser::read_records(db, &qs, &file, None, &mut em, &mut st);
                    }
                    let dir = cx
                        .sqlite_work
                        .join(format!("{}", if i == usize::MAX { 0 } else { i + 1 }));
                    let copy = sqlite::WorkCopy::make(&dir, &d.abs, &copy_sides)?;
                    let r = match copy.open() {
                        Ok(cur) => {
                            let is_wal = wal_applies;
                            applied_label = Some(if is_wal { "wal" } else { "journal" });
                            let r = browser::read_records(
                                db,
                                &qs,
                                &file,
                                Some((&cur, is_wal, file_has_schema)),
                                &mut em,
                                &mut st,
                            );
                            drop(cur);
                            r
                        }
                        Err(e) => {
                            em.error(
                                Severity::Error,
                                "read",
                                "sqlite.sidecar_not_applied",
                                format!("the database could not be opened with its WAL or journal applied ({e}); only the file alone is read"),
                                None,
                            )?;
                            browser::read_records(db, &qs, &file, None, &mut em, &mut st)
                        }
                    };
                    copy.remove()?;
                    r
                }));
                match res {
                    Ok(r) => r?,
                    Err(p) => {
                        let msg = p
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                            .unwrap_or_else(|| "unknown panic".into());
                        em.error(
                            Severity::Error,
                            "decode",
                            "wlp.decoder_panic",
                            format!("decoder panicked; file abandoned at this point: {msg}"),
                            None,
                        )?;
                        let dir = cx
                            .sqlite_work
                            .join(format!("{}", if i == usize::MAX { 0 } else { i + 1 }));
                        if dir.exists() {
                            fs::remove_dir_all(&dir)?;
                        }
                    }
                }
                st.sidecar = applied_label.map(|l| {
                    let (n, info) = if l == "wal" {
                        let (n, w) = wal.as_ref().unwrap();
                        (*n, serde_json::to_value(w).unwrap_or(Value::Null))
                    } else {
                        let (n, j) = journal.as_ref().unwrap();
                        (*n, serde_json::to_value(j).unwrap_or(Value::Null))
                    };
                    serde_json::json!({
                        "kind": l,
                        "relative_path": sides[n].1.rel,
                        "source_id": sid(sides[n].1, &side_sha[n]),
                        "header": info,
                    })
                });
                let mut stats = em.stats;
                stats.sqlite = serde_json::to_value(&st).ok();
                let (events, errors, warnings) = (sink.n_events, sink.n_errors, sink.n_warnings);
                let (disposition, reason) = match (errors > 0, events > 0) {
                    (false, true) => (Disposition::ParsedWithEvents, "decoded".to_string()),
                    (false, false) => (
                        Disposition::ParsedNoEvents,
                        "decoded; the database holds no records of the kinds WLP reads".to_string(),
                    ),
                    (true, true) => (
                        Disposition::Partial,
                        format!("decoded with {errors} error(s); see errors.jsonl"),
                    ),
                    (true, false) => (
                        Disposition::Failed,
                        format!("no record could be read; {errors} error(s)"),
                    ),
                };
                db_entry = plain_entry(
                    d,
                    ev,
                    db_sid.clone(),
                    disposition,
                    reason,
                    sha_db.clone(),
                    Some(db.artifact()),
                );
                db_entry.events = events;
                db_entry.errors = errors;
                db_entry.warnings = warnings;
                db_entry.first_event_time = stats.first_time.and_then(format_ticks);
                db_entry.last_event_time = stats.last_time.and_then(format_ticks);
                db_stats = Some(stats);
            }
        }
    } else {
        db_entry = plain_entry(
            d,
            ev,
            db_sid.clone(),
            Disposition::Failed,
            format!("starts with the SQLite header but cannot be opened: {open_err}"),
            sha_db.clone(),
            None,
        );
        db_entry.errors = 1;
    }
    db_entry.details = db_stats;
    let db_changed = hash(&d.abs) != sha_db;
    let mut out = vec![(
        i,
        JobResult {
            entry: db_entry,
            input_changed: db_changed,
            collector: None,
        },
    )];

    // one entry per sidecar
    for (n, (k, s)) in sides.iter().enumerate() {
        sink.reset();
        let suf = browser::sidecar_suffix(&s.rel).unwrap_or("");
        let what = match suf {
            "-wal" => "SQLite write-ahead log",
            "-journal" => "SQLite rollback journal",
            _ => "SQLite shared-memory index (-shm)",
        };
        let (disp, reason, art, details) = if let Some(p) = &side_problem[n] {
            (Disposition::Failed, p.clone(), None, None)
        } else if kind.is_none() {
            (
                Disposition::Unsupported,
                format!(
                    "{what} of {}, which WLP does not read (see that file's entry)",
                    d.rel
                ),
                None,
                None,
            )
        } else {
            let info = match suf {
                "-wal" => wal
                    .as_ref()
                    .map(|(_, w)| serde_json::to_value(w).unwrap_or(Value::Null)),
                "-journal" => journal
                    .as_ref()
                    .map(|(_, j)| serde_json::to_value(j).unwrap_or(Value::Null)),
                _ => None,
            };
            let applied =
                matches!(
                    (suf, applied_label),
                    ("-wal", Some("wal")) | ("-journal", Some("journal"))
                ) || (suf == "-journal" && applied_label == Some("wal") && journal_applies);
            let reason = match suf {
                "-wal" if applied => {
                    let w = &wal.as_ref().unwrap().1;
                    format!(
                        "applied to {} on a copy: {} committed transaction(s) in {} frame(s); {} uncommitted and {} ignored frame(s) are not read. Records it adds, changes or removes are on that database's events (sqlite_view)",
                        d.rel, w.transactions_committed, w.frames_committed, w.frames_uncommitted, w.frames_ignored
                    )
                }
                "-wal" => format!(
                    "not applied to {}: {}",
                    d.rel,
                    wal.as_ref()
                        .and_then(|(_, w)| w.header_problem.clone())
                        .unwrap_or_else(|| "the database could not be opened with it".into())
                ),
                "-journal" if applied => format!(
                    "hot rollback journal of {}: rolled back on a copy, as SQLite would; records it restores or removes are on that database's events (sqlite_view)",
                    d.rel
                ),
                "-journal" => format!(
                    "rollback journal of {} that is not hot (it does not start with the journal header), so SQLite would not roll it back; not read",
                    d.rel
                ),
                _ => format!(
                    "shared-memory index of {}; SQLite rebuilds it from the WAL, so it is not read",
                    d.rel
                ),
            };
            let details = info.map(|v| crate::artifacts::Stats {
                format: what.to_string(),
                sqlite: Some(v),
                ..Default::default()
            });
            (
                Disposition::ParsedNoEvents,
                reason,
                Some(browser::SQLITE_SIDECAR),
                details,
            )
        };
        let mut e = plain_entry(
            s,
            ev,
            sid(s, &side_sha[n]),
            disp,
            reason.clone(),
            side_sha[n].clone(),
            art,
        );
        if disp == Disposition::Failed {
            let src = SourceRef {
                source_id: e.source_id.clone(),
                relative_path: s.rel.clone(),
                evidence_instance: ev.to_string(),
                artifact: "unknown",
            };
            let mut ctx = evtx_source::Ctx {
                src: &src,
                sink: &mut *sink,
                stats: FileStats::default(),
            };
            ctx.emit_error(
                Severity::Error,
                "read",
                "read.failed",
                reason,
                Locator::default(),
            )?;
            e.errors = 1;
        }
        e.details = details;
        let changed = hash(&s.abs) != side_sha[n];
        out.push((
            *k,
            JobResult {
                entry: e,
                input_changed: changed,
                collector: None,
            },
        ));
    }
    Ok(out)
}

/// One ETL trace log (see `crate::etl`).
fn process_etl(d: &Discovered, ev: &str, sink: &mut WorkerSink) -> io::Result<JobResult> {
    use crate::etl::Outcome;
    sink.reset();
    let sha = discover::sha256_file(&d.abs).ok();
    let source_id = discover::source_id(&d.rel, sha.as_deref().unwrap_or("unreadable"));
    let src = SourceRef {
        source_id: source_id.clone(),
        relative_path: d.rel.clone(),
        evidence_instance: ev.to_string(),
        artifact: crate::etl::ARTIFACT,
    };
    let fail = |sink: &mut WorkerSink, code: &'static str, why: String| -> io::Result<JobResult> {
        let mut ctx = evtx_source::Ctx {
            src: &src,
            sink: &mut *sink,
            stats: FileStats::default(),
        };
        ctx.emit_error(
            Severity::Error,
            "read",
            code,
            why.clone(),
            Locator::default(),
        )?;
        let mut e = plain_entry(
            d,
            ev,
            source_id.clone(),
            Disposition::Failed,
            why,
            sha.clone(),
            None,
        );
        e.errors = 1;
        Ok(JobResult {
            entry: e,
            input_changed: discover::sha256_file(&d.abs).ok() != sha,
            collector: None,
        })
    };
    if sha.is_none() {
        let e = discover::sha256_file(&d.abs)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        return fail(sink, "read.failed", format!("cannot read file: {e}"));
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        crate::etl::process(&d.abs, &src, &mut *sink)
    }));
    let (stats, outcome) = match res {
        Ok(r) => r?,
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown panic".into());
            let mut ctx = evtx_source::Ctx {
                src: &src,
                sink: &mut *sink,
                stats: FileStats::default(),
            };
            ctx.emit_error(
                Severity::Error,
                "decode",
                "wlp.decoder_panic",
                format!("decoder panicked; file abandoned at this point: {msg}"),
                Locator::default(),
            )?;
            (crate::artifacts::Stats::default(), Outcome::Etl)
        }
    };
    match outcome {
        Outcome::Unreadable(e) => {
            return fail(sink, "read.failed", format!("cannot read file: {e}"))
        }
        Outcome::NotEtl(why) => {
            return fail(
                sink,
                "etl.not_etl",
                format!("named like an ETL trace log (*.etl) but {why}"),
            )
        }
        Outcome::Empty(why) => {
            let mut e = plain_entry(
                d,
                ev,
                source_id.clone(),
                Disposition::ParsedNoEvents,
                why,
                sha.clone(),
                Some(crate::etl::ARTIFACT),
            );
            e.details = Some(stats);
            return Ok(JobResult {
                entry: e,
                input_changed: discover::sha256_file(&d.abs).ok() != sha,
                collector: None,
            });
        }
        Outcome::Etl => {}
    }
    let (events, errors, warnings) = (sink.n_events, sink.n_errors, sink.n_warnings);
    let (disposition, reason) = match (errors > 0, events > 0) {
        (false, true) if warnings > 0 => (
            Disposition::ParsedWithEvents,
            "decoded; some providers' payloads are kept as hex because their manifest, MOF class or TMF is not in the file (see the manifest's etl.providers and errors.jsonl)".to_string(),
        ),
        (false, true) => (Disposition::ParsedWithEvents, "decoded".to_string()),
        (false, false) => (
            Disposition::ParsedNoEvents,
            "decoded; the file holds no records".to_string(),
        ),
        (true, true) => (
            Disposition::Partial,
            format!("decoded with {errors} error(s); see errors.jsonl"),
        ),
        (true, false) => (
            Disposition::Failed,
            format!("no record could be read; {errors} error(s)"),
        ),
    };
    let mut e = plain_entry(
        d,
        ev,
        source_id.clone(),
        disposition,
        reason,
        sha.clone(),
        Some(crate::etl::ARTIFACT),
    );
    e.events = events;
    e.errors = errors;
    e.warnings = warnings;
    e.first_event_time = stats.first_time.and_then(format_ticks);
    e.last_event_time = stats.last_time.and_then(format_ticks);
    e.details = Some(stats);
    Ok(JobResult {
        entry: e,
        input_changed: discover::sha256_file(&d.abs).ok() != sha,
        collector: None,
    })
}

/// One SRUM database (see `crate::srum`); `sidecars` are the ESE files
/// collected beside it.
fn process_srum(
    d: &Discovered,
    sidecars: &[String],
    ev: &str,
    cx: &JobCx,
    sink: &mut WorkerSink,
) -> io::Result<JobResult> {
    use crate::srum::Outcome;
    sink.reset();
    let sha = discover::sha256_file(&d.abs).ok();
    let source_id = discover::source_id(&d.rel, sha.as_deref().unwrap_or("unreadable"));
    let src = SourceRef {
        source_id: source_id.clone(),
        relative_path: d.rel.clone(),
        evidence_instance: ev.to_string(),
        artifact: if crate::webcache::is_database_name(&d.rel) {
            crate::webcache::ARTIFACT
        } else {
            crate::srum::ARTIFACT
        },
    };
    let fail = |sink: &mut WorkerSink, code: &'static str, why: String| -> io::Result<JobResult> {
        let mut ctx = evtx_source::Ctx {
            src: &src,
            sink: &mut *sink,
            stats: FileStats::default(),
        };
        ctx.emit_error(
            Severity::Error,
            "read",
            code,
            why.clone(),
            Locator::default(),
        )?;
        let mut e = plain_entry(
            d,
            ev,
            source_id.clone(),
            Disposition::Failed,
            why,
            sha.clone(),
            None,
        );
        e.errors = 1;
        Ok(JobResult {
            entry: e,
            input_changed: discover::sha256_file(&d.abs).ok() != sha,
            collector: None,
        })
    };
    if sha.is_none() {
        let e = discover::sha256_file(&d.abs)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        return fail(sink, "read.failed", format!("cannot read file: {e}"));
    }
    let choice = crate::srum::choose_software(&d.rel, &cx.software);
    let res = catch_unwind(AssertUnwindSafe(|| {
        crate::srum::process(&d.abs, &src, sidecars, choice, &mut *sink)
    }));
    let (stats, outcome) = match res {
        Ok(r) => r?,
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown panic".into());
            let mut ctx = evtx_source::Ctx {
                src: &src,
                sink: &mut *sink,
                stats: FileStats::default(),
            };
            ctx.emit_error(
                Severity::Error,
                "decode",
                "wlp.decoder_panic",
                format!("decoder panicked; file abandoned at this point: {msg}"),
                Locator::default(),
            )?;
            (crate::artifacts::Stats::default(), Outcome::Srum)
        }
    };
    let unsupported = |why: String| JobResult {
        entry: plain_entry(
            d,
            ev,
            source_id.clone(),
            Disposition::Unsupported,
            why,
            sha.clone(),
            None,
        ),
        input_changed: discover::sha256_file(&d.abs).ok() != sha,
        collector: None,
    };
    match outcome {
        Outcome::Unreadable(e) => return fail(sink, "read.failed", format!("cannot read file: {e}")),
        Outcome::TooLarge(why) => return fail(sink, "read.too_large", why),
        Outcome::NotEse(why)
            if crate::srum::file_has_database_header(&d.abs)
                && !crate::srum::is_database_name(&d.rel) =>
        {
            return Ok(unsupported(format!(
                "starts with the ESE database header but cannot be opened ({why}), so whether it is a SRUM database is unknown; WLP reads no other ESE database"
            )))
        }
        Outcome::NotEse(why)
            if crate::srum::file_has_database_header(&d.abs)
                && crate::webcache::is_database_name(&d.rel) =>
        {
            return fail(
                sink,
                "webcache.unreadable",
                format!("starts with the ESE database header but cannot be opened: {why}"),
            )
        }
        Outcome::NotEse(why) if crate::srum::file_has_database_header(&d.abs) => {
            return fail(
                sink,
                "srum.unreadable",
                format!("starts with the ESE database header but cannot be opened: {why}"),
            )
        }
        Outcome::NotEse(why) if crate::webcache::is_database_name(&d.rel) => {
            return Ok(unsupported(format!(
                "named like a WebCache database (WebCacheV01.dat) but not an ESE database ({why}); not decoded"
            )))
        }
        Outcome::NotEse(why) => {
            return Ok(unsupported(format!(
                "named like the SRUM database (SRUDB.dat) but not an ESE database ({why}); not decoded"
            )))
        }
        // A SRUDB.dat whose catalog is damaged may hide its id map table:
        // that is a failure to read the database, not a different database.
        Outcome::NotSrum(_, problems)
            if !problems.is_empty() && crate::srum::is_database_name(&d.rel) =>
        {
            let more = problems.len().saturating_sub(5);
            return fail(
                sink,
                "srum.unreadable",
                format!(
                    "the SRUM database's catalog could not be read whole and no SruDbIdMapTable was found: {}{}",
                    problems[..problems.len().min(5)].join("; "),
                    if more > 0 { format!(" and {more} more problem(s)") } else { String::new() }
                ),
            );
        }
        Outcome::NotSrum(_, problems)
            if !problems.is_empty() && crate::webcache::is_database_name(&d.rel) =>
        {
            let more = problems.len().saturating_sub(5);
            return fail(
                sink,
                "webcache.unreadable",
                format!(
                    "the WebCache database's catalog could not be read whole and no Containers table was found: {}{}",
                    problems[..problems.len().min(5)].join("; "),
                    if more > 0 { format!(" and {more} more problem(s)") } else { String::new() }
                ),
            );
        }
        Outcome::NotSrum(tables, problems) => {
            let more = tables.len().saturating_sub(12);
            let damage = if problems.is_empty() {
                String::new()
            } else {
                format!(
                    " ({} problem(s) reading it, so a table may be missing: {})",
                    problems.len(),
                    problems[0]
                )
            };
            return Ok(unsupported(format!(
                "ESE database with neither a SruDbIdMapTable table (SRUM) nor a Containers table (WebCache); WLP reads no other ESE database. Tables: {}{}",
                if tables.is_empty() { "none".to_string() } else { tables[..tables.len().min(12)].join(", ") },
                if more > 0 { format!(" and {more} more") } else { String::new() }
            ) + &damage));
        }
        Outcome::Srum | Outcome::WebCache => {}
    }
    let artifact = if matches!(outcome, Outcome::WebCache) {
        crate::webcache::ARTIFACT
    } else {
        crate::srum::ARTIFACT
    };
    let (events, errors, warnings) = (sink.n_events, sink.n_errors, sink.n_warnings);
    let (disposition, reason) = match (errors > 0, events > 0) {
        (false, true) => (Disposition::ParsedWithEvents, "decoded".to_string()),
        (false, false) => (
            Disposition::ParsedNoEvents,
            if artifact == crate::webcache::ARTIFACT {
                "decoded; the tables hold no rows".to_string()
            } else {
                "decoded; the provider tables hold no rows".to_string()
            },
        ),
        (true, true) => (
            Disposition::Partial,
            format!("decoded with {errors} error(s); see errors.jsonl"),
        ),
        (true, false) => (
            Disposition::Failed,
            format!("no row could be read; {errors} error(s)"),
        ),
    };
    let mut e = plain_entry(
        d,
        ev,
        source_id.clone(),
        disposition,
        reason,
        sha.clone(),
        Some(artifact),
    );
    e.events = events;
    e.errors = errors;
    e.warnings = warnings;
    e.first_event_time = stats.first_time.and_then(format_ticks);
    e.last_event_time = stats.last_time.and_then(format_ticks);
    e.details = Some(stats);
    Ok(JobResult {
        entry: e,
        input_changed: discover::sha256_file(&d.abs).ok() != sha,
        collector: None,
    })
}

/// One Outlook PST or OST file (see `crate::pst`).
fn process_pst(d: &Discovered, ev: &str, sink: &mut WorkerSink) -> io::Result<JobResult> {
    use crate::pst::Outcome;
    sink.reset();
    let sha = discover::sha256_file(&d.abs).ok();
    let source_id = discover::source_id(&d.rel, sha.as_deref().unwrap_or("unreadable"));
    let src = SourceRef {
        source_id: source_id.clone(),
        relative_path: d.rel.clone(),
        evidence_instance: ev.to_string(),
        artifact: crate::pst::ARTIFACT,
    };
    let fail = |sink: &mut WorkerSink,
                code: &'static str,
                why: String,
                details: Option<crate::artifacts::Stats>|
     -> io::Result<JobResult> {
        let mut ctx = evtx_source::Ctx {
            src: &src,
            sink: &mut *sink,
            stats: FileStats::default(),
        };
        ctx.emit_error(
            Severity::Error,
            "read",
            code,
            why.clone(),
            Locator::default(),
        )?;
        let mut e = plain_entry(
            d,
            ev,
            source_id.clone(),
            Disposition::Failed,
            why,
            sha.clone(),
            Some(crate::pst::ARTIFACT),
        );
        e.errors = 1;
        e.details = details;
        Ok(JobResult {
            entry: e,
            input_changed: discover::sha256_file(&d.abs).ok() != sha,
            collector: None,
        })
    };
    if sha.is_none() {
        let e = discover::sha256_file(&d.abs)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        return fail(sink, "read.failed", format!("cannot read file: {e}"), None);
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        crate::pst::process(&d.abs, &src, &mut *sink)
    }));
    let (stats, outcome) = match res {
        Ok(r) => r?,
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_else(|| "unknown panic".into());
            let mut ctx = evtx_source::Ctx {
                src: &src,
                sink: &mut *sink,
                stats: FileStats::default(),
            };
            ctx.emit_error(
                Severity::Error,
                "decode",
                "wlp.decoder_panic",
                format!("decoder panicked; file abandoned at this point: {msg}"),
                Locator::default(),
            )?;
            (crate::artifacts::Stats::default(), Outcome::Read)
        }
    };
    let details = (!stats.format.is_empty()).then(|| stats.clone());
    match outcome {
        Outcome::Unreadable(e) => {
            return fail(sink, "read.failed", format!("cannot read file: {e}"), None)
        }
        Outcome::NotPst(why) => {
            let why = if crate::pst::has_signature(&d.abs) {
                why
            } else {
                format!("named like an Outlook data file (*.pst, *.ost) but {why}; not decoded")
            };
            return Ok(JobResult {
                entry: plain_entry(
                    d,
                    ev,
                    source_id.clone(),
                    Disposition::Unsupported,
                    why,
                    sha.clone(),
                    None,
                ),
                input_changed: discover::sha256_file(&d.abs).ok() != sha,
                collector: None,
            });
        }
        Outcome::Encrypted(why) => return fail(sink, "pst.encrypted", why, details),
        Outcome::Damaged(why) => return fail(sink, "pst.unreadable", why, details),
        Outcome::Read => {}
    }
    let (events, errors, warnings) = (sink.n_events, sink.n_errors, sink.n_warnings);
    let (disposition, reason) = match (errors > 0, events > 0) {
        (false, true) => (Disposition::ParsedWithEvents, "decoded".to_string()),
        (false, false) => (
            Disposition::ParsedNoEvents,
            "decoded; the store holds no messages".to_string(),
        ),
        (true, true) => (
            Disposition::Partial,
            format!("decoded with {errors} error(s); see errors.jsonl"),
        ),
        (true, false) => (
            Disposition::Failed,
            format!("no message could be read; {errors} error(s)"),
        ),
    };
    let mut e = plain_entry(
        d,
        ev,
        source_id.clone(),
        disposition,
        reason,
        sha.clone(),
        Some(crate::pst::ARTIFACT),
    );
    e.events = events;
    e.errors = errors;
    e.warnings = warnings;
    e.first_event_time = stats.first_time.and_then(format_ticks);
    e.last_event_time = stats.last_time.and_then(format_ticks);
    e.details = Some(stats);
    Ok(JobResult {
        entry: e,
        input_changed: discover::sha256_file(&d.abs).ok() != sha,
        collector: None,
    })
}

/// A jump list and the files that may be second copies of it
/// (`crate::artifacts::pair_jump_list_copies`), in that order: each is read
/// unless it is byte-identical to a jump list already read that it may copy
/// (`crate::artifacts::jump_list_copy_of`); then it is excluded, naming the
/// file read. A copy that differs is read on its own.
#[allow(clippy::too_many_arguments)]
fn process_jump_list_copies(
    i: usize,
    d: &Discovered,
    copies: &[(usize, &Discovered)],
    ev: &str,
    cx: &JobCx,
    sink: &mut WorkerSink,
    mat: &mut Materialize,
) -> io::Result<Vec<(usize, JobResult)>> {
    use crate::artifacts::JumpListCopy;
    // jump lists seen so far: the file, its SHA-256, and the file read for
    // it (itself, or the file it is an excluded copy of)
    let mut seen: Vec<(&Discovered, String, &Discovered)> = Vec::new();
    let mut out = Vec::new();
    for (k, c) in std::iter::once((i, d)).chain(copies.iter().copied()) {
        let sha = if seen.is_empty() {
            None
        } else {
            discover::sha256_file(&c.abs).ok()
        };
        let same = sha.as_ref().and_then(|h| {
            seen.iter().find_map(|(s, sh, r)| {
                (sh == h)
                    .then(|| {
                        crate::artifacts::jump_list_copy_of(&s.rel, &c.rel).map(|how| (*r, how))
                    })
                    .flatten()
            })
        });
        if let (Some((r, how)), Some(h)) = (same, sha) {
            sink.reset();
            let why = match how {
                JumpListCopy::SiblingFolder => {
                    "the same jump list collected twice under another folder"
                }
                JumpListCopy::Temporary => {
                    "a temporary file left in the same folder as a custom jump list"
                }
            };
            let e = plain_entry(
                c,
                ev,
                discover::source_id(&c.rel, &h),
                Disposition::Excluded,
                format!("byte-identical copy of {} (same SHA-256), {why}: that file's events stand for both, so it is not read again", r.rel),
                Some(h.clone()),
                None,
            );
            out.push((
                k,
                JobResult {
                    entry: e,
                    input_changed: discover::sha256_file(&c.abs).ok().as_ref() != Some(&h),
                    collector: None,
                },
            ));
            seen.push((c, h, r));
            continue;
        }
        let res = process_one(c, ev, cx, sink, mat)?;
        if res.entry.artifact == Some("jump_list") {
            if let Some(h) = res.entry.sha256.clone() {
                seen.push((c, h, c));
            }
        }
        out.push((k, res));
    }
    Ok(out)
}

/// The SRUM databases of the input and the ESE files beside them
/// (`crate::srum::pair`): each database read once per content (a
/// byte-identical copy is excluded, naming the file read), each ESE log,
/// checkpoint or flush map given its own entry.
fn process_srum_group(
    i: usize,
    d: &Discovered,
    members: &[(usize, &Discovered)],
    ev: &str,
    cx: &JobCx,
    sink: &mut WorkerSink,
) -> io::Result<Vec<(usize, JobResult)>> {
    use crate::srum::{is_database_name, parent, sidecar_kind};
    let mut dbs: Vec<(usize, &Discovered)> = std::iter::once((i, d))
        .chain(
            members
                .iter()
                .copied()
                .filter(|(_, m)| is_database_name(&m.rel)),
        )
        .collect();
    dbs.sort_by(|a, b| a.1.rel.cmp(&b.1.rel));
    let sides: Vec<(usize, &Discovered)> = members
        .iter()
        .copied()
        .filter(|(_, m)| !is_database_name(&m.rel))
        .collect();
    let same_dir = |a: &str, b: &str| parent(a).eq_ignore_ascii_case(parent(b));
    let mut out = Vec::new();
    let mut read: BTreeMap<String, String> = BTreeMap::new();
    // the ESE files beside a database or beside any byte-identical copy of it
    let hashes: Vec<Option<String>> = dbs
        .iter()
        .map(|(_, db)| discover::sha256_file(&db.abs).ok())
        .collect();
    for (n, (k, db)) in dbs.iter().copied().enumerate() {
        let sha = hashes[n].clone();
        if let Some(first) = sha.as_ref().and_then(|h| read.get(h)) {
            sink.reset();
            let h = sha.clone().unwrap();
            let e = plain_entry(
                db,
                ev,
                discover::source_id(&db.rel, &h),
                Disposition::Excluded,
                format!("byte-identical copy of {first} (same SHA-256): that file's events stand for both, so it is not read again"),
                Some(h.clone()),
                None,
            );
            out.push((
                k,
                JobResult {
                    entry: e,
                    input_changed: discover::sha256_file(&db.abs).ok().as_ref() != Some(&h),
                    collector: None,
                },
            ));
            continue;
        }
        let copies: Vec<&str> = dbs
            .iter()
            .zip(&hashes)
            .filter(|((_, c), h)| c.rel == db.rel || (sha.is_some() && **h == sha))
            .map(|((_, c), _)| c.rel.as_str())
            .collect();
        let near: Vec<String> = sides
            .iter()
            .filter(|(_, s)| copies.iter().any(|c| same_dir(&s.rel, c)))
            .map(|(_, s)| s.rel.clone())
            .collect();
        let r = process_srum(db, &near, ev, cx, sink)?;
        if r.entry.artifact == Some(crate::srum::ARTIFACT) {
            if let Some(h) = &r.entry.sha256 {
                read.entry(h.clone()).or_insert_with(|| db.rel.clone());
            }
        }
        out.push((k, r));
    }
    for (k, s) in sides {
        sink.reset();
        let what = sidecar_kind(&s.rel).unwrap_or("ESE file");
        let db = dbs
            .iter()
            .find(|(_, db)| same_dir(&db.rel, &s.rel))
            .map_or("the SRUM database", |(_, db)| db.rel.as_str());
        let r = ese_sidecar_entry(s, what, db, ev, sink)?;
        out.push((k, r));
    }
    Ok(out)
}

/// The entry of an ESE log, checkpoint or flush map collected beside a
/// database (`what` it is, of database `db`): not read.
fn ese_sidecar_entry(
    s: &Discovered,
    what: &str,
    db: &str,
    ev: &str,
    sink: &mut WorkerSink,
) -> io::Result<JobResult> {
    let sha = discover::sha256_file(&s.abs);
    Ok(match sha {
        Ok(h) => JobResult {
            entry: plain_entry(
                s,
                ev,
                discover::source_id(&s.rel, &h),
                Disposition::Unsupported,
                format!("{what} of {db}; WLP reads the database as collected and does not replay ESE logs, so this file is not read"),
                Some(h.clone()),
                None,
            ),
            input_changed: discover::sha256_file(&s.abs).ok().as_ref() != Some(&h),
            collector: None,
        },
        Err(e) => {
            let src = SourceRef {
                source_id: discover::source_id(&s.rel, "unreadable"),
                relative_path: s.rel.clone(),
                evidence_instance: ev.to_string(),
                artifact: "unknown",
            };
            let mut ctx = evtx_source::Ctx {
                src: &src,
                sink: &mut *sink,
                stats: FileStats::default(),
            };
            let why = format!("cannot read file: {e}");
            ctx.emit_error(Severity::Error, "read", "read.failed", why.clone(), Locator::default())?;
            let mut e = plain_entry(s, ev, src.source_id.clone(), Disposition::Failed, why, None, None);
            e.errors = 1;
            JobResult {
                entry: e,
                input_changed: false,
                collector: None,
            }
        }
    })
}

/// A WebCache database and the ESE files of its instance beside it
/// (`crate::webcache::pair`): the database read, each log, checkpoint or
/// flush map given its own entry.
fn process_webcache_group(
    i: usize,
    d: &Discovered,
    members: &[(usize, &Discovered)],
    ev: &str,
    cx: &JobCx,
    sink: &mut WorkerSink,
) -> io::Result<Vec<(usize, JobResult)>> {
    let near: Vec<String> = members.iter().map(|(_, s)| s.rel.clone()).collect();
    let mut out = vec![(i, process_srum(d, &near, ev, cx, sink)?)];
    for &(k, s) in members {
        sink.reset();
        let what = crate::webcache::sidecar_kind(&s.rel).map_or("ESE file", |x| x.0);
        out.push((k, ese_sidecar_entry(s, what, &d.rel, ev, sink)?));
    }
    Ok(out)
}
