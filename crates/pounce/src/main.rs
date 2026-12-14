//! pounce: the Forensicat collector. See docs/pounce.md.

mod command;
mod engine;
mod log;
mod source;
mod win;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use forensicat_core::manifest::{
    Collector, Compression, FileStatus, FreeSpace, Host, Manifest, Setting, Snapshot, TargetStatus,
    FORMAT, FORMAT_VERSION,
};
use forensicat_core::status::{State, Status, STATUS_FORMAT};
use forensicat_core::targets::{self, Target};
use forensicat_core::writer::{
    sha256_bytes, sha256_file, Codec, CollectionWriter, DEFAULT_SEGMENT_TARGET,
};
use serde_json::json;

use engine::{
    decide, sensitive_selected, write_status, Decision, Engine, HostCtx, Selection, User,
};
use log::{now_utc, Log};
use source::{Aligned, DirSource, NtfsSource, Source};

const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const BUILTIN_TARGETS: &str = include_str!("../targets/windows.yaml");

const USAGE: &str = "pounce: the Forensicat collector (Windows)

USAGE
  pounce [collect] [options]       collect this host (as administrator or SYSTEM)
  pounce status [file-or-folder]   show a run's status file
  pounce verify <collection>       check a collection against its manifest
  pounce targets [options]         list the targets and whether a run would take them
  pounce selftest-vss [--out DIR]  phase 1 check: snapshot, raw NTFS and file API reads agree

COLLECT OPTIONS
  --profile quick|standard|full    what to take (default: standard)
  --out <dir>                      where the collection goes (default: beside pounce)
  --sensitive include|exclude      required when the profile selects targets marked
                                   sensitive (credentials, keys); there is no default yet
  --compression zstd|xz            zstd (default, level 3) or xz (preset 9, extreme)
  --case <id>, --operator <name>   recorded in the manifest and the custody log
  --include <name>                 add an opt-in target group (search_index,
                                   browser_cache, recall_images)
  --skip <name>                    leave out a group (windows_old, credential_hives)
  --targets <file.yaml>            add or replace targets (same keys as the built-in list)
  --foreground                     run in this process instead of detaching
  --no-vss                         read the live volume, no snapshot (locked files fail;
                                   hives fall back to reg save)
  --source <dir|ntfs-image>        read a copied tree or an NTFS image instead of this
                                   host (no commands, no snapshot); for tests
  --volume <X:>                    the drive letter recorded for --source (default C:)

Without --foreground, pounce starts a detached copy of itself, prints the run ID and
the status file, and exits. Exit codes: 0 complete, 3 complete with partial or failed
files (listed in the manifest), 2 the collection does not verify, 1 the run stopped
on an error, 64 usage.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            0
        }
        Some("-V" | "--version") => {
            println!("pounce {VERSION} (collection format {FORMAT} {FORMAT_VERSION})");
            0
        }
        Some("status") => cmd_status(&args[1..]),
        Some("verify") => cmd_verify(&args[1..]),
        Some("targets") => cmd_targets(&args[1..]),
        Some("selftest-vss") => cmd_selftest_vss(&args[1..]),
        Some("collect") => cmd_collect(&args[1..]),
        _ => cmd_collect(&args),
    };
    ExitCode::from(code.clamp(0, 255) as u8)
}

fn usage_err(msg: &str) -> i32 {
    eprintln!("pounce: {msg}\n\nRun pounce --help for the options.");
    64
}

// ------------------------------------------------------------------ options

#[derive(Debug, Default, Clone)]
struct Opts {
    profile: Option<String>,
    out: Option<PathBuf>,
    sensitive: Option<bool>,
    compression: Option<String>,
    case: Option<String>,
    operator: Option<String>,
    includes: BTreeSet<String>,
    skips: BTreeSet<String>,
    targets: Option<PathBuf>,
    foreground: bool,
    no_vss: bool,
    source: Option<PathBuf>,
    volume: Option<String>,
    run_id: Option<String>,
    segment_target: Option<u64>,
    positional: Vec<String>,
    manifest_sha256: Option<String>,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut i = 0;
    let val = |i: &mut usize, name: &str| -> Result<String, String> {
        *i += 1;
        args.get(*i)
            .cloned()
            .ok_or_else(|| format!("{name} needs a value"))
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--profile" => {
                let v = val(&mut i, a)?;
                if !targets::PROFILES.contains(&v.as_str()) {
                    return Err(format!("--profile {v}: use quick, standard or full"));
                }
                o.profile = Some(v);
            }
            "--out" => o.out = Some(PathBuf::from(val(&mut i, a)?)),
            "--sensitive" => {
                o.sensitive = Some(match val(&mut i, a)?.as_str() {
                    "include" => true,
                    "exclude" => false,
                    v => return Err(format!("--sensitive {v}: use include or exclude")),
                })
            }
            "--compression" => {
                let v = val(&mut i, a)?;
                if v != "zstd" && v != "xz" {
                    return Err(format!("--compression {v}: use zstd or xz"));
                }
                o.compression = Some(v);
            }
            "--case" => o.case = Some(val(&mut i, a)?),
            "--operator" => o.operator = Some(val(&mut i, a)?),
            "--include" => {
                o.includes.insert(val(&mut i, a)?);
            }
            "--skip" => {
                o.skips.insert(val(&mut i, a)?);
            }
            "--targets" => o.targets = Some(PathBuf::from(val(&mut i, a)?)),
            "--foreground" => o.foreground = true,
            "--no-vss" => o.no_vss = true,
            "--source" => o.source = Some(PathBuf::from(val(&mut i, a)?)),
            "--volume" => {
                let v = val(&mut i, a)?;
                if v.len() != 2 || !v.ends_with(':') || !v.as_bytes()[0].is_ascii_alphabetic() {
                    return Err(format!(
                        "--volume {v}: give a drive letter and colon, like C:"
                    ));
                }
                o.volume = Some(v.to_ascii_uppercase());
            }
            "--run-id" => o.run_id = Some(val(&mut i, a)?),
            "--segment-size" => {
                let v = val(&mut i, a)?;
                o.segment_target = Some(
                    targets::parse_size(&v)
                        .ok_or_else(|| format!("--segment-size {v}: not a size"))?,
                );
            }
            "--manifest-sha256" => o.manifest_sha256 = Some(val(&mut i, a)?),
            _ if a.starts_with('-') => return Err(format!("unknown option {a}")),
            _ => o.positional.push(a.to_string()),
        }
        i += 1;
    }
    Ok(o)
}

fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// The target list, the notes from merging --targets, the file's SHA-256.
type Loaded = (Vec<Target>, Vec<String>, Option<String>);

fn load_targets(o: &Opts) -> Result<Loaded, String> {
    let base = targets::parse(BUILTIN_TARGETS).map_err(|e| format!("built-in target list: {e}"))?;
    let Some(p) = &o.targets else {
        return Ok((base, Vec::new(), None));
    };
    let text = std::fs::read_to_string(p).map_err(|e| format!("--targets {}: {e}", p.display()))?;
    let extra = targets::parse(&text).map_err(|e| format!("--targets {}: {e}", p.display()))?;
    let (list, notes) = targets::merge(base, extra);
    Ok((list, notes, Some(sha256_bytes(text.as_bytes()))))
}

fn selection(o: &Opts, list: &[Target]) -> Result<Selection, String> {
    let opt_ins: BTreeSet<&str> = list.iter().filter_map(|t| t.opt_in.as_deref()).collect();
    let skippable: BTreeSet<&str> = list
        .iter()
        .filter_map(|t| t.skip_option.as_deref())
        .collect();
    for i in &o.includes {
        if !opt_ins.contains(i.as_str()) {
            return Err(format!(
                "--include {i}: the groups are {}",
                opt_ins.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    for s in &o.skips {
        if !skippable.contains(s.as_str()) {
            return Err(format!(
                "--skip {s}: the groups are {}",
                skippable.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    Ok(Selection {
        profile: o.profile.clone().unwrap_or_else(|| "standard".into()),
        includes: o.includes.clone(),
        skips: o.skips.clone(),
        sensitive: o.sensitive,
    })
}

fn sanitise(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if t.is_empty() {
        "unknown".into()
    } else {
        t
    }
}

// ------------------------------------------------------------------ collect

struct Paths {
    collection: PathBuf,
    manifest: PathBuf,
    status: PathBuf,
    log: PathBuf,
    work: PathBuf,
}

fn paths(out: &Path, name: &str, codec: Codec) -> Paths {
    Paths {
        collection: out.join(format!("{name}{}", codec.extension())),
        manifest: out.join(format!("{name}.manifest.json")),
        status: out.join(format!("{name}.status.json")),
        log: out.join(format!("{name}.log")),
        work: out.join(format!("{name}.work")),
    }
}

fn codec_of(o: &Opts) -> Codec {
    match o.compression.as_deref() {
        Some("xz") => Codec::Xz {
            preset: 9,
            extreme: true,
        },
        _ => Codec::Zstd { level: 3 },
    }
}

fn cmd_collect(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    if let Some(p) = o.positional.first() {
        return usage_err(&format!("unexpected argument {p:?}"));
    }
    let (list, target_notes, targets_sha) = match load_targets(&o) {
        Ok(x) => x,
        Err(e) => return usage_err(&e),
    };
    let sel = match selection(&o, &list) {
        Ok(s) => s,
        Err(e) => return usage_err(&e),
    };
    let sens = sensitive_selected(&list, &sel);
    if !sens.is_empty() && sel.sensitive.is_none() {
        return usage_err(&format!(
            "the {} profile selects {} target(s) marked sensitive ({}). Say --sensitive include or \
             --sensitive exclude: whether they are taken by default is not decided yet.",
            sel.profile,
            sens.len(),
            sens.iter().map(|t| t.id.as_str()).collect::<Vec<_>>().join(", ")
        ));
    }
    let live = o.source.is_none();
    if live {
        if !cfg!(windows) {
            return usage_err("collecting this host works on Windows only; use --source to read a copied tree or an NTFS image");
        }
        if !win::is_elevated() {
            return usage_err(
                "run as administrator (or SYSTEM): the snapshot and the protected files need it",
            );
        }
    } else if let Some(s) = &o.source {
        if !s.exists() {
            return usage_err(&format!("--source {}: not found", s.display()));
        }
    }
    let out = o.out.clone().unwrap_or_else(exe_dir);
    if let Err(e) = std::fs::create_dir_all(&out) {
        eprintln!("pounce: cannot create {}: {e}", out.display());
        return 1;
    }
    let out = std::fs::canonicalize(&out)
        .map(strip_verbatim)
        .unwrap_or(out);
    let host_name = if live {
        std::env::var("COMPUTERNAME").unwrap_or_default()
    } else {
        o.source
            .as_ref()
            .and_then(|s| s.file_stem())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let codec = codec_of(&o);
    let name = o.run_id.clone().unwrap_or_else(|| {
        let stamp = jiff::Timestamp::now()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y%m%dT%H%M%SZ")
            .to_string();
        format!("pounce_{}_{stamp}", sanitise(&host_name))
    });
    let p = paths(&out, &name, codec);
    let child = o.run_id.is_some();
    if !child {
        for f in [&p.collection, &p.manifest, &p.status, &p.log, &p.work] {
            if f.exists() {
                eprintln!("pounce: {} already exists; not overwriting it", f.display());
                return 1;
            }
        }
    }
    if o.foreground || child {
        return collect(
            &o,
            &list,
            target_notes,
            targets_sha,
            &sel,
            &name,
            &p,
            live,
            &host_name,
        );
    }
    launch(args, &name, &p)
}

#[cfg(windows)]
fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(r) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{r}"))
    } else if let Some(r) = s.strip_prefix(r"\\?\") {
        PathBuf::from(r)
    } else {
        p
    }
}
#[cfg(not(windows))]
fn strip_verbatim(p: PathBuf) -> PathBuf {
    p
}

fn new_status(name: &str, p: &Paths, state: State) -> Status {
    let now = now_utc();
    Status {
        format: STATUS_FORMAT.into(),
        collection: name.into(),
        state,
        pid: None,
        phase: None,
        target: None,
        started_utc: now.clone(),
        updated_utc: now,
        finished_utc: None,
        file: None,
        files_stored: 0,
        files_partial: 0,
        files_failed: 0,
        bytes_read: 0,
        bytes_written: 0,
        warnings: 0,
        collection_file: p.collection.to_string_lossy().into_owned(),
        manifest_file: p.manifest.to_string_lossy().into_owned(),
        log_file: p.log.to_string_lossy().into_owned(),
        manifest_sha256: None,
        verify: None,
        exit_code: None,
        error: None,
        segments: Vec::new(),
        notes: Vec::new(),
    }
}

/// How the launcher detached the collector, passed to it in its environment.
const DETACH_NOTE_ENV: &str = "POUNCE_DETACH_NOTE";

/// Start a detached copy of this program and report where to look.
fn launch(args: &[String], name: &str, p: &Paths) -> i32 {
    let st = new_status(name, p, State::Starting);
    if let Err(e) = write_status(&st, &p.status) {
        eprintln!("pounce: cannot write {}: {e}", p.status.display());
        return 1;
    }
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("pounce: cannot find this program's path: {e}");
            return 1;
        }
    };
    let mut child_args: Vec<String> = args.to_vec();
    if child_args.first().map(String::as_str) == Some("collect") {
        child_args.remove(0);
    }
    child_args.push("--run-id".into());
    child_args.push(name.into());
    // The child owns the status file from its first write, so how it was
    // detached reaches it in its environment rather than through the file
    // (a launcher write after the spawn would race the child's).
    let spawn = |flags: u32, note: &str| {
        let mut c = std::process::Command::new(&exe);
        c.args(&child_args)
            .env(DETACH_NOTE_ENV, note)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(flags);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let _ = flags;
            c.process_group(0);
        }
        c.spawn()
    };
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    let base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    let child = match spawn(
        base | CREATE_BREAKAWAY_FROM_JOB,
        if cfg!(windows) {
            "detached: own process group, no console, broken away from any job object"
        } else {
            "detached: own process group, no terminal"
        },
    ) {
        Ok(c) => c,
        Err(e1) if cfg!(windows) => match spawn(
            base,
            &format!(
                "detached without leaving the launcher's job object (breakaway refused: {e1}); if the \
                 live response tool ends its job when the command returns, this run ends with it"
            ),
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("pounce: cannot start the detached collector: {e}");
                return 1;
            }
        },
        Err(e) => {
            eprintln!("pounce: cannot start the detached collector: {e}");
            return 1;
        }
    };
    println!("run      {name}");
    println!("pid      {}", child.id());
    println!("status   {}", p.status.display());
    println!("log      {}", p.log.display());
    // give the collector a moment to say it started
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(200));
        if let Ok(s) = Status::read(&p.status) {
            if s.state != State::Starting {
                println!("state    {:?}", s.state);
                return 0;
            }
        }
    }
    println!(
        "state    starting (check again with: pounce status \"{}\")",
        p.status.display()
    );
    0
}

#[allow(clippy::too_many_arguments)]
fn collect(
    o: &Opts,
    list: &[Target],
    target_notes: Vec<String>,
    targets_sha: Option<String>,
    sel: &Selection,
    name: &str,
    p: &Paths,
    live: bool,
    host_name: &str,
) -> i32 {
    let started = now_utc();
    let mut st = Status::read(&p.status).unwrap_or_else(|_| new_status(name, p, State::Running));
    st.state = State::Running;
    st.pid = Some(std::process::id());
    st.started_utc = started.clone();
    if o.run_id.is_some() {
        if let Some(n) = std::env::var_os(DETACH_NOTE_ENV) {
            st.notes.push(n.to_string_lossy().into_owned());
        }
    }
    let _ = write_status(&st, &p.status);
    let mut log = match Log::create(&p.log) {
        Ok(l) => l,
        Err(e) => {
            return fail_early(
                &mut st,
                p,
                &format!("cannot create {}: {e}", p.log.display()),
            );
        }
    };
    let exe = std::env::current_exe().ok();
    let exe_sha = exe.as_deref().and_then(|e| sha256_file(e).ok());
    log.info(&format!("pounce {VERSION} started, collection {name}"));
    log.info(&format!(
        "binary {} sha256 {}",
        exe.as_ref()
            .map(|e| e.display().to_string())
            .unwrap_or_default(),
        exe_sha.clone().unwrap_or_else(|| "unreadable".into())
    ));
    log.info(&format!(
        "arguments: {}",
        std::env::args().skip(1).collect::<Vec<_>>().join(" ")
    ));
    if let Some(c) = &o.case {
        log.info(&format!("case {c}"));
    }
    if let Some(op) = &o.operator {
        log.info(&format!("operator {op}"));
    }
    if let (Some(t), Some(h)) = (&o.targets, &targets_sha) {
        log.info(&format!("--targets {} sha256 {h}", t.display()));
    }
    for n in &target_notes {
        log.info(n);
    }
    for n in &st.notes {
        log.info(n);
    }
    let os = if live { os_description() } else { None };
    log.info(&format!(
        "host {host_name}{}",
        os.as_ref().map(|s| format!(", {s}")).unwrap_or_default()
    ));
    let free_before = win::free_space(p.collection.parent().unwrap_or(Path::new(".")));

    if live {
        prepare_live(&mut log);
    }
    if let Err(e) = std::fs::create_dir_all(&p.work) {
        return fail_early(
            &mut st,
            p,
            &format!("cannot create {}: {e}", p.work.display()),
        );
    }

    // ---------------------------------------------------------- the source
    let volume = o.volume.clone().unwrap_or_else(|| {
        if live {
            std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())
        } else {
            "C:".into()
        }
    });
    let mut snapshots = Vec::new();
    let mut shadow_id: Option<String> = None;
    let dir_src: Option<DirSource>;
    let mut ntfs_src: Option<NtfsSource> = None;
    let mut raw_note = None;
    let mut raw_error = None;
    let source_kind;
    if live {
        source_kind = "live";
        let (root, origin, device) = if o.no_vss {
            log.warn("--no-vss: reading the live volume; files in use will fail to copy");
            snapshots.push(Snapshot {
                volume: volume.clone(),
                id: None,
                device: None,
                created_utc: None,
                state: "not created".into(),
                notes: vec!["--no-vss".into()],
            });
            (
                PathBuf::from(format!("{volume}\\")),
                "live",
                format!(r"\\.\{volume}"),
            )
        } else {
            match create_snapshot(&volume, &mut log) {
                Ok((id, device, created)) => {
                    st.notes.push(format!(
                        "snapshot {id} ({device}) created for this run; if the run is killed, remove it with: vssadmin delete shadows /shadow={id}"
                    ));
                    let _ = write_status(&st, &p.status);
                    shadow_id = Some(id.clone());
                    snapshots.push(Snapshot {
                        volume: volume.clone(),
                        id: Some(id),
                        device: Some(device.clone()),
                        created_utc: Some(created),
                        state: "present".into(),
                        notes: Vec::new(),
                    });
                    (PathBuf::from(format!("{device}\\")), "snapshot", device)
                }
                Err(e) => {
                    log.error(&format!("snapshot of {volume} failed: {e}"));
                    log.warn("continuing on the live volume: files in use will fail to copy");
                    snapshots.push(Snapshot {
                        volume: volume.clone(),
                        id: None,
                        device: None,
                        created_utc: None,
                        state: "not created".into(),
                        notes: vec![e],
                    });
                    (
                        PathBuf::from(format!("{volume}\\")),
                        "live",
                        format!(r"\\.\{volume}"),
                    )
                }
            }
        };
        let ds = DirSource::new(root, &volume, origin);
        if let Err(e) = targets::Lister::list(&ds, "") {
            log.error(&format!(
                "cannot list the root of {}: {e}",
                ds.os_path("").display()
            ));
        }
        dir_src = Some(ds);
        match open_raw(&device, &volume, origin) {
            Ok(n) => {
                log.info(&format!("raw NTFS reads from {device}: {}", n.description));
                ntfs_src = Some(n);
            }
            Err(e) => {
                log.error(&format!("cannot read {device} as NTFS: {e}"));
                raw_error = Some(format!("cannot read {device} as NTFS: {e}"));
            }
        }
    } else {
        let s = o.source.clone().expect("source given");
        if s.is_dir() {
            source_kind = "directory";
            dir_src = Some(DirSource::new(s.clone(), &volume, "directory"));
            raw_note = Some("a directory source holds no NTFS metadata".to_string());
        } else {
            source_kind = "ntfs_image";
            dir_src = None;
            match NtfsSource::open_image(&s, &volume) {
                Ok(n) => {
                    log.info(&format!("source {}: {}", s.display(), n.description));
                    ntfs_src = Some(n);
                }
                Err(e) => return fail_early(&mut st, p, &format!("--source {}: {e}", s.display())),
            }
        }
    }
    let src: &dyn Source = match (&dir_src, &ntfs_src) {
        (Some(d), _) => d,
        (None, Some(n)) => n,
        _ => unreachable!(),
    };

    // ---------------------------------------------------------- the host
    let host = host_ctx(src, live, &volume, &mut log);
    log.info(&format!(
        "{} user profile(s): {}",
        host.users.len(),
        host.users
            .iter()
            .map(|u| u.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ));

    // ---------------------------------------------------------- collect
    let codec = codec_of(o);
    let seg_target = o.segment_target.unwrap_or(DEFAULT_SEGMENT_TARGET);
    let writer = match CollectionWriter::create(&p.collection, codec, seg_target) {
        Ok(w) => w,
        Err(e) => {
            remove_snapshot(&mut shadow_id, &mut snapshots, &mut log);
            return fail_early(
                &mut st,
                p,
                &format!("cannot create {}: {e}", p.collection.display()),
            );
        }
    };
    let mut engine = Engine::new(src, &host, writer, p.work.clone(), &mut log);
    engine.raw = ntfs_src.as_ref();
    engine.raw_note = raw_note;
    engine.raw_error = raw_error;
    engine.status = Some((st, p.status.clone()));
    let result = engine.run_all(list, sel);
    let Engine {
        w,
        files,
        targets: tres,
        phases,
        status,
        ..
    } = engine;
    let mut st = status.map(|(s, _)| s).expect("status kept");
    remove_snapshot(&mut shadow_id, &mut snapshots, &mut log);
    if let Err(fatal) = result {
        log.error(&format!("writing the collection failed: {}", fatal.0));
        st.state = State::Failed;
        st.error = Some(format!("writing the collection failed: {}", fatal.0));
        st.finished_utc = Some(now_utc());
        st.exit_code = Some(1);
        let _ = write_status(&st, &p.status);
        let _ = std::fs::remove_dir_all(&p.work);
        return 1;
    }
    let free_after = win::free_space(p.collection.parent().unwrap_or(Path::new(".")));

    // ---------------------------------------------------------- manifest
    let finished = now_utc();
    let mut settings = BTreeMap::new();
    let set = |m: &mut BTreeMap<String, Setting>, k: &str, v: serde_json::Value, given: bool| {
        m.insert(
            k.into(),
            Setting {
                value: v,
                source: if given { "flag" } else { "default" }.into(),
            },
        );
    };
    set(
        &mut settings,
        "profile",
        json!(sel.profile),
        o.profile.is_some(),
    );
    set(
        &mut settings,
        "compression",
        json!(codec.method()),
        o.compression.is_some(),
    );
    set(
        &mut settings,
        "sensitive",
        json!(o.sensitive.map(|b| if b { "include" } else { "exclude" })),
        o.sensitive.is_some(),
    );
    set(
        &mut settings,
        "include",
        json!(o.includes),
        !o.includes.is_empty(),
    );
    set(&mut settings, "skip", json!(o.skips), !o.skips.is_empty());
    set(
        &mut settings,
        "out",
        json!(p
            .collection
            .parent()
            .map(|x| x.to_string_lossy().into_owned())),
        o.out.is_some(),
    );
    set(&mut settings, "vss", json!(!o.no_vss && live), o.no_vss);
    set(
        &mut settings,
        "source",
        json!(o.source.as_ref().map(|s| s.to_string_lossy().into_owned())),
        o.source.is_some(),
    );
    set(
        &mut settings,
        "targets",
        json!({"file": o.targets.as_ref().map(|s| s.to_string_lossy().into_owned()), "sha256": targets_sha}),
        o.targets.is_some(),
    );
    set(
        &mut settings,
        "segment_target_bytes",
        json!(seg_target),
        o.segment_target.is_some(),
    );
    set(
        &mut settings,
        "detached",
        json!(o.run_id.is_some()),
        o.foreground,
    );
    let mut warnings: Vec<String> = Vec::new();
    if live
        && p.collection
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with(&volume.to_ascii_uppercase())
    {
        warnings.push(format!(
            "the collection was written to {volume}, the volume it was collected from: its writes can overwrite deleted data there"
        ));
    }
    let (complete, partial, failed) = files.iter().fold((0, 0, 0), |a, f| match f.status {
        FileStatus::Complete => (a.0 + 1, a.1, a.2),
        FileStatus::Partial => (a.0, a.1 + 1, a.2),
        FileStatus::Failed => (a.0, a.1, a.2 + 1),
    });
    let tgt_problems = tres
        .iter()
        .filter(|t| matches!(t.status, TargetStatus::Failed | TargetStatus::Partial))
        .count();
    log.info(&format!(
        "finished: {complete} complete, {partial} partial, {failed} failed file(s); {tgt_problems} target(s) partial or failed"
    ));
    let manifest = Manifest {
        format: FORMAT.into(),
        format_version: FORMAT_VERSION,
        collection: name.into(),
        collector: Collector {
            name: "pounce".into(),
            version: VERSION.into(),
            binary_sha256: exe_sha,
            binary_path: exe.map(|e| e.to_string_lossy().into_owned()),
        },
        case: o.case.clone(),
        operator: o.operator.clone(),
        host: Host {
            name_reported: host_name.into(),
            name_sanitised: sanitise(host_name),
            os,
            source: source_kind.into(),
            system_volume: if live {
                volume.clone()
            } else {
                o.source
                    .as_ref()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default()
            },
        },
        started_utc: started,
        finished_utc: finished,
        settings,
        compression: Compression {
            method: codec.method().into(),
            level: match codec {
                Codec::Zstd { level } => level,
                Codec::Xz { preset, .. } => preset as i32,
            },
            extreme: matches!(codec, Codec::Xz { extreme: true, .. }),
            threads: 1,
            segment_target_bytes: seg_target,
        },
        file_name: p
            .collection
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        segments: Vec::new(),
        final_segment_offset: 0,
        files,
        targets: tres,
        phases,
        snapshots,
        free_space: FreeSpace {
            path: p
                .collection
                .parent()
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_default(),
            before_bytes: free_before,
            after_bytes: free_after,
        },
        warnings,
    };
    let log_text = log.text.clone();
    let mbytes = match w.finish(&log_text, |segs, fin| {
        let mut m = manifest.clone();
        m.segments = segs.to_vec();
        m.final_segment_offset = fin;
        m.to_bytes()
    }) {
        Ok(b) => b,
        Err(e) => {
            log.after_seal("ERROR", &format!("finishing the collection failed: {e}"));
            st.state = State::Failed;
            st.error = Some(format!("finishing the collection failed: {e}"));
            st.exit_code = Some(1);
            st.finished_utc = Some(now_utc());
            let _ = write_status(&st, &p.status);
            return 1;
        }
    };
    let msha = sha256_bytes(&mbytes);
    if let Err(e) = std::fs::write(&p.manifest, &mbytes) {
        log.after_seal(
            "ERROR",
            &format!("cannot write {}: {e}", p.manifest.display()),
        );
    }
    log.after_seal(
        "INFO",
        &format!(
            "collection {} sealed; manifest sha256 {msha}",
            p.collection.display()
        ),
    );
    let rep = forensicat_core::verify::verify(&p.collection, Some(&msha));
    let code = rep.exit_code();
    let verdict = if rep.intact() {
        format!(
            "intact: {} segment(s), {} entries, {} bytes checked",
            rep.segments_checked, rep.entries_checked, rep.bytes_checked
        )
    } else {
        format!(
            "NOT intact: {}",
            rep.problems
                .iter()
                .map(|x| format!("{} {}", x.code, x.message))
                .collect::<Vec<_>>()
                .join("; ")
        )
    };
    log.after_seal(
        if rep.intact() { "INFO" } else { "ERROR" },
        &format!("verify: {verdict}"),
    );
    let _ = std::fs::remove_dir_all(&p.work);
    st.state = match code {
        0 => State::Complete,
        3 => State::CompleteWithProblems,
        _ => State::Failed,
    };
    st.phase = None;
    st.target = None;
    st.manifest_sha256 = Some(msha.clone());
    st.verify = Some(verdict.clone());
    st.exit_code = Some(code);
    st.finished_utc = Some(now_utc());
    st.updated_utc = now_utc();
    st.bytes_written = std::fs::metadata(&p.collection)
        .map(|m| m.len())
        .unwrap_or(0);
    st.warnings = log.warnings;
    if let Ok(m) = serde_json::from_slice::<Manifest>(&mbytes) {
        st.segments = m.segments;
    }
    let _ = write_status(&st, &p.status);
    if o.foreground {
        println!("collection  {}", p.collection.display());
        println!("manifest    {} (sha256 {msha})", p.manifest.display());
        println!("files       {complete} complete, {partial} partial, {failed} failed");
        println!("verify      {verdict}");
    }
    code
}

fn fail_early(st: &mut Status, p: &Paths, msg: &str) -> i32 {
    eprintln!("pounce: {msg}");
    st.state = State::Failed;
    st.error = Some(msg.into());
    st.exit_code = Some(1);
    st.finished_utc = Some(now_utc());
    let _ = write_status(st, &p.status);
    let _ = std::fs::remove_dir_all(&p.work);
    1
}

#[cfg(windows)]
fn os_description() -> Option<String> {
    win::os_description()
}
#[cfg(not(windows))]
fn os_description() -> Option<String> {
    None
}

#[cfg(windows)]
fn prepare_live(log: &mut Log) {
    match win::enable_privilege("SeBackupPrivilege") {
        Ok(()) => log.info("SeBackupPrivilege enabled"),
        Err(e) => log.warn(&format!("SeBackupPrivilege not enabled: {e}")),
    }
    match win::background_mode() {
        Ok(()) => log.info("running at background priority (CPU, I/O and memory)"),
        Err(e) => log.warn(&format!("background priority not set: {e}")),
    }
}
#[cfg(not(windows))]
fn prepare_live(_: &mut Log) {}

#[cfg(windows)]
fn create_snapshot(volume: &str, log: &mut Log) -> Result<(String, String, String), String> {
    let t = Instant::now();
    let s = win::create_shadow(volume)?;
    let created = now_utc();
    log.info(&format!(
        "snapshot {} of {volume} created in {:.1} s: {}",
        s.id,
        t.elapsed().as_secs_f64(),
        s.device
    ));
    Ok((s.id, s.device, created))
}
#[cfg(not(windows))]
fn create_snapshot(_: &str, _: &mut Log) -> Result<(String, String, String), String> {
    Err("snapshots are Windows only".into())
}

fn remove_snapshot(id: &mut Option<String>, snaps: &mut [Snapshot], log: &mut Log) {
    let Some(i) = id.take() else { return };
    #[cfg(windows)]
    let r = win::delete_shadow(&i);
    #[cfg(not(windows))]
    let r: Result<(), String> = Err("snapshots are Windows only".into());
    let s = snaps
        .iter_mut()
        .find(|s| s.id.as_deref() == Some(i.as_str()));
    match r {
        Ok(()) => {
            log.info(&format!("snapshot {i} removed"));
            if let Some(s) = s {
                s.state = "removed".into();
            }
        }
        Err(e) => {
            log.error(&format!("snapshot {i} NOT removed: {e}; remove it with: vssadmin delete shadows /shadow={i}"));
            if let Some(s) = s {
                s.state = "still present".into();
                s.notes.push(e);
            }
        }
    }
}

/// Open a volume device for raw NTFS reads (metadata only).
fn open_raw(device: &str, volume: &str, origin: &'static str) -> io::Result<NtfsSource> {
    let mut f = source::open_for_backup(Path::new(device))?;
    let mut head = vec![0u8; 4096];
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(&mut head)?;
    let len = source::ntfs_size_from_boot(&head)
        .ok_or_else(|| io::Error::other("no NTFS boot sector"))?;
    let disk = Aligned::new(f, 4096, 1 << 20, len);
    NtfsSource::open_volume(
        Box::new(disk),
        0,
        len,
        volume,
        origin,
        format!("NTFS volume of {len} bytes"),
        false,
    )
}

// ------------------------------------------------------------------ host

fn is_skipped_profile(name: &str) -> bool {
    ["Public", "Default", "Default User", "All Users"]
        .iter()
        .any(|x| x.eq_ignore_ascii_case(name))
}

/// The script's rule: two profiles with the same folder name are both kept,
/// each as `<name>_<SID>`.
fn dedupe_names(users: &mut [User], log: &mut Log) {
    let mut by: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, u) in users.iter().enumerate() {
        by.entry(u.name.to_lowercase()).or_default().push(i);
    }
    for idx in by.values().filter(|v| v.len() > 1) {
        let mut taken = BTreeSet::new();
        log.warn(&format!(
            "{} profiles share the folder name {}; each is collected as <name>_<SID>",
            idx.len(),
            users[idx[0]].name
        ));
        for (n, &i) in idx.iter().enumerate() {
            let sid = users[i].sid.clone().unwrap_or_else(|| "nosid".into());
            let mut new = format!("{}_{sid}", users[i].name);
            if !taken.insert(new.to_lowercase()) {
                new = format!("{}_{sid}_{}", users[i].name, n + 1);
                taken.insert(new.to_lowercase());
            }
            users[i].name = new;
        }
    }
}

fn folder_users(src: &dyn Source, dir: &str) -> Vec<User> {
    let Ok(list) = targets::Lister::list(src, dir) else {
        return Vec::new();
    };
    list.iter()
        .filter(|e| e.is_dir && !is_skipped_profile(&e.name))
        .map(|e| User {
            name: e.name.clone(),
            rel: if dir.is_empty() {
                e.name.clone()
            } else {
                format!("{dir}/{}", e.name)
            },
            sid: None,
        })
        .collect()
}

fn host_ctx(src: &dyn Source, live: bool, volume: &str, log: &mut Log) -> HostCtx {
    let root = targets::Lister::list(src, "").unwrap_or_default();
    let find = |n: &str| {
        root.iter()
            .find(|e| e.is_dir && e.name.eq_ignore_ascii_case(n))
            .map(|e| e.name.clone())
    };
    let windir = if live {
        std::env::var("SystemRoot")
            .ok()
            .and_then(|r| {
                let v = format!("{}\\", volume.to_ascii_uppercase());
                r.to_ascii_uppercase()
                    .starts_with(&v)
                    .then(|| r[v.len()..].replace('\\', "/"))
            })
            .unwrap_or_else(|| "Windows".into())
    } else {
        find("Windows").unwrap_or_else(|| "Windows".into())
    };
    let users_dir = find("Users").unwrap_or_else(|| "Users".into());
    let mut users = Vec::new();
    #[cfg(windows)]
    if live {
        let mut seen = BTreeSet::new();
        let mut list = win::profile_list();
        list.sort_by_key(|(sid, _)| sid.ends_with(".bak"));
        let prefix = format!("{}\\", volume.to_ascii_uppercase());
        for (sid, path) in list {
            let base_sid = sid.trim_end_matches(".bak");
            if matches!(base_sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20") {
                continue;
            }
            let lower = path.to_lowercase();
            if lower.ends_with("\\systemprofile")
                || lower.ends_with("\\localservice")
                || lower.ends_with("\\networkservice")
            {
                continue;
            }
            if !path.to_ascii_uppercase().starts_with(&prefix) {
                log.warn(&format!(
                    "profile {path} ({sid}) is not on {volume}; not collected"
                ));
                continue;
            }
            let rel = path[prefix.len()..]
                .trim_end_matches('\\')
                .replace('\\', "/");
            if !seen.insert(rel.to_lowercase()) {
                log.warn(&format!(
                    "ProfileList holds more than one key for {path}; ignoring {sid}"
                ));
                continue;
            }
            let (parent, leaf) = match rel.rfind('/') {
                Some(i) => (rel[..i].to_string(), rel[i + 1..].to_string()),
                None => (String::new(), rel.clone()),
            };
            let exists = targets::Lister::list(src, &parent)
                .map(|l| {
                    l.iter()
                        .any(|e| e.is_dir && e.name.eq_ignore_ascii_case(&leaf))
                })
                .unwrap_or(false);
            if !exists {
                log.warn(&format!(
                    "profile path not present (roaming or unmounted?): {path}"
                ));
                continue;
            }
            users.push(User {
                name: leaf,
                rel,
                sid: Some(sid),
            });
        }
    }
    if !live {
        users = folder_users(src, &users_dir);
    }
    dedupe_names(&mut users, log);
    let old_root = find("Windows.old");
    let mut old_users = match &old_root {
        Some(r) => {
            let ou = format!("{r}/Users");
            folder_users(src, &ou)
        }
        None => Vec::new(),
    };
    dedupe_names(&mut old_users, log);
    #[cfg(windows)]
    let hku_sids = if live { win::hku_sids() } else { Vec::new() };
    #[cfg(not(windows))]
    let hku_sids = Vec::new();
    let system32 =
        live.then(|| PathBuf::from(format!("{volume}\\{}\\System32", windir.replace('/', "\\"))));
    HostCtx {
        live,
        volume: volume.into(),
        windir,
        users,
        old_users,
        hku_sids,
        system32,
    }
}

// ------------------------------------------------------------------ status

fn find_status(arg: Option<&String>) -> Result<PathBuf, String> {
    let p = arg.map(PathBuf::from).unwrap_or_else(exe_dir);
    if p.is_file() {
        return Ok(p);
    }
    if !p.is_dir() {
        return Err(format!("{} not found", p.display()));
    }
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for e in std::fs::read_dir(&p)
        .map_err(|e| format!("{}: {e}", p.display()))?
        .flatten()
    {
        let path = e.path();
        if path.to_string_lossy().ends_with(".status.json") {
            let t = e
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH);
            if best.as_ref().is_none_or(|b| t > b.0) {
                best = Some((t, path));
            }
        }
    }
    best.map(|b| b.1)
        .ok_or_else(|| format!("no *.status.json in {}", p.display()))
}

fn cmd_status(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    let path = match find_status(o.positional.first()) {
        Ok(p) => p,
        Err(e) => return usage_err(&e),
    };
    let st = match Status::read(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("pounce: {}: {e}", path.display());
            return 1;
        }
    };
    println!("{}", serde_json::to_string_pretty(&st).unwrap_or_default());
    let running = matches!(st.state, State::Starting | State::Running);
    if running {
        if let Some(pid) = st.pid {
            if win::pid_alive(pid) == Some(false) {
                println!(
                    "\ninterrupted: the collector (pid {pid}) is no longer running and the run did not finish; \
                     the {} segment(s) listed above were written whole",
                    st.segments.len()
                );
                return 1;
            }
        }
        println!(
            "\nrunning: phase {}, {} file(s) stored",
            st.phase.as_deref().unwrap_or("-"),
            st.files_stored
        );
        return 5;
    }
    match st.state {
        State::Complete => 0,
        State::CompleteWithProblems => 3,
        _ => 1,
    }
}

fn cmd_verify(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    let Some(c) = o.positional.first() else {
        return usage_err("verify needs the collection file");
    };
    let rep = forensicat_core::verify::verify(Path::new(c), o.manifest_sha256.as_deref());
    println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    rep.exit_code()
}

fn cmd_targets(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => return usage_err(&e),
    };
    let (list, notes, _) = match load_targets(&o) {
        Ok(x) => x,
        Err(e) => return usage_err(&e),
    };
    let sel = match selection(&o, &list) {
        Ok(s) => s,
        Err(e) => return usage_err(&e),
    };
    // one write at the end, so a closed pipe (| head) ends the listing
    // quietly instead of panicking in println
    let mut text = String::new();
    for n in notes {
        text.push_str(&format!("# {n}\n"));
    }
    text.push_str(&format!(
        "# profile {}; {} targets\n",
        sel.profile,
        list.len()
    ));
    for t in &list {
        let probe = Selection {
            sensitive: sel.sensitive.or(Some(true)),
            ..sel.clone()
        };
        let (take, why) = match decide(t, &probe) {
            Decision::Run if t.sensitive && sel.sensitive.is_none() => (
                "ask",
                "sensitive: needs --sensitive include|exclude".to_string(),
            ),
            Decision::Run => ("take", String::new()),
            Decision::Skip(w) => ("skip", w),
        };
        text.push_str(&format!(
            "{take:<4}  {:<48} {:<16} {:<13} {}{}\n",
            t.id,
            t.phase,
            format!("{:?}", t.kind).to_lowercase(),
            t.profiles.join(","),
            if why.is_empty() {
                String::new()
            } else {
                format!("  ({why})")
            }
        ));
    }
    let _ = std::io::Write::write_all(&mut std::io::stdout().lock(), text.as_bytes());
    0
}

// ------------------------------------------------------------------ selftest

/// Phase 1 spike: create a snapshot, read files through the file API and
/// through sootmark-disk from the same snapshot, and compare.
fn cmd_selftest_vss(args: &[String]) -> i32 {
    #[cfg(not(windows))]
    {
        let _ = args;
        usage_err("selftest-vss runs on Windows only")
    }
    #[cfg(windows)]
    {
        let o = match parse_opts(args) {
            Ok(o) => o,
            Err(e) => return usage_err(&e),
        };
        if !win::is_elevated() {
            return usage_err("run as administrator (or SYSTEM)");
        }
        let _ = win::enable_privilege("SeBackupPrivilege");
        let volume = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let windir = std::env::var("SystemRoot")
            .ok()
            .and_then(|r| r.get(3..).map(|x| x.to_string()))
            .unwrap_or_else(|| "Windows".into());
        let mut out = serde_json::Map::new();
        out.insert("pounce".into(), json!(VERSION));
        out.insert("os".into(), json!(win::os_description()));
        out.insert("started_utc".into(), json!(now_utc()));
        let t = Instant::now();
        let shadow = match win::create_shadow(&volume) {
            Ok(s) => s,
            Err(e) => {
                out.insert("snapshot_error".into(), json!(e));
                out.insert("result".into(), json!("FAIL"));
                let text = serde_json::to_string_pretty(&out).unwrap_or_default();
                println!("{text}");
                if let Some(d) = &o.out {
                    let _ = std::fs::create_dir_all(d);
                    let _ = std::fs::write(d.join("selftest-vss.json"), &text);
                }
                return 1;
            }
        };
        out.insert(
            "snapshot".into(),
            json!({"id": shadow.id, "device": shadow.device, "seconds": t.elapsed().as_secs_f64()}),
        );
        let mut ok = true;
        let t = Instant::now();
        let raw = open_raw(&shadow.device, &volume, "snapshot");
        out.insert("raw_open_seconds".into(), json!(t.elapsed().as_secs_f64()));
        let api = DirSource::new(
            PathBuf::from(format!("{}\\", shadow.device)),
            &volume,
            "snapshot",
        );
        out.insert(
            "api_root_listing".into(),
            match targets::Lister::list(&api, "") {
                Ok(l) => json!(format!("{} entries", l.len())),
                Err(e) => {
                    ok = false;
                    json!(format!("failed: {e}"))
                }
            },
        );
        let hash_of = |r: &mut dyn Read| -> io::Result<(u64, String)> {
            use sha2::Digest;
            let mut h = sha2::Sha256::new();
            let mut buf = vec![0u8; 1 << 20];
            let mut n = 0u64;
            loop {
                let k = r.read(&mut buf)?;
                if k == 0 {
                    break;
                }
                h.update(&buf[..k]);
                n += k as u64;
            }
            Ok((n, forensicat_core::writer::hex(&h.finalize())))
        };
        let mut checks = Vec::new();
        match &raw {
            Err(e) => {
                ok = false;
                out.insert("raw_error".into(), json!(e.to_string()));
            }
            Ok(raw) => {
                for (name, path, stream) in source::NTFS_METADATA {
                    let t = Instant::now();
                    let mut res = None;
                    let r = raw.read_metadata(path, *stream, &mut |r, size, _| {
                        res = Some((size, hash_of(r)?));
                        Ok(())
                    });
                    // $UsnJrnl may not exist on a volume; the other three always do
                    if r.is_err() && stream.is_none() {
                        ok = false;
                    }
                    checks.push(json!({
                        "raw": name,
                        "declared": res.as_ref().map(|x| x.0),
                        "read": res.as_ref().map(|x| x.1 .0),
                        "sha256": res.as_ref().map(|x| x.1 .1.clone()),
                        "seconds": t.elapsed().as_secs_f64(),
                        "error": r.err().map(|e| e.to_string()),
                    }));
                }
                let files = [
                    "System32/config/SYSTEM",
                    "System32/config/SOFTWARE",
                    "System32/config/SAM",
                    "System32/config/SECURITY",
                    "System32/winevt/Logs/System.evtx",
                    "System32/winevt/Logs/Security.evtx",
                    "System32/winevt/Logs/Application.evtx",
                    "System32/drivers/etc/hosts",
                ];
                for f in files {
                    let rel = format!("{}/{f}", windir.replace('\\', "/"));
                    let comps: Vec<&str> = rel.split('/').collect();
                    let mut a = None;
                    let ea = api.read(&rel, &mut |r, size, _| {
                        a = Some((size, hash_of(r)?));
                        Ok(())
                    });
                    let mut b = None;
                    let eb = raw.read_metadata(&comps, None, &mut |r, size, _| {
                        b = Some((size, hash_of(r)?));
                        Ok(())
                    });
                    let same = matches!((&a, &b), (Some(x), Some(y)) if x == y);
                    if !same {
                        ok = false;
                    }
                    checks.push(json!({
                        "file": rel,
                        "api": a.as_ref().map(|x| json!({"size": x.0, "read": x.1 .0, "sha256": x.1 .1})),
                        "api_error": ea.err().map(|e| e.to_string()),
                        "raw": b.as_ref().map(|x| json!({"size": x.0, "read": x.1 .0, "sha256": x.1 .1})),
                        "raw_error": eb.err().map(|e| e.to_string()),
                        "same": same,
                    }));
                }
            }
        }
        out.insert("checks".into(), json!(checks));
        let del = win::delete_shadow(&shadow.id);
        if del.is_err() {
            ok = false;
        }
        out.insert("snapshot_removed".into(), json!(del.is_ok()));
        out.insert("snapshot_remove_error".into(), json!(del.err()));
        out.insert("result".into(), json!(if ok { "pass" } else { "FAIL" }));
        let text = serde_json::to_string_pretty(&out).unwrap_or_default();
        println!("{text}");
        if let Some(d) = &o.out {
            let _ = std::fs::create_dir_all(d);
            let _ = std::fs::write(d.join("selftest-vss.json"), &text);
        }
        if ok {
            0
        } else {
            1
        }
    }
}
