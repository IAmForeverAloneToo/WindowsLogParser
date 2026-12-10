//! Real disk-full failures, on Linux and natively on Windows.
//!
//! The output directory is put on a dedicated small volume (`WLP_SMALL_VOLUME`:
//! a 64 MiB NTFS VHD in Windows CI, a 64 MiB tmpfs in Linux CI). A filler file
//! leaves a chosen number of free bytes, and WLP runs out of space for real
//! (`ERROR_DISK_FULL` / `ENOSPC`), with no fault injection. A bisection over
//! the free space finds a run that fails in every write phase, in order:
//! timeline.jsonl, errors.jsonl, timeline.l2t.csv, timeline.body, the pivot
//! files, report.md and manifest.json (finalization), and one that succeeds.
//!
//! Every failed run must: exit 2; say FAILED and never "complete"; print
//! nothing on stdout; leave the file it failed on absent under its final name;
//! leave only byte-for-byte complete earlier outputs under final names; and, if
//! a manifest.json exists, say `"status": "failed"`.
//!
//! The inputs (see the test) are the synthetic `$MFT`, the pinned attack
//! samples (`WLP_PIVOT_SAMPLES`) and damaged EVTX files.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Output;

use common::*;

/// Write phases in the order WLP writes them; `SUCCESS` is a complete run.
const PHASES: [&str; 8] = [
    "before any output (decode, sort spill)",
    "timeline.jsonl",
    "errors.jsonl",
    "timeline.l2t.csv",
    "timeline.body",
    "pivots",
    "report.md",
    "manifest.json",
];
const SUCCESS: usize = PHASES.len();

/// Final-name outputs of each phase (pivots: the six pivot files).
fn phase_files(p: usize) -> Vec<String> {
    match p {
        1 => vec!["timeline.jsonl".into()],
        2 => vec!["errors.jsonl".into()],
        3 => vec!["timeline.l2t.csv".into()],
        4 => vec!["timeline.body".into()],
        5 => [
            "execution",
            "logon",
            "persistence",
            "lateral_movement",
            "powershell",
            "network",
        ]
        .iter()
        .map(|n| format!("pivots/{n}.jsonl"))
        .collect(),
        6 => vec!["report.md".into()],
        _ => vec![],
    }
}

/// The phase a FAILED message names.
fn phase_of(msg: &str) -> usize {
    let starts = |p: &str| msg.starts_with(p);
    if starts("manifest.json") {
        7
    } else if starts("report.md") {
        6
    } else if starts("pivots") {
        5
    } else if starts("timeline.body") {
        4
    } else if starts("timeline.l2t.csv") {
        3
    } else if starts("errors.jsonl") {
        2
    } else if starts("timeline.jsonl") {
        1
    } else {
        0
    }
}

fn volume() -> PathBuf {
    let v = std::env::var_os("WLP_SMALL_VOLUME").expect(
        "WLP_SMALL_VOLUME must name a directory on a dedicated small volume (see tests/disk_full.rs)",
    );
    PathBuf::from(v)
}

fn pivot_samples() -> PathBuf {
    let p = std::env::var_os("WLP_PIVOT_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-pivots"));
    assert!(
        p.join("eas").is_dir(),
        "pinned pivot samples missing at {} (scripts/fetch-samples.sh .samples-pivots tests/fixtures/pivot-samples.lock)",
        p.display()
    );
    p
}

#[cfg(windows)]
fn free_bytes(p: &Path) -> u64 {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            dir: *const u16,
            avail: *mut u64,
            total: *mut u64,
            free: *mut u64,
        ) -> i32;
    }
    let w: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut avail = 0u64;
    // SAFETY: `w` is NUL-terminated; the other out-pointers may be null.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            w.as_ptr(),
            &mut avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert!(ok != 0, "GetDiskFreeSpaceExW({}) failed", p.display());
    avail
}

#[cfg(not(windows))]
fn free_bytes(p: &Path) -> u64 {
    let o = std::process::Command::new("df")
        .arg("-Pk")
        .arg(p)
        .output()
        .unwrap();
    let s = String::from_utf8_lossy(&o.stdout);
    let line = s.lines().nth(1).expect("df output");
    line.split_whitespace()
        .nth(3)
        .unwrap()
        .parse::<u64>()
        .unwrap()
        * 1024
}

fn remove_all(p: &Path) {
    // Windows may hold a just-closed file for a moment (indexer, antivirus).
    for i in 0..50 {
        match fs::remove_dir_all(p) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) if i == 49 => panic!("cannot remove {}: {e}", p.display()),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
}

struct Volume {
    root: PathBuf,
    filler: PathBuf,
    filler_len: u64,
    runs: usize,
}

impl Volume {
    fn new() -> Volume {
        let root = volume().join("wlp-disk-full");
        remove_all(&root);
        fs::create_dir_all(&root).unwrap();
        let free = free_bytes(&root);
        assert!(
            free < 1 << 30,
            "WLP_SMALL_VOLUME has {free} bytes free; it must be a dedicated small volume (under 1 GiB)"
        );
        let filler = root.join("filler.bin");
        fs::write(&filler, b"").unwrap();
        Volume {
            root,
            filler,
            filler_len: 0,
            runs: 0,
        }
    }

    /// Shrink the filler to nothing; returns the free bytes then.
    fn empty(&mut self) -> u64 {
        let before = free_bytes(&self.root);
        let len = fs::metadata(&self.filler).unwrap().len();
        let f = fs::OpenOptions::new()
            .write(true)
            .open(&self.filler)
            .unwrap();
        f.set_len(0).unwrap();
        f.sync_all().unwrap();
        // NTFS counts the clusters as free only once the handle is closed.
        drop(f);
        self.filler_len = 0;
        self.wait_for_free(before + len)
    }

    /// After freeing a known amount, wait until the free space shows it
    /// (allowing 64 KiB of slack), for at most 60 s, then until two readings
    /// 200 ms apart agree. On the Windows runner, NTFS did not count a
    /// truncated file's clusters as free while the file was still open.
    fn wait_for_free(&self, expect: u64) -> u64 {
        let expect = expect.saturating_sub(64 << 10);
        let start = std::time::Instant::now();
        while free_bytes(&self.root) < expect && start.elapsed().as_secs() < 60 {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let waited = start.elapsed().as_millis();
        if waited > 500 {
            eprintln!("disk-full: waited {waited} ms for freed space to be reported");
        }
        self.settled_free()
    }

    fn settled_free(&self) -> u64 {
        let mut last = free_bytes(&self.root);
        for _ in 0..100 {
            std::thread::sleep(std::time::Duration::from_millis(200));
            let now = free_bytes(&self.root);
            if now == last {
                return now;
            }
            last = now;
        }
        last
    }

    /// Delete an output directory and wait until its space is reported free
    /// (small files kept inside NTFS's file records free no clusters, hence
    /// the margin).
    fn remove_out(&self, out: &Path) {
        let size = if out.exists() { walk_size(out) } else { 0 };
        let before = free_bytes(&self.root);
        remove_all(out);
        self.wait_for_free(before + (size * 9 / 10).saturating_sub(256 << 10));
    }

    /// Grow or shrink the filler until `target` bytes (to the nearest 4 KiB
    /// cluster or page) are free. Returns the free bytes actually left.
    fn leave_free(&mut self, target: u64) -> u64 {
        for _ in 0..40 {
            let free = self.settled_free();
            if free.abs_diff(target) <= 4096 {
                return free;
            }
            if free > target {
                // grow by writing real bytes (a set_len extension may be sparse)
                let mut f = fs::OpenOptions::new()
                    .append(true)
                    .open(&self.filler)
                    .unwrap();
                let mut left = free - target;
                let chunk = vec![0x5au8; 1 << 20];
                while left > 0 {
                    let n = left.min(chunk.len() as u64) as usize;
                    if f.write_all(&chunk[..n]).is_err() {
                        break; // the volume is full: as little free as possible
                    }
                    self.filler_len += n as u64;
                    left -= n as u64;
                }
                let _ = f.sync_all();
            } else {
                let less = (target - free).min(self.filler_len);
                if less == 0 {
                    // nothing left to give back: wait for deferred frees
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    continue;
                }
                self.filler_len -= less;
                let f = fs::OpenOptions::new()
                    .write(true)
                    .open(&self.filler)
                    .unwrap();
                f.set_len(self.filler_len).unwrap();
                f.sync_all().unwrap();
                drop(f);
                self.wait_for_free(free + less);
            }
        }
        self.settled_free()
    }

    fn run(&mut self, input: &Path, target: u64, extra: &[&str]) -> (PathBuf, Output, u64) {
        let free = self.leave_free(target);
        self.runs += 1;
        let out = self.root.join(format!("out-{}", self.runs));
        let mut args = vec![
            "--bodyfile",
            "--workers",
            "2",
            "--evidence-instance",
            "disk-full",
        ];
        args.extend_from_slice(extra);
        let o = run(input, &out, &args);
        (out, o, free)
    }
}

fn read_tree(out: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    for p in (1..=6).flat_map(phase_files) {
        if let Ok(b) = fs::read(out.join(&p)) {
            m.insert(p, b);
        }
    }
    m
}

/// Check one run against the rules above; returns its phase.
fn check(out: &Path, o: &Output, baseline: &BTreeMap<String, Vec<u8>>, what: &str) -> usize {
    let stderr = String::from_utf8_lossy(&o.stderr);
    let stdout = String::from_utf8_lossy(&o.stdout);
    let ctx = format!("{what}: exit {}\nstderr:\n{stderr}", code(o));
    assert!(stdout.is_empty(), "{ctx}\nstdout: {stdout}");
    let present = read_tree(out);
    for (name, bytes) in &present {
        assert!(
            baseline.get(name) == Some(bytes),
            "{ctx}\n{name} is under its final name but differs from the complete run's"
        );
    }
    if code(o) != 2 {
        // must be a complete run
        assert_eq!(code(o), 3, "{ctx}");
        assert!(stderr.contains("wlp: complete:"), "{ctx}");
        assert!(!stderr.contains("FAILED"), "{ctx}");
        assert_eq!(&present, baseline, "{ctx}");
        assert_eq!(manifest(out)["status"], "complete", "{ctx}");
        return SUCCESS;
    }
    assert!(!stderr.contains("complete:"), "{ctx}");
    let msg = stderr
        .lines()
        .find_map(|l| l.strip_prefix("wlp: FAILED: "))
        .unwrap_or_else(|| panic!("{ctx}\nno FAILED line"));
    assert!(stderr.contains("must not be used as a result"), "{ctx}");
    let lower = msg.to_lowercase();
    assert!(
        lower.contains("space") || lower.contains("os error 112") || lower.contains("os error 28"),
        "{ctx}\nthe failure is not a disk-full error"
    );
    let phase = phase_of(msg);
    for p in 1..phase {
        for f in phase_files(p) {
            assert!(
                present.contains_key(&f),
                "{ctx}\n{f} (an earlier phase) is missing"
            );
        }
    }
    for p in phase + 1..=6 {
        for f in phase_files(p) {
            assert!(
                !present.contains_key(&f),
                "{ctx}\n{f} (a later phase) exists"
            );
        }
    }
    for f in phase_files(phase) {
        let named = msg.starts_with(&f) || msg.starts_with(&format!("pivots: {f}"));
        assert!(
            !(named && present.contains_key(&f)),
            "{ctx}\n{f} failed but exists"
        );
    }
    if out.join("manifest.json").exists() {
        let m = manifest(out);
        assert_eq!(m["status"], "failed", "{ctx}");
        assert_eq!(m["failure"], msg, "{ctx}");
    }
    phase
}

/// Free-space budgets tried so far for one input: target -> (phase, measured free).
type Seen = BTreeMap<u64, (usize, u64)>;

/// One input tree, its complete-run outputs, and the runs made against it.
struct Case<'a> {
    name: &'a str,
    input: PathBuf,
    baseline: BTreeMap<String, Vec<u8>>,
    seen: Seen,
}

impl Case<'_> {
    fn new<'a>(vol: &mut Volume, name: &'a str, input: PathBuf) -> Case<'a> {
        let empty = vol.empty();
        let roomy = empty - (1 << 20);
        let (out, o, free) = vol.run(&input, roomy, &[]);
        eprintln!(
            "disk-full: {name}: complete run with {free} bytes free ({empty} with no filler)"
        );
        if code(&o) != 3 {
            let after = free_bytes(&vol.root);
            let mut listing = Vec::new();
            list(&vol.root, &mut listing);
            panic!(
                "{name}: complete run with {free} bytes free ({empty} with no filler; {after} after the run) \
                 exited {}: {}\nvolume holds: {listing:?}",
                code(&o),
                String::from_utf8_lossy(&o.stderr)
            );
        }
        let baseline = read_tree(&out);
        assert_eq!(baseline.len(), 11, "{name}: {:?}", baseline.keys());
        let total = walk_size(&out);
        vol.remove_out(&out);
        let mut c = Case {
            name,
            input,
            baseline,
            seen: Seen::new(),
        };
        let all = total + (2 << 20);
        assert_eq!(
            c.probe(vol, all),
            SUCCESS,
            "{name}: {all} bytes free should be enough"
        );
        c.probe(vol, 0);
        c
    }

    fn probe(&mut self, vol: &mut Volume, target: u64) -> usize {
        if let Some((p, _)) = self.seen.get(&target) {
            return *p;
        }
        let (out, o, free) = vol.run(&self.input, target, &[]);
        let what = format!("{}: {target} bytes free (measured {free})", self.name);
        let p = check(&out, &o, &self.baseline, &what);
        vol.remove_out(&out);
        eprintln!("disk-full: {what} -> {}", name(p));
        self.seen.insert(target, (p, free));
        p
    }

    /// Bisect the free space until a run fails in each phase of `want`.
    fn find(&mut self, vol: &mut Volume, want: &[usize]) {
        for &k in want {
            while !self.seen.values().any(|(p, _)| *p == k) {
                let s = &self.seen;
                let lo = s.iter().filter(|(_, (p, _))| *p < k).map(|(t, _)| *t).max();
                let hi = s
                    .iter()
                    .filter(|(t, (p, _))| *p > k && Some(**t) > lo)
                    .map(|(t, _)| *t)
                    .min();
                let (Some(lo), Some(hi)) = (lo, hi) else {
                    panic!("{}: cannot bracket {}; runs: {s:?}", self.name, name(k));
                };
                assert!(
                    hi - lo > 1024,
                    "{}: no run failed in {} between {lo} and {hi} bytes free; runs: {s:?}",
                    self.name,
                    name(k)
                );
                self.probe(vol, (lo + hi) / 2);
            }
        }
    }
}

fn damaged_evtx(dir: &Path, n: usize) {
    fs::create_dir_all(dir).unwrap();
    for i in 0..n {
        let mut b = b"ElfFile\0".to_vec();
        b.extend(std::iter::repeat_n(0x11u8 + (i % 200) as u8, 200));
        fs::write(dir.join(format!("damaged-{i:04}.evtx")), &b).unwrap();
    }
}

fn synth_mft(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mft/synth.MFT"),
        dir.join("$MFT"),
    )
    .unwrap();
}

/// WLP's disk use peaks while it merges the sorted runs into timeline.jsonl
/// (the runs and the timeline are both on disk) and drops when the runs are
/// deleted, so a fixed free-space budget can only stop a later phase whose
/// cumulative output outgrows that peak. Each input is shaped so that its
/// phases do:
/// - `mft`: the synthetic `$MFT`, whose l2tcsv and body file rows are larger
///   than its timeline lines: timeline.jsonl, timeline.l2t.csv,
///   timeline.body, report.md, manifest.json.
/// - `pivots`: the attack samples (rows in all six pivots) and two `$MFT`s.
/// - `errors`: 4,000 damaged logs and no events, so errors.jsonl (1.5 MB) is the
///   bulk and outgrows the 1 MiB write buffer while the sorted runs still exist.
#[test]
#[ignore = "needs WLP_SMALL_VOLUME (a dedicated small volume) and the pinned pivot samples"]
fn disk_full_in_every_write_phase_is_surfaced() {
    let base = tmp("disk-full");
    let mft_in = base.join("mft");
    synth_mft(&mft_in.join("C"));
    damaged_evtx(&mft_in.join("logs"), 6);
    let piv_in = base.join("pivots");
    copy_tree(&pivot_samples(), &piv_in.join("eas"));
    synth_mft(&piv_in.join("C"));
    synth_mft(&piv_in.join("D"));
    damaged_evtx(&piv_in.join("logs"), 6);
    let err_in = base.join("errors");
    damaged_evtx(&err_in, 4000);
    let before = [&mft_in, &piv_in, &err_in].map(|p| snapshot(p));

    let mut vol = Volume::new();
    let mut cases = Vec::new();

    let mut c = Case::new(&mut vol, "mft", mft_in.clone());
    c.find(&mut vol, &[1, 3, 4, 6, 7]);
    cases.push(c);
    let mut c = Case::new(&mut vol, "pivots", piv_in.clone());
    c.find(&mut vol, &[5]);
    cases.push(c);
    let mut c = Case::new(&mut vol, "errors", err_in.clone());
    c.find(&mut vol, &[2]);
    cases.push(c);

    // With a 1 MiB sort budget the sorted runs are spilled while decoding, and
    // fill the volume before any output is written.
    let (out, o, free) = vol.run(&piv_in, 256 << 10, &["--sort-memory-mb", "1"]);
    let what = format!("spill: {free} bytes free, --sort-memory-mb 1");
    let p = check(&out, &o, &cases[1].baseline, &what);
    eprintln!("disk-full: {what} -> {}", name(p));
    assert_eq!(p, 0, "{what}: {}", String::from_utf8_lossy(&o.stderr));
    vol.remove_out(&out);

    let mut covered: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    covered.entry(0).or_default().push(format!("spill@{free}"));
    for c in &cases {
        for (t, (p, _)) in &c.seen {
            covered
                .entry(*p)
                .or_default()
                .push(format!("{}@{t}", c.name));
        }
    }
    for p in 0..=SUCCESS {
        let runs = covered.get(&p).map(Vec::as_slice).unwrap_or_default();
        eprintln!(
            "disk-full: {:<40} {:>3} run(s) {}",
            name(p),
            runs.len(),
            runs.first().map(String::as_str).unwrap_or("")
        );
        assert!(!runs.is_empty(), "no run ended in {}", name(p));
    }
    eprintln!(
        "disk-full: {} runs in all on {}",
        vol.runs,
        vol.root.display()
    );
    for (i, p) in [&mft_in, &piv_in, &err_in].iter().enumerate() {
        assert_eq!(before[i], snapshot(p), "input {} changed", p.display());
    }
    remove_all(&vol.root);
    remove_all(&base);
}

fn name(p: usize) -> &'static str {
    PHASES.get(p).copied().unwrap_or("complete")
}

fn list(p: &Path, out: &mut Vec<(String, u64)>) {
    for e in fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        let m = e.metadata().unwrap();
        if m.is_dir() {
            list(&e.path(), out);
        } else {
            out.push((e.path().display().to_string(), m.len()));
        }
    }
}

fn walk_size(p: &Path) -> u64 {
    let mut n = 0;
    for e in fs::read_dir(p).unwrap() {
        let e = e.unwrap();
        let m = e.metadata().unwrap();
        n += if m.is_dir() {
            walk_size(&e.path())
        } else {
            m.len()
        };
    }
    n
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &t);
        } else {
            fs::copy(e.path(), &t).unwrap();
        }
    }
}
