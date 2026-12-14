//! Runs the target list against a source and writes the collection.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use forensicat_core::manifest::{FileRecord, FileStatus, Phase, TargetResult, TargetStatus};
use forensicat_core::status::Status;
use forensicat_core::targets::{
    self, expand, fill, glob_match, tree, Cached, Kind, Match, Meta, Scope, Sidecars, Target,
};
use forensicat_core::writer::CollectionWriter;

use crate::command::{self, Outcome};
use crate::log::{now_utc, Log};
use crate::source::{NtfsSource, Source, NTFS_METADATA};

/// A user profile to collect.
#[derive(Debug, Clone)]
pub struct User {
    /// Name inside the collection (the folder name, or `<name>_<SID>` when
    /// two profiles share a folder name).
    pub name: String,
    /// The profile folder, relative to the source root.
    pub rel: String,
    pub sid: Option<String>,
}

/// What the run knows about the host.
pub struct HostCtx {
    /// Commands can run and `reg save` can stand in for a locked hive.
    pub live: bool,
    /// `C:`
    pub volume: String,
    /// The Windows folder relative to the volume root (`Windows`).
    pub windir: String,
    pub users: Vec<User>,
    pub old_users: Vec<User>,
    /// SIDs of the user hives loaded under HKEY_USERS.
    pub hku_sids: Vec<String>,
    /// Where the programs are (`C:\Windows\System32`), live runs only.
    pub system32: Option<PathBuf>,
}

/// Which targets run.
#[derive(Debug, Clone)]
pub struct Selection {
    pub profile: String,
    pub includes: BTreeSet<String>,
    pub skips: BTreeSet<String>,
    /// `--sensitive include` (true) or `exclude` (false).
    pub sensitive: Option<bool>,
}

pub enum Decision {
    Run,
    Skip(String),
}

pub fn decide(t: &Target, sel: &Selection) -> Decision {
    let in_profile = t.profiles.contains(&sel.profile);
    let opted = t.opt_in.as_ref().is_some_and(|o| sel.includes.contains(o));
    if !in_profile && !opted {
        return Decision::Skip(match &t.opt_in {
            Some(o) => format!("not in the {} profile; --include {o} adds it", sel.profile),
            None => format!(
                "not in the {} profile (runs in {})",
                sel.profile,
                t.profiles.join(", ")
            ),
        });
    }
    if let Some(u) = &t.unless_included {
        if sel.includes.contains(u) || sel.profile == "full" {
            return Decision::Skip(format!("replaced by the {u} target, which is included"));
        }
    }
    if let Some(s) = &t.skip_option {
        if sel.skips.contains(s) {
            return Decision::Skip(format!("--skip {s}"));
        }
    }
    if t.sensitive && sel.sensitive == Some(false) {
        return Decision::Skip("marked sensitive, and --sensitive exclude was given".into());
    }
    Decision::Run
}

/// Targets the selection would run that are marked sensitive.
pub fn sensitive_selected<'t>(list: &'t [Target], sel: &Selection) -> Vec<&'t Target> {
    let probe = Selection {
        sensitive: Some(true),
        ..sel.clone()
    };
    list.iter()
        .filter(|t| t.sensitive && matches!(decide(t, &probe), Decision::Run))
        .collect()
}

#[derive(Default)]
struct Acc {
    files: u64,
    bytes: u64,
    partial: u64,
    failed: u64,
    matched: u64,
    notes: Vec<String>,
}

pub struct Engine<'a> {
    pub src: &'a dyn Source,
    cache: Cached<'a>,
    pub raw: Option<&'a NtfsSource>,
    /// Why the metadata is not read (a directory source has none).
    pub raw_note: Option<String>,
    /// Why the volume could not be opened for raw reads (a failure).
    pub raw_error: Option<String>,
    pub host: &'a HostCtx,
    pub w: CollectionWriter,
    pub files: Vec<FileRecord>,
    pub targets: Vec<TargetResult>,
    pub phases: Vec<Phase>,
    stored: HashSet<String>,
    work: PathBuf,
    spool_n: u64,
    pub log: &'a mut Log,
    pub status: Option<(Status, PathBuf)>,
    last_status: Instant,
    pub bytes_read: u64,
}

/// One command job: its placeholders, its runs, its runs per loaded SID.
type Job<'t> = (
    BTreeMap<&'static str, String>,
    Vec<&'t targets::CommandRun>,
    Vec<&'t targets::CommandRun>,
);

/// A reader that keeps the status file moving while one large file (a
/// multi-gigabyte `$MFT` under xz, say) is read, so a long read does not
/// look like a stalled run.
struct Progress<'r, 's> {
    inner: &'r mut dyn Read,
    n: u64,
    base: u64,
    file: &'r str,
    status: &'s mut Option<(Status, PathBuf)>,
    last: &'s mut Instant,
}

impl Read for Progress<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n += k as u64;
        if self.last.elapsed() >= Duration::from_secs(2) {
            *self.last = Instant::now();
            if let Some((st, path)) = self.status.as_mut() {
                st.updated_utc = now_utc();
                st.bytes_read = self.base + self.n;
                st.file = Some(self.file.to_string());
                let _ = write_status(st, path);
            }
        }
        Ok(k)
    }
}

/// A writer error: the run cannot go on.
#[derive(Debug)]
pub struct Fatal(pub io::Error);

impl<'a> Engine<'a> {
    pub fn new(
        src: &'a dyn Source,
        host: &'a HostCtx,
        w: CollectionWriter,
        work: PathBuf,
        log: &'a mut Log,
    ) -> Self {
        Engine {
            src,
            cache: Cached::new(src_lister(src)),
            raw: None,
            raw_note: None,
            raw_error: None,
            host,
            w,
            files: Vec::new(),
            targets: Vec::new(),
            phases: Vec::new(),
            stored: HashSet::new(),
            work,
            spool_n: 0,
            log,
            status: None,
            last_status: Instant::now() - Duration::from_secs(60),
            bytes_read: 0,
        }
    }

    fn progress(&mut self, phase: Option<&str>, target: Option<&str>, force: bool) {
        if !force && self.last_status.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_status = Instant::now();
        let (stored, partial, failed) = self.counts();
        let written = self.w.bytes_written();
        let segs = self.w.segments().to_vec();
        let warnings = self.log.warnings;
        let read = self.bytes_read;
        if let Some((st, path)) = &mut self.status {
            if let Some(p) = phase {
                st.phase = Some(p.to_string());
            }
            st.target = target.map(str::to_string);
            st.file = None;
            st.updated_utc = now_utc();
            st.files_stored = stored;
            st.files_partial = partial;
            st.files_failed = failed;
            st.bytes_read = read;
            st.bytes_written = written;
            st.warnings = warnings;
            st.segments = segs;
            let _ = write_status(st, path);
        }
    }

    pub fn counts(&self) -> (u64, u64, u64) {
        let mut c = (0, 0, 0);
        for f in &self.files {
            match f.status {
                FileStatus::Complete => c.0 += 1,
                FileStatus::Partial => {
                    c.0 += 1;
                    c.1 += 1
                }
                FileStatus::Failed => c.2 += 1,
            }
        }
        c
    }

    fn unique(&mut self, dest: &str, acc: &mut Acc) -> String {
        if self.stored.insert(dest.to_lowercase()) {
            return dest.to_string();
        }
        let mut n = 2;
        loop {
            let alt = format!("{dest}.dup{n}");
            if self.stored.insert(alt.to_lowercase()) {
                acc.notes.push(format!(
                    "two sources map to {dest}; the later one was stored as {alt}"
                ));
                return alt;
            }
            n += 1;
        }
    }

    fn record(&mut self, mut r: FileRecord, acc: &mut Acc) {
        match r.status {
            FileStatus::Complete => {
                acc.files += 1;
                acc.bytes += r.size.unwrap_or(0);
            }
            FileStatus::Partial => {
                acc.files += 1;
                acc.partial += 1;
                acc.bytes += r.size.unwrap_or(0);
            }
            FileStatus::Failed => acc.failed += 1,
        }
        if r.status != FileStatus::Complete {
            self.log.warn(&format!(
                "{} {}: {} ({})",
                match r.status {
                    FileStatus::Partial => "Partial",
                    _ => "Failed ",
                },
                r.path,
                r.source,
                r.error.clone().unwrap_or_default()
            ));
        }
        self.bytes_read += r.bytes_read.unwrap_or(0);
        r.error = r.error.filter(|e| !e.is_empty());
        self.files.push(r);
    }

    /// Store `path` from `src` at `dest`.
    fn store(
        &mut self,
        src: &dyn Source,
        path: &str,
        dest: &str,
        target: &str,
        method: &str,
        acc: &mut Acc,
    ) -> Result<FileStatus, Fatal> {
        let dest = self.unique(dest, acc);
        let host_path = src.host_path(path);
        let mut fatal = None;
        let mut out = None;
        let w = &mut self.w;
        let status = &mut self.status;
        let last_status = &mut self.last_status;
        let read_before = self.bytes_read;
        let res = src.read(
            path,
            &mut |r: &mut dyn Read, size: u64, meta: &Meta| match w.add(
                &dest,
                size,
                meta.mtime_unix.unwrap_or(0).max(0) as u64,
                &mut Progress {
                    inner: r,
                    n: 0,
                    base: read_before,
                    file: &dest,
                    status: &mut *status,
                    last: &mut *last_status,
                },
            ) {
                Ok((stored, _)) => {
                    out = Some((stored, meta.clone()));
                    Ok(())
                }
                Err(e) => {
                    let msg = e.to_string();
                    fatal = Some(e);
                    Err(io::Error::other(msg))
                }
            },
        );
        if let Some(e) = fatal {
            return Err(Fatal(e));
        }
        let rec = match (res, out) {
            (_, Some((s, meta))) => FileRecord {
                path: dest.clone(),
                source: host_path,
                method: method.into(),
                origin: src.origin().into(),
                target: target.into(),
                status: if s.source_error.is_some() {
                    FileStatus::Partial
                } else {
                    FileStatus::Complete
                },
                size: Some(s.size),
                bytes_read: Some(s.bytes_read),
                sha256: Some(s.sha256),
                segment: Some(s.segment),
                error: s.source_error,
                created_utc: meta.created_utc,
                modified_utc: meta.modified_utc,
                accessed_utc: meta.accessed_utc,
                mft_record: meta.mft_record,
            },
            (Err(e), None) => failed_record(
                &dest,
                &host_path,
                method,
                src.origin(),
                target,
                &e.to_string(),
            ),
            (Ok(()), None) => failed_record(
                &dest,
                &host_path,
                method,
                src.origin(),
                target,
                "nothing was read",
            ),
        };
        let st = rec.status;
        if st == FileStatus::Failed {
            // nothing went into the collection under that name
            self.stored.remove(&dest.to_lowercase());
        }
        self.record(rec, acc);
        self.progress(None, Some(target), false);
        Ok(st)
    }

    /// Store a file on the collector's own disk (a command's output).
    fn store_local(
        &mut self,
        local: &Path,
        dest: &str,
        source: &str,
        target: &str,
        method: &str,
        acc: &mut Acc,
    ) -> Result<FileStatus, Fatal> {
        let dest = self.unique(dest, acc);
        let mut f = match File::open(local) {
            Ok(f) => f,
            Err(e) => {
                self.stored.remove(&dest.to_lowercase());
                let r = failed_record(&dest, source, method, "live", target, &e.to_string());
                self.record(r, acc);
                return Ok(FileStatus::Failed);
            }
        };
        let size = f.metadata().map(|m| m.len()).unwrap_or(0);
        let now = jiff::Timestamp::now().as_second().max(0) as u64;
        let (s, _) = self.w.add(&dest, size, now, &mut f).map_err(Fatal)?;
        let rec = FileRecord {
            path: dest,
            source: source.into(),
            method: method.into(),
            origin: "live".into(),
            target: target.into(),
            status: if s.source_error.is_some() {
                FileStatus::Partial
            } else {
                FileStatus::Complete
            },
            size: Some(s.size),
            bytes_read: Some(s.bytes_read),
            sha256: Some(s.sha256),
            segment: Some(s.segment),
            error: s.source_error,
            created_utc: None,
            modified_utc: None,
            accessed_utc: None,
            mft_record: None,
        };
        let st = rec.status;
        self.record(rec, acc);
        Ok(st)
    }

    fn store_bytes(
        &mut self,
        bytes: &[u8],
        dest: &str,
        source: &str,
        target: &str,
        acc: &mut Acc,
    ) -> Result<(), Fatal> {
        let dest = self.unique(dest, acc);
        let now = jiff::Timestamp::now().as_second().max(0) as u64;
        let (s, _) = self
            .w
            .add(&dest, bytes.len() as u64, now, &mut &bytes[..])
            .map_err(Fatal)?;
        let rec = FileRecord {
            path: dest,
            source: source.into(),
            method: "generated".into(),
            origin: self.src.origin().into(),
            target: target.into(),
            status: FileStatus::Complete,
            size: Some(s.size),
            bytes_read: Some(s.bytes_read),
            sha256: Some(s.sha256),
            segment: Some(s.segment),
            error: None,
            created_utc: None,
            modified_utc: None,
            accessed_utc: None,
            mft_record: None,
        };
        self.record(rec, acc);
        Ok(())
    }

    fn spool_path(&mut self) -> PathBuf {
        self.spool_n += 1;
        self.work.join(format!("spool{:05}", self.spool_n))
    }

    // ------------------------------------------------------------ targets

    /// Run every target of `list` that `sel` selects, in phase order.
    pub fn run_all(&mut self, list: &[Target], sel: &Selection) -> Result<(), Fatal> {
        let mut current: Option<(String, String)> = None;
        for t in list {
            if current.as_ref().map(|c| c.0.as_str()) != Some(t.phase.as_str()) {
                if let Some((name, started)) = current.take() {
                    self.phases.push(Phase {
                        name,
                        started_utc: started,
                        finished_utc: now_utc(),
                    });
                }
                self.log.info(&format!("Phase {}", t.phase));
                current = Some((t.phase.clone(), now_utc()));
                self.progress(Some(&t.phase), None, true);
            }
            match decide(t, sel) {
                Decision::Skip(why) => self.targets.push(TargetResult {
                    id: t.id.clone(),
                    description: t.description.clone(),
                    status: TargetStatus::Skipped,
                    files: 0,
                    bytes: 0,
                    notes: vec![why],
                }),
                Decision::Run => self.run_target(t)?,
            }
        }
        if let Some((name, started)) = current.take() {
            self.phases.push(Phase {
                name,
                started_utc: started,
                finished_utc: now_utc(),
            });
        }
        self.progress(None, None, true);
        Ok(())
    }

    pub fn run_target(&mut self, t: &Target) -> Result<(), Fatal> {
        self.progress(None, Some(&t.id), false);
        let mut acc = Acc::default();
        let skipped = match t.kind {
            Kind::Command => self.t_command(t, &mut acc)?,
            Kind::NtfsMetadata => self.t_ntfs(t, &mut acc)?,
            _ => {
                self.t_paths(t, &mut acc)?;
                None
            }
        };
        let status = if let Some(why) = skipped {
            acc.notes.insert(0, why);
            TargetStatus::Skipped
        } else if acc.failed > 0 && acc.files == 0 {
            TargetStatus::Failed
        } else if acc.failed > 0 || acc.partial > 0 {
            TargetStatus::Partial
        } else if acc.files == 0 && acc.matched == 0 {
            TargetStatus::Absent
        } else {
            TargetStatus::Collected
        };
        let line = format!(
            "{:<9} {} ({} file(s), {} bytes){}",
            format!("{status:?}"),
            t.id,
            acc.files,
            acc.bytes,
            if acc.notes.is_empty() {
                String::new()
            } else {
                format!(": {}", acc.notes.join("; "))
            }
        );
        match status {
            TargetStatus::Failed | TargetStatus::Partial => self.log.warn(&line),
            _ => self.log.info(&line),
        }
        self.targets.push(TargetResult {
            id: t.id.clone(),
            description: t.description.clone(),
            status,
            files: acc.files,
            bytes: acc.bytes,
            notes: acc.notes,
        });
        Ok(())
    }

    fn base_vars(&self) -> BTreeMap<&'static str, String> {
        let mut v = BTreeMap::new();
        v.insert("windir", self.host.windir.clone());
        v.insert("volume", self.host.volume.clone());
        v.insert(
            "volume_letter",
            self.host.volume.trim_end_matches(':').to_string(),
        );
        v
    }

    /// The scope's base folders, each with its user (if any).
    fn bases(&self, scope: Scope) -> Vec<(String, Option<User>)> {
        match scope {
            Scope::System | Scope::Host => vec![(String::new(), None)],
            Scope::User => self
                .host
                .users
                .iter()
                .map(|u| (u.rel.clone(), Some(u.clone())))
                .collect(),
            Scope::WindowsOld => {
                if self.dir_exists("Windows.old") {
                    vec![("Windows.old".into(), None)]
                } else {
                    Vec::new()
                }
            }
            Scope::WindowsOldUser => self
                .host
                .old_users
                .iter()
                .map(|u| (u.rel.clone(), Some(u.clone())))
                .collect(),
        }
    }

    fn dir_exists(&self, rel: &str) -> bool {
        let (parent, leaf) = match rel.rfind('/') {
            Some(i) => (&rel[..i], &rel[i + 1..]),
            None => ("", rel),
        };
        self.cache
            .list(parent)
            .map(|l| {
                l.iter()
                    .any(|e| e.is_dir && e.name.eq_ignore_ascii_case(leaf))
            })
            .unwrap_or(false)
    }

    /// `{userfolder:X}`: X under the profile, and under each OneDrive*
    /// folder of the profile, the ones that exist. With the label each
    /// gets when there is more than one.
    fn userfolders(&self, base: &str, folder: &str) -> Vec<(String, String)> {
        let mut found = Vec::new();
        let j = |a: &str, b: &str| {
            if a.is_empty() {
                b.to_string()
            } else {
                format!("{a}/{b}")
            }
        };
        let profile_leaf = base.rsplit('/').next().unwrap_or(base).to_string();
        if self.dir_exists(&j(base, folder)) {
            found.push((folder.to_string(), format!("{profile_leaf}_{folder}")));
        }
        if let Ok(list) = self.cache.list(base) {
            for e in list
                .iter()
                .filter(|e| e.is_dir && glob_match("OneDrive*", &e.name))
            {
                let rel = format!("{}/{folder}", e.name);
                if self.dir_exists(&j(base, &rel)) {
                    found.push((rel, format!("{}_{folder}", e.name)));
                }
            }
        }
        if found.len() > 1 {
            found
                .into_iter()
                .map(|(p, l)| (p, format!("/{l}")))
                .collect()
        } else {
            found.into_iter().map(|(p, _)| (p, String::new())).collect()
        }
    }

    /// Every (pattern, vars) a file, dir, listing or recycle_bin target
    /// expands to for one base.
    fn patterns(
        &self,
        t: &Target,
        base: &str,
        user: Option<&User>,
    ) -> Vec<(String, BTreeMap<&'static str, String>)> {
        let mut out = Vec::new();
        let mut v = self.base_vars();
        if let Some(u) = user {
            v.insert("user", u.name.clone());
            if let Some(s) = &u.sid {
                v.insert("sid", s.clone());
            }
        }
        let roots: Vec<(String, String)> = if t.roots.is_empty() {
            vec![(String::new(), String::new())]
        } else {
            t.roots.clone()
        };
        let items: Vec<String> = if t.items.is_empty() {
            vec![String::new()]
        } else {
            t.items.clone()
        };
        let path = t.path.clone().unwrap_or_default();
        for (rname, rpath) in &roots {
            for item in &items {
                let mut v = v.clone();
                if !t.roots.is_empty() {
                    v.insert("root", rpath.clone());
                    v.insert("root_name", rname.clone());
                    v.insert(
                        "root_leaf",
                        rpath.rsplit('/').next().unwrap_or("").to_string(),
                    );
                }
                if !t.items.is_empty() {
                    v.insert("item", item.clone());
                }
                let p = fill(&path, &v);
                if let Some(a) = p.find("{userfolder:") {
                    let rest = &p[a + 12..];
                    let Some(b) = rest.find('}') else { continue };
                    let folder = &rest[..b];
                    for (rel, label) in self.userfolders(base, folder) {
                        let mut v = v.clone();
                        v.insert("userfolder_label", label);
                        out.push((format!("{}{}{}", &p[..a], rel, &rest[b + 1..]), v));
                    }
                } else {
                    v.insert("userfolder_label", String::new());
                    out.push((p, v));
                }
            }
        }
        out
    }

    fn dest_for(
        &self,
        t: &Target,
        v: &BTreeMap<&'static str, String>,
        m: &Match,
    ) -> Result<String, String> {
        let mut v = v.clone();
        let keys = ["1", "2", "3", "4", "5", "6", "7", "8", "9"];
        for (i, c) in m.captures.iter().enumerate().take(9) {
            v.insert(keys[i], c.clone());
        }
        v.insert(
            "name",
            m.path.rsplit('/').next().unwrap_or(&m.path).to_string(),
        );
        let d = fill(&t.dest, &v);
        if let Some(a) = d.find('{') {
            let end = d[a..].find('}').map(|b| &d[a..=a + b]).unwrap_or(&d[a..]);
            return Err(format!("dest {:?}: {end} has no value here", t.dest));
        }
        Ok(d)
    }

    fn t_paths(&mut self, t: &Target, acc: &mut Acc) -> Result<(), Fatal> {
        let want_dir = match t.kind {
            Kind::Dir | Kind::RecycleBin => true,
            Kind::Listing => !t.list_matches,
            _ => false,
        };
        let mut listings: BTreeMap<String, Vec<Vec<String>>> = BTreeMap::new();
        for (base, user) in self.bases(t.scope) {
            for (pattern, vars) in self.patterns(t, &base, user.as_ref()) {
                let (hits, fails) = expand(&self.cache, &base, &pattern, want_dir);
                for f in fails {
                    acc.failed += 1;
                    acc.notes.push(format!(
                        "could not list {}: {}",
                        self.src.host_path(&f.dir),
                        f.error
                    ));
                }
                for m in hits {
                    acc.matched += 1;
                    let dest = match self.dest_for(t, &vars, &m) {
                        Ok(d) => d,
                        Err(e) => {
                            acc.failed += 1;
                            acc.notes.push(e);
                            continue;
                        }
                    };
                    match t.kind {
                        Kind::File => self.one_file(t, &m, &dest, user.as_ref(), acc)?,
                        Kind::Dir => self.one_dir(t, &m, &dest, acc)?,
                        Kind::RecycleBin => self.recycle_bin(t, &m, &dest, acc)?,
                        Kind::Listing => {
                            let rows = listings.entry(dest).or_default();
                            if t.list_matches {
                                rows.push(row(
                                    &self.src.host_path(&m.path),
                                    m.is_dir,
                                    m.size,
                                    &m.meta,
                                ));
                            } else {
                                let (all, fails) = tree(&self.cache, &m.path, &[], t.depth, true);
                                for f in fails {
                                    acc.failed += 1;
                                    acc.notes.push(format!(
                                        "could not list {}: {}",
                                        self.src.host_path(&f.dir),
                                        f.error
                                    ));
                                }
                                for e in all {
                                    let full = format!("{}/{}", m.path, e.path);
                                    rows.push(row(
                                        &self.src.host_path(&full),
                                        e.is_dir,
                                        e.size,
                                        &e.meta,
                                    ));
                                }
                            }
                        }
                        Kind::Command | Kind::NtfsMetadata => unreachable!(),
                    }
                }
            }
        }
        for (dest, rows) in listings {
            let n = rows.len();
            let csv = csv(&LISTING_HEADER, &rows);
            self.store_bytes(
                &csv,
                &dest,
                &format!("listing ({n} rows) generated by pounce"),
                &t.id,
                acc,
            )?;
        }
        Ok(())
    }

    fn one_file(
        &mut self,
        t: &Target,
        m: &Match,
        dest: &str,
        user: Option<&User>,
        acc: &mut Acc,
    ) -> Result<(), Fatal> {
        if let Some(max) = t.max_file_bytes {
            if m.size > max {
                acc.notes.push(format!(
                    "{} not taken: {} bytes, over the {max}-byte limit",
                    self.src.host_path(&m.path),
                    m.size
                ));
                return Ok(());
            }
        }
        let st = self.store(self.src, &m.path, dest, &t.id, "api", acc)?;
        if st == FileStatus::Failed && self.host.live {
            if let Some(key) = &t.fallback_reg_save {
                let mut v = self.base_vars();
                if let Some(s) = user.and_then(|u| u.sid.clone()) {
                    v.insert("sid", s);
                }
                let key = fill(key, &v);
                if !key.contains('{') {
                    self.reg_save(t, &key, dest, acc)?;
                }
            }
        }
        if st != FileStatus::Failed {
            self.sidecars(t, m, dest, acc)?;
        }
        Ok(())
    }

    fn sidecars(&mut self, t: &Target, m: &Match, dest: &str, acc: &mut Acc) -> Result<(), Fatal> {
        let (suffixes, cap): (&[&str], Option<u64>) = match t.sidecars {
            Sidecars::None => return Ok(()),
            Sidecars::HiveLogs => (&[".LOG", ".LOG1", ".LOG2"], None),
            Sidecars::Sqlite => (&["-wal", "-shm", "-journal"], Some(512 << 20)),
        };
        let (parent, leaf) = match m.path.rfind('/') {
            Some(i) => (m.path[..i].to_string(), m.path[i + 1..].to_string()),
            None => (String::new(), m.path.clone()),
        };
        let Ok(list) = self.cache.list(&parent) else {
            return Ok(());
        };
        for suf in suffixes {
            let want = format!("{leaf}{suf}");
            if let Some(e) = list
                .iter()
                .find(|e| !e.is_dir && e.name.eq_ignore_ascii_case(&want))
            {
                let p = if parent.is_empty() {
                    e.name.clone()
                } else {
                    format!("{parent}/{}", e.name)
                };
                if cap.is_some_and(|c| e.size > c) {
                    acc.notes.push(format!(
                        "{} not taken: {} bytes, over the 512 MiB sidecar limit",
                        self.src.host_path(&p),
                        e.size
                    ));
                    continue;
                }
                let d = format!("{dest}{}", &e.name[leaf.len()..]);
                self.store(self.src, &p, &d, &t.id, "api", acc)?;
            }
        }
        Ok(())
    }

    fn one_dir(&mut self, t: &Target, m: &Match, dest: &str, acc: &mut Acc) -> Result<(), Fatal> {
        let (all, fails) = tree(&self.cache, &m.path, &t.exclude, None, false);
        for f in fails {
            acc.failed += 1;
            acc.notes.push(format!(
                "could not list {}: {}",
                self.src.host_path(&f.dir),
                f.error
            ));
        }
        if all.is_empty() {
            acc.notes
                .push(format!("{} is empty", self.src.host_path(&m.path)));
        }
        for e in all {
            let p = format!("{}/{}", m.path, e.path);
            if let Some(max) = t.max_file_bytes {
                if e.size > max {
                    acc.notes.push(format!(
                        "{} not taken: {} bytes, over the {max}-byte limit",
                        self.src.host_path(&p),
                        e.size
                    ));
                    continue;
                }
            }
            self.store(
                self.src,
                &p,
                &format!("{dest}/{}", e.path),
                &t.id,
                "api",
                acc,
            )?;
        }
        Ok(())
    }

    fn recycle_bin(
        &mut self,
        t: &Target,
        m: &Match,
        dest: &str,
        acc: &mut Acc,
    ) -> Result<(), Fatal> {
        let (all, fails) = tree(&self.cache, &m.path, &[], None, false);
        for f in fails {
            acc.failed += 1;
            acc.notes.push(format!(
                "could not list {}: {}",
                self.src.host_path(&f.dir),
                f.error
            ));
        }
        let total: u64 = all.iter().map(|e| e.size).sum();
        let rows: Vec<Vec<String>> = all
            .iter()
            .map(|e| {
                row(
                    &self.src.host_path(&format!("{}/{}", m.path, e.path)),
                    false,
                    e.size,
                    &e.meta,
                )
            })
            .collect();
        let whole = t.cap_bytes.is_none_or(|c| total <= c);
        if !whole {
            acc.notes.push(format!(
                "{} bytes in {} file(s) is over the {}-byte cap: only the $I records and the listing were taken",
                total,
                all.len(),
                t.cap_bytes.unwrap_or(0)
            ));
        }
        for e in &all {
            let leaf = e.path.rsplit('/').next().unwrap_or(&e.path);
            if whole || glob_match("$I*", leaf) {
                let p = format!("{}/{}", m.path, e.path);
                self.store(
                    self.src,
                    &p,
                    &format!("{dest}/{}", e.path),
                    &t.id,
                    "api",
                    acc,
                )?;
            }
        }
        if let Some(ld) = &t.listing_dest {
            let csv = csv(&LISTING_HEADER, &rows);
            self.store_bytes(
                &csv,
                ld,
                &format!(
                    "Recycle Bin listing ({} rows) generated by pounce",
                    rows.len()
                ),
                &t.id,
                acc,
            )?;
        }
        Ok(())
    }

    fn t_ntfs(&mut self, t: &Target, acc: &mut Acc) -> Result<Option<String>, Fatal> {
        let Some(raw) = self.raw else {
            if let Some(e) = &self.raw_error {
                acc.failed += 1;
                acc.notes.push(e.clone());
                return Ok(None);
            }
            return Ok(Some(self.raw_note.clone().unwrap_or_else(|| {
                "no NTFS volume to read the metadata from".into()
            })));
        };
        for (name, path, stream) in NTFS_METADATA {
            let dest = format!("{}/{}", t.dest, name);
            let shown = match stream {
                Some(s) => format!("{}:{s}", path.join("\\")),
                None => path.join("\\"),
            };
            let host = format!("{}\\{shown}", self.host.volume);
            let dest_u = self.unique(&dest, acc);
            let mut fatal = None;
            let mut out = None;
            let w = &mut self.w;
            let status = &mut self.status;
            let last_status = &mut self.last_status;
            let read_before = self.bytes_read;
            let res = raw.read_metadata(
                path,
                *stream,
                &mut |r: &mut dyn Read, size: u64, meta: &Meta| match w.add(
                    &dest_u,
                    size,
                    meta.mtime_unix.unwrap_or(0).max(0) as u64,
                    &mut Progress {
                        inner: r,
                        n: 0,
                        base: read_before,
                        file: &dest_u,
                        status: &mut *status,
                        last: &mut *last_status,
                    },
                ) {
                    Ok((s, _)) => {
                        out = Some((s, meta.clone()));
                        Ok(())
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        fatal = Some(e);
                        Err(io::Error::other(msg))
                    }
                },
            );
            if let Some(e) = fatal {
                return Err(Fatal(e));
            }
            let rec = match (res, out) {
                (_, Some((s, meta))) => FileRecord {
                    path: dest_u.clone(),
                    source: host,
                    method: "raw_ntfs".into(),
                    origin: raw.origin().into(),
                    target: t.id.clone(),
                    status: if s.source_error.is_some() {
                        FileStatus::Partial
                    } else {
                        FileStatus::Complete
                    },
                    size: Some(s.size),
                    bytes_read: Some(s.bytes_read),
                    sha256: Some(s.sha256),
                    segment: Some(s.segment),
                    error: s.source_error,
                    created_utc: meta.created_utc,
                    modified_utc: meta.modified_utc,
                    accessed_utc: meta.accessed_utc,
                    mft_record: meta.mft_record,
                },
                (Err(e), None) if e.kind() == io::ErrorKind::NotFound => {
                    self.stored.remove(&dest_u.to_lowercase());
                    acc.notes.push(format!("{shown} is not on this volume"));
                    continue;
                }
                (Err(e), None) => {
                    self.stored.remove(&dest_u.to_lowercase());
                    failed_record(
                        &dest_u,
                        &host,
                        "raw_ntfs",
                        raw.origin(),
                        &t.id,
                        &e.to_string(),
                    )
                }
                (Ok(()), None) => failed_record(
                    &dest_u,
                    &host,
                    "raw_ntfs",
                    raw.origin(),
                    &t.id,
                    "nothing was read",
                ),
            };
            if *name == "$UsnJrnl" {
                acc.notes.push(
                    "$UsnJrnl:$J is stored at its full logical size; its sparse ranges are zeros"
                        .into(),
                );
            }
            self.record(rec, acc);
            self.progress(None, Some(&t.id), false);
        }
        Ok(None)
    }

    fn t_command(&mut self, t: &Target, acc: &mut Acc) -> Result<Option<String>, Fatal> {
        let Some(sys32) = self.host.system32.clone().filter(|_| self.host.live) else {
            return Ok(Some(
                "commands run on the live host only (this run reads --source)".into(),
            ));
        };
        let exe = sys32.join(t.exe.as_deref().unwrap_or("").replace('/', "\\"));
        if !exe.is_file() {
            acc.notes
                .push(format!("{} is not on this host", exe.display()));
            return Ok(None);
        }
        let mut jobs: Vec<Job<'_>> = Vec::new();
        let per_sid: Vec<&targets::CommandRun> = t.runs_per_sid.iter().collect();
        match t.scope {
            Scope::User => {
                for u in &self.host.users {
                    let Some(sid) = &u.sid else {
                        acc.notes.push(format!("{}: no SID, not run", u.name));
                        continue;
                    };
                    let mut v = self.base_vars();
                    v.insert("user", u.name.clone());
                    v.insert("sid", sid.clone());
                    jobs.push((v, t.runs.iter().collect(), Vec::new()));
                }
            }
            _ => jobs.push((self.base_vars(), t.runs.iter().collect(), per_sid)),
        }
        let timeout = Duration::from_secs(t.timeout_secs);
        for (vars, runs, per_sid) in jobs {
            let dest = fill(&t.dest, &vars);
            let spool = self.spool_path();
            let mut out = match File::options().create(true).append(true).open(&spool) {
                Ok(f) => f,
                Err(e) => {
                    acc.failed += 1;
                    acc.notes
                        .push(format!("cannot write {}: {e}", spool.display()));
                    continue;
                }
            };
            let mut lines = Vec::new();
            let mut expanded: Vec<(Option<String>, Vec<String>)> = runs
                .iter()
                .map(|r| {
                    (
                        r.title.as_ref().map(|x| fill(x, &vars)),
                        r.args.iter().map(|a| fill(a, &vars)).collect(),
                    )
                })
                .collect();
            for sid in &self.host.hku_sids {
                let mut v = vars.clone();
                v.insert("sid", sid.clone());
                for r in &per_sid {
                    expanded.push((
                        r.title.as_ref().map(|x| fill(x, &v)),
                        r.args.iter().map(|a| fill(a, &v)).collect(),
                    ));
                }
            }
            let mut partial = None;
            let mut captured = None;
            for (title, mut args) in expanded {
                if t.capture_file {
                    let cap = self.spool_path();
                    let cs = cap.to_string_lossy().into_owned();
                    for a in &mut args {
                        *a = a.replace("{outfile}", &cs);
                    }
                    captured = Some(cap);
                }
                if let Some(tt) = &title {
                    let _ = command::title(&mut out, tt);
                }
                let line = format!(
                    "{} {}",
                    exe.display(),
                    args.iter()
                        .map(|a| command::show_arg(a))
                        .collect::<Vec<_>>()
                        .join(" ")
                );
                match command::run(&exe, &args, &out, timeout) {
                    Ok(Outcome::Exited(0)) => {}
                    Ok(Outcome::Exited(c)) => acc.notes.push(format!("{line}: exit code {c}")),
                    Ok(Outcome::Killed) => acc
                        .notes
                        .push(format!("{line}: ended without an exit code")),
                    Ok(Outcome::TimedOut(s)) => {
                        partial = Some(format!("{line}: stopped after the {s}-second timeout"));
                    }
                    Err(e) => {
                        acc.failed += 1;
                        acc.notes.push(format!("{line}: could not start: {e}"));
                    }
                }
                lines.push(line);
            }
            drop(out);
            let source = lines.join(" ; ");
            let st = match &captured {
                Some(cap) => {
                    let log = std::fs::read_to_string(&spool).unwrap_or_default();
                    if !log.trim().is_empty() {
                        acc.notes.push(format!("output: {}", log.trim()));
                    }
                    self.store_local(cap, &dest, &source, &t.id, "command", acc)?
                }
                None => self.store_local(&spool, &dest, &source, &t.id, "command", acc)?,
            };
            if let Some(p) = partial {
                // the output is kept, but marked: the program did not finish
                if let Some(r) = self.files.last_mut() {
                    if st != FileStatus::Failed {
                        r.status = FileStatus::Partial;
                        r.error = Some(p.clone());
                        acc.partial += 1;
                    }
                }
                acc.notes.push(p);
            }
            let _ = std::fs::remove_file(&spool);
            if let Some(c) = captured {
                let _ = std::fs::remove_file(c);
            }
        }
        Ok(None)
    }

    fn reg_save(&mut self, t: &Target, key: &str, dest: &str, acc: &mut Acc) -> Result<(), Fatal> {
        let Some(sys32) = self.host.system32.clone() else {
            return Ok(());
        };
        let exe = sys32.join("reg.exe");
        let spool = self.spool_path();
        let log = self.spool_path();
        let out = match File::create(&log) {
            Ok(f) => f,
            Err(_) => return Ok(()),
        };
        let args = vec![
            "save".to_string(),
            key.to_string(),
            spool.to_string_lossy().into_owned(),
            "/y".into(),
        ];
        let line = format!("{} save {key} <spool> /y", exe.display());
        match command::run(&exe, &args, &out, Duration::from_secs(600)) {
            Ok(Outcome::Exited(0)) if spool.is_file() => {
                // the stand-in replaces the failed copy's record
                if let Some(pos) = self
                    .files
                    .iter()
                    .rposition(|r| r.path == dest && r.status == FileStatus::Failed)
                {
                    let old = self.files.remove(pos);
                    acc.failed = acc.failed.saturating_sub(1);
                    acc.notes.push(format!(
                        "copy of {} failed ({}); {key} saved with reg save instead",
                        old.source,
                        old.error.unwrap_or_default()
                    ));
                }
                self.log.warn(&format!(
                    "Fallback  {key} taken with reg save after the file copy failed"
                ));
                self.store_local(&spool, dest, &line, &t.id, "reg_save", acc)?;
            }
            other => acc.notes.push(format!(
                "reg save {key} also failed ({other:?}): {}",
                std::fs::read_to_string(&log).unwrap_or_default().trim()
            )),
        }
        let _ = std::fs::remove_file(&spool);
        let _ = std::fs::remove_file(&log);
        Ok(())
    }
}

fn src_lister(s: &dyn Source) -> &dyn targets::Lister {
    s
}

fn failed_record(
    dest: &str,
    source: &str,
    method: &str,
    origin: &str,
    target: &str,
    err: &str,
) -> FileRecord {
    FileRecord {
        path: dest.into(),
        source: source.into(),
        method: method.into(),
        origin: origin.into(),
        target: target.into(),
        status: FileStatus::Failed,
        size: None,
        bytes_read: None,
        sha256: None,
        segment: None,
        error: Some(err.into()),
        created_utc: None,
        modified_utc: None,
        accessed_utc: None,
        mft_record: None,
    }
}

pub fn write_status(st: &Status, path: &Path) -> io::Result<()> {
    // a reader holding the file open can make the rename fail on Windows
    let mut last = Ok(());
    for _ in 0..5 {
        last = st.write(path);
        if last.is_ok() {
            return last;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    last
}

// ------------------------------------------------------------- listings

pub const LISTING_HEADER: [&str; 6] = [
    "FullName",
    "Attributes",
    "Length",
    "CreationTimeUtc",
    "LastWriteTimeUtc",
    "LastAccessTimeUtc",
];

/// .NET's `FileAttributes.ToString()`: the names of the set flags, or the
/// number when a bit has no name.
pub fn attributes_text(a: u32) -> String {
    const NAMES: &[(u32, &str)] = &[
        (0x1, "ReadOnly"),
        (0x2, "Hidden"),
        (0x4, "System"),
        (0x10, "Directory"),
        (0x20, "Archive"),
        (0x40, "Device"),
        (0x80, "Normal"),
        (0x100, "Temporary"),
        (0x200, "SparseFile"),
        (0x400, "ReparsePoint"),
        (0x800, "Compressed"),
        (0x1000, "Offline"),
        (0x2000, "NotContentIndexed"),
        (0x4000, "Encrypted"),
        (0x8000, "IntegrityStream"),
        (0x20000, "NoScrubData"),
    ];
    let known: u32 = NAMES.iter().map(|(b, _)| b).sum();
    if a & !known != 0 {
        return a.to_string();
    }
    NAMES
        .iter()
        .filter(|(b, _)| a & b != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join(", ")
}

fn row(full: &str, is_dir: bool, size: u64, m: &Meta) -> Vec<String> {
    vec![
        full.to_string(),
        m.attributes.map(attributes_text).unwrap_or_default(),
        if is_dir {
            String::new()
        } else {
            size.to_string()
        },
        m.created_utc.clone().unwrap_or_default(),
        m.modified_utc.clone().unwrap_or_default(),
        m.accessed_utc.clone().unwrap_or_default(),
    ]
}

/// UTF-8 with a byte order mark, every field quoted, CRLF: what Windows
/// PowerShell 5.1's `Export-Csv -NoTypeInformation -Encoding UTF8` writes.
pub fn csv(header: &[&str], rows: &[Vec<String>]) -> Vec<u8> {
    let mut s = String::from("\u{feff}");
    let q = |f: &str| format!("\"{}\"", f.replace('"', "\"\""));
    s.push_str(&header.iter().map(|h| q(h)).collect::<Vec<_>>().join(","));
    s.push_str("\r\n");
    for r in rows {
        s.push_str(&r.iter().map(|f| q(f)).collect::<Vec<_>>().join(","));
        s.push_str("\r\n");
    }
    s.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_moves_during_a_long_read() {
        let dir = std::env::temp_dir().join(format!("pounce-progress-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.status.json");
        let st: Status = serde_json::from_value(serde_json::json!({
            "format": "forensicat.status/1", "collection": "x", "state": "running", "pid": 1,
            "phase": "filesystem", "target": null, "started_utc": "t", "updated_utc": "t",
            "finished_utc": null, "files_stored": 0, "files_partial": 0, "files_failed": 0,
            "bytes_read": 7, "bytes_written": 0, "warnings": 0, "collection_file": "c",
            "manifest_file": "m", "log_file": "l", "manifest_sha256": null, "verify": null,
            "exit_code": null, "error": null, "segments": [], "notes": []
        }))
        .unwrap();
        let mut status = Some((st, path.clone()));
        let mut last = Instant::now() - Duration::from_secs(60);
        let data = vec![1u8; 100_000];
        let mut src = &data[..];
        let mut p = Progress {
            inner: &mut src,
            n: 0,
            base: 7,
            file: "01_FileSystem/$MFT",
            status: &mut status,
            last: &mut last,
        };
        let mut buf = [0u8; 4096];
        assert_eq!(p.read(&mut buf).unwrap(), 4096);
        let got = Status::read(&path).unwrap();
        assert_eq!(got.bytes_read, 7 + 4096);
        assert_eq!(got.file.as_deref(), Some("01_FileSystem/$MFT"));
        assert_ne!(got.updated_utc, "t");
        // within two seconds, no rewrite
        assert_eq!(p.read(&mut buf).unwrap(), 4096);
        assert_eq!(Status::read(&path).unwrap().bytes_read, 7 + 4096);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn attributes_like_dotnet() {
        assert_eq!(attributes_text(0x10), "Directory");
        assert_eq!(attributes_text(0x26), "Hidden, System, Archive");
        assert_eq!(attributes_text(0x0040_0020), "4194336");
    }
}
