//! Target lists: what to collect, as YAML, compiled into the collector and
//! extendable with `--targets <file>`.
//!
//! A target describes one thing to collect. Paths are `/`-separated and
//! relative to the target's scope root (the system volume, each user
//! profile, Windows.old, each Windows.old profile). A path component may hold
//! `*`, `?` and `{a,b}` alternation, matched case-insensitively as Windows
//! does; `**` matches any number of directories. Each wildcard component
//! captures the name it matched, numbered from 1 in path order, for use in
//! `dest`. docs/pounce.md documents every key.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;

use yaml_rust2::{Yaml, YamlLoader};

/// Run order: the script's order of volatility, credential hives last.
pub const PHASES: &[&str] = &[
    "network",
    "live",
    "filesystem",
    "registry",
    "eventlogs",
    "execution",
    "userdata",
    "browser",
    "persistence",
    "windows_old",
    "credential_hives",
];

/// Profiles, smallest first.
pub const PROFILES: &[&str] = &["quick", "standard", "full"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The system volume's root.
    System,
    /// Each user profile's folder.
    User,
    /// `Windows.old` on the system volume.
    WindowsOld,
    /// Each profile folder under `Windows.old/Users`.
    WindowsOldUser,
    /// Commands that are not tied to a folder.
    Host,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Each matching file.
    File,
    /// Each matching directory, with everything under it.
    Dir,
    /// `$MFT`, `$Boot`, `$LogFile`, `$UsnJrnl:$J` and `$UsnJrnl:$Max`, read
    /// from the volume by the NTFS reader.
    NtfsMetadata,
    /// A CSV listing of what the matching directories hold (or of the
    /// matching files themselves, with `list_matches`).
    Listing,
    /// A program's output.
    Command,
    /// The Recycle Bin: whole under `cap`, else its `$I` records only.
    RecycleBin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sidecars {
    None,
    /// `.LOG`, `.LOG1`, `.LOG2` beside a hive.
    HiveLogs,
    /// `-wal`, `-shm` beside a SQLite database, 512 MiB at most each.
    Sqlite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRun {
    /// Written as `=== title ===` before the run's output, when set.
    pub title: Option<String>,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub id: String,
    pub description: String,
    pub phase: String,
    pub scope: Scope,
    pub kind: Kind,
    pub path: Option<String>,
    pub items: Vec<String>,
    /// Label and path for `{root_name}` and `{root}`.
    pub roots: Vec<(String, String)>,
    pub dest: String,
    pub exclude: Vec<String>,
    pub sidecars: Sidecars,
    pub max_file_bytes: Option<u64>,
    /// The profiles that run it (`quick`, `standard`, `full`). Default:
    /// standard and full; full only for an `opt_in` target.
    pub profiles: Vec<String>,
    /// Holds secrets (credentials, private keys, DPAPI material). Whether
    /// such targets run is the `--sensitive include|exclude` setting.
    pub sensitive: bool,
    /// Where the target comes from: the list and the commit it was ported
    /// from (`DFIR Invoke-DFIRCollector.ps1 1.34.0 @4682c45`, `KapeFiles
    /// 38c09d3 Targets/Apps/AnyDesk.tkape`).
    pub upstream: Option<String>,
    /// Also collected outside its profiles with `--include <name>`; in the
    /// full profile by default.
    pub opt_in: Option<String>,
    /// Not run when `--include <name>` (or the full profile) is in effect.
    pub unless_included: Option<String>,
    /// Not run with `--skip <name>`.
    pub skip_option: Option<String>,
    /// When the file cannot be copied and the source is the live system,
    /// `reg save` this key instead (`{sid}` allowed).
    pub fallback_reg_save: Option<String>,
    /// Listing: how many levels below each matched directory (None: all).
    pub depth: Option<u32>,
    /// Listing: list the matched paths themselves rather than their content.
    pub list_matches: bool,
    /// Command: program, relative to the system directory (System32).
    pub exe: Option<String>,
    pub runs: Vec<CommandRun>,
    /// Command: runs repeated for each user hive loaded under HKEY_USERS.
    pub runs_per_sid: Vec<CommandRun>,
    /// Command: the program writes `{outfile}` rather than standard output.
    pub capture_file: bool,
    pub timeout_secs: u64,
    /// Recycle Bin: the largest bin copied whole.
    pub cap_bytes: Option<u64>,
    /// Recycle Bin: where its listing goes.
    pub listing_dest: Option<String>,
}

#[derive(Debug)]
pub struct TargetError(pub String);

impl std::fmt::Display for TargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

const KEYS: &[&str] = &[
    "id",
    "description",
    "phase",
    "scope",
    "kind",
    "path",
    "items",
    "roots",
    "dest",
    "exclude",
    "sidecars",
    "max_file_bytes",
    "profiles",
    "sensitive",
    "upstream",
    "opt_in",
    "unless_included",
    "skip_option",
    "fallback_reg_save",
    "depth",
    "list_matches",
    "exe",
    "runs",
    "runs_per_sid",
    "capture_file",
    "timeout_secs",
    "cap_bytes",
    "listing_dest",
];

fn err(id: &str, msg: impl std::fmt::Display) -> TargetError {
    TargetError(format!("target {id:?}: {msg}"))
}

fn as_str(y: &Yaml) -> Option<String> {
    match y {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Real(r) => Some(r.clone()),
        Yaml::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

fn str_list(id: &str, key: &str, y: &Yaml) -> Result<Vec<String>, TargetError> {
    match y {
        Yaml::Array(a) => a
            .iter()
            .map(|v| as_str(v).ok_or_else(|| err(id, format!("{key} must be a list of strings"))))
            .collect(),
        Yaml::BadValue => Ok(Vec::new()),
        _ => Err(err(id, format!("{key} must be a list"))),
    }
}

/// `512MiB`, `2GiB`, `1024` (bytes).
pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mul) = if let Some(n) = s.strip_suffix("GiB") {
        (n, 1u64 << 30)
    } else if let Some(n) = s.strip_suffix("MiB") {
        (n, 1u64 << 20)
    } else if let Some(n) = s.strip_suffix("KiB") {
        (n, 1u64 << 10)
    } else {
        (s, 1)
    };
    num.trim().parse::<u64>().ok()?.checked_mul(mul)
}

fn runs(id: &str, key: &str, y: &Yaml) -> Result<Vec<CommandRun>, TargetError> {
    let Yaml::Array(a) = y else {
        if matches!(y, Yaml::BadValue) {
            return Ok(Vec::new());
        }
        return Err(err(id, format!("{key} must be a list")));
    };
    let mut out = Vec::new();
    for r in a {
        match r {
            Yaml::Array(_) => out.push(CommandRun {
                title: None,
                args: str_list(id, key, r)?,
            }),
            Yaml::Hash(h) => {
                for k in h.keys() {
                    let k = as_str(k).unwrap_or_default();
                    if k != "title" && k != "args" {
                        return Err(err(id, format!("{key}: unknown key {k:?}")));
                    }
                }
                out.push(CommandRun {
                    title: as_str(&r["title"]),
                    args: str_list(id, key, &r["args"])?,
                })
            }
            _ => {
                return Err(err(
                    id,
                    format!("{key}: each run is a list of arguments or {{title, args}}"),
                ))
            }
        }
    }
    Ok(out)
}

fn parse_target(y: &Yaml) -> Result<Target, TargetError> {
    let Yaml::Hash(h) = y else {
        return Err(TargetError("each target must be a mapping".into()));
    };
    let id = as_str(&y["id"]).ok_or_else(|| TargetError("a target has no id".into()))?;
    for k in h.keys() {
        let k = as_str(k).unwrap_or_default();
        if !KEYS.contains(&k.as_str()) {
            return Err(err(&id, format!("unknown key {k:?}")));
        }
    }
    let get = |k: &str| as_str(&y[k]);
    let phase = get("phase").ok_or_else(|| err(&id, "no phase"))?;
    if !PHASES.contains(&phase.as_str()) {
        return Err(err(
            &id,
            format!("phase {phase:?} is not one of {PHASES:?}"),
        ));
    }
    let scope = match get("scope").as_deref() {
        Some("system") => Scope::System,
        Some("user") => Scope::User,
        Some("windows_old") => Scope::WindowsOld,
        Some("windows_old_user") => Scope::WindowsOldUser,
        Some("host") => Scope::Host,
        o => {
            return Err(err(
                &id,
                format!("scope {o:?} is not system, user, windows_old, windows_old_user or host"),
            ))
        }
    };
    let kind = match get("kind").as_deref() {
        Some("file") => Kind::File,
        Some("dir") => Kind::Dir,
        Some("ntfs_metadata") => Kind::NtfsMetadata,
        Some("listing") => Kind::Listing,
        Some("command") => Kind::Command,
        Some("recycle_bin") => Kind::RecycleBin,
        o => {
            return Err(err(
                &id,
                format!(
                    "kind {o:?} is not file, dir, ntfs_metadata, listing, command or recycle_bin"
                ),
            ))
        }
    };
    let sidecars = match get("sidecars").as_deref() {
        None => Sidecars::None,
        Some("hive_logs") => Sidecars::HiveLogs,
        Some("sqlite") => Sidecars::Sqlite,
        Some(o) => {
            return Err(err(
                &id,
                format!("sidecars {o:?} is not hive_logs or sqlite"),
            ))
        }
    };
    let size = |k: &str| -> Result<Option<u64>, TargetError> {
        match get(k) {
            None => Ok(None),
            Some(s) => parse_size(&s).map(Some).ok_or_else(|| {
                err(
                    &id,
                    format!("{k} {s:?} is not a size (bytes, KiB, MiB or GiB)"),
                )
            }),
        }
    };
    let roots = match &y["roots"] {
        Yaml::Hash(m) => m
            .iter()
            .map(|(k, v)| match (as_str(k), as_str(v)) {
                (Some(k), Some(v)) => Ok((k, v)),
                _ => Err(err(&id, "roots maps names to paths")),
            })
            .collect::<Result<Vec<_>, _>>()?,
        Yaml::BadValue => Vec::new(),
        _ => return Err(err(&id, "roots must be a mapping")),
    };
    let flag = |k: &str| -> Result<bool, TargetError> {
        match &y[k] {
            Yaml::Boolean(b) => Ok(*b),
            Yaml::BadValue => Ok(false),
            _ => Err(err(&id, format!("{k} must be true or false"))),
        }
    };
    let t = Target {
        description: get("description").unwrap_or_else(|| id.clone()),
        phase,
        scope,
        kind,
        path: get("path"),
        items: str_list(&id, "items", &y["items"])?,
        roots,
        dest: get("dest").ok_or_else(|| err(&id, "no dest"))?,
        exclude: str_list(&id, "exclude", &y["exclude"])?,
        sidecars,
        max_file_bytes: size("max_file_bytes")?,
        profiles: {
            let p = str_list(&id, "profiles", &y["profiles"])?;
            if let Some(bad) = p.iter().find(|x| !PROFILES.contains(&x.as_str())) {
                return Err(err(
                    &id,
                    format!("profile {bad:?} is not one of {PROFILES:?}"),
                ));
            }
            if !p.is_empty() {
                p
            } else if y["opt_in"].as_str().is_some() {
                vec!["full".to_string()]
            } else {
                vec!["standard".to_string(), "full".to_string()]
            }
        },
        sensitive: flag("sensitive")?,
        upstream: get("upstream"),
        opt_in: get("opt_in"),
        unless_included: get("unless_included"),
        skip_option: get("skip_option"),
        fallback_reg_save: get("fallback_reg_save"),
        depth: match &y["depth"] {
            Yaml::Integer(i) if *i >= 0 => Some(*i as u32),
            Yaml::BadValue => None,
            _ => return Err(err(&id, "depth must be a whole number")),
        },
        list_matches: flag("list_matches")?,
        exe: get("exe"),
        runs: runs(&id, "runs", &y["runs"])?,
        runs_per_sid: runs(&id, "runs_per_sid", &y["runs_per_sid"])?,
        capture_file: flag("capture_file")?,
        timeout_secs: match &y["timeout_secs"] {
            Yaml::Integer(i) if *i > 0 => *i as u64,
            Yaml::BadValue => 300,
            _ => return Err(err(&id, "timeout_secs must be a positive whole number")),
        },
        cap_bytes: size("cap_bytes")?,
        listing_dest: get("listing_dest"),
        id: id.clone(),
    };
    // what each kind needs
    match t.kind {
        Kind::File | Kind::Dir | Kind::Listing | Kind::RecycleBin if t.path.is_none() => {
            return Err(err(&id, "needs a path"))
        }
        Kind::Command if t.exe.is_none() || (t.runs.is_empty() && t.runs_per_sid.is_empty()) => {
            return Err(err(&id, "a command needs exe and runs (or runs_per_sid)"))
        }
        Kind::Command
            if t.exe.as_deref().is_some_and(|e| {
                e.contains('/')
                    || e.starts_with('\\')
                    || e.contains(':')
                    || e.split('\\').any(|c| c == "..")
            }) =>
        {
            return Err(err(
                &id,
                "exe is relative to the system directory (System32), with no .. and no drive",
            ))
        }
        Kind::RecycleBin if t.listing_dest.is_none() => {
            return Err(err(&id, "a recycle_bin needs listing_dest"))
        }
        _ => {}
    }
    if let Some(p) = &t.path {
        // an alternation is one path component: {a,b} cannot hold a /
        let mut rest = p.as_str();
        while let Some(a) = rest.find('{') {
            let Some(b) = rest[a..].find('}') else {
                return Err(err(&id, "path has a { with no }"));
            };
            if rest[a..a + b].contains('/') {
                return Err(err(
                    &id,
                    format!(
                        "{} spans a /: an alternation is one path component (use items)",
                        &rest[a..=a + b]
                    ),
                ));
            }
            rest = &rest[a + b + 1..];
        }
    }
    if t.kind != Kind::Command && t.scope == Scope::Host {
        return Err(err(&id, "only commands have scope host"));
    }
    if t.dest.starts_with('/') || t.dest.split('/').any(|c| c == "..") || t.dest.contains('\\') {
        return Err(err(
            &id,
            "dest must be a relative /-separated path with no ..",
        ));
    }
    Ok(t)
}

/// Parse a target list (a mapping with a `targets` list).
pub fn parse(text: &str) -> Result<Vec<Target>, TargetError> {
    let docs = YamlLoader::load_from_str(text).map_err(|e| TargetError(e.to_string()))?;
    let [doc] = docs.as_slice() else {
        return Err(TargetError(
            "a target file holds exactly one YAML document".into(),
        ));
    };
    if let Yaml::Hash(h) = doc {
        for k in h.keys() {
            if as_str(k).as_deref() != Some("targets") {
                return Err(TargetError(format!(
                    "unknown top-level key {k:?}; the file holds `targets:`"
                )));
            }
        }
    }
    let Yaml::Array(list) = &doc["targets"] else {
        return Err(TargetError("the file must hold `targets:`, a list".into()));
    };
    let mut out = Vec::new();
    let mut ids = HashSet::new();
    for t in list {
        let t = parse_target(t)?;
        if !ids.insert(t.id.clone()) {
            return Err(TargetError(format!("target id {:?} appears twice", t.id)));
        }
        out.push(t);
    }
    Ok(out)
}

/// The built-in list with `extra` merged in: a target with an existing id
/// replaces it in place, a new one is added at the end of its phase.
pub fn merge(mut base: Vec<Target>, extra: Vec<Target>) -> (Vec<Target>, Vec<String>) {
    let mut notes = Vec::new();
    for t in extra {
        if let Some(slot) = base.iter_mut().find(|b| b.id == t.id) {
            notes.push(format!("target {} replaced by --targets", t.id));
            *slot = t;
        } else {
            notes.push(format!("target {} added by --targets", t.id));
            base.push(t);
        }
    }
    // stable order: phase, then file order
    let pos = |p: &str| PHASES.iter().position(|x| *x == p).unwrap_or(usize::MAX);
    base.sort_by_key(|t| pos(&t.phase));
    (base, notes)
}

// ---------------------------------------------------------------- matching

/// What a source knows about an entry besides its name and size.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    /// ISO 8601 UTC with seven fractional digits, as .NET's `ToString('o')`.
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
    pub accessed_utc: Option<String>,
    /// Last write, whole seconds since 1970 (the tar header's mtime).
    pub mtime_unix: Option<i64>,
    /// Windows file attributes (`FILE_ATTRIBUTE_*`), when the source has them.
    pub attributes: Option<u32>,
    /// NTFS MFT record number, when the source reads the MFT.
    pub mft_record: Option<u64>,
}

/// One directory entry, as a source lists it.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub meta: Meta,
}

/// Lists directories of a source. Paths are `/`-separated, relative to the
/// source's root, `""` being the root.
pub trait Lister {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>>;
}

/// Caches listings for one run (a snapshot does not change underneath).
pub struct Cached<'a> {
    inner: &'a dyn Lister,
    cache: std::cell::RefCell<HashMap<String, std::rc::Rc<Vec<Entry>>>>,
}

impl<'a> Cached<'a> {
    pub fn new(inner: &'a dyn Lister) -> Self {
        Cached {
            inner,
            cache: Default::default(),
        }
    }
    pub fn list(&self, dir: &str) -> io::Result<std::rc::Rc<Vec<Entry>>> {
        let key = dir.to_ascii_lowercase();
        if let Some(v) = self.cache.borrow().get(&key) {
            return Ok(v.clone());
        }
        let v = std::rc::Rc::new(self.inner.list(dir)?);
        self.cache.borrow_mut().insert(key, v.clone());
        Ok(v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Comp {
    Literal(String),
    Glob(Vec<String>),
    AnyDepth,
}

fn split_alternation(s: &str) -> Vec<String> {
    // a{b,c}d -> [abd, acd]; one group per component is enough here
    if let (Some(a), Some(b)) = (s.find('{'), s.find('}')) {
        if a < b {
            let (pre, rest) = s.split_at(a);
            let inner = &rest[1..b - a];
            let post = &rest[b - a + 1..];
            return inner
                .split(',')
                .flat_map(|alt| split_alternation(&format!("{pre}{alt}{post}")))
                .collect();
        }
    }
    vec![s.to_string()]
}

fn parse_comp(c: &str) -> Comp {
    if c == "**" {
        Comp::AnyDepth
    } else if c.contains(['*', '?', '{']) {
        Comp::Glob(split_alternation(c))
    } else {
        Comp::Literal(c.to_string())
    }
}

/// Case-insensitive glob match of `*` and `?` (ASCII and Unicode simple case).
pub fn glob_match(pat: &str, name: &str) -> bool {
    let p: Vec<char> = pat.chars().flat_map(char::to_lowercase).collect();
    let n: Vec<char> = name.chars().flat_map(char::to_lowercase).collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

/// What a pattern matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// Path relative to the source root, as the source spells it.
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub meta: Meta,
    /// Names matched by the wildcard components, in order.
    pub captures: Vec<String>,
}

/// Directories that could not be listed while matching.
#[derive(Debug, Clone)]
pub struct ListFailure {
    pub dir: String,
    pub error: String,
}

/// Match `pattern` (relative to `base`, itself relative to the source root)
/// against the source. `want_dir`: the last component must be a directory
/// (else a file). Results are sorted by path.
pub fn expand(
    src: &Cached<'_>,
    base: &str,
    pattern: &str,
    want_dir: bool,
) -> (Vec<Match>, Vec<ListFailure>) {
    let comps: Vec<Comp> = pattern
        .split('/')
        .filter(|c| !c.is_empty())
        .map(parse_comp)
        .collect();
    let mut out = Vec::new();
    let mut fails = Vec::new();
    walk(
        src,
        base,
        &comps,
        want_dir,
        Vec::new(),
        &mut out,
        &mut fails,
    );
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out.dedup_by(|a, b| a.path == b.path);
    (out, fails)
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn walk(
    src: &Cached<'_>,
    dir: &str,
    comps: &[Comp],
    want_dir: bool,
    caps: Vec<String>,
    out: &mut Vec<Match>,
    fails: &mut Vec<ListFailure>,
) {
    let Some((first, rest)) = comps.split_first() else {
        return;
    };
    let entries = match src.list(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            fails.push(ListFailure {
                dir: dir.to_string(),
                error: e.to_string(),
            });
            return;
        }
    };
    let last = rest.is_empty();
    match first {
        Comp::AnyDepth => {
            // zero directories
            walk(src, dir, rest, want_dir, caps.clone(), out, fails);
            for e in entries.iter().filter(|e| e.is_dir) {
                walk(
                    src,
                    &join(dir, &e.name),
                    comps,
                    want_dir,
                    caps.clone(),
                    out,
                    fails,
                );
            }
        }
        _ => {
            for e in entries.iter() {
                let (hit, captured) = match first {
                    Comp::Literal(l) => (eq_ci(l, &e.name), false),
                    Comp::Glob(alts) => (alts.iter().any(|a| glob_match(a, &e.name)), true),
                    Comp::AnyDepth => unreachable!(),
                };
                if !hit {
                    continue;
                }
                let mut caps = caps.clone();
                if captured {
                    caps.push(e.name.clone());
                }
                let path = join(dir, &e.name);
                if last {
                    if e.is_dir == want_dir {
                        out.push(Match {
                            path,
                            is_dir: e.is_dir,
                            size: e.size,
                            meta: e.meta.clone(),
                            captures: caps,
                        });
                    }
                } else if e.is_dir {
                    walk(src, &path, rest, want_dir, caps, out, fails);
                }
            }
        }
    }
}

/// Every file under `dir` (relative paths below it), depth-first, sorted.
/// `exclude`: names directly under `dir` to leave out.
pub fn tree(
    src: &Cached<'_>,
    dir: &str,
    exclude: &[String],
    max_depth: Option<u32>,
    include_dirs: bool,
) -> (Vec<Match>, Vec<ListFailure>) {
    let mut out = Vec::new();
    let mut fails = Vec::new();
    let mut stack = vec![(dir.to_string(), String::new(), 0u32)];
    while let Some((abs, rel, depth)) = stack.pop() {
        let entries = match src.list(&abs) {
            Ok(e) => e,
            Err(e) => {
                fails.push(ListFailure {
                    dir: abs.clone(),
                    error: e.to_string(),
                });
                continue;
            }
        };
        for e in entries.iter() {
            if rel.is_empty() && exclude.iter().any(|x| glob_match(x, &e.name)) {
                continue;
            }
            let r = join(&rel, &e.name);
            if e.is_dir {
                if include_dirs {
                    out.push(Match {
                        path: r.clone(),
                        is_dir: true,
                        size: 0,
                        meta: e.meta.clone(),
                        captures: Vec::new(),
                    });
                }
                if max_depth.is_none_or(|m| depth < m) {
                    stack.push((join(&abs, &e.name), r, depth + 1));
                }
            } else {
                out.push(Match {
                    path: r,
                    is_dir: false,
                    size: e.size,
                    meta: e.meta.clone(),
                    captures: Vec::new(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    (out, fails)
}

/// Replace `{name}` placeholders from `vars`; others are left as they are.
pub fn fill(template: &str, vars: &BTreeMap<&str, String>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(a) = rest.find('{') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('}') {
            Some(b) if vars.contains_key(&after[..b]) => {
                out.push_str(&vars[&after[..b]]);
                rest = &after[b + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A name made safe as one path component in a collection (Windows names
/// can hold nothing a tar path cannot, but a component must not be `..`).
pub fn safe_component(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '\0' {
                '_'
            } else {
                c
            }
        })
        .collect();
    if t == "." || t == ".." || t.is_empty() {
        format!("_{t}")
    } else {
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(BTreeMap<String, Vec<Entry>>);
    impl Lister for Mem {
        fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
            self.0
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(dir))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    }

    fn f(n: &str) -> Entry {
        Entry {
            name: n.into(),
            is_dir: false,
            size: 1,
            meta: Meta::default(),
        }
    }
    fn d(n: &str) -> Entry {
        Entry {
            name: n.into(),
            is_dir: true,
            size: 0,
            meta: Meta::default(),
        }
    }

    #[test]
    fn globs_alternation_captures_and_any_depth() {
        let mut m = BTreeMap::new();
        m.insert("".into(), vec![d("User Data")]);
        m.insert(
            "User Data".into(),
            vec![d("Default"), d("Profile 1"), d("Other"), d("Snapshots")],
        );
        m.insert(
            "User Data/Default".into(),
            vec![f("History"), f("history-journal")],
        );
        m.insert("User Data/Profile 1".into(), vec![f("HISTORY")]);
        m.insert("User Data/Other".into(), vec![f("History")]);
        m.insert("User Data/Snapshots".into(), vec![d("1.0")]);
        m.insert("User Data/Snapshots/1.0".into(), vec![d("Default")]);
        m.insert("User Data/Snapshots/1.0/Default".into(), vec![f("History")]);
        let mem = Mem(m);
        let c = Cached::new(&mem);
        let (hits, fails) = expand(&c, "", "user data/{Default,Profile *}/History", false);
        assert!(fails.is_empty());
        let got: Vec<_> = hits
            .iter()
            .map(|h| (h.path.as_str(), h.captures.clone()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("User Data/Default/History", vec!["Default".to_string()]),
                ("User Data/Profile 1/HISTORY", vec!["Profile 1".to_string()]),
            ]
        );
        let (hits, _) = expand(&c, "User Data", "Snapshots/*/*/History", false);
        assert_eq!(hits[0].captures, vec!["1.0", "Default"]);
        let (hits, _) = expand(&c, "", "**/History", false);
        assert_eq!(hits.len(), 4);
        let (t, _) = tree(&c, "User Data", &["Other".into()], None, false);
        assert_eq!(t.len(), 4);
    }

    #[test]
    fn glob_and_fill() {
        assert!(glob_match("setupapi*.log", "SetupAPI.dev.log"));
        assert!(glob_match("$I*", "$IABC.txt"));
        assert!(!glob_match("*.evtx", "a.evtx.bak"));
        let mut v = BTreeMap::new();
        v.insert("user", "bob".to_string());
        assert_eq!(fill("05/{user}/{x}", &v), "05/bob/{x}");
        assert_eq!(parse_size("512MiB"), Some(512 << 20));
    }

    #[test]
    fn refuses_unknown_keys_and_bad_dest() {
        let y = "targets:\n  - {id: a, phase: registry, scope: system, kind: file, path: x, dest: y, bogus: 1}\n";
        assert!(parse(y).unwrap_err().0.contains("unknown key"));
        let y = "targets:\n  - {id: a, phase: registry, scope: system, kind: file, path: x, dest: ../y}\n";
        assert!(parse(y).is_err());
        let y = "targets:\n  - {id: a, phase: registry, scope: user, kind: file, path: \"{A,B/C}\", dest: y}\n";
        assert!(parse(y).unwrap_err().0.contains("spans a /"));
    }
}
