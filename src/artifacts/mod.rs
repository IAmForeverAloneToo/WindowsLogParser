//! Execution and file-use artifacts collected as files: Prefetch (`*.pf`),
//! Windows shortcuts (LNK), jump lists (automatic and custom) and the
//! Recycle Bin's `$I` and `INFO2` index files.
//!
//! Decoders (exact versions, see Cargo.toml and
//! docs/shell-decoder-evaluation.md): `sootmark-prefetch` (library
//! `prefetch`), `sootmark-shell` (`shell`, built from vendor/sootmark-shell:
//! the published 0.3.0 with the one fix in vendor/sootmark-shell.patch) and
//! `sootmark-recyclebin` (`recyclebin`). For Prefetch and the Recycle Bin WLP
//! re-reads the time fields it places on the timeline from the bytes at their
//! documented offsets and reports any disagreement with the decoder; for
//! links it re-reads each file entry shell item's extension block
//! (shell_links.rs). Every event carries an exact locator and the raw value
//! of a time that is not usable.
//!
//! Each artifact writes its own event body (`prefetch`, `lnk`, `jump_list`,
//! `recycle_bin`). Every event's locator has `item`, the event's index in
//! its file (in the order WLP emits them), which breaks ties between events
//! of one file at the same time, and `file_offset` where the record has one
//! position in the file.

pub mod defender;
pub mod firewall;
pub mod pca;
pub mod prefetch;
pub mod recycle;
pub mod setupapi;
pub mod shell_links;
pub mod text;
pub mod transcript;

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::evtx_source::Sink;
use crate::model::*;
use crate::timefmt::{TimeField, TimeStatus};

pub const PREFETCH: &str = "prefetch";
pub const LNK: &str = "lnk";
pub const JUMP_LIST: &str = "jump_list";
pub const RECYCLE_BIN: &str = "recycle_bin";
pub const PCA: &str = "pca";
pub const SETUPAPI: &str = "setupapi";
pub const FIREWALL_LOG: &str = "firewall_log";
pub const POWERSHELL_TRANSCRIPT: &str = "powershell_transcript";
pub const DEFENDER_DETECTION: &str = "defender_detection";
/// Every artifact type this module writes.
pub const ARTIFACTS: [&str; 9] = [
    PREFETCH,
    LNK,
    JUMP_LIST,
    RECYCLE_BIN,
    PCA,
    SETUPAPI,
    FIREWALL_LOG,
    POWERSHELL_TRANSCRIPT,
    DEFENDER_DETECTION,
];
/// The artifacts whose times may be local (converted with the input's
/// time zone, or kept local).
pub const LOCAL_TIME_ARTIFACTS: [&str; 3] = [SETUPAPI, FIREWALL_LOG, POWERSHELL_TRANSCRIPT];

pub const DECODERS: [(&str, &str, &str); 5] = [
    (
        "sootmark-prefetch 0.1.1",
        "registry+https://github.com/rust-lang/crates.io-index#sootmark-prefetch@0.1.1",
        PREFETCH,
    ),
    (
        "sootmark-shell 0.3.0 with vendor/sootmark-shell.patch",
        "vendor/sootmark-shell (crates.io sootmark-shell 0.3.0, SHA-256 fb16770f74ba791b7f341abd8532e9d89a747997fb4f55e09ba1566e5f0f448a, plus vendor/sootmark-shell.patch)",
        "lnk, jump_list",
    ),
    (
        "sootmark-recyclebin 0.1.0",
        "registry+https://github.com/rust-lang/crates.io-index#sootmark-recyclebin@0.1.0",
        RECYCLE_BIN,
    ),
    (
        "WLP text-log readers (src/artifacts/pca.rs, setupapi.rs, firewall.rs, transcript.rs)",
        "this repository",
        "pca, setupapi, firewall_log, powershell_transcript",
    ),
    (
        "WLP DetectionHistory reader (src/artifacts/defender.rs, after libyal dtformats)",
        "this repository",
        DEFENDER_DETECTION,
    ),
];

/// These artifacts are small (a Prefetch file is at most a few MiB, a jump
/// list rarely more). A larger file is read no further: it is reported as
/// failed rather than loaded whole into memory.
pub const MAX_BYTES: u64 = 256 << 20;

/// `[MS-SHLLINK]` 2.1: HeaderSize 0x4C and LinkCLSID
/// 00021401-0000-0000-C000-000000000046.
pub const LNK_HEADER: [u8; 20] = [
    0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
];
/// `[MS-CFB]` 2.2: compound file header signature.
pub const CFB_SIGNATURE: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Prefetch,
    Lnk,
    AutomaticJumpList,
    CustomJumpList,
    RecycleIndex,
    RecycleInfo2,
    Pca(pca::PcaFile),
    SetupApi,
    FirewallLog,
    PowerShellTranscript,
    DefenderDetection,
}

impl Kind {
    pub fn artifact(self) -> &'static str {
        match self {
            Kind::Prefetch => PREFETCH,
            Kind::Lnk => LNK,
            Kind::AutomaticJumpList | Kind::CustomJumpList => JUMP_LIST,
            Kind::RecycleIndex | Kind::RecycleInfo2 => RECYCLE_BIN,
            Kind::Pca(_) => PCA,
            Kind::SetupApi => SETUPAPI,
            Kind::FirewallLog => FIREWALL_LOG,
            Kind::PowerShellTranscript => POWERSHELL_TRANSCRIPT,
            Kind::DefenderDetection => DEFENDER_DETECTION,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Detection {
    Found(Kind),
    /// Not one of these artifacts.
    No,
    /// Named like one of them, but its bytes say it is not; the reason.
    Unsupported(&'static str),
}

fn base_name_lower(rel: &str) -> String {
    rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase()
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Which of these artifacts a file is, from its name, size and first bytes.
///
/// - LNK: the 20-byte header signature, whatever the name.
/// - Prefetch: `SCCA` at offset 4 with a known version (17, 23, 26, 30, 31)
///   at 0, whatever the name; or a `.pf` name and the `MAM` compressed header
///   (`MAM\x04` or `MAM\x84`).
/// - Jump lists: the name (`*.automaticDestinations-ms`, a compound file;
///   `*.customDestinations-ms`, format version 2). A custom jump list under
///   any other name is recognised by its content: format version 2 at the
///   start and the footer signature `0xbabffbab` in its last 4 bytes
///   (`tail`), which is the signature Plaso's custom_destinations parser
///   matches. Explorer writes a custom jump list to a temporary file
///   (`*.temp`, `*.customDestinations-ms~RF*.TMP`) before renaming it, and a
///   collection can catch it there.
/// - Recycle Bin: a name starting `$I` with a version 1 header and exactly 544
///   bytes, or version 2 and exactly 28 + 2 × the recorded path length; an
///   a name starting `INFO2` (as Plaso requires) with 800-byte records.
pub fn detect(rel: &str, size: u64, head: &[u8], tail: &[u8]) -> Detection {
    let name = base_name_lower(rel);
    if head.len() >= 20 && head[..20] == LNK_HEADER {
        return Detection::Found(Kind::Lnk);
    }
    if head.get(4..8) == Some(b"SCCA") && matches!(u32_at(head, 0), Some(17 | 23 | 26 | 30 | 31)) {
        return Detection::Found(Kind::Prefetch);
    }
    if name.ends_with(".automaticdestinations-ms") {
        return if head.starts_with(&CFB_SIGNATURE) {
            Detection::Found(Kind::AutomaticJumpList)
        } else {
            Detection::Unsupported(
                "named like an automatic jump list (*.automaticDestinations-ms) but not a compound file; not decoded",
            )
        };
    }
    if name.ends_with(".customdestinations-ms") {
        return if u32_at(head, 0) == Some(2) {
            Detection::Found(Kind::CustomJumpList)
        } else {
            Detection::Unsupported(
                "named like a custom jump list (*.customDestinations-ms) but its format version is not 2; not decoded",
            )
        };
    }
    if name.ends_with(".pf") {
        return if head.starts_with(b"MAM\x04") || head.starts_with(b"MAM\x84") {
            Detection::Found(Kind::Prefetch)
        } else {
            Detection::Unsupported(
                "named like a Prefetch file (*.pf) but has neither the SCCA signature of a known version nor the MAM compressed header; not decoded",
            )
        };
    }
    if name.starts_with("$i") && name.len() > 2 {
        let ok = match u64_at(head, 0) {
            Some(1) => size == 544,
            Some(2) => u32_at(head, 24).is_some_and(|n| size == 28 + 2 * u64::from(n)),
            _ => false,
        };
        return if ok {
            Detection::Found(Kind::RecycleIndex)
        } else {
            Detection::Unsupported(
                "named like a Recycle Bin $I file but its header is not version 1 (544 bytes) or version 2 (28 bytes + the path); not decoded",
            )
        };
    }
    if let Some(which) = pca::by_name(&name) {
        return if pca::head_fits(which, head) {
            Detection::Found(Kind::Pca(which))
        } else {
            Detection::Unsupported(
                "named like a Program Compatibility Assistant database (PcaAppLaunchDic.txt, PcaGeneralDb0/1.txt) but its first line is not path|time or time|...; not decoded",
            )
        };
    }
    if size >= 16 && u32_at(head, 0) == Some(2) && tail == CUSTOM_FOOTER {
        return Detection::Found(Kind::CustomJumpList);
    }
    if setupapi::head_fits(head) {
        return Detection::Found(Kind::SetupApi);
    }
    if firewall::head_fits(head) {
        return Detection::Found(Kind::FirewallLog);
    }
    if transcript::head_fits(head) {
        return Detection::Found(Kind::PowerShellTranscript);
    }
    if defender::head_fits(head) {
        return Detection::Found(Kind::DefenderDetection);
    }
    if name.starts_with("info2") {
        return if u32_at(head, 12) == Some(800) {
            Detection::Found(Kind::RecycleInfo2)
        } else {
            Detection::Unsupported(
                "named like INFO2 but its records are not 800 bytes (Windows XP's Recycle Bin index); not decoded",
            )
        };
    }
    Detection::No
}

/// The two folders Windows keeps jump lists in, under a profile's `Recent`.
const JUMP_LIST_DIRS: [&str; 2] = ["automaticdestinations", "customdestinations"];

/// A path in a jump list folder, split for [`pair_jump_list_copies`].
struct JumpListPath {
    /// Everything above the folder that holds the jump list folder (lower case).
    above: String,
    /// The jump list folder and the file name (lower case).
    below: String,
    /// The whole folder path (lower case).
    folder: String,
    /// In a `CustomDestinations` folder but not named `*.customDestinations-ms`:
    /// a temporary copy (`*.temp`, `*.customDestinations-ms~RF*.TMP`) or some
    /// other file.
    temporary: bool,
}

fn jump_list_path(rel: &str) -> Option<JumpListPath> {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.len() < 3 {
        return None;
    }
    let dir = parts[parts.len() - 2].to_ascii_lowercase();
    if !JUMP_LIST_DIRS.contains(&dir.as_str()) {
        return None;
    }
    let name = parts[parts.len() - 1].to_ascii_lowercase();
    Some(JumpListPath {
        above: parts[..parts.len() - 3].join("/").to_lowercase(),
        below: parts[parts.len() - 2..].join("/").to_lowercase(),
        folder: parts[..parts.len() - 1].join("/").to_lowercase(),
        temporary: dir == "customdestinations" && !name.ends_with(".customdestinations-ms"),
    })
}

/// How a second copy of a jump list relates to the file it copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JumpListCopy {
    /// The same name under the same jump list folder, in two sibling folders.
    SiblingFolder,
    /// A temporary file in the same `CustomDestinations` folder.
    Temporary,
}

/// Whether `copy` may be a second copy of `first`, and how; `None` when the
/// two can hold different jump lists. A finished `*.customDestinations-ms`
/// is never a copy of another one in the same folder: its name is the
/// application's AppID, so two of them with the same bytes are still two
/// applications' lists.
pub fn jump_list_copy_of(first: &str, copy: &str) -> Option<JumpListCopy> {
    let (a, b) = (jump_list_path(first)?, jump_list_path(copy)?);
    if a.above == b.above && a.below == b.below && a.folder != b.folder {
        Some(JumpListCopy::SiblingFolder)
    } else if b.temporary && a.folder == b.folder && first != copy {
        Some(JumpListCopy::Temporary)
    } else {
        None
    }
}

/// Order in a group: finished jump lists before temporary files, then path
/// order, so a temporary file is compared with the finished lists beside it.
fn group_order(a: &str, b: &str) -> std::cmp::Ordering {
    let t = |r: &str| jump_list_path(r).is_some_and(|p| p.temporary);
    t(a).cmp(&t(b)).then_with(|| a.cmp(b))
}

/// Groups of paths (indices into `rels`) that may hold the same jump list
/// twice, each in [`group_order`]. Two relations join files:
/// - a collection that copies a profile's `Recent` folder whole and its
///   `AutomaticDestinations` and `CustomDestinations` folders again on their
///   own holds each jump list twice, at paths that differ only in the folder
///   holding those two folders (`<user>/RecentItems/AutomaticDestinations/x`
///   and `<user>/JumpLists/AutomaticDestinations/x`);
/// - Explorer writes a custom jump list under a temporary name first, and a
///   collection can hold the temporary file beside the finished list it
///   became, with the same bytes. Every file in a `CustomDestinations` folder
///   that holds a temporary file joins that folder's group.
fn jump_list_groups(rels: &[&str]) -> Vec<Vec<usize>> {
    let paths: Vec<Option<JumpListPath>> = rels.iter().map(|r| jump_list_path(r)).collect();
    // union-find over the files in jump list folders
    let mut parent: Vec<usize> = (0..rels.len()).collect();
    fn root(p: &mut [usize], mut i: usize) -> usize {
        while p[i] != i {
            p[i] = p[p[i]];
            i = p[i];
        }
        i
    }
    fn join(p: &mut [usize], a: usize, b: usize) {
        let (ra, rb) = (root(p, a), root(p, b));
        if ra != rb {
            p[ra.max(rb)] = ra.min(rb);
        }
    }
    let mut by_copy: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    let mut by_folder: BTreeMap<&str, (Vec<usize>, bool)> = BTreeMap::new();
    for (i, p) in paths.iter().enumerate() {
        let Some(p) = p else { continue };
        by_copy.entry((&p.above, &p.below)).or_default().push(i);
        let f = by_folder.entry(&p.folder).or_default();
        f.0.push(i);
        f.1 |= p.temporary;
    }
    for v in by_copy.values() {
        for w in v.windows(2) {
            join(&mut parent, w[0], w[1]);
        }
    }
    for (v, has_temporary) in by_folder.values() {
        if *has_temporary {
            for w in v.windows(2) {
                join(&mut parent, w[0], w[1]);
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, p) in paths.iter().enumerate() {
        if p.is_some() {
            groups.entry(root(&mut parent, i)).or_default().push(i);
        }
    }
    let mut out: Vec<Vec<usize>> = groups.into_values().filter(|g| g.len() > 1).collect();
    for g in &mut out {
        g.sort_by(|&a, &b| group_order(rels[a], rels[b]));
    }
    out
}

/// Files that may be second copies of the same jump list (see
/// [`jump_list_groups`]). Each group maps its first file (a finished jump
/// list where there is one) to the others, in the order they are read. The
/// run reads each file in turn and excludes one only when it is
/// byte-identical to a file already read that [`jump_list_copy_of`] says it
/// may copy, so nothing is lost when the copies differ. Paths that differ
/// anywhere else, such as two users' lists of the same application, are never
/// grouped.
pub fn pair_jump_list_copies(found: &[crate::discover::Discovered]) -> BTreeMap<usize, Vec<usize>> {
    let idx: Vec<usize> = (0..found.len())
        .filter(|&i| {
            found[i].kind == crate::discover::Kind::File
                && !crate::discover::has_partial_copy_marker(&found[i].rel)
        })
        .collect();
    let rels: Vec<&str> = idx.iter().map(|&i| found[i].rel.as_str()).collect();
    jump_list_groups(&rels)
        .into_iter()
        .map(|g| (idx[g[0]], g[1..].iter().map(|&k| idx[k]).collect()))
        .collect()
}

/// Whether `members` are the rest of a group [`pair_jump_list_copies`] made
/// with `main` first.
pub fn is_jump_list_copy_group(
    main: &crate::discover::Discovered,
    members: &[&crate::discover::Discovered],
) -> bool {
    if members.is_empty() {
        return false;
    }
    let rels: Vec<&str> = std::iter::once(main.rel.as_str())
        .chain(members.iter().map(|m| m.rel.as_str()))
        .collect();
    let groups = jump_list_groups(&rels);
    groups.len() == 1 && groups[0].len() == rels.len() && groups[0][0] == 0
}

/// Bytes of a file's start that detection reads.
pub const HEAD_BYTES: u64 = 512;

/// The footer signature that ends a custom jump list (`0xbabffbab`, little
/// endian).
pub const CUSTOM_FOOTER: [u8; 4] = [0xab, 0xfb, 0xbf, 0xba];

/// `detect` for a file on disk (reads its first [`HEAD_BYTES`] bytes and its
/// last 4).
pub fn detect_file(rel: &str, path: &Path) -> io::Result<Detection> {
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    let mut head = Vec::with_capacity(HEAD_BYTES as usize);
    (&mut f).take(HEAD_BYTES).read_to_end(&mut head)?;
    let mut tail = Vec::with_capacity(4);
    if size >= 4 {
        f.seek(SeekFrom::Start(size - 4))?;
        f.take(4).read_to_end(&mut tail)?;
    }
    Ok(detect(rel, size, &head, &tail))
}

/// Per-file decoder statistics, written in the manifest as `details`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    /// The format as the file declares it (for example `SCCA version 30,
    /// MAM compressed`).
    pub format: String,
    /// Records read: run times and volumes, links, DestList entries,
    /// deleted-file records.
    pub records: u64,
    /// Events written, by `kind`.
    pub events_by_kind: BTreeMap<&'static str, u64>,
    pub invalid_times: u64,
    /// Local times converted to UTC with the input's time zone.
    #[serde(skip_serializing_if = "is_zero")]
    pub local_times_converted: u64,
    /// Local times kept local (not converted; left out of the exports).
    #[serde(skip_serializing_if = "is_zero")]
    pub local_times_not_converted: u64,
    /// Browser databases: the SQLite facts and records per view
    /// (`crate::browser::DbStats`), or what a WAL or journal held.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sqlite: Option<serde_json::Value>,
    /// SRUM databases: the ESE header, the paired SOFTWARE hive, the id map
    /// and each table (`crate::srum`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub srum: Option<serde_json::Value>,
    /// ETL files: the log file header, the buffers read and each provider
    /// with what was decoded (`crate::etl`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etl: Option<serde_json::Value>,
    /// Outlook PST and OST files: the header, the store and what was read
    /// (`crate::pst`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pst: Option<serde_json::Value>,
    #[serde(skip)]
    pub first_time: Option<i64>,
    #[serde(skip)]
    pub last_time: Option<i64>,
    /// The file could not be read or is not the format at all.
    #[serde(skip)]
    pub unreadable: bool,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Writes one artifact file's events and errors.
pub struct Emitter<'a, S: Sink> {
    pub src: &'a SourceRef,
    pub sink: &'a mut S,
    pub stats: Stats,
    item: u64,
    body_key: &'static str,
}

#[derive(Serialize)]
struct Line<'a> {
    wlp_schema: &'static str,
    time: TimeField,
    source: &'a SourceRef,
    locator: Value,
    #[serde(flatten)]
    body: Map<String, Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

impl<'a, S: Sink> Emitter<'a, S> {
    pub fn new(src: &'a SourceRef, sink: &'a mut S) -> Self {
        Emitter {
            src,
            sink,
            stats: Stats::default(),
            item: 0,
            body_key: src.artifact,
        }
    }

    /// One timeline event. `locator` gets `item` added; `kind` is counted.
    pub fn event(
        &mut self,
        time: TimeField,
        mut locator: Map<String, Value>,
        kind: &'static str,
        body: Value,
        notes: Vec<String>,
    ) -> io::Result<()> {
        let item = self.item;
        self.item += 1;
        locator.insert("item".into(), Value::from(item));
        match (&time.status, time.filetime) {
            (TimeStatus::Valid, Some(t)) => {
                self.stats.first_time = Some(self.stats.first_time.map_or(t, |f| f.min(t)));
                self.stats.last_time = Some(self.stats.last_time.map_or(t, |l| l.max(t)));
            }
            (TimeStatus::Invalid, _) => self.stats.invalid_times += 1,
            (TimeStatus::Local, _) => self.stats.local_times_not_converted += 1,
            _ => {}
        }
        if time.status == TimeStatus::Valid && time.local.is_some() {
            self.stats.local_times_converted += 1;
        }
        *self.stats.events_by_kind.entry(kind).or_default() += 1;
        let key = event_sort_key(&time, &self.src.relative_path, item);
        let mut b = Map::new();
        b.insert(self.body_key.into(), body);
        let line = Line {
            wlp_schema: EVENT_SCHEMA,
            time,
            source: self.src,
            locator: Value::Object(locator),
            body: b,
            notes,
        };
        let bytes = serde_json::to_vec(&line).map_err(io::Error::other)?;
        self.sink.event(key, bytes)
    }

    pub fn error(
        &mut self,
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
        self.sink.error(severity, key, bytes)
    }
}

/// Read a whole artifact file, refusing one over [`MAX_BYTES`].
pub fn read_limited(path: &Path) -> io::Result<Result<Vec<u8>, String>> {
    let f = File::open(path)?;
    let size = f.metadata()?.len();
    if size > MAX_BYTES {
        return Ok(Err(format!(
            "{size} bytes: larger than the {MAX_BYTES}-byte limit for this artifact type; not read"
        )));
    }
    let mut data = Vec::with_capacity(size as usize);
    f.take(MAX_BYTES + 1).read_to_end(&mut data)?;
    Ok(Ok(data))
}

/// Decode one file this module detected.
pub fn process<S: Sink>(
    kind: Kind,
    path: &Path,
    src: &SourceRef,
    zone: &Result<crate::localtime::Zone, String>,
    sink: &mut S,
) -> io::Result<Stats> {
    let mut em = Emitter::new(src, sink);
    let data = match read_limited(path)? {
        Ok(d) => d,
        Err(why) => {
            em.stats.unreadable = true;
            em.error(Severity::Error, "read", "read.too_large", why, None)?;
            return Ok(em.stats);
        }
    };
    match kind {
        Kind::Prefetch => prefetch::decode(&data, &mut em)?,
        Kind::Lnk => shell_links::decode_lnk(&data, &mut em)?,
        Kind::AutomaticJumpList => shell_links::decode_automatic(&data, &mut em)?,
        Kind::CustomJumpList => shell_links::decode_custom(&data, &mut em)?,
        Kind::RecycleIndex => recycle::decode_index(&data, &mut em)?,
        Kind::RecycleInfo2 => recycle::decode_info2(&data, &mut em)?,
        Kind::Pca(which) => pca::decode(which, &data, &mut em)?,
        Kind::SetupApi => setupapi::decode(&data, zone, &mut em)?,
        Kind::FirewallLog => firewall::decode(&data, zone, &mut em)?,
        Kind::PowerShellTranscript => transcript::decode(&data, zone, &mut em)?,
        Kind::DefenderDetection => defender::decode(&data, &mut em)?,
    }
    Ok(em.stats)
}

/// A FILETIME as rendered in an event body: the UTC text, or what was
/// recorded when it is not a usable time.
pub fn filetime_text(raw: u64) -> Value {
    let t = TimeField::from_filetime(raw, "");
    match t.value {
        Some(v) => Value::String(v),
        None => Value::String(format!(
            "{} ({})",
            t.raw.unwrap_or_default(),
            t.reason.unwrap_or_default()
        )),
    }
}

/// `0x%08X`.
pub fn hex32(v: u32) -> String {
    format!("0x{v:08X}")
}

/// Seconds since 1970 (UTC) as FILETIME ticks.
pub fn ticks_from_unix_seconds(s: i64) -> Option<i64> {
    s.checked_mul(10_000_000)?
        .checked_add(crate::timefmt::FILETIME_UNIX_DIFF_TICKS)
}

/// FILETIME ticks between 1582-10-15 (the UUID epoch) and 1601-01-01.
pub const UUID_EPOCH_TO_FILETIME_TICKS: u64 = 5_748_192_000_000_000;

/// The time and node (MAC address) of a version 1 UUID given in its
/// textual form (with or without braces); `None` for other versions.
/// RFC 9562 section 5.1: time_low, time_mid, time_hi (12 bits) and the
/// version in the top 4 bits of the third group.
pub fn uuid_v1(text: &str) -> Option<(u64, String)> {
    let t = text.trim_matches(|c| c == '{' || c == '}');
    let parts: Vec<&str> = t.split('-').collect();
    if parts.len() != 5 || parts.iter().map(|p| p.len()).ne([8, 4, 4, 4, 12]) {
        return None;
    }
    let low = u64::from_str_radix(parts[0], 16).ok()?;
    let mid = u64::from_str_radix(parts[1], 16).ok()?;
    let hi = u64::from_str_radix(parts[2], 16).ok()?;
    if hi >> 12 != 1 {
        return None;
    }
    let ts = ((hi & 0x0fff) << 48) | (mid << 32) | low;
    let node = parts[4].to_ascii_lowercase();
    let mac = (0..6)
        .map(|i| &node[2 * i..2 * i + 2])
        .collect::<Vec<_>>()
        .join(":");
    Some((ts.checked_sub(UUID_EPOCH_TO_FILETIME_TICKS)?, mac))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection() {
        let mut lnk = LNK_HEADER.to_vec();
        lnk.resize(76, 0);
        assert_eq!(
            detect("a/x.dat", 76, &lnk, &[]),
            Detection::Found(Kind::Lnk)
        );
        let mut scca = vec![30, 0, 0, 0];
        scca.extend_from_slice(b"SCCA");
        assert_eq!(
            detect("a/b", 100, &scca, &[]),
            Detection::Found(Kind::Prefetch)
        );
        scca[0] = 99;
        assert_eq!(detect("a/b", 100, &scca, &[]), Detection::No);
        assert!(matches!(
            detect("a/B.PF", 100, &scca, &[]),
            Detection::Unsupported(_)
        ));
        assert_eq!(
            detect("a/X.EXE-1.pf", 100, b"MAM\x04\x10\0\0\0", &[]),
            Detection::Found(Kind::Prefetch)
        );
        assert_eq!(
            detect("a/x.bin", 100, b"MAM\x04\x10\0\0\0", &[]),
            Detection::No
        );
        let mut v2 = vec![2, 0, 0, 0, 0, 0, 0, 0];
        v2.resize(24, 0);
        v2.extend_from_slice(&5u32.to_le_bytes());
        assert_eq!(
            detect("R/$IABC.txt", 38, &v2, &[]),
            Detection::Found(Kind::RecycleIndex)
        );
        assert!(matches!(
            detect("R/$IABC.txt", 39, &v2, &[]),
            Detection::Unsupported(_)
        ));
        let mut v1 = vec![1, 0, 0, 0, 0, 0, 0, 0];
        v1.resize(64, 0);
        assert_eq!(
            detect("$Ix", 544, &v1, &[]),
            Detection::Found(Kind::RecycleIndex)
        );
        assert_eq!(detect("I/notes.txt", 544, &v1, &[]), Detection::No);
        assert_eq!(
            detect(
                "x/1b4dd67f29cb1962.automaticDestinations-ms",
                9,
                &CFB_SIGNATURE,
                &[]
            ),
            Detection::Found(Kind::AutomaticJumpList)
        );
        assert!(matches!(
            detect("x/1.automaticDestinations-ms", 9, b"nope", &[]),
            Detection::Unsupported(_)
        ));
        assert_eq!(
            detect("x/1.customDestinations-ms", 9, &[2, 0, 0, 0], &[]),
            Detection::Found(Kind::CustomJumpList)
        );
        // a custom jump list caught under Explorer's temporary names
        for name in [
            "x/ABCDEFGHIJ0123456789.temp",
            "x/1.customDestinations-ms~RF1a2b3c.TMP",
        ] {
            assert_eq!(
                detect(name, 100, &[2, 0, 0, 0, 1, 0, 0, 0], &CUSTOM_FOOTER),
                Detection::Found(Kind::CustomJumpList)
            );
        }
        // the header alone, the footer alone, or too short to hold both: no
        assert_eq!(
            detect("x/a.temp", 100, &[2, 0, 0, 0], &[0, 0, 0, 0]),
            Detection::No
        );
        assert_eq!(
            detect("x/a.temp", 100, &[3, 0, 0, 0], &CUSTOM_FOOTER),
            Detection::No
        );
        assert_eq!(
            detect("x/a.temp", 8, &[2, 0, 0, 0], &CUSTOM_FOOTER),
            Detection::No
        );
    }

    #[test]
    fn jump_list_copy_groups() {
        let rels = [
            "U/a/JumpLists/CustomDestinations/1.customDestinations-ms",
            "U/a/JumpLists/CustomDestinations/2.customDestinations-ms",
            "U/a/JumpLists/CustomDestinations/ABCDEFGHIJ0123456789.temp",
            "U/a/JumpLists/CustomDestinations/1.customDestinations-ms~RF1a2b3c.TMP",
            "U/a/RecentItems/CustomDestinations/1.customDestinations-ms",
            "U/a/RecentItems/AutomaticDestinations/9.automaticDestinations-ms",
            "U/a/JumpLists/AutomaticDestinations/9.automaticDestinations-ms",
            // a folder with no temporary file: its lists are not grouped
            "U/b/Recent/CustomDestinations/1.customDestinations-ms",
            "U/b/Recent/CustomDestinations/2.customDestinations-ms",
            // another user's list of the same application
            "U/c/Recent/AutomaticDestinations/9.automaticDestinations-ms",
            "U/a/JumpLists/other.txt",
        ];
        let g = jump_list_groups(&rels);
        assert_eq!(g, vec![vec![0, 1, 4, 3, 2], vec![6, 5]]);
        // a temporary file copies any file in its folder; a finished list
        // copies only the same name in a sibling folder
        assert_eq!(
            jump_list_copy_of(rels[1], rels[2]),
            Some(JumpListCopy::Temporary)
        );
        assert_eq!(
            jump_list_copy_of(rels[2], rels[3]),
            Some(JumpListCopy::Temporary)
        );
        assert_eq!(
            jump_list_copy_of(rels[0], rels[4]),
            Some(JumpListCopy::SiblingFolder)
        );
        assert_eq!(jump_list_copy_of(rels[0], rels[1]), None);
        assert_eq!(jump_list_copy_of(rels[2], rels[0]), None);
        assert_eq!(jump_list_copy_of(rels[2], rels[2]), None);
        assert_eq!(jump_list_copy_of(rels[4], rels[2]), None);
        assert_eq!(jump_list_copy_of(rels[5], rels[9]), None);
        assert_eq!(jump_list_copy_of(rels[7], rels[8]), None);
    }

    #[test]
    fn uuid_time() {
        // plaso test data example.lnk: droid file 846ee3bb-7039-11de-9d20-001d09fa5a1c
        // has the time Plaso shows as 2009-07-14T05:45:20.5000123Z.
        let (t, mac) = uuid_v1("846ee3bb-7039-11de-9d20-001d09fa5a1c").unwrap();
        assert_eq!(
            crate::timefmt::format_ticks(t as i64).unwrap(),
            "2009-07-14T05:45:20.5000123Z"
        );
        assert_eq!(mac, "00:1d:09:fa:5a:1c");
        assert!(uuid_v1("{c989f572-4deb-4c64-b0d1-dc4959bbff28}").is_none());
        assert!(uuid_v1("x").is_none());
    }
}
