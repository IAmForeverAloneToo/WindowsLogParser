//! Decode one collected `$MFT` file with the `mft` crate and stream timeline
//! events and errors to a sink.
//!
//! Every `$STANDARD_INFORMATION` and `$FILE_NAME` attribute of every record
//! with a `FILE` signature (in use or not) becomes one event per distinct
//! timestamp value, with MACB flags saying which of its four times share that
//! value. Each attribute is emitted once, from the record that physically
//! holds it, and attributed to the file's base record, so no `$ATTRIBUTE_LIST`
//! walk is needed to cover every attribute.
//!
//! The crate turns FILETIMEs into `jiff` timestamps, mapping 0 to 1601-01-01
//! and clamping values past year 9999 (see docs/dependency-proof-mft-registry.md).
//! WLP therefore reads the raw 64-bit FILETIMEs from the attribute value the
//! crate located and bounds-checked, and checks that the crate's own decoding
//! agrees wherever the value is in range.
//!
//! Memory is bounded: records are read one at a time, and full paths come from
//! a directory-path cache bounded by entry count and total bytes (see
//! [`PathResolver`]). Parents that fell out of the cache are read again.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use mft::attribute::header::ResidentialHeader;
use mft::attribute::{MftAttributeContent, MftAttributeType};
use mft::err::Error as MftError;
use mft::{MftEntry, MftParser, MftReference};
use serde::Serialize;

use crate::evtx_source::{error_chain, Sink};
use crate::model::*;
use crate::timefmt::{ticks_from_timestamp, TimeField, TimeStatus};

pub const DECODER: &str = "mft 0.11.0";
pub const DECODER_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index#mft@0.11.0";

/// The root directory's record number on every NTFS volume.
const ROOT_ENTRY: u64 = 5;
/// Directories a path may climb through before it is reported `too_deep`.
/// NTFS paths are at most 32,767 UTF-16 units, so a real path has fewer.
const MAX_DEPTH: usize = 16_384;
/// Directory paths kept per cache generation, and their total bytes.
pub const CACHE_ENTRIES: usize = 32_768;
pub const CACHE_BYTES: usize = 8 << 20;

const SI_FIELD: &str = "$STANDARD_INFORMATION";
const FN_FIELD: &str = "$FILE_NAME";

/// `$MFT` or `%24MFT` (URL-encoded by some collectors), `MFT`, or `*.mft`.
pub fn has_mft_name(rel: &str) -> bool {
    let n = rel.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    n == "$mft" || n == "%24mft" || n == "mft" || n.ends_with(".mft")
}

/// `$MFT` or `%24MFT`: the file system's own name, which collectors keep. A
/// file with this name is decoded even when no record header is readable, so
/// a damaged collected `$MFT` is reported as failed, not skipped. The looser
/// `MFT` and `*.mft` names also need [`has_mft_record_near_start`].
pub fn has_exact_mft_name(rel: &str) -> bool {
    let n = rel.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    n == "$mft" || n == "%24mft"
}

/// The `$MFTMirr` copy of the first records. Decoding it would duplicate
/// events from `$MFT`, so it is reported as unsupported.
pub fn has_mft_mirror_name(rel: &str) -> bool {
    let n = rel.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    n == "$mftmirr" || n == "%24mftmirr"
}

/// The file starts with a `FILE` record header whose update sequence array
/// offset and allocated record size are plausible, so a text file that merely
/// begins with "FILE" is not mistaken for an MFT.
pub fn has_mft_magic(p: &Path) -> io::Result<bool> {
    let b = read_prefix(p, 0x20)?;
    Ok(plausible_header(&b))
}

/// Named like an `$MFT` and, for the looser `MFT` and `*.mft` names, holding
/// a `FILE` record header near its start: the files decoded as `$MFT` by
/// name, and the candidates for pairing a USN journal with its volume's MFT.
pub fn is_named_mft(rel: &str, p: &Path) -> bool {
    has_exact_mft_name(rel) || (has_mft_name(rel) && has_mft_record_near_start(p).unwrap_or(false))
}

/// A plausible `FILE` record header at any 1 KiB boundary in the first
/// 64 KiB, so a `*.mft` export whose first records were wiped is still decoded
/// while a file that only shares the name is reported as unsupported.
pub fn has_mft_record_near_start(p: &Path) -> io::Result<bool> {
    Ok(has_mft_record_in(&read_prefix(p, MFT_PROBE_LEN as usize)?))
}

/// How much of a file [`has_mft_record_in`] looks at.
pub const MFT_PROBE_LEN: u64 = 64 * 1024;

/// [`has_mft_record_near_start`] on bytes already read (the first
/// [`MFT_PROBE_LEN`] bytes of a file).
pub fn has_mft_record_in(b: &[u8]) -> bool {
    const STEP: usize = 1024;
    (0..b.len())
        .step_by(STEP)
        .any(|o| plausible_header(&b[o..]))
}

fn read_prefix(p: &Path, len: usize) -> io::Result<Vec<u8>> {
    let mut b = Vec::with_capacity(len);
    File::open(p)?.take(len as u64).read_to_end(&mut b)?;
    Ok(b)
}

fn plausible_header(b: &[u8]) -> bool {
    if b.len() < 0x20 {
        return false;
    }
    let usa_offset = u16::from_le_bytes([b[4], b[5]]) as u32;
    let allocated = u32::from_le_bytes([b[0x1C], b[0x1D], b[0x1E], b[0x1F]]);
    &b[0..4] == b"FILE"
        && allocated.is_power_of_two()
        && (256..=65536).contains(&allocated)
        && usa_offset >= 0x28
        && usa_offset < allocated
        && usa_offset.is_multiple_of(2)
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MftStats {
    /// Bytes per record, as the decoder determined it from the record headers.
    pub record_size: u32,
    /// Whole records in the file.
    pub records: u64,
    /// Records with a `FILE` signature: in use, not in use, and extension records
    /// (which hold attributes moved out of a base record).
    pub records_in_use: u64,
    pub records_not_in_use: u64,
    pub records_extension: u64,
    /// All-zero records: never used, not an error.
    pub records_never_used: u64,
    /// Records with no signature whose only non-zero bytes are an update
    /// sequence stamp (the first word and the last word of each 512-byte
    /// sector): blank records that hold no attribute data, not an error.
    pub records_blank_stamped: u64,
    /// Records NTFS marked `BAAD`, or whose signature is neither `FILE` nor zero.
    pub records_bad: u64,
    /// Records that could not be read at all.
    pub records_unreadable: u64,
    /// Records whose update sequence (fixup) values did not match: torn writes.
    pub records_fixup_mismatch: u64,
    pub attributes_unreadable: u64,
    pub standard_information_attributes: u64,
    pub file_name_attributes: u64,
    /// Timestamps (of the four per attribute) that are zero or not a usable time.
    pub timestamps_invalid: u64,
    /// Events whose path could not be resolved to the root.
    pub paths_unresolved: u64,
    /// Bytes after the last whole record.
    pub trailing_bytes: u64,
    /// true when the file could not be opened or no record size could be determined
    pub unreadable: bool,
    /// earliest and latest valid event time (FILETIME ticks)
    #[serde(skip)]
    pub first_time: Option<i64>,
    #[serde(skip)]
    pub last_time: Option<i64>,
}

struct Ctx<'a, S: Sink> {
    src: &'a SourceRef,
    sink: &'a mut S,
    stats: MftStats,
}

impl<S: Sink> Ctx<'_, S> {
    fn emit_error(
        &mut self,
        severity: Severity,
        code: &'static str,
        message: String,
        locator: Locator,
    ) -> io::Result<()> {
        let key = error_sort_key(Some(&self.src.relative_path), &locator, code, &message);
        let line = ErrorLine {
            wlp_schema: ERROR_SCHEMA,
            severity,
            stage: "decode",
            code,
            message,
            source: Some(self.src),
            locator,
        };
        let bytes = serde_json::to_vec(&line).map_err(io::Error::other)?;
        self.sink.error(severity, key, bytes)
    }
}

fn record_locator(entry: u64, record_size: u32, sequence: Option<u16>) -> Locator {
    Locator {
        file_offset: Some(entry * record_size as u64),
        mft_entry: Some(entry),
        mft_sequence: sequence,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Times

/// A raw FILETIME as a [`TimeField`]. Zero is "unset"; values above
/// `i64::MAX`, or past year 9999, are invalid. Nothing is clamped.
pub fn time_from_filetime(raw: u64, field: &'static str) -> TimeField {
    if raw > i64::MAX as u64 {
        return TimeField {
            status: TimeStatus::Invalid,
            value: None,
            filetime: None,
            raw: Some(raw.to_string()),
            reason: Some("FILETIME above the signed 64-bit range Windows accepts".into()),
            field,
            local: None,
        };
    }
    TimeField::from_ticks(raw as i64, field)
}

/// The four FILETIMEs in their on-disk order: created, modified, MFT entry
/// modified, accessed.
fn read_times(value: &[u8], at: usize) -> Option<[u64; 4]> {
    let b = value.get(at..at + 32)?;
    let q = |i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
    Some([q(0), q(1), q(2), q(3)])
}

/// Groups the four times by value, in MACB order (Modified, Accessed,
/// Changed = MFT entry modified, Born = created). Returns (raw, "M.C.", names).
fn macb_groups(t: [u64; 4]) -> Vec<(u64, String, Vec<&'static str>)> {
    // index into the on-disk order for M, A, C, B
    const ORDER: [(usize, char, &str); 4] = [
        (1, 'M', "modified"),
        (3, 'A', "accessed"),
        (2, 'C', "entry_modified"),
        (0, 'B', "created"),
    ];
    let mut out: Vec<(u64, String, Vec<&'static str>)> = Vec::new();
    for (pos, _, _) in ORDER {
        let v = t[pos];
        if out.iter().any(|g| g.0 == v) {
            continue;
        }
        let mut s = String::with_capacity(4);
        let mut names = Vec::new();
        for (p, c, n) in ORDER {
            if t[p] == v {
                s.push(c);
                names.push(n);
            } else {
                s.push('.');
            }
        }
        out.push((v, s, names));
    }
    out
}

/// The crate's decoding of a FILETIME, as ticks. Only compared for values
/// WLP shows as valid; the crate maps 0 and out-of-range values to sentinels.
fn crate_ticks(ts: &jiff::Timestamp) -> i64 {
    ticks_from_timestamp(*ts)
}

// ---------------------------------------------------------------------------
// Names

#[derive(Debug, Clone)]
struct Name {
    text: String,
    /// The UTF-16 held unpaired surrogates, shown as U+FFFD in `text`.
    lossy: bool,
    raw_hex: Option<String>,
    namespace: u8,
    parent: MftReference,
}

fn namespace_str(ns: u8) -> &'static str {
    match ns {
        0 => "POSIX",
        1 => "Win32",
        2 => "DOS",
        3 => "Win32AndDos",
        _ => "unknown",
    }
}

fn decode_utf16le(b: &[u8]) -> (String, bool) {
    let units = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut lossy = false;
    let s = char::decode_utf16(units)
        .map(|r| {
            r.unwrap_or_else(|_| {
                lossy = true;
                char::REPLACEMENT_CHARACTER
            })
        })
        .collect();
    (s, lossy)
}

/// The name in a `$FILE_NAME` value (already validated by the crate).
fn name_from_value(value: &[u8]) -> Option<Name> {
    let len = *value.get(0x40)? as usize;
    let ns = *value.get(0x41)?;
    let raw = value.get(0x42..0x42 + 2 * len)?;
    let parent_raw = u64::from_le_bytes(value.get(0..8)?.try_into().ok()?);
    let (text, lossy) = decode_utf16le(raw);
    Some(Name {
        text,
        lossy,
        raw_hex: lossy.then(|| crate::discover::hex(raw)),
        namespace: ns,
        parent: MftReference {
            entry: parent_raw & 0x0000_FFFF_FFFF_FFFF,
            sequence: (parent_raw >> 48) as u16,
        },
    })
}

/// Rank for picking a file's primary name: Win32 or Win32AndDos first, then
/// POSIX, then DOS (8.3).
fn name_rank(ns: u8) -> u8 {
    match ns {
        1 | 3 => 0,
        0 => 1,
        2 => 2,
        _ => 3,
    }
}

/// The record's own `$FILE_NAME` names, in attribute order. Attributes that do
/// not parse are skipped here; the main pass reports them.
fn record_names(entry: &MftEntry) -> Vec<Name> {
    let mut out = Vec::new();
    for (h, rec) in entry
        .iter_attribute_records_matching(Some(vec![MftAttributeType::FileName]))
        .filter_map(Result::ok)
    {
        if let ResidentialHeader::Resident(r) = &h.residential_header {
            if MftAttributeContent::from_record(rec, &h).is_err() {
                continue;
            }
            if let Some(n) = r.value(rec).ok().and_then(name_from_value) {
                out.push(n);
            }
        }
    }
    out
}

fn best_of(names: Vec<Name>) -> Option<Name> {
    let mut best: Option<Name> = None;
    for n in names {
        if best
            .as_ref()
            .is_none_or(|b| name_rank(n.namespace) < name_rank(b.namespace))
        {
            best = Some(n);
        }
    }
    best
}

/// The file's primary name: the best name in the base record, or, when the base
/// record holds only a DOS name or none and has an `$ATTRIBUTE_LIST`, the best
/// name across its extension records too.
fn primary_name<R: io::Read + io::Seek>(p: &mut MftParser<R>, entry: &MftEntry) -> Option<Name> {
    let own = best_of(record_names(entry));
    if own.as_ref().is_some_and(|n| name_rank(n.namespace) < 2) {
        return own;
    }
    let ext = p.get_extension_entries(entry);
    if ext.is_empty() {
        return own;
    }
    let mut all = own.into_iter().collect::<Vec<_>>();
    for e in &ext {
        all.extend(record_names(e));
    }
    best_of(all)
}

// ---------------------------------------------------------------------------
// Paths

/// Whether a reference with `sequence` points at a record with this sequence
/// and allocation. Windows increments a record's sequence number when it frees
/// it (skipping 0), so a reference to a deleted file is one behind its freed
/// record. Sequence 0 in a reference is not checked. Same rule as the `mft`
/// crate's own resolver.
fn referenced(sequence: u16, record_seq: u16, allocated: bool) -> bool {
    let after_free = match sequence.wrapping_add(1) {
        0 => 1,
        n => n,
    };
    sequence == 0 || sequence == record_seq || (!allocated && after_free == record_seq)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PathStatus {
    Resolved,
    /// A parent's record now holds another file (sequence number differs).
    ParentReused,
    /// A parent's record could not be read.
    ParentUnreadable,
    /// A parent's record is not a directory.
    ParentNotDirectory,
    /// A parent directory has no readable `$FILE_NAME`.
    ParentNameUnavailable,
    /// The parent chain loops.
    Loop,
    /// The parent chain is deeper than any real path.
    TooDeep,
    /// The file itself has no `$FILE_NAME` (NTFS's reserved records 12 to 23,
    /// or a damaged record); the path names the record instead.
    NoName,
}

impl PathStatus {
    fn cacheable(self) -> bool {
        !matches!(self, PathStatus::Loop | PathStatus::TooDeep)
    }
}

#[derive(Clone)]
struct DirPath {
    /// The directory record's sequence and allocation, which references to it
    /// are checked against; `None` when the record could not be read.
    generation: Option<(u16, bool)>,
    is_dir: bool,
    /// Path of the directory, `""` for the root; or the unresolved form.
    path: String,
    status: PathStatus,
    lossy: bool,
}

/// Resolves directory references to volume-rooted paths (`\Users\alice`) by
/// reading parent records on demand. Two cache generations bounded by entry
/// count and bytes: when the young one is full it replaces the old one, so a
/// directory still in use survives one rotation. Results are a pure function
/// of the MFT (loop and depth results are never cached), so the cache only
/// changes speed, never output.
pub struct PathResolver {
    young: HashMap<u64, DirPath>,
    old: HashMap<u64, DirPath>,
    young_bytes: usize,
    /// Named directories whose path continues upward, as `read_dir` found
    /// them, so a walk that cannot be cached (a loop, or deeper than any real
    /// path) does not parse the same records again. Same bounds as the paths.
    links: TwoGen<Link>,
    max_entries: usize,
    max_bytes: usize,
}

/// A named directory: its parent reference, its name, and its own sequence
/// number and allocation.
#[derive(Clone)]
struct Link {
    parent: MftReference,
    name: String,
    lossy: bool,
    generation: (u16, bool),
}

/// A two-generation cache: when the young map is full it becomes the old
/// one, and the previous old one is dropped. Memory stays under about twice
/// the limits; what is kept never changes a result, only how often a record
/// is read again.
struct TwoGen<V> {
    young: HashMap<u64, V>,
    old: HashMap<u64, V>,
    young_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl<V: Clone> TwoGen<V> {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        TwoGen {
            young: HashMap::new(),
            old: HashMap::new(),
            young_bytes: 0,
            max_entries: max_entries.max(1),
            max_bytes,
        }
    }

    fn get(&mut self, k: u64, weight: impl Fn(&V) -> usize) -> Option<V> {
        if let Some(v) = self.young.get(&k) {
            return Some(v.clone());
        }
        let v = self.old.remove(&k)?;
        self.put(k, v.clone(), weight(&v));
        Some(v)
    }

    fn put(&mut self, k: u64, v: V, weight: usize) {
        if self.young.len() >= self.max_entries || self.young_bytes >= self.max_bytes {
            self.old = std::mem::take(&mut self.young);
            self.young_bytes = 0;
        }
        self.young_bytes += weight;
        self.young.insert(k, v);
    }
}

pub struct Resolved {
    pub path: String,
    pub status: PathStatus,
    pub lossy: bool,
}

impl PathResolver {
    pub fn new(max_entries: usize, max_bytes: usize) -> PathResolver {
        PathResolver {
            young: HashMap::new(),
            old: HashMap::new(),
            young_bytes: 0,
            links: TwoGen::new(max_entries, max_bytes),
            max_entries: max_entries.max(1),
            max_bytes,
        }
    }

    fn get(&mut self, entry: u64) -> Option<DirPath> {
        if let Some(d) = self.young.get(&entry) {
            return Some(d.clone());
        }
        let d = self.old.remove(&entry)?;
        self.put(entry, d.clone());
        Some(d)
    }

    fn put(&mut self, entry: u64, d: DirPath) {
        if !d.status.cacheable() {
            return;
        }
        if self.young.len() >= self.max_entries || self.young_bytes >= self.max_bytes {
            self.old = std::mem::take(&mut self.young);
            self.young_bytes = 0;
        }
        self.young_bytes += d.path.len() + 64;
        self.young.insert(entry, d);
    }

    /// Path of the file named `name` in the directory `parent` refers to.
    pub fn file_path<R: io::Read + io::Seek>(
        &mut self,
        p: &mut MftParser<R>,
        parent: MftReference,
        name: &str,
    ) -> Resolved {
        let d = self.dir_path(p, parent);
        Resolved {
            path: format!("{}\\{}", d.path, name),
            status: d.status,
            lossy: d.lossy,
        }
    }

    /// The directory `r` refers to, or why it cannot be resolved.
    fn dir_path<R: io::Read + io::Seek>(
        &mut self,
        p: &mut MftParser<R>,
        r: MftReference,
    ) -> DirPath {
        // Walk up until a cached or terminal directory; then build paths down.
        // chain: (entry, generation, name text, lossy)
        let mut chain: Vec<(u64, (u16, bool), String, bool)> = Vec::new();
        // The entries walked so far, for loop detection in constant time per
        // hop (a linear scan of `chain` is quadratic on a crafted deep chain).
        let mut on_chain: HashSet<u64> = HashSet::new();
        let mut cur = r;
        let (mut prefix, status, mut lossy) = loop {
            if chain.len() >= MAX_DEPTH {
                break (unresolved(cur), PathStatus::TooDeep, false);
            }
            if !on_chain.insert(cur.entry) {
                break (unresolved(cur), PathStatus::Loop, false);
            }
            let info = match self.get(cur.entry) {
                Some(d) => d,
                None => {
                    // Ok: a named directory whose parent must be resolved
                    // first. Err: a terminal answer from `read_dir`.
                    let link = match self.links.get(cur.entry, link_weight) {
                        Some(l) => Ok(l),
                        None => match self.read_dir(p, cur.entry) {
                            Ok(d) => Err(d),
                            Err((parent, name, gen)) => {
                                let l = Link {
                                    parent,
                                    name: name.text,
                                    lossy: name.lossy,
                                    generation: gen,
                                };
                                self.links.put(cur.entry, l.clone(), link_weight(&l));
                                Ok(l)
                            }
                        },
                    };
                    match link {
                        Err(d) => d,
                        Ok(link) => {
                            let gen = link.generation;
                            if !referenced(cur.sequence, gen.0, gen.1) {
                                break (unresolved(cur), PathStatus::ParentReused, false);
                            }
                            let parent = link.parent;
                            chain.push((cur.entry, gen, link.name, link.lossy));
                            if parent.entry == cur.entry {
                                break (unresolved(parent), PathStatus::Loop, false);
                            }
                            cur = parent;
                            continue;
                        }
                    }
                }
            };
            // A cached or terminal directory.
            match info.generation {
                None => break (unresolved(cur), PathStatus::ParentUnreadable, false),
                Some((seq, alloc)) if !referenced(cur.sequence, seq, alloc) => {
                    break (unresolved(cur), PathStatus::ParentReused, false)
                }
                _ => {}
            }
            if !info.is_dir {
                break (unresolved(cur), PathStatus::ParentNotDirectory, false);
            }
            break (info.path.clone(), info.status, info.lossy);
        };
        // Build down, caching each directory on the way.
        while let Some((entry, gen, name, l)) = chain.pop() {
            prefix.push('\\');
            prefix.push_str(&name);
            lossy |= l;
            self.put(
                entry,
                DirPath {
                    generation: Some(gen),
                    is_dir: true,
                    path: prefix.clone(),
                    status,
                    lossy,
                },
            );
        }
        DirPath {
            generation: None,
            is_dir: true,
            path: prefix,
            status,
            lossy,
        }
    }

    /// Read a directory record. `Ok` for a terminal answer (root, unreadable,
    /// not a directory, no name), cached; `Err` with the parent reference and
    /// name for a directory whose path continues upward.
    #[allow(clippy::type_complexity)]
    fn read_dir<R: io::Read + io::Seek>(
        &mut self,
        p: &mut MftParser<R>,
        entry: u64,
    ) -> Result<DirPath, (MftReference, Name, (u16, bool))> {
        let e = match p.get_entry(entry) {
            Ok(e) if e.header.is_valid() => e,
            _ => {
                let d = DirPath {
                    generation: None,
                    is_dir: false,
                    path: String::new(),
                    status: PathStatus::ParentUnreadable,
                    lossy: false,
                };
                self.put(entry, d.clone());
                return Ok(d);
            }
        };
        let gen = (e.header.sequence, e.is_allocated());
        let is_dir = e.is_dir();
        if entry == ROOT_ENTRY {
            let d = DirPath {
                generation: Some(gen),
                is_dir,
                path: String::new(),
                status: PathStatus::Resolved,
                lossy: false,
            };
            self.put(entry, d.clone());
            return Ok(d);
        }
        if !is_dir {
            let d = DirPath {
                generation: Some(gen),
                is_dir,
                path: String::new(),
                status: PathStatus::ParentNotDirectory,
                lossy: false,
            };
            self.put(entry, d.clone());
            return Ok(d);
        }
        match primary_name(p, &e) {
            None => {
                let r = MftReference {
                    entry,
                    sequence: gen.0,
                };
                let d = DirPath {
                    generation: Some(gen),
                    is_dir,
                    path: unresolved(r),
                    status: PathStatus::ParentNameUnavailable,
                    lossy: false,
                };
                self.put(entry, d.clone());
                Ok(d)
            }
            Some(n) => Err((n.parent, n, gen)),
        }
    }
}

fn link_weight(l: &Link) -> usize {
    l.name.len() + 64
}

fn unresolved(r: MftReference) -> String {
    format!("<unresolved:{}-{}>", r.entry, r.sequence)
}

// ---------------------------------------------------------------------------
// Events

#[derive(Serialize)]
struct RecordRef {
    entry: u64,
    sequence: u16,
    /// false for an extension record holding attributes of `locator.mft_entry`
    is_base: bool,
}

#[derive(Serialize)]
struct ParentRef {
    entry: u64,
    sequence: u16,
}

#[derive(Serialize)]
struct MftEventBody<'a> {
    /// `$STANDARD_INFORMATION` or `$FILE_NAME`
    attribute: &'static str,
    attribute_instance: u16,
    /// Which of the attribute's four times have this value: M (modified),
    /// A (accessed), C (MFT entry changed), B (born/created); `.` for the others.
    macb: &'a str,
    timestamps: &'a [&'static str],
    /// Volume-rooted path, `\`-separated. For `$FILE_NAME`, the path under this
    /// name; for `$STANDARD_INFORMATION`, under the file's primary name.
    path: &'a str,
    path_status: PathStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    namespace: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent: Option<ParentRef>,
    in_use: bool,
    is_directory: bool,
    /// The record that holds this attribute.
    record: RecordRef,
    /// File attribute flags (FILE_ATTRIBUTE_*), as stored in this attribute.
    file_attributes: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    logical_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allocated_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    usn: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    security_id: Option<u32>,
    link_count: u16,
    /// $LogFile sequence number of the record's last change.
    lsn: u64,
}

#[derive(Serialize)]
struct MftEventLine<'a> {
    wlp_schema: &'static str,
    time: TimeField,
    source: &'a SourceRef,
    locator: Locator,
    event: MftEventBody<'a>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

/// Decode `path` (already identified as an MFT).
pub fn process<S: Sink>(path: &Path, src: &SourceRef, sink: &mut S) -> io::Result<MftStats> {
    process_with_cache(path, src, sink, CACHE_ENTRIES, CACHE_BYTES)
}

/// [`process`] with a given path-cache bound (tests use a tiny one to show
/// the cache changes nothing but speed).
pub fn process_with_cache<S: Sink>(
    path: &Path,
    src: &SourceRef,
    sink: &mut S,
    cache_entries: usize,
    cache_bytes: usize,
) -> io::Result<MftStats> {
    let mut ctx = Ctx {
        src,
        sink,
        stats: MftStats::default(),
    };
    let file_len = match fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) => {
            ctx.stats.unreadable = true;
            ctx.emit_error(
                Severity::Error,
                "mft.open_failed",
                e.to_string(),
                Locator::default(),
            )?;
            return Ok(ctx.stats);
        }
    };
    let mut p = match MftParser::from_path(path) {
        Ok(p) => p,
        Err(e) => {
            ctx.stats.unreadable = true;
            ctx.emit_error(
                Severity::Error,
                "mft.unreadable",
                format!("no record size could be determined: {}", error_chain(&e)),
                Locator {
                    file_offset: Some(0),
                    ..Default::default()
                },
            )?;
            return Ok(ctx.stats);
        }
    };
    let n = p.get_entry_count();
    // The parser reads whole records of its record size; the first one it can
    // read tells us that size.
    let record_size = (0..n.min(64))
        .find_map(|i| p.get_entry(i).ok().map(|e| e.data.len() as u32))
        .unwrap_or(0);
    if record_size == 0 {
        ctx.stats.unreadable = true;
        ctx.emit_error(
            Severity::Error,
            "mft.unreadable",
            "none of the first records could be read".into(),
            Locator {
                file_offset: Some(0),
                ..Default::default()
            },
        )?;
        return Ok(ctx.stats);
    }
    ctx.stats.record_size = record_size;
    ctx.stats.records = n;
    let mut resolver = PathResolver::new(cache_entries, cache_bytes);

    for i in 0..n {
        let entry = match p.get_entry(i) {
            Ok(e) => e,
            Err(e) => {
                let (code, msg) = match &e {
                    MftError::InvalidEntrySignature { .. }
                        if read_record(path, i, record_size).is_some_and(|b| blank_stamped(&b)) =>
                    {
                        ctx.stats.records_blank_stamped += 1;
                        continue;
                    }
                    MftError::InvalidEntrySignature { bad_sig } => {
                        ctx.stats.records_bad += 1;
                        (
                            "mft.record_bad_signature",
                            format!(
                                "record signature {} is neither FILE nor zero",
                                crate::discover::hex(bad_sig)
                            ),
                        )
                    }
                    _ => {
                        ctx.stats.records_unreadable += 1;
                        ("mft.record_unreadable", error_chain(&e))
                    }
                };
                ctx.emit_error(
                    Severity::Error,
                    code,
                    msg,
                    record_locator(i, record_size, None),
                )?;
                continue;
            }
        };
        match &entry.header.signature {
            b"FILE" => {}
            b"BAAD" => {
                ctx.stats.records_bad += 1;
                ctx.emit_error(
                    Severity::Error,
                    "mft.record_marked_bad",
                    "record signature BAAD: NTFS found a multi-sector transfer error in it".into(),
                    record_locator(i, record_size, None),
                )?;
                continue;
            }
            _ => {
                // zero signature
                if entry.data.iter().all(|&b| b == 0) {
                    ctx.stats.records_never_used += 1;
                } else if blank_stamped(&entry.data) {
                    ctx.stats.records_blank_stamped += 1;
                } else {
                    ctx.stats.records_bad += 1;
                    ctx.emit_error(
                        Severity::Error,
                        "mft.record_bad_signature",
                        "record signature is zero but the record holds data".into(),
                        record_locator(i, record_size, None),
                    )?;
                }
                continue;
            }
        }
        record(&mut ctx, &mut p, &mut resolver, &entry, i, record_size)?;
    }
    let trailing = file_len - n * record_size as u64;
    if trailing > 0 {
        ctx.stats.trailing_bytes = trailing;
        ctx.emit_error(
            Severity::Error,
            "mft.trailing_partial_record",
            format!(
                "{trailing} byte(s) after the last whole {record_size}-byte record: a partial record (truncated file?) that cannot be decoded"
            ),
            Locator {
                file_offset: Some(n * record_size as u64),
                mft_entry: Some(n),
                ..Default::default()
            },
        )?;
    }
    Ok(ctx.stats)
}

/// The raw bytes of record `i`, for a record the decoder rejected.
fn read_record(path: &Path, i: u64, record_size: u32) -> Option<Vec<u8>> {
    use std::io::{Seek, SeekFrom};
    let mut f = File::open(path).ok()?;
    f.seek(SeekFrom::Start(i * record_size as u64)).ok()?;
    let mut b = vec![0u8; record_size as usize];
    f.read_exact(&mut b).ok()?;
    Some(b)
}

/// Every non-zero byte is in the first word or in the last word of a 512-byte
/// stride (where NTFS stamps the update sequence number).
fn blank_stamped(b: &[u8]) -> bool {
    b.iter()
        .enumerate()
        .all(|(i, &x)| x == 0 || i < 2 || i % 512 >= 510)
}

fn record<S: Sink, R: io::Read + io::Seek>(
    ctx: &mut Ctx<'_, S>,
    p: &mut MftParser<R>,
    resolver: &mut PathResolver,
    entry: &MftEntry,
    i: u64,
    record_size: u32,
) -> io::Result<()> {
    let h = &entry.header;
    let is_base = h.is_base_record();
    let in_use = entry.is_allocated();
    let is_dir = entry.is_dir();
    if !is_base {
        ctx.stats.records_extension += 1;
    } else if in_use {
        ctx.stats.records_in_use += 1;
    } else {
        ctx.stats.records_not_in_use += 1;
    }
    let (owner, owner_seq) = if is_base {
        (i, h.sequence)
    } else {
        (h.base_reference.entry, h.base_reference.sequence)
    };
    let rec_loc = record_locator(i, record_size, Some(h.sequence));
    let mut notes: Vec<String> = Vec::new();
    if entry.valid_fixup == Some(false) {
        ctx.stats.records_fixup_mismatch += 1;
        let msg = "update sequence (fixup) values do not match: a sector of this record was not written with the rest (torn write); its attributes are still decoded and carry a note".to_string();
        notes.push(
            "record fixup mismatch: sectors of this record may be from different writes".into(),
        );
        ctx.emit_error(Severity::Warning, "mft.fixup_mismatch", msg, rec_loc)?;
    }
    if !is_base {
        notes.push(format!(
            "attribute held in extension record {i} of base record {owner}"
        ));
    }
    // The $SI path is the file's primary name, computed once per record.
    let mut si_path: Option<Resolved> = None;

    for item in entry.iter_attribute_records_matching(None) {
        let (ah, rec) = match item {
            Ok(x) => x,
            Err(e) => {
                ctx.stats.attributes_unreadable += 1;
                ctx.emit_error(
                    Severity::Error,
                    "mft.attribute_unreadable",
                    format!("attribute header: {}", error_chain(&e)),
                    rec_loc,
                )?;
                continue;
            }
        };
        let tc = ah.type_code.clone() as u32;
        let attr_name = match tc {
            0x10 => SI_FIELD,
            0x30 => FN_FIELD,
            _ => continue,
        };
        let attr_off = ah.start_offset;
        let resident = match &ah.residential_header {
            ResidentialHeader::Resident(r) => r,
            ResidentialHeader::NonResident(_) => {
                ctx.stats.attributes_unreadable += 1;
                ctx.emit_error(
                    Severity::Error,
                    "mft.attribute_unreadable",
                    format!("{attr_name} at record offset {attr_off} is non-resident, which NTFS never writes; not decoded"),
                    rec_loc,
                )?;
                continue;
            }
        };
        let parsed = match MftAttributeContent::from_record(rec, &ah) {
            Ok(c) => c,
            Err(e) => {
                ctx.stats.attributes_unreadable += 1;
                ctx.emit_error(
                    Severity::Error,
                    "mft.attribute_unreadable",
                    format!(
                        "{attr_name} at record offset {attr_off}: {}",
                        error_chain(&e)
                    ),
                    rec_loc,
                )?;
                continue;
            }
        };
        let value = match resident.value(rec) {
            Ok(v) => v,
            Err(e) => {
                ctx.stats.attributes_unreadable += 1;
                ctx.emit_error(
                    Severity::Error,
                    "mft.attribute_unreadable",
                    format!(
                        "{attr_name} at record offset {attr_off}: value: {}",
                        error_chain(&e)
                    ),
                    rec_loc,
                )?;
                continue;
            }
        };
        let mut ev_notes = notes.clone();
        let (times, crate_times, body_extra) = match &parsed {
            MftAttributeContent::AttrX10(si) => {
                ctx.stats.standard_information_attributes += 1;
                let t = read_times(value, 0);
                let ct = [si.created, si.modified, si.mft_modified, si.accessed];
                let resolved = match si_path.take() {
                    Some(r) => r,
                    None => match primary_name(p, entry) {
                        Some(n) if i == ROOT_ENTRY && n.parent.entry == ROOT_ENTRY => Resolved {
                            path: "\\".into(),
                            status: PathStatus::Resolved,
                            lossy: n.lossy,
                        },
                        Some(n) => {
                            let mut r = resolver.file_path(p, n.parent, &n.text);
                            r.lossy |= n.lossy;
                            r
                        }
                        None => Resolved {
                            path: format!("<no name:{owner}-{owner_seq}>"),
                            status: PathStatus::NoName,
                            lossy: false,
                        },
                    },
                };
                let extra = Extra {
                    name: None,
                    namespace: None,
                    parent: None,
                    flags: si.file_flags.bits(),
                    logical: None,
                    allocated: None,
                    usn: Some(si.usn),
                    security_id: Some(si.security_id),
                    path: resolved.path.clone(),
                    status: resolved.status,
                    lossy: resolved.lossy,
                    name_hex: None,
                };
                si_path = Some(resolved);
                (t, ct, extra)
            }
            MftAttributeContent::AttrX30(f) => {
                ctx.stats.file_name_attributes += 1;
                let t = read_times(value, 8);
                let ct = [f.created, f.modified, f.mft_modified, f.accessed];
                let name = match name_from_value(value) {
                    Some(n) => n,
                    None => {
                        ctx.stats.attributes_unreadable += 1;
                        ctx.emit_error(
                            Severity::Error,
                            "mft.attribute_unreadable",
                            format!(
                                "{attr_name} at record offset {attr_off}: name runs past the value"
                            ),
                            rec_loc,
                        )?;
                        continue;
                    }
                };
                let resolved = if owner == ROOT_ENTRY && name.parent.entry == ROOT_ENTRY {
                    Resolved {
                        path: "\\".into(),
                        status: PathStatus::Resolved,
                        lossy: false,
                    }
                } else {
                    resolver.file_path(p, name.parent, &name.text)
                };
                let extra = Extra {
                    namespace: Some(namespace_str(name.namespace)),
                    parent: Some(ParentRef {
                        entry: name.parent.entry,
                        sequence: name.parent.sequence,
                    }),
                    flags: f.flags.bits(),
                    logical: Some(f.logical_size),
                    allocated: Some(f.physical_size),
                    usn: None,
                    security_id: None,
                    path: resolved.path,
                    status: resolved.status,
                    lossy: resolved.lossy || name.lossy,
                    name_hex: name.raw_hex.clone(),
                    name: Some(name.text),
                };
                (t, ct, extra)
            }
            _ => continue,
        };
        let Some(times) = times else {
            ctx.stats.attributes_unreadable += 1;
            ctx.emit_error(
                Severity::Error,
                "mft.attribute_unreadable",
                format!(
                    "{attr_name} at record offset {attr_off}: value too short for its timestamps"
                ),
                rec_loc,
            )?;
            continue;
        };
        // The crate's decoding must agree with the raw value wherever it is in range.
        for (k, raw) in times.iter().enumerate() {
            let tf = time_from_filetime(*raw, attr_name);
            if tf.status == TimeStatus::Valid && crate_ticks(&crate_times[k]) != *raw as i64 {
                ctx.emit_error(
                    Severity::Error,
                    "mft.decoder_disagreement",
                    format!(
                        "{attr_name} at record offset {attr_off}: raw FILETIME {raw} but the decoder read {}",
                        crate_ticks(&crate_times[k])
                    ),
                    rec_loc,
                )?;
            }
        }
        if body_extra.status == PathStatus::NoName {
            ev_notes.push("the file has no $FILE_NAME; the path names its record".into());
        } else if body_extra.status != PathStatus::Resolved {
            ev_notes.push(format!(
                "path not resolved to the root ({}); the part in <> is the unresolved parent reference",
                serde_json::to_value(body_extra.status)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default()
            ));
        }
        if body_extra.lossy {
            ev_notes.push(
                "a name in the path holds unpaired UTF-16 surrogates, shown as U+FFFD".into(),
            );
        }
        let groups = macb_groups(times);
        for (gi, (raw, macb, names)) in groups.iter().enumerate() {
            let time = time_from_filetime(*raw, attr_name);
            if time.status == TimeStatus::Valid {
                let t = time.filetime.unwrap();
                ctx.stats.first_time = Some(ctx.stats.first_time.map_or(t, |f| f.min(t)));
                ctx.stats.last_time = Some(ctx.stats.last_time.map_or(t, |l| l.max(t)));
            } else {
                ctx.stats.timestamps_invalid += names.len() as u64;
            }
            if body_extra.status != PathStatus::Resolved {
                ctx.stats.paths_unresolved += 1;
            }
            let mut key =
                event_sort_key(&time, &ctx.src.relative_path, rec_loc.file_offset.unwrap());
            key.extend_from_slice(&(attr_off as u32).to_be_bytes());
            key.push(gi as u8);
            let mut n = ev_notes.clone();
            if let Some(hx) = &body_extra.name_hex {
                n.push(format!("name as stored (UTF-16LE hex): {hx}"));
            }
            let line = MftEventLine {
                wlp_schema: EVENT_SCHEMA,
                time,
                source: ctx.src,
                locator: Locator {
                    file_offset: rec_loc.file_offset,
                    mft_entry: Some(owner),
                    mft_sequence: Some(owner_seq),
                    ..Default::default()
                },
                event: MftEventBody {
                    attribute: attr_name,
                    attribute_instance: ah.instance,
                    macb,
                    timestamps: names,
                    path: &body_extra.path,
                    path_status: body_extra.status,
                    name: body_extra.name.as_deref(),
                    namespace: body_extra.namespace,
                    parent: body_extra.parent.as_ref().map(|p| ParentRef {
                        entry: p.entry,
                        sequence: p.sequence,
                    }),
                    in_use,
                    is_directory: is_dir,
                    record: RecordRef {
                        entry: i,
                        sequence: h.sequence,
                        is_base,
                    },
                    file_attributes: body_extra.flags,
                    logical_size: body_extra.logical,
                    allocated_size: body_extra.allocated,
                    usn: body_extra.usn,
                    security_id: body_extra.security_id,
                    link_count: h.hard_link_count,
                    lsn: h.metadata_transaction_journal,
                },
                notes: n,
            };
            let bytes = serde_json::to_vec(&line).map_err(io::Error::other)?;
            ctx.sink.event(key, bytes)?;
        }
    }
    Ok(())
}

struct Extra {
    name: Option<String>,
    namespace: Option<&'static str>,
    parent: Option<ParentRef>,
    flags: u32,
    logical: Option<u64>,
    allocated: Option<u64>,
    usn: Option<u64>,
    security_id: Option<u32>,
    path: String,
    status: PathStatus,
    lossy: bool,
    name_hex: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct VecSink(Vec<(Vec<u8>, Vec<u8>)>, Vec<Vec<u8>>);
    impl Sink for VecSink {
        fn event(&mut self, key: Vec<u8>, line: Vec<u8>) -> io::Result<()> {
            self.0.push((key, line));
            Ok(())
        }
        fn error(&mut self, _: Severity, _: Vec<u8>, line: Vec<u8>) -> io::Result<()> {
            self.1.push(line);
            Ok(())
        }
    }

    fn decode(p: &Path, entries: usize, bytes: usize) -> VecSink {
        let src = SourceRef {
            source_id: "wlp-src-test".into(),
            relative_path: "x".into(),
            evidence_instance: "t".into(),
            artifact: "mft",
        };
        let mut s = VecSink::default();
        process_with_cache(p, &src, &mut s, entries, bytes).unwrap();
        s
    }

    /// A one-entry cache that rotates on every insert gives the same output.
    #[test]
    fn path_cache_bound_changes_nothing() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mft/synth.MFT");
        let a = decode(&p, CACHE_ENTRIES, CACHE_BYTES);
        let b = decode(&p, 1, 0);
        assert_eq!(a.0.len(), 2970);
        assert!(a.0 == b.0 && a.1 == b.1);
    }

    /// The same on the 13,088-record public sample (WLP_SAMPLES).
    #[test]
    #[ignore = "needs the pinned samples (scripts/fetch-samples.sh)"]
    fn path_cache_bound_changes_nothing_on_public_sample() {
        let dir = std::env::var_os("WLP_SAMPLES")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples"));
        let p = dir.join("omerbenamram-mft/samples/MFT");
        assert!(p.is_file(), "samples missing: run scripts/fetch-samples.sh");
        let a = decode(&p, CACHE_ENTRIES, CACHE_BYTES);
        let b = decode(&p, 16, 4096);
        assert_eq!(a.0.len(), 57020);
        assert!(a.0 == b.0 && a.1 == b.1);
    }

    #[test]
    fn macb_grouping() {
        // created, modified, entry modified, accessed
        let g = macb_groups([5, 7, 7, 5]);
        let s: Vec<_> = g.iter().map(|x| (x.0, x.1.as_str())).collect();
        assert_eq!(s, [(7, "M.C."), (5, ".A.B")]);
        let g = macb_groups([1, 1, 1, 1]);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].1, "MACB");
        assert_eq!(
            g[0].2,
            ["modified", "accessed", "entry_modified", "created"]
        );
        assert_eq!(macb_groups([1, 2, 3, 4]).len(), 4);
    }

    #[test]
    fn filetime_edges_are_never_dates() {
        assert_eq!(time_from_filetime(0, "x").status, TimeStatus::Invalid);
        let m = time_from_filetime(u64::MAX, "x");
        assert_eq!(m.status, TimeStatus::Invalid);
        assert_eq!(m.raw.as_deref(), Some("18446744073709551615"));
        let m = time_from_filetime(i64::MAX as u64, "x");
        assert_eq!(m.status, TimeStatus::Invalid);
        let v = time_from_filetime(1, "x");
        assert_eq!(v.value.as_deref(), Some("1601-01-01T00:00:00.0000001Z"));
    }

    #[test]
    fn sequence_rule() {
        assert!(referenced(3, 3, true));
        assert!(!referenced(3, 4, true));
        assert!(referenced(3, 4, false), "freed record bumps the sequence");
        assert!(!referenced(3, 5, false));
        assert!(referenced(0, 9, true));
        assert!(referenced(u16::MAX, 1, false), "wrap skips 0");
    }

    #[test]
    fn names() {
        assert!(has_mft_name("C/$MFT"));
        assert!(has_mft_name("x/%24MFT"));
        assert!(has_mft_name("samples/ntfs1-gen2.MFT"));
        assert!(has_mft_name("MFT"));
        assert!(!has_mft_name("C/$MFTMirr"));
        assert!(has_mft_mirror_name("C/$MFTMirr"));
        let (s, lossy) = decode_utf16le(&[0x41, 0, 0x00, 0xD8, 0x42, 0]);
        assert!(lossy);
        assert_eq!(s, "A\u{FFFD}B");
    }
}
