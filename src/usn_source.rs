//! Decode one collected USN change journal (`$Extend\$UsnJrnl:$J`, usually
//! extracted as a file) with the `sootmark-usn` crate and stream its events
//! and errors to a sink. Records are read in bounded memory (the decoder holds
//! at most 1 MiB of the file); the sparse zeros a collected `$J` starts with
//! are skipped. Every byte run that is neither zeros nor a record, and every
//! record cut short by the end of the file, becomes an error line with its
//! offset and length.
//!
//! Each V2/V3 record becomes one event: its time (FILETIME, full 100 ns
//! precision), reasons, file name, file and parent references, attributes,
//! security id and, when a `$MFT` from the same evidence tree is paired with
//! the journal, the full path. V4 (range tracking) records have no time or
//! name; each becomes an event with a `missing` time and its extents.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::Serialize;
use std::collections::BTreeMap;

use mft::{MftParser, MftReference};

use crate::evtx_source::Sink;
use crate::mft_source::{self, PathResolver, PathStatus};
use crate::model::*;
use crate::timefmt::{TimeField, TimeStatus};

pub const DECODER: &str = "sootmark-usn 0.1.0";
pub const DECODER_SOURCE: &str =
    "registry+https://crates.io sootmark-usn =0.1.0 (sootmark-common 0.3.7)";
/// Paths are resolved by the `$MFT` decoder's own resolver.
pub const PATH_RESOLVER: &str = mft_source::DECODER;

const TIME_FIELD: &str = "USN record TimeStamp";

fn decoded_lower_name(rel: &str) -> String {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name.to_ascii_lowercase()
        .replace("%3a", ":")
        .replace("%24", "$")
}

/// Collected names of a USN journal's `$J` stream, compared after decoding
/// `%3A`/`%24` and ignoring case: `$J` (KAPE's `$Extend\$J`), a bare
/// `$UsnJrnl` (collectors that read the `$J` stream raw and name the copy
/// after the file it came from: the journal is just the `$Max` and `$J`
/// streams, per the libfsntfs NTFS specification, and `$Max` is 32 bytes
/// of metadata, so records can only have come from `$J`), and
/// `$UsnJrnl` joined to `$J` or `J` by `:`, `_`, `.` or `-`
/// (`$UsnJrnl:$J`, Velociraptor's `$UsnJrnl%3A$J`, `$UsnJrnl_$J`).
pub fn is_usn_journal_name(rel: &str) -> bool {
    let n = decoded_lower_name(rel);
    if n == "$j" || n == "$usnjrnl" {
        return true;
    }
    let Some(rest) = n
        .strip_prefix("$usnjrnl")
        .or_else(|| n.strip_prefix("usnjrnl"))
    else {
        return false;
    };
    let mut c = rest.chars();
    matches!(c.next(), Some(':' | '_' | '.' | '-')) && matches!(c.as_str(), "$j" | "j")
}

/// Collected names of the journal's `$Max` control stream (`$Max`,
/// `$UsnJrnl:$Max`, `$UsnJrnl_$Max`, ...). It holds the journal's ID and
/// size limits, no records, so it is reported as unsupported by name.
pub fn is_usn_max_name(rel: &str) -> bool {
    let n = decoded_lower_name(rel);
    if n == "$max" {
        return true;
    }
    let Some(rest) = n
        .strip_prefix("$usnjrnl")
        .or_else(|| n.strip_prefix("usnjrnl"))
    else {
        return false;
    };
    let mut c = rest.chars();
    matches!(c.next(), Some(':' | '_' | '.' | '-')) && matches!(c.as_str(), "$max" | "max")
}

/// The `$MFT` that WLP pairs with a journal: the one `$MFT` in the nearest
/// directory at or above the journal's own (skipping a final `$Extend`, where
/// KAPE and Velociraptor put `$J`). Two or more there is ambiguous: nothing
/// is guessed.
#[derive(Debug, Clone)]
pub enum MftChoice {
    None,
    One {
        rel: String,
        abs: PathBuf,
    },
    Ambiguous(Vec<String>),
    /// The one `$MFT` was found but its bytes could not be obtained (a ZIP
    /// member that cannot be decompressed); `why` says so.
    Unreadable {
        rel: String,
        why: String,
    },
}

/// `mfts` are (relative path, absolute path) of every regular file with an
/// `$MFT` name in the evidence tree.
pub fn choose_mft(journal_rel: &str, mfts: &[(String, PathBuf)]) -> MftChoice {
    let mut dir: Vec<&str> = journal_rel.split('/').collect();
    dir.pop();
    loop {
        let here = dir.join("/");
        let found: Vec<&(String, PathBuf)> = mfts
            .iter()
            .filter(|(r, _)| match r.rsplit_once('/') {
                Some((d, _)) => d == here,
                None => here.is_empty(),
            })
            .collect();
        match found.len() {
            0 => {}
            1 => {
                return MftChoice::One {
                    rel: found[0].0.clone(),
                    abs: found[0].1.clone(),
                }
            }
            _ => return MftChoice::Ambiguous(found.iter().map(|(r, _)| r.clone()).collect()),
        }
        if dir.pop().is_none() {
            return MftChoice::None;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MftPairing {
    /// `paired`, `none`, `ambiguous` or `unreadable`.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relative_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// The `$MFT` changed while WLP was reading it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub changed: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UsnStats {
    pub records_v2: u64,
    pub records_v3: u64,
    pub records_v4: u64,
    /// Bytes before the first record or problem (the sparse start).
    pub leading_zero_bytes: u64,
    pub unreadable_runs: u64,
    pub unreadable_bytes: u64,
    pub truncated_records: u64,
    pub invalid_times: u64,
    pub names_escaped: u64,
    /// `usn - file_offset` of the first record. In a whole `$J` this is 0;
    /// a collector that dropped the sparse start makes it a constant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usn_minus_offset: Option<i128>,
    /// Records whose `usn - file_offset` differs from the first record's.
    pub usn_position_mismatches: u64,
    pub mft: MftPairing,
    /// Events by `usn.path.status`.
    pub path_status: BTreeMap<&'static str, u64>,
    #[serde(skip)]
    pub first_time: Option<i64>,
    #[serde(skip)]
    pub last_time: Option<i64>,
    #[serde(skip)]
    pub unreadable: bool,
}

#[derive(Serialize)]
struct Reference {
    /// MFT entry number (low 48 bits); absent for a non-NTFS (ReFS) 128-bit id.
    #[serde(skip_serializing_if = "Option::is_none")]
    entry: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sequence: Option<u16>,
    /// The reference as recorded: 16 hex digits (V2) or 32 (V3, V4).
    raw: String,
}

fn reference(r: usn::Reference, wide: bool) -> Reference {
    let ntfs = r.is_ntfs();
    Reference {
        entry: ntfs.then(|| r.entry()),
        sequence: ntfs.then(|| r.sequence()),
        raw: if wide {
            format!("0x{:032x}", r.raw())
        } else {
            format!("0x{:016x}", r.raw())
        },
    }
}

#[derive(Serialize)]
struct PathInfo {
    /// `resolved`, a `mft_source::PathStatus`, or `no_mft`, `mft_ambiguous`,
    /// `mft_unreadable`, `not_ntfs_reference`.
    status: &'static str,
    /// Volume-rooted path of the file (parent directory + the record's name).
    #[serde(skip_serializing_if = "Option::is_none")]
    full_path: Option<String>,
    /// Volume-rooted path of the parent directory.
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_path: Option<String>,
    /// Source ID of the `$MFT` the path comes from.
    #[serde(skip_serializing_if = "Option::is_none")]
    mft_source_id: Option<String>,
}

#[derive(Serialize)]
struct Ranges {
    remaining_extents: u32,
    /// `[offset, length]` in bytes of each range of the file written.
    extents: Vec<[u64; 2]>,
}

#[derive(Serialize)]
struct UsnBody {
    record_version: String,
    usn: u64,
    record_length: u32,
    reasons: Vec<&'static str>,
    /// All reason bits as recorded, named or not.
    reason_flags: String,
    source_info: Vec<&'static str>,
    source_info_flags: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_name: Option<String>,
    /// The name held invalid UTF-16, escaped in `file_name` as `\u{d800}`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    file_name_escaped: bool,
    file_reference: Reference,
    parent_reference: Reference,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_attributes: Option<Vec<&'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_attribute_flags: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    security_id: Option<u32>,
    path: PathInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    ranges: Option<Ranges>,
}

#[derive(Serialize)]
struct UsnEventLine<'a> {
    wlp_schema: &'static str,
    time: TimeField,
    source: &'a SourceRef,
    locator: Locator,
    usn: UsnBody,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

struct Ctx<'a, S: Sink> {
    src: &'a SourceRef,
    sink: &'a mut S,
    stats: UsnStats,
}

impl<S: Sink> Ctx<'_, S> {
    fn error(
        &mut self,
        severity: Severity,
        stage: &'static str,
        code: &'static str,
        message: String,
        locator: Locator,
    ) -> io::Result<()> {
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

/// The paired `$MFT`, opened for path resolution with the `$MFT` decoder's
/// own resolver (`mft_source::PathResolver`), so USN and `$MFT` events give a
/// directory the same path.
struct MftPaths {
    parser: MftParser<BufReader<File>>,
    resolver: PathResolver,
}

impl MftPaths {
    /// Fails, with the reason, when the file is not an `$MFT` whose root
    /// directory (record 5) can be read: such an `$MFT` resolves nothing.
    fn open(path: &Path) -> Result<MftPaths, String> {
        let mut parser = MftParser::from_path(path).map_err(|e| e.to_string())?;
        match parser.get_entry(5) {
            Ok(e) if e.header.is_valid() && e.is_dir() && e.is_allocated() => {}
            Ok(_) => return Err("record 5 (the root directory) is not an in-use directory".into()),
            Err(e) => return Err(format!("record 5 (the root directory) cannot be read: {e}")),
        }
        Ok(MftPaths {
            parser,
            resolver: PathResolver::new(mft_source::CACHE_ENTRIES, mft_source::CACHE_BYTES),
        })
    }
}

/// What resolves parent references for this journal.
enum Paths {
    Unavailable(&'static str),
    Mft(Box<MftPaths>, String),
}

/// `usn.path.status` for a resolver result.
fn status_str(s: PathStatus) -> &'static str {
    match s {
        PathStatus::Resolved => "resolved",
        PathStatus::ParentReused => "parent_reused",
        PathStatus::ParentUnreadable => "parent_unreadable",
        PathStatus::ParentNotDirectory => "parent_not_directory",
        PathStatus::ParentNameUnavailable => "parent_name_unavailable",
        PathStatus::Loop => "loop",
        PathStatus::TooDeep => "too_deep",
        // Only for a file's own record without a name; a USN record always
        // names the file, so a lookup by parent never returns it.
        PathStatus::NoName => "no_name",
    }
}

/// Raw FILETIME of a V2 (at +32) or V3 (at +48) record, re-read from the
/// file. Only used for times the decoder reports as not a real time, so the
/// exact recorded value can be shown.
fn raw_filetime(f: &mut File, offset: u64, major: u16) -> Option<u64> {
    let at = offset + if major == 3 { 48 } else { 32 };
    f.seek(SeekFrom::Start(at)).ok()?;
    let mut b = [0u8; 8];
    f.read_exact(&mut b).ok()?;
    Some(u64::from_le_bytes(b))
}

fn hex32(v: u32) -> String {
    format!("0x{v:08x}")
}

/// Decode `path` (named like a `$J`). `mft` is the `$MFT` chosen by
/// [`choose_mft`] and `mft_source` its source ID and SHA-256 when it could
/// be hashed.
pub fn process<S: Sink>(
    path: &Path,
    src: &SourceRef,
    mft: &MftChoice,
    mft_identity: Option<(String, String)>,
    sink: &mut S,
) -> io::Result<UsnStats> {
    let mut ctx = Ctx {
        src,
        sink,
        stats: UsnStats::default(),
    };
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            ctx.stats.unreadable = true;
            ctx.error(
                Severity::Error,
                "read",
                "usn.open_failed",
                e.to_string(),
                Locator::default(),
            )?;
            return Ok(ctx.stats);
        }
    };
    let mut raw_reader = File::open(path).ok();

    // ---- path resolution ----
    let mut paths = match mft {
        MftChoice::None => {
            ctx.stats.mft.status = "none";
            Paths::Unavailable("no_mft")
        }
        MftChoice::Ambiguous(c) => {
            ctx.stats.mft.status = "ambiguous";
            ctx.stats.mft.candidates = c.clone();
            ctx.error(
                Severity::Warning,
                "decode",
                "usn.mft_ambiguous",
                format!(
                    "{} $MFT files are equally close to this journal ({}); paths are not resolved",
                    c.len(),
                    c.join(", ")
                ),
                Locator::default(),
            )?;
            Paths::Unavailable("mft_ambiguous")
        }
        MftChoice::Unreadable { rel, why } => {
            ctx.stats.mft.relative_path = Some(rel.clone());
            ctx.stats.mft.status = "unreadable";
            ctx.stats.mft.detail = Some(why.clone());
            ctx.error(
                Severity::Warning,
                "decode",
                "usn.mft_unreadable",
                format!("paired $MFT {rel} cannot be used for paths: {why}"),
                Locator::default(),
            )?;
            Paths::Unavailable("mft_unreadable")
        }
        MftChoice::One { rel, abs } => {
            ctx.stats.mft.relative_path = Some(rel.clone());
            if let Some((sid, sha)) = &mft_identity {
                ctx.stats.mft.source_id = Some(sid.clone());
                ctx.stats.mft.sha256 = Some(sha.clone());
            }
            match (MftPaths::open(abs), &mft_identity) {
                (Ok(r), Some((sid, _))) => {
                    ctx.stats.mft.status = "paired";
                    Paths::Mft(Box::new(r), sid.clone())
                }
                (res, _) => {
                    let why = match res {
                        Err(e) => e,
                        Ok(_) => "the $MFT could not be hashed".into(),
                    };
                    ctx.stats.mft.status = "unreadable";
                    ctx.stats.mft.detail = Some(why.clone());
                    ctx.error(
                        Severity::Warning,
                        "decode",
                        "usn.mft_unreadable",
                        format!("paired $MFT {rel} cannot be used for paths: {why}"),
                        Locator::default(),
                    )?;
                    Paths::Unavailable("mft_unreadable")
                }
            }
        }
    };

    let mut seen_any = false;
    for entry in usn::read(BufReader::with_capacity(1 << 16, file)) {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                ctx.error(
                    Severity::Error,
                    "read",
                    "usn.read_failed",
                    format!("reading stopped: {e}"),
                    Locator::default(),
                )?;
                break;
            }
        };
        let first_offset = match &entry {
            usn::Entry::Record(r) => r.offset,
            usn::Entry::Ranges(r) => r.offset,
            usn::Entry::Problem(p) => p.offset,
        };
        if !seen_any {
            seen_any = true;
            ctx.stats.leading_zero_bytes = first_offset;
        }
        match entry {
            usn::Entry::Problem(p) => {
                let loc = Locator {
                    file_offset: Some(p.offset),
                    ..Default::default()
                };
                match p.kind {
                    usn::ProblemKind::Unreadable => {
                        ctx.stats.unreadable_runs += 1;
                        ctx.stats.unreadable_bytes += p.length;
                        ctx.error(
                            Severity::Error,
                            "decode",
                            "usn.unreadable_bytes",
                            format!(
                                "{} byte(s) at {}..{} are neither zeros nor USN records; skipped",
                                p.length,
                                p.offset,
                                p.offset + p.length
                            ),
                            loc,
                        )?;
                    }
                    usn::ProblemKind::Truncated => {
                        ctx.stats.truncated_records += 1;
                        ctx.error(
                            Severity::Error,
                            "decode",
                            "usn.truncated_record",
                            format!(
                                "a USN record starts at {} but the file ends {} byte(s) later",
                                p.offset, p.length
                            ),
                            loc,
                        )?;
                    }
                }
            }
            usn::Entry::Record(r) => {
                let wide = r.version.major == 3;
                if wide {
                    ctx.stats.records_v3 += 1;
                } else {
                    ctx.stats.records_v2 += 1;
                }
                let mut notes = Vec::new();
                // The decoder converts a FILETIME to ticks since 1970 exactly,
                // and gives no ticks for 0, sentinels and values past i64.
                let time = match r.time.ticks() {
                    Some(t) => TimeField::from_ticks(
                        t + crate::timefmt::FILETIME_UNIX_DIFF_TICKS,
                        TIME_FIELD,
                    ),
                    None => match raw_reader
                        .as_mut()
                        .and_then(|f| raw_filetime(f, r.offset, r.version.major))
                    {
                        Some(raw) => TimeField::from_filetime(raw, TIME_FIELD),
                        None => TimeField {
                            status: TimeStatus::Invalid,
                            value: None,
                            filetime: None,
                            raw: None,
                            reason: Some(format!("not a time ({:?})", r.time.semantic())),
                            field: TIME_FIELD,
                            local: None,
                        },
                    },
                };
                if r.name_escaped {
                    ctx.stats.names_escaped += 1;
                    notes.push("file name holds invalid UTF-16; escaped as \\u{....}".into());
                }
                let path = resolve(&mut paths, &mut ctx.stats, r.parent, Some(&r.name));
                emit(
                    &mut ctx,
                    EventParts {
                        offset: r.offset,
                        usn_value: r.usn,
                        time,
                        body: UsnBody {
                            record_version: r.version.to_string(),
                            usn: r.usn,
                            record_length: r.length,
                            reasons: r.reasons.names().collect(),
                            reason_flags: hex32(r.reasons.bits()),
                            source_info: r.source_info.names().collect(),
                            source_info_flags: hex32(r.source_info.bits()),
                            file_name: Some(r.name),
                            file_name_escaped: r.name_escaped,
                            file_reference: reference(r.file, wide),
                            parent_reference: reference(r.parent, wide),
                            file_attributes: Some(r.attributes.names().collect()),
                            file_attribute_flags: Some(hex32(r.attributes.bits())),
                            security_id: Some(r.security_id),
                            path,
                            ranges: None,
                        },
                        notes,
                    },
                )?;
            }
            usn::Entry::Ranges(r) => {
                ctx.stats.records_v4 += 1;
                let path = resolve(&mut paths, &mut ctx.stats, r.parent, None);
                emit(
                    &mut ctx,
                    EventParts {
                        offset: r.offset,
                        usn_value: r.usn,
                        time: TimeField::missing(
                            "USN_RECORD_V4 (range tracking) has no time; see the V3 record before it",
                            TIME_FIELD,
                        ),
                        body: UsnBody {
                            record_version: r.version.to_string(),
                            usn: r.usn,
                            record_length: r.length,
                            reasons: r.reasons.names().collect(),
                            reason_flags: hex32(r.reasons.bits()),
                            source_info: r.source_info.names().collect(),
                            source_info_flags: hex32(r.source_info.bits()),
                            file_name: None,
                            file_name_escaped: false,
                            file_reference: reference(r.file, true),
                            parent_reference: reference(r.parent, true),
                            file_attributes: None,
                            file_attribute_flags: None,
                            security_id: None,
                            path,
                            ranges: Some(Ranges {
                                remaining_extents: r.remaining_extents,
                                extents: r.extents.iter().map(|e| [e.offset, e.length]).collect(),
                            }),
                        },
                        notes: Vec::new(),
                    },
                )?;
            }
        }
    }
    Ok(ctx.stats)
}

struct EventParts {
    offset: u64,
    usn_value: u64,
    time: TimeField,
    body: UsnBody,
    notes: Vec<String>,
}

fn emit<S: Sink>(ctx: &mut Ctx<'_, S>, mut p: EventParts) -> io::Result<()> {
    let delta = p.usn_value as i128 - p.offset as i128;
    match ctx.stats.usn_minus_offset {
        None => ctx.stats.usn_minus_offset = Some(delta),
        Some(d) if d != delta => {
            ctx.stats.usn_position_mismatches += 1;
            p.notes.push(format!(
                "USN {} does not match the record's position: earlier records have USN = offset {:+}",
                p.usn_value, d
            ));
        }
        Some(_) => {}
    }
    match (&p.time.status, p.time.filetime) {
        (TimeStatus::Valid, Some(t)) => {
            ctx.stats.first_time = Some(ctx.stats.first_time.map_or(t, |f| f.min(t)));
            ctx.stats.last_time = Some(ctx.stats.last_time.map_or(t, |l| l.max(t)));
        }
        (TimeStatus::Invalid, _) => ctx.stats.invalid_times += 1,
        _ => {}
    }
    *ctx.stats.path_status.entry(p.body.path.status).or_default() += 1;
    let locator = Locator {
        file_offset: Some(p.offset),
        usn: Some(p.usn_value),
        ..Default::default()
    };
    let key = event_sort_key(&p.time, &ctx.src.relative_path, p.offset);
    let line = UsnEventLine {
        wlp_schema: EVENT_SCHEMA,
        time: p.time,
        source: ctx.src,
        locator,
        usn: p.body,
        notes: p.notes,
    };
    let bytes = serde_json::to_vec(&line).map_err(io::Error::other)?;
    ctx.sink.event(key, bytes)
}

fn resolve(
    paths: &mut Paths,
    _stats: &mut UsnStats,
    parent: usn::Reference,
    name: Option<&str>,
) -> PathInfo {
    match paths {
        Paths::Unavailable(why) => PathInfo {
            status: why,
            full_path: None,
            parent_path: None,
            mft_source_id: None,
        },
        Paths::Mft(r, sid) => {
            if !parent.is_ntfs() {
                return PathInfo {
                    status: "not_ntfs_reference",
                    full_path: None,
                    parent_path: None,
                    mft_source_id: Some(sid.clone()),
                };
            }
            let pref = MftReference {
                entry: parent.entry(),
                sequence: parent.sequence(),
            };
            // The resolver joins the directory's path and the name with `\`;
            // with an empty name that leaves the directory's own path plus `\`.
            let dir = r.resolver.file_path(&mut r.parser, pref, "");
            let parent_path = match dir.path.strip_suffix('\\') {
                Some("") | None => "\\".to_string(),
                Some(p) => p.to_string(),
            };
            let full_path = name.map(|n| {
                if parent_path == "\\" {
                    format!("\\{n}")
                } else {
                    format!("{parent_path}\\{n}")
                }
            });
            PathInfo {
                status: status_str(dir.status),
                full_path,
                parent_path: Some(parent_path),
                mft_source_id: Some(sid.clone()),
            }
        }
    }
}

/// Every status `usn.path.status` can take, for documentation and checks.
pub const PATH_STATUSES: [&str; 11] = [
    "resolved",
    "parent_reused",
    "parent_unreadable",
    "parent_not_directory",
    "parent_name_unavailable",
    "loop",
    "too_deep",
    "no_mft",
    "mft_ambiguous",
    "mft_unreadable",
    "not_ntfs_reference",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_cover_resolver() {
        // The names used here are the resolver's own serialized names.
        for s in [
            PathStatus::Resolved,
            PathStatus::ParentReused,
            PathStatus::ParentUnreadable,
            PathStatus::ParentNotDirectory,
            PathStatus::ParentNameUnavailable,
            PathStatus::Loop,
            PathStatus::TooDeep,
        ] {
            assert!(PATH_STATUSES.contains(&status_str(s)));
            assert_eq!(serde_json::to_value(s).unwrap(), status_str(s));
        }
    }

    #[test]
    fn journal_names() {
        for n in [
            "C/$Extend/$J",
            "$UsnJrnl:$J",
            "x/$UsnJrnl%3A$J",
            "x/$usnjrnl_$j",
            "x/$UsnJrnl.$J",
            "x/UsnJrnl_J",
            "x/%24UsnJrnl%3A%24J",
            "01_FileSystem/$UsnJrnl",
            "11_OtherVolumes/D/%24usnjrnl",
        ] {
            assert!(is_usn_journal_name(n), "{n}");
        }
        for n in [
            "J",
            "$Jx",
            "UsnJrnl",
            "$UsnJrnl:$Max",
            "01_FileSystem/$UsnJrnl_$Max",
            "a/$J.txt",
            "x/$UsnJrnl_$J.bak",
        ] {
            assert!(!is_usn_journal_name(n), "{n}");
        }
        for n in [
            "$Max",
            "C/$Extend/$UsnJrnl:$Max",
            "x/$UsnJrnl%3A$Max",
            "01_FileSystem/$UsnJrnl_$Max",
        ] {
            assert!(is_usn_max_name(n), "{n}");
            assert!(!is_usn_journal_name(n), "{n}");
        }
        for n in ["$UsnJrnl", "$J", "Max", "$UsnJrnl_$Max.txt"] {
            assert!(!is_usn_max_name(n), "{n}");
        }
    }

    #[test]
    fn mft_pairing() {
        let m = |r: &str| (r.to_string(), PathBuf::from(r));
        let mfts = [m("C/$MFT"), m("D/$MFT"), m("E/a.mft"), m("E/b.mft")];
        let one = |j| match choose_mft(j, &mfts) {
            MftChoice::One { rel, .. } => rel,
            other => format!("{other:?}"),
        };
        assert_eq!(one("C/$Extend/$J"), "C/$MFT");
        assert_eq!(one("D/$UsnJrnl%3A$J"), "D/$MFT");
        assert!(
            matches!(choose_mft("E/$Extend/$J", &mfts), MftChoice::Ambiguous(v) if v.len() == 2)
        );
        assert!(matches!(choose_mft("F/$J", &mfts), MftChoice::None));
        let root = [m("$MFT")];
        assert!(matches!(choose_mft("x/y/$J", &root), MftChoice::One { .. }));
    }
}
