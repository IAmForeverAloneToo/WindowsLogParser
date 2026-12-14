//! The manifest: what a collection holds and how every byte of it got there.
//!
//! Written last, as the `manifest.json` entry of the collection's final
//! segment, and as the same bytes in `<name>.manifest.json` beside the
//! collection file. Its SHA-256 is printed, put in the status file and the
//! log beside the collection, for the case notes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const FORMAT: &str = "forensicat.collection";
pub const FORMAT_VERSION: u32 = 1;
/// The entry holding the manifest, last in the final segment.
pub const MANIFEST_ENTRY: &str = "manifest.json";
/// The entry holding the collection log, first in the final segment.
pub const LOG_ENTRY: &str = "collection.log";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub format: String,
    pub format_version: u32,
    /// The collection's name: `pounce_<host>_<UTC yyyymmddThhmmssZ>`.
    pub collection: String,
    pub collector: Collector,
    pub case: Option<String>,
    pub operator: Option<String>,
    pub host: Host,
    pub started_utc: String,
    pub finished_utc: String,
    /// Every setting in effect, with where it came from.
    pub settings: BTreeMap<String, Setting>,
    pub compression: Compression,
    /// The collection file's name (no directory).
    pub file_name: String,
    /// Data segments, in file order. Each is one stand-alone compressed
    /// stream holding whole tar entries and no end-of-archive marker.
    pub segments: Vec<Segment>,
    /// Where the final segment (collection log, this manifest, the
    /// end-of-archive marker) starts. It is not hashed here: this manifest
    /// is inside it; the manifest's own SHA-256 covers it.
    pub final_segment_offset: u64,
    pub files: Vec<FileRecord>,
    pub targets: Vec<TargetResult>,
    pub phases: Vec<Phase>,
    pub snapshots: Vec<Snapshot>,
    pub free_space: FreeSpace,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Collector {
    pub name: String,
    pub version: String,
    /// SHA-256 of the collector binary as it was read from disk at start.
    pub binary_sha256: Option<String>,
    pub binary_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Host {
    /// The computer name as the OS reported it (empty for a --source run).
    pub name_reported: String,
    /// The same name with every character outside `A-Za-z0-9._-` made `_`,
    /// as it appears in the collection's name.
    pub name_sanitised: String,
    pub os: Option<String>,
    /// `live` (this host), `directory` or `ntfs_image` (--source).
    pub source: String,
    /// The volume Windows is on (`C:`), or the --source path.
    pub system_volume: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Setting {
    pub value: serde_json::Value,
    /// `flag`, `profile` or `default`.
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Compression {
    /// `zstd` or `xz`.
    pub method: String,
    /// zstd level, or the xz preset (0..9).
    pub level: i32,
    /// xz only: the extreme (`-e`) variant.
    pub extreme: bool,
    pub threads: u32,
    /// Uncompressed tar bytes after which a segment is closed (at an entry
    /// boundary, so one large file can make a segment larger).
    pub segment_target_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Segment {
    pub index: u32,
    /// Byte offset of the segment in the collection file.
    pub offset: u64,
    /// Compressed length.
    pub length: u64,
    /// SHA-256 of the compressed bytes `offset..offset+length`.
    pub sha256: String,
    /// Tar entries (files, not counting GNU long-name entries) it holds.
    pub entries: u64,
    /// Uncompressed tar bytes.
    pub tar_bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    /// Every byte of the source was read.
    Complete,
    /// Stored, but not every byte could be read (see `error`, `bytes_read`).
    Partial,
    /// Nothing stored.
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileRecord {
    /// Path inside the collection (`/`-separated), unique.
    pub path: String,
    /// Where it came from: the host path (`C:\Windows\...`), a command line,
    /// or a description of what generated it.
    pub source: String,
    /// `api` (file API, from the snapshot when there is one), `raw_ntfs`
    /// (read from the volume by the NTFS reader), `command` (a program's
    /// output), `generated` (written by pounce, such as a listing).
    pub method: String,
    /// `snapshot`, `live`, `image` or `directory`.
    pub origin: String,
    pub target: String,
    pub status: FileStatus,
    /// Bytes stored in the collection (for a partial file, zero padding
    /// fills what could not be read).
    pub size: Option<u64>,
    /// Bytes actually read from the source.
    pub bytes_read: Option<u64>,
    /// SHA-256 of the stored bytes.
    pub sha256: Option<String>,
    /// Data segment holding it.
    pub segment: Option<u32>,
    pub error: Option<String>,
    /// The source's times when read, RFC 3339 UTC, where known.
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
    pub accessed_utc: Option<String>,
    /// MFT record number and sequence, for a file read by the NTFS reader.
    pub mft_record: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TargetStatus {
    /// Everything it matched was stored whole.
    Collected,
    /// Something it matched was stored partly or failed.
    Partial,
    /// It matched nothing, and nothing failed while looking.
    Absent,
    /// It could not be read at all.
    Failed,
    /// Not run, with the reason in `note` (profile, option, platform).
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TargetResult {
    pub id: String,
    pub description: String,
    pub status: TargetStatus,
    pub files: u64,
    pub bytes: u64,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Phase {
    pub name: String,
    pub started_utc: String,
    pub finished_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    pub volume: String,
    pub id: Option<String>,
    pub device: Option<String>,
    pub created_utc: Option<String>,
    /// `removed`, `still present`, `unknown` or `not created`.
    pub state: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FreeSpace {
    /// The volume or directory measured (the output's).
    pub path: String,
    pub before_bytes: Option<u64>,
    pub after_bytes: Option<u64>,
}

impl Manifest {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = serde_json::to_vec_pretty(self).expect("manifest serialises");
        v.push(b'\n');
        v
    }
}
