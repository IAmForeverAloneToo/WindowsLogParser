//! The status file a detached run keeps up to date beside its collection,
//! so whoever started it (over RTR, typically) can poll with `pounce status`
//! or simply read the JSON.
//!
//! It is replaced whole on every update (written to `<name>.tmp`, then
//! renamed over the old one), so a reader never sees half a file.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::manifest::Segment;

pub const STATUS_FORMAT: &str = "forensicat.status/1";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// The launcher wrote it; the detached collector has not started yet.
    Starting,
    Running,
    /// Done, every target collected or absent.
    Complete,
    /// Done and verified, but some targets were partial or failed.
    CompleteWithProblems,
    /// The collector stopped on an error it could not continue past (see
    /// `error`); the collection is not usable as a whole.
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub format: String,
    pub collection: String,
    pub state: State,
    /// Process ID of the collector doing the work.
    pub pid: Option<u32>,
    pub phase: Option<String>,
    pub target: Option<String>,
    /// The file being read now, by its path in the collection, while a
    /// large one is in progress (`bytes_read` advances with it).
    #[serde(default)]
    pub file: Option<String>,
    pub started_utc: String,
    pub updated_utc: String,
    pub finished_utc: Option<String>,
    pub files_stored: u64,
    pub files_partial: u64,
    pub files_failed: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub warnings: u64,
    pub collection_file: String,
    pub manifest_file: String,
    pub log_file: String,
    pub manifest_sha256: Option<String>,
    /// The collector's own verify of the finished collection.
    pub verify: Option<String>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    /// Data segments closed so far, so the part of an interrupted run that
    /// was written can still be checked.
    pub segments: Vec<Segment>,
    pub notes: Vec<String>,
}

impl Status {
    /// Write atomically: a temporary file beside it, then a rename over it.
    pub fn write(&self, path: &Path) -> io::Result<()> {
        let tmp = tmp_path(path);
        {
            let mut f = fs::File::create(&tmp)?;
            let mut v = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
            v.push(b'\n');
            f.write_all(&v)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)
    }

    pub fn read(path: &Path) -> io::Result<Status> {
        let b = fs::read(path)?;
        serde_json::from_slice(&b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".tmp");
    PathBuf::from(s)
}
