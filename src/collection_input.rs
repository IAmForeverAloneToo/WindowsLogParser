//! A pounce collection as input (`<name>.tar.zst` or `.tar.xz`, with
//! `<name>.manifest.json` beside it): verified against its manifest while
//! it is unpacked into the run's work folder, then read like the folder it
//! unpacks to. docs/collection-format.md describes the format.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use forensicat_core::manifest::Manifest;
use forensicat_core::verify::{self, Visit};
use serde_json::{json, Value};

use crate::discover::{self, DiscoverError, Discovered};
use crate::model::Severity;

pub const READER: &str = "forensicat-core (this repository, crates/forensicat-core)";

/// Writes each verified entry under `root`.
struct Unpack {
    root: PathBuf,
    failures: Vec<(String, String)>,
    count: u64,
}

/// `a/b/c` as a path under `root`, or why it cannot be one.
fn safe_join(root: &Path, name: &str) -> Result<PathBuf, String> {
    let mut p = root.to_path_buf();
    for c in name.split('/') {
        if c.is_empty() || c == "." || c == ".." || c.contains('\\') || c.contains('\0') {
            return Err(format!("entry name {name:?} is not a safe relative path"));
        }
        if cfg!(windows) && (c.contains(':') || c.ends_with(['.', ' '])) {
            return Err(format!("entry name {name:?} cannot be written on Windows"));
        }
        p.push(c);
    }
    Ok(p)
}

impl Visit for Unpack {
    fn file(&mut self, name: &str, _size: u64, data: &mut dyn Read) -> io::Result<()> {
        // A local failure (disk full, a name the OS refuses) is the reader's
        // problem, not the collection's: it is recorded here and the rest of
        // the entry is left for verify to hash.
        let path = match safe_join(&self.root, name) {
            Ok(p) => p,
            Err(e) => {
                self.failures.push((name.to_string(), e));
                return Ok(());
            }
        };
        let res = (|| -> io::Result<()> {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut f = File::options().write(true).create_new(true).open(&path)?;
            io::copy(data, &mut f)?;
            f.flush()
        })();
        match res {
            Ok(()) => self.count += 1,
            Err(e) => {
                let _ = fs::remove_file(&path);
                self.failures.push((name.to_string(), e.to_string()));
            }
        }
        Ok(())
    }
}

/// An error about `rel` inside the collection (empty: the whole
/// collection). The message names the path, because a discover error's
/// record carries only its message.
fn err(rel: &str, code: &'static str, severity: Severity, message: String) -> DiscoverError {
    DiscoverError {
        rel: rel.to_string(),
        code,
        severity,
        message: if rel.is_empty() {
            message
        } else {
            format!("{rel}: {message}")
        },
    }
}

/// Verify and unpack `input` into `dest` (created here), then list it.
/// Returns the input's description for manifest.json and what was found.
pub fn open(input: &Path, dest: &Path) -> (Value, Vec<Discovered>, Vec<DiscoverError>) {
    let size = fs::metadata(input).map(|m| m.len()).ok();
    let sha = discover::sha256_file(input).ok();
    let mpath = verify::manifest_path(input);
    let mbytes = mpath.as_ref().and_then(|p| fs::read(p).ok());
    let manifest: Option<Manifest> = mbytes.as_ref().and_then(|b| serde_json::from_slice(b).ok());
    let mut meta = json!({
        "kind": "forensicat_collection",
        "file_name": input.file_name().map(|n| n.to_string_lossy().into_owned()),
        "size": size,
        "sha256": sha,
        "manifest_file": mpath.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()),
        "manifest_sha256": mbytes.as_ref().map(|b| forensicat_core::writer::sha256_bytes(b)),
        "reader": {"decoder": READER},
    });
    if let Some(m) = &manifest {
        meta["collection"] = json!({
            "name": m.collection,
            "collector": format!("{} {}", m.collector.name, m.collector.version),
            "collector_sha256": m.collector.binary_sha256,
            "case": m.case,
            "operator": m.operator,
            "host": m.host.name_reported,
            "os": m.host.os,
            "source": m.host.source,
            "started_utc": m.started_utc,
            "finished_utc": m.finished_utc,
            "compression": m.compression.method,
        });
    }
    let mut errors = Vec::new();
    if let Err(e) = fs::create_dir(dest) {
        errors.push(err(
            "",
            "collection.unpack_failed",
            Severity::Error,
            format!(
                "cannot create {}: {e}; nothing in the collection was read",
                dest.display()
            ),
        ));
        return (meta, Vec::new(), errors);
    }
    let mut un = Unpack {
        root: dest.to_path_buf(),
        failures: Vec::new(),
        count: 0,
    };
    let rep = verify::verify_visit(input, None, &mut un);
    meta["verify"] = json!({
        "intact": rep.intact(),
        "segments_checked": rep.segments_checked,
        "entries_checked": rep.entries_checked,
        "bytes_checked": rep.bytes_checked,
        "files_complete": rep.files_complete,
        "files_partial": rep.files_partial,
        "files_failed": rep.files_failed,
        "problems": rep.problems,
    });
    if !rep.intact() {
        // nothing from a collection that does not match its manifest is read
        let _ = fs::remove_dir_all(dest);
        for p in &rep.problems {
            errors.push(err(
                p.path.as_deref().unwrap_or(""),
                "collection.not_intact",
                Severity::Error,
                format!("{}: {}", p.code, p.message),
            ));
        }
        errors.push(err(
            "",
            "collection.not_intact",
            Severity::Error,
            "the collection does not match its manifest, so nothing in it was read; wlp verify lists every problem".into(),
        ));
        return (meta, Vec::new(), errors);
    }
    // what the collector itself could not take, as it recorded it
    for p in &rep.recorded_problems {
        errors.push(err(
            p.path.as_deref().unwrap_or(""),
            if p.code == "file.partial" {
                "collection.file_partial"
            } else {
                "collection.file_failed"
            },
            Severity::Warning,
            format!(
                "the collector recorded this file as {}: {}",
                if p.code == "file.partial" {
                    "partial"
                } else {
                    "failed"
                },
                p.message
            ),
        ));
    }
    for (name, e) in &un.failures {
        errors.push(err(
            name,
            "collection.unpack_failed",
            Severity::Error,
            format!("verified, but could not be unpacked for reading: {e}"),
        ));
    }
    meta["unpacked_files"] = json!(un.count);
    let (found, walk_errors) = discover::walk(dest);
    errors.extend(walk_errors);
    (meta, found, errors)
}

/// The report's paragraph on the collection, when the input was one.
pub fn report_section(input: &Value) -> String {
    if input["kind"] != "forensicat_collection" {
        return String::new();
    }
    let c = &input["collection"];
    let v = &input["verify"];
    let s = |x: &Value| x.as_str().unwrap_or("-").to_string();
    let mut out = String::from("## Collection\n\n");
    out.push_str(&format!(
        "- File: `{}` ({} bytes, SHA-256 `{}`)\n- Manifest SHA-256: `{}`\n",
        s(&input["file_name"]),
        input["size"].as_u64().unwrap_or(0),
        s(&input["sha256"]),
        s(&input["manifest_sha256"])
    ));
    if c.is_object() {
        out.push_str(&format!(
            "- Collected by {} on {} ({}), {} to {} UTC\n- Case: {}; operator: {}\n",
            s(&c["collector"]),
            s(&c["host"]),
            s(&c["os"]),
            s(&c["started_utc"]),
            s(&c["finished_utc"]),
            s(&c["case"]),
            s(&c["operator"])
        ));
    }
    out.push_str(&format!(
        "- Verify: {}; {} segment(s), {} entries, {} bytes checked; the collector recorded {} partial and {} failed file(s)\n",
        if v["intact"] == true { "intact" } else { "NOT intact, nothing was read" },
        v["segments_checked"].as_u64().unwrap_or(0),
        v["entries_checked"].as_u64().unwrap_or(0),
        v["bytes_checked"].as_u64().unwrap_or(0),
        v["files_partial"].as_u64().unwrap_or(0),
        v["files_failed"].as_u64().unwrap_or(0),
    ));
    out
}
