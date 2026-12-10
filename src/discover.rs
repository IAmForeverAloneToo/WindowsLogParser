//! Recursive discovery of the input tree. Symbolic links are never followed
//! (they are recorded as excluded), so discovery cannot leave the evidence
//! directory the analyst named.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    File,
    Symlink,
    Other,
}

#[derive(Debug, Clone)]
pub struct Discovered {
    /// `/`-separated path relative to the input directory.
    pub rel: String,
    pub abs: PathBuf,
    pub kind: Kind,
    pub size: Option<u64>,
    /// The name was not valid Unicode; `rel` carries U+FFFD replacements.
    pub lossy_name: bool,
}

/// A run-level problem found while listing the input (not tied to one file).
#[derive(Debug, Clone)]
pub struct DiscoverError {
    pub rel: String,
    pub code: &'static str,
    pub severity: crate::model::Severity,
    pub message: String,
}

fn rel_of(root: &Path, p: &Path) -> (String, bool) {
    let r = p.strip_prefix(root).unwrap_or(p);
    let mut lossy = false;
    let parts: Vec<String> = r
        .components()
        .map(|c| {
            let s = c.as_os_str();
            match s.to_str() {
                Some(t) => t.to_string(),
                None => {
                    lossy = true;
                    s.to_string_lossy().into_owned()
                }
            }
        })
        .collect();
    (parts.join("/"), lossy)
}

/// Code of a directory or entry that could not be listed.
pub const UNREADABLE: &str = "discover.unreadable";

pub fn walk(root: &Path) -> (Vec<Discovered>, Vec<DiscoverError>) {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                errors.push(DiscoverError {
                    rel: rel_of(root, &dir).0,
                    code: UNREADABLE,
                    severity: crate::model::Severity::Error,
                    message: format!("cannot list directory: {e}"),
                });
                continue;
            }
        };
        for ent in rd {
            let ent = match ent {
                Ok(e) => e,
                Err(e) => {
                    errors.push(DiscoverError {
                        rel: rel_of(root, &dir).0,
                        code: UNREADABLE,
                        severity: crate::model::Severity::Error,
                        message: format!("cannot read directory entry: {e}"),
                    });
                    continue;
                }
            };
            let p = ent.path();
            let (rel, lossy_name) = rel_of(root, &p);
            match fs::symlink_metadata(&p) {
                Ok(m) => {
                    let ft = m.file_type();
                    if ft.is_symlink() {
                        files.push(Discovered {
                            rel,
                            abs: p,
                            kind: Kind::Symlink,
                            size: None,
                            lossy_name,
                        });
                    } else if ft.is_dir() {
                        stack.push(p);
                    } else if ft.is_file() {
                        files.push(Discovered {
                            rel,
                            abs: p,
                            kind: Kind::File,
                            size: Some(m.len()),
                            lossy_name,
                        });
                    } else {
                        files.push(Discovered {
                            rel,
                            abs: p,
                            kind: Kind::Other,
                            size: None,
                            lossy_name,
                        });
                    }
                }
                Err(e) => errors.push(DiscoverError {
                    rel,
                    code: UNREADABLE,
                    severity: crate::model::Severity::Error,
                    message: format!("cannot stat: {e}"),
                }),
            }
        }
    }
    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    errors.sort_by(|a, b| (&a.rel, &a.message).cmp(&(&b.rel, &b.message)));
    (files, errors)
}

pub fn sha256_file(p: &Path) -> io::Result<String> {
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `wlp-src-` + 16 hex digits of SHA-256("wlp-source-v1\0" + rel + "\0" + content identity).
pub fn source_id(rel: &str, content: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"wlp-source-v1\0");
    h.update(rel.as_bytes());
    h.update(b"\0");
    h.update(content.as_bytes());
    format!("wlp-src-{}", &hex(&h.finalize())[..16])
}

/// Suffix a collector gives a copy that failed part-way, so that it is not
/// mistaken for the whole file. Signature checks would otherwise accept a
/// truncated EVTX, hive or `$MFT` as healthy.
pub const PARTIAL_COPY_SUFFIX: &str = ".PARTIAL-DO-NOT-USE";

/// The file name ends with [`PARTIAL_COPY_SUFFIX`] (any letter case).
pub fn has_partial_copy_marker(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    name.len() > PARTIAL_COPY_SUFFIX.len()
        && name.to_ascii_uppercase().ends_with(PARTIAL_COPY_SUFFIX)
}

pub const EVTX_MAGIC: &[u8; 8] = b"ElfFile\0";

/// First 8 bytes equal the EVTX file signature.
pub fn has_evtx_magic(p: &Path) -> io::Result<bool> {
    let mut f = fs::File::open(p)?;
    let mut b = [0u8; 8];
    let mut n = 0;
    while n < 8 {
        let k = f.read(&mut b[n..])?;
        if k == 0 {
            return Ok(false);
        }
        n += k;
    }
    Ok(&b == EVTX_MAGIC)
}

pub fn has_evtx_extension(rel: &str) -> bool {
    rel.rsplit('/')
        .next()
        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".evtx"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_id_is_stable_and_path_sensitive() {
        let a = source_id("x/Security.evtx", "abc");
        assert_eq!(a, source_id("x/Security.evtx", "abc"));
        assert_ne!(a, source_id("y/Security.evtx", "abc"));
        assert_ne!(a, source_id("x/Security.evtx", "abd"));
        assert!(a.starts_with("wlp-src-") && a.len() == 24);
    }

    #[test]
    fn partial_copy_marker() {
        assert!(has_partial_copy_marker(
            "03_EventLogs/Security.evtx.PARTIAL-DO-NOT-USE"
        ));
        assert!(has_partial_copy_marker(
            "01_FileSystem/$MFT.partial-do-not-use"
        ));
        assert!(!has_partial_copy_marker(".PARTIAL-DO-NOT-USE"));
        assert!(!has_partial_copy_marker(
            "a.PARTIAL-DO-NOT-USE/Security.evtx"
        ));
        assert!(!has_partial_copy_marker("Security.evtx.PARTIAL"));
    }

    #[test]
    fn extension() {
        assert!(has_evtx_extension("a/b/System.EVTX"));
        assert!(!has_evtx_extension("a/b.evtx/System.log"));
    }
}
