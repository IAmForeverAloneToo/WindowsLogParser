//! A collection passed as its ZIP archive, read in place.
//!
//! Every member gets the relative path, and so the source ID, it would have if
//! the archive were extracted to a directory and that directory were the input:
//! the member name, `/`-separated, relative to the archive root. Nothing is
//! extracted by name. A member is decompressed only when a worker is about to
//! decode it, into a spool file under the output's work directory with a name
//! WLP chooses, and the spool is deleted when that file (and the files decoded
//! with it: a hive's transaction logs, a journal's `$MFT`) is done. So at most
//! one job per worker is on disk at a time, and the archive's member names can
//! never choose where anything is written.
//!
//! The archive itself is opened read-only and hashed before and after the run.
//! See docs/zip-input.md for the rules and the references behind them.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::Serialize;
use zip::{CompressionMethod, ZipArchive};

use crate::discover::{hex, DiscoverError, Discovered, Kind};
use crate::model::Severity;

pub const DECODER: &str = "zip 9.9.0";
pub const DECODER_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index#zip@9.9.0";

/// Size of the read buffer of each archive cursor.
const BUF: usize = 1 << 16;

/// Positional, buffered reader over one shared read-only handle, so every
/// worker has its own cursor into the archive without reopening it or
/// re-reading the central directory.
#[derive(Clone)]
pub struct SharedFile {
    f: Arc<File>,
    len: u64,
    pos: u64,
    buf: Vec<u8>,
    buf_start: u64,
    buf_len: usize,
}

impl SharedFile {
    fn new(f: File) -> io::Result<SharedFile> {
        let len = f.metadata()?.len();
        Ok(SharedFile {
            f: Arc::new(f),
            len,
            pos: 0,
            buf: Vec::new(),
            buf_start: 0,
            buf_len: 0,
        })
    }
}

#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(f, buf, off)
}

#[cfg(windows)]
fn read_at(f: &File, buf: &mut [u8], off: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(f, buf, off)
}

impl Read for SharedFile {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.pos >= self.len {
            return Ok(0);
        }
        let in_buf = self.pos >= self.buf_start && self.pos < self.buf_start + self.buf_len as u64;
        if !in_buf {
            if out.len() >= BUF {
                // large reads bypass the buffer
                let want = out.len().min((self.len - self.pos) as usize);
                let n = read_at(&self.f, &mut out[..want], self.pos)?;
                self.pos += n as u64;
                return Ok(n);
            }
            if self.buf.len() != BUF {
                self.buf = vec![0u8; BUF];
            }
            let want = BUF.min((self.len - self.pos) as usize);
            let n = read_at(&self.f, &mut self.buf[..want], self.pos)?;
            self.buf_start = self.pos;
            self.buf_len = n;
            if n == 0 {
                return Ok(0);
            }
        }
        let at = (self.pos - self.buf_start) as usize;
        let n = out.len().min(self.buf_len - at);
        out[..n].copy_from_slice(&self.buf[at..at + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for SharedFile {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let p = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        match p {
            Some(p) => {
                self.pos = p;
                Ok(p)
            }
            None => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before the start of the archive",
            )),
        }
    }
}

pub type Archive = ZipArchive<SharedFile>;

/// Why a member is not decoded. Each becomes the member's own file entry with
/// one error line, so nothing in the archive goes unaccounted for.
#[derive(Debug, Clone)]
pub struct Rejected {
    /// The decoded member name (with `\` read as `/`), as an extraction would
    /// have tried to use it.
    pub rel: String,
    pub index: usize,
    pub size: u64,
    pub lossy_name: bool,
    /// `true`: excluded (never a file of the extracted directory); `false`:
    /// failed (a file the directory would hold but WLP cannot read).
    pub excluded: bool,
    pub code: &'static str,
    pub reason: String,
}

/// A warning about a member that is still decoded (it goes on that file).
#[derive(Debug, Clone)]
pub struct MemberNote {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    /// Entries in the central directory as WLP's ZIP reader sees them.
    pub entries: u64,
    pub directories: u64,
    pub files: u64,
    pub symlinks: u64,
    pub rejected: u64,
    /// The central directory has entries sharing a name; the reader keeps
    /// only the last of each name.
    pub duplicate_names: bool,
    pub uncompressed_bytes: u64,
    /// Member names that use `\` as a separator (APPNOTE 4.4.17.1 requires
    /// `/`); read as `/`, as Windows extracts them.
    pub backslash_separators: u64,
}

pub struct Opened {
    pub archive: Archive,
    /// Decodable members, sorted by `rel`. `abs` is a placeholder that is never
    /// opened: [`Spooler::local`] gives the path to decode.
    pub found: Vec<Discovered>,
    pub members: BTreeMap<String, Member>,
    pub rejected: Vec<Rejected>,
    pub notes: BTreeMap<String, Vec<MemberNote>>,
    pub run_level: Vec<DiscoverError>,
    pub summary: Summary,
}

#[derive(Debug, Clone, Copy)]
pub struct Member {
    pub index: usize,
    pub size: u64,
}

/// Placeholder `abs` of a member: inside the work directory, never created.
fn placeholder(spool_dir: &Path, index: usize) -> PathBuf {
    spool_dir.join(format!("not-spooled-{index}"))
}

/// True when `p` names a file to read as a ZIP archive: a `.zip` name or a
/// local-file-header / end-of-central-directory signature at the start.
pub fn looks_like_zip(p: &Path) -> bool {
    if p.extension()
        .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("zip"))
    {
        return true;
    }
    let mut b = [0u8; 4];
    File::open(p)
        .and_then(|mut f| f.read_exact(&mut b))
        .map(|_| &b == b"PK\x03\x04" || &b == b"PK\x05\x06")
        .unwrap_or(false)
}

/// The member name as a relative path, or why it is not one. `\` counts as a
/// separator, as on Windows, which is where these archives are extracted.
pub fn safe_rel(name: &str) -> Result<String, &'static str> {
    if name.contains('\0') {
        return Err("the name contains a NUL character");
    }
    let n = name.replace('\\', "/");
    let n = n.strip_suffix('/').unwrap_or(&n);
    if n.starts_with('/') {
        return Err("absolute path");
    }
    let first = n.split('/').next().unwrap_or("");
    let fb = first.as_bytes();
    if fb.len() >= 2 && fb[0].is_ascii_alphabetic() && fb[1] == b':' {
        return Err("drive letter in the path");
    }
    for c in n.split('/') {
        match c {
            "" => return Err("empty path component"),
            "." | ".." => {
                return Err(
                    "`.` or `..` path component (would resolve outside or around the archive root)",
                )
            }
            _ => {}
        }
    }
    Ok(n.to_string())
}

/// Opens the archive and lists its members. `Err` only when the archive cannot
/// be read at all (no usable central directory).
pub fn open(path: &Path, spool_dir: &Path) -> Result<Opened, String> {
    let f = File::open(path).map_err(|e| format!("cannot open: {e}"))?;
    let sf = SharedFile::new(f).map_err(|e| format!("cannot read: {e}"))?;
    let mut archive =
        ZipArchive::new(sf).map_err(|e| format!("not a readable ZIP archive: {e}"))?;
    let mut summary = Summary {
        entries: archive.len() as u64,
        ..Summary::default()
    };
    let mut run_level = Vec::new();
    let meta = archive.metadata();
    if meta.has_duplicate_names() {
        // zip keeps one entry per name in an index map (the last one read)
        // and does not say how many it dropped.
        summary.duplicate_names = true;
        run_level.push(DiscoverError {
            rel: String::new(),
            code: "zip.duplicate_entries",
            severity: Severity::Error,
            message: "the central directory has two or more entries with the same name; WLP's ZIP reader keeps only the last entry of each name, so the earlier ones are not in this run".into(),
        });
    }
    match archive.has_overlapping_files() {
        Ok(true) => run_level.push(DiscoverError {
            rel: String::new(),
            code: "zip.overlapping_entries",
            severity: Severity::Warning,
            message: "two or more entries share bytes in the archive (a crafted or damaged archive); each is still read on its own".into(),
        }),
        Ok(false) => {}
        Err(e) => run_level.push(DiscoverError {
            rel: String::new(),
            code: "zip.layout_unchecked",
            severity: Severity::Warning,
            message: format!("whether entries overlap could not be checked: {e}"),
        }),
    }

    let mut found = Vec::new();
    let mut members = BTreeMap::new();
    let mut rejected = Vec::new();
    let mut notes: BTreeMap<String, Vec<MemberNote>> = BTreeMap::new();
    // lower-cased rel -> first rel, to flag names Windows would treat as one
    let mut folded: BTreeMap<String, String> = BTreeMap::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for index in 0..archive.len() {
        let e = match archive.by_index_data(index) {
            Ok(e) => e,
            Err(err) => {
                run_level.push(DiscoverError {
                    rel: String::new(),
                    code: "zip.entry_unreadable",
                    severity: Severity::Error,
                    message: format!("central directory entry {index} cannot be read: {err}"),
                });
                continue;
            }
        };
        let raw = e.name_raw().to_vec();
        let utf8_flag = e.flags().as_u16() & (1 << 11) != 0;
        let (name, lossy_name, enc_note) = decode_name(&raw, utf8_flag);
        if e.is_dir() {
            summary.directories += 1;
            continue;
        }
        let size = e.size();
        summary.uncompressed_bytes = summary.uncompressed_bytes.saturating_add(size);
        let mut member_notes = Vec::new();
        if let Some(n) = enc_note {
            member_notes.push(n);
        }
        if name.contains('\\') {
            // Not a problem with the evidence: Windows extracts it the same
            // way. Counted for the manifest, so the outputs stay those of the
            // extracted directory.
            summary.backslash_separators += 1;
        }
        let mut reject = |rel: String, excluded: bool, code: &'static str, reason: String| {
            rejected.push(Rejected {
                rel,
                index,
                size,
                lossy_name,
                excluded,
                code,
                reason,
            })
        };
        let rel = match safe_rel(&name) {
            Ok(r) => r,
            Err(why) => {
                reject(
                    name.clone(),
                    true,
                    "zip.unsafe_path",
                    format!("member name {name:?} is not a safe relative path ({why}); an extraction would not place it inside the collection, so it is not read"),
                );
                continue;
            }
        };
        if !seen.insert(rel.clone()) {
            reject(
                rel.clone(),
                true,
                "zip.duplicate_name",
                format!("another member already has the path {rel:?} (names differ only in `\\` or a trailing `/`); only the first is read"),
            );
            continue;
        }
        if e.encrypted() {
            reject(
                rel,
                false,
                "zip.member_encrypted",
                "encrypted ZIP member; WLP does not decrypt archives, so this file is not read"
                    .into(),
            );
            continue;
        }
        let method = e.compression();
        if !matches!(
            method,
            CompressionMethod::Stored | CompressionMethod::Deflated | CompressionMethod::Deflate64
        ) {
            reject(
                rel,
                false,
                "zip.member_method_unsupported",
                format!("compression method {method} is not supported (Stored, Deflate and Deflate64 are); this file is not read"),
            );
            continue;
        }
        let kind = if e.is_symlink() {
            summary.symlinks += 1;
            Kind::Symlink
        } else {
            summary.files += 1;
            Kind::File
        };
        let low = rel.to_lowercase();
        match folded.get(&low) {
            Some(other) => {
                let msg = |a: &str| {
                    MemberNote {
                    code: "zip.name_case_collision",
                    message: format!(
                        "members {a:?} and {:?} differ only in letter case; extracted on Windows they would be one file, so a directory made from this archive may hold only one of them",
                        if a == rel { other.as_str() } else { rel.as_str() }
                    ),
                }
                };
                member_notes.push(msg(&rel));
                let o = other.clone();
                notes.entry(o.clone()).or_default().push(msg(&o));
            }
            None => {
                folded.insert(low, rel.clone());
            }
        }
        if !member_notes.is_empty() {
            notes.entry(rel.clone()).or_default().extend(member_notes);
        }
        members.insert(rel.clone(), Member { index, size });
        found.push(Discovered {
            rel,
            abs: placeholder(spool_dir, index),
            kind,
            size: Some(size),
            lossy_name,
        });
    }
    summary.rejected = rejected.len() as u64;
    found.sort_by(|a, b| a.rel.cmp(&b.rel));
    rejected.sort_by(|a, b| (&a.rel, a.index).cmp(&(&b.rel, b.index)));
    Ok(Opened {
        archive,
        found,
        members,
        rejected,
        notes,
        run_level,
        summary,
    })
}

/// APPNOTE 4.4.4 bit 11 and appendix D: with the flag the name is UTF-8,
/// without it IBM code page 437. Archivers often use the writing machine's
/// own code page instead (7-Zip does by default for names that fit it), so a
/// non-ASCII name without the flag is decoded as CP437 and flagged.
fn decode_name(raw: &[u8], utf8_flag: bool) -> (String, bool, Option<MemberNote>) {
    if raw.is_ascii() {
        return (String::from_utf8_lossy(raw).into_owned(), false, None);
    }
    if utf8_flag {
        return match std::str::from_utf8(raw) {
            Ok(s) => (s.to_string(), false, None),
            Err(_) => {
                let s = String::from_utf8_lossy(raw).into_owned();
                let note = MemberNote {
                    code: "zip.name_not_utf8",
                    message: format!(
                        "member name is flagged UTF-8 but is not valid UTF-8 (raw bytes {}); invalid bytes are shown as U+FFFD",
                        hex(raw)
                    ),
                };
                (s, true, Some(note))
            }
        };
    }
    let s: String = raw.iter().map(|&b| cp437(b)).collect();
    let note = MemberNote {
        code: "zip.name_codepage_assumed",
        message: format!(
            "member name has non-ASCII bytes and no UTF-8 flag, so it is read as IBM code page 437 as the ZIP specification says; the archiver may have used another code page, in which case this path differs from an extraction on the collecting machine (raw bytes {})",
            hex(raw)
        ),
    };
    (s, false, Some(note))
}

/// IBM code page 437, upper half (0x80 to 0xFF).
fn cp437(b: u8) -> char {
    const HI: [char; 128] = [
        'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', 'É', 'æ',
        'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', 'á', 'í', 'ó', 'ú',
        'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»', '░', '▒', '▓', '│', '┤', '╡',
        '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐', '└', '┴', '┬', '├', '─', '┼', '╞', '╟',
        '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧', '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘',
        '┌', '█', '▄', '▌', '▐', '▀', 'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ',
        '∞', 'φ', 'ε', '∩', '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²',
        '■', '\u{a0}',
    ];
    if b < 0x80 {
        b as char
    } else {
        HI[(b - 0x80) as usize]
    }
}

/// Why a member could not be spooled.
pub enum SpoolError {
    /// The member's data is unreadable (damaged, truncated, bad checksum).
    Member(String),
    /// Writing the spool failed: an output problem, fatal to the run.
    Output(io::Error),
}

/// Decompresses members into spool files for one job and deletes them after.
pub struct Spooler<'a> {
    archive: &'a mut Archive,
    members: &'a BTreeMap<String, Member>,
    dir: &'a Path,
    tag: String,
    seq: u64,
    made: Vec<(PathBuf, u64)>,
    usage: &'a SpoolUsage,
}

/// Disk used by spool files across all workers (run metadata).
#[derive(Default)]
pub struct SpoolUsage {
    pub current: AtomicU64,
    pub peak: AtomicU64,
    pub members: AtomicU64,
    pub bytes: AtomicU64,
}

impl<'a> Spooler<'a> {
    pub fn new(
        archive: &'a mut Archive,
        members: &'a BTreeMap<String, Member>,
        dir: &'a Path,
        worker: usize,
        usage: &'a SpoolUsage,
    ) -> Spooler<'a> {
        Spooler {
            archive,
            members,
            dir,
            tag: format!("w{worker}"),
            seq: 0,
            made: Vec::new(),
            usage,
        }
    }

    /// A copy of `d` whose `abs` is a spool file holding the member's bytes.
    /// Symbolic links and other non-files are returned unchanged.
    pub fn local(&mut self, d: &Discovered) -> Result<Discovered, SpoolError> {
        if d.kind != Kind::File {
            return Ok(d.clone());
        }
        let p = self.spool(&d.rel)?;
        Ok(Discovered {
            abs: p,
            ..d.clone()
        })
    }

    /// Spool the member at `rel`; the path of the spool file.
    pub fn spool(&mut self, rel: &str) -> Result<PathBuf, SpoolError> {
        let m = *self
            .members
            .get(rel)
            .ok_or_else(|| SpoolError::Member("not a member of the archive".into()))?;
        self.seq += 1;
        let p = self.dir.join(format!("{}-{}", self.tag, self.seq));
        let mut src = self
            .archive
            .by_index(m.index)
            .map_err(|e| SpoolError::Member(format!("the member cannot be opened: {e}")))?;
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(SpoolError::Output)?;
        self.made.push((p.clone(), 0));
        let mut buf = vec![0u8; BUF];
        let mut n: u64 = 0;
        loop {
            let k = match src.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(SpoolError::Member(format!(
                        "the member's data cannot be read after {n} of {} bytes: {e}",
                        m.size
                    )))
                }
            };
            out.write_all(&buf[..k]).map_err(SpoolError::Output)?;
            n += k as u64;
            let cur = self.usage.current.fetch_add(k as u64, Ordering::SeqCst) + k as u64;
            self.usage.peak.fetch_max(cur, Ordering::SeqCst);
            if let Some(last) = self.made.last_mut() {
                last.1 = n;
            }
        }
        out.flush().map_err(SpoolError::Output)?;
        drop(out);
        if n != m.size {
            return Err(SpoolError::Member(format!(
                "the member holds {n} bytes but the archive declares {}",
                m.size
            )));
        }
        self.usage.members.fetch_add(1, Ordering::SeqCst);
        self.usage.bytes.fetch_add(n, Ordering::SeqCst);
        Ok(p)
    }

    /// Deletes every spool file this job made.
    pub fn cleanup(&mut self) -> io::Result<()> {
        let mut first_err = None;
        for (p, n) in self.made.drain(..) {
            match fs::remove_file(&p) {
                Ok(()) => {
                    self.usage.current.fetch_sub(n, Ordering::SeqCst);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    first_err.get_or_insert(io::Error::new(
                        e.kind(),
                        format!("removing spool file {}: {e}", p.display()),
                    ));
                }
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// The first `len` bytes of a member (for name-plus-content checks that
    /// run before any job), or `None` if they cannot be read.
    pub fn prefix(archive: &mut Archive, m: Member, len: u64) -> Option<Vec<u8>> {
        let f = archive.by_index(m.index).ok()?;
        let mut b = Vec::new();
        f.take(len).read_to_end(&mut b).ok()?;
        Some(b)
    }
}

impl Drop for Spooler<'_> {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_names_are_refused() {
        assert_eq!(
            safe_rel("03_EventLogs/Security.evtx").unwrap(),
            "03_EventLogs/Security.evtx"
        );
        assert_eq!(safe_rel("a\\b.evtx").unwrap(), "a/b.evtx");
        for bad in [
            "../x",
            "a/../../x",
            "/etc/passwd",
            "\\\\server\\x",
            "C:/Windows/x",
            "c:x",
            "a//b",
            "./a",
            "a/./b",
            "a\0b",
            "",
        ] {
            assert!(safe_rel(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn names_decode_per_appnote() {
        assert_eq!(decode_name(b"a/b", false).0, "a/b");
        assert_eq!(decode_name("ユーザ".as_bytes(), true).0, "ユーザ");
        let (s, _, note) = decode_name(&[0x82, b'.', b'x'], false);
        assert_eq!(s, "é.x");
        assert_eq!(note.unwrap().code, "zip.name_codepage_assumed");
        let (_, lossy, note) = decode_name(&[0xff, 0xfe], true);
        assert!(lossy && note.unwrap().code == "zip.name_not_utf8");
    }
}
