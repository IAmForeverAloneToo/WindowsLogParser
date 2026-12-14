//! `verify`: prove a collection is whole before anyone spends hours parsing
//! it, and read it back.
//!
//! Checks, each reported on its own:
//! 1. The manifest beside the collection parses, names this file and this
//!    format version, and (when an expected SHA-256 is given, from the status
//!    file or the case notes) hashes to it.
//! 2. Every data segment's bytes hash to the manifest's SHA-256, decompress
//!    on their own, and hold exactly the entries the manifest places there,
//!    with the manifest's sizes and SHA-256s.
//! 3. The final segment starts where the last data segment ends, holds the
//!    collection log and a byte-identical manifest, then the end-of-archive
//!    marker, and nothing follows it in the file.
//! 4. Every file the manifest says was stored is found exactly once; files
//!    it records as failed are not; no entry is unaccounted for.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::manifest::{FileStatus, Manifest, FORMAT, FORMAT_VERSION, LOG_ENTRY, MANIFEST_ENTRY};
use crate::tar::{Item, Reader};
use crate::writer::hex;

/// Which codec a collection file starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Detected {
    Zstd,
    Xz,
}

/// The codec of a file that starts like a zstd frame or an .xz stream.
pub fn sniff(path: &Path) -> io::Result<Option<Detected>> {
    let mut f = File::open(path)?;
    let mut m = [0u8; 6];
    let mut n = 0;
    while n < m.len() {
        let k = f.read(&mut m[n..])?;
        if k == 0 {
            break;
        }
        n += k;
    }
    Ok(if n >= 4 && m[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        Some(Detected::Zstd)
    } else if n == 6 && m == [0xFD, b'7', b'z', b'X', b'Z', 0x00] {
        Some(Detected::Xz)
    } else {
        None
    })
}

/// `<dir>/<stem>.manifest.json` for `<dir>/<stem>.tar.zst` or `.tar.xz`.
pub fn manifest_path(collection: &Path) -> Option<PathBuf> {
    let name = collection.file_name()?.to_str()?;
    let stem = name
        .strip_suffix(".tar.zst")
        .or_else(|| name.strip_suffix(".tar.xz"))?;
    Some(collection.with_file_name(format!("{stem}.manifest.json")))
}

/// A collection file whose name and first bytes say it is one. Its
/// manifest is not required here: a collection whose manifest is missing is
/// still a collection, and verify reports it as not intact.
pub fn looks_like_collection(path: &Path) -> bool {
    path.is_file() && manifest_path(path).is_some() && matches!(sniff(path), Ok(Some(_)))
}

#[derive(Debug, Clone, Serialize)]
pub struct Problem {
    pub code: &'static str,
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub collection: String,
    pub manifest_file: Option<String>,
    pub manifest_sha256: Option<String>,
    pub expected_manifest_sha256: Option<String>,
    pub codec: Option<Detected>,
    pub size: u64,
    pub segments_checked: usize,
    pub entries_checked: u64,
    pub bytes_checked: u64,
    pub files_complete: u64,
    pub files_partial: u64,
    pub files_failed: u64,
    /// Files the manifest records as partial or failed, with the reason.
    pub recorded_problems: Vec<Problem>,
    /// Anything that makes the collection untrustworthy as a whole.
    pub problems: Vec<Problem>,
}

impl Report {
    /// The collection matches its manifest byte for byte.
    pub fn intact(&self) -> bool {
        self.problems.is_empty()
    }
    /// 0: intact and every file complete; 3: intact, but the manifest
    /// records partial or failed files; 2: not intact.
    pub fn exit_code(&self) -> i32 {
        if !self.intact() {
            2
        } else if self.files_partial + self.files_failed > 0 {
            3
        } else {
            0
        }
    }
}

fn problem(code: &'static str, path: Option<&str>, message: impl Into<String>) -> Problem {
    Problem {
        code,
        path: path.map(str::to_string),
        message: message.into(),
    }
}

/// Decompress `r` as one or more concatenated streams of `codec`.
pub fn decoder<'a, R: Read + 'a>(codec: Detected, r: R) -> io::Result<Box<dyn Read + 'a>> {
    Ok(match codec {
        Detected::Zstd => Box::new(zstd::stream::read::Decoder::new(r)?),
        Detected::Xz => Box::new(liblzma::read::XzDecoder::new_multi_decoder(r)),
    })
}

/// Hashes everything read through it.
struct HashRead<R> {
    r: R,
    h: Sha256,
    n: u64,
}

impl<R: Read> Read for HashRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.r.read(buf)?;
        self.h.update(&buf[..n]);
        self.n += n as u64;
        Ok(n)
    }
}

/// Writes nothing, hashes everything.
struct HashSink {
    h: Sha256,
    n: u64,
}

impl Write for HashSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.h.update(buf);
        self.n += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What to do with each stored file while verifying.
pub trait Visit {
    /// Called for each data entry, then for the collection log and the
    /// manifest in the final segment, in archive order; a data entry's
    /// `data` must be read to its end or not at all (verify hashes whatever
    /// is left).
    fn file(&mut self, name: &str, size: u64, data: &mut dyn Read) -> io::Result<()>;
}

struct NoVisit;
impl Visit for NoVisit {
    fn file(&mut self, _: &str, _: u64, _: &mut dyn Read) -> io::Result<()> {
        Ok(())
    }
}

/// Verify `collection` against the manifest beside it.
pub fn verify(collection: &Path, expected_manifest_sha256: Option<&str>) -> Report {
    verify_visit(collection, expected_manifest_sha256, &mut NoVisit)
}

/// Verify, handing every stored file's bytes to `visit` as they are read
/// (extraction rides on this, so nothing is extracted that was not checked
/// in the same pass).
pub fn verify_visit(
    collection: &Path,
    expected_manifest_sha256: Option<&str>,
    visit: &mut dyn Visit,
) -> Report {
    let mut rep = Report {
        collection: collection.to_string_lossy().into_owned(),
        manifest_file: None,
        manifest_sha256: None,
        expected_manifest_sha256: expected_manifest_sha256.map(str::to_ascii_lowercase),
        codec: None,
        size: 0,
        segments_checked: 0,
        entries_checked: 0,
        bytes_checked: 0,
        files_complete: 0,
        files_partial: 0,
        files_failed: 0,
        recorded_problems: Vec::new(),
        problems: Vec::new(),
    };
    let size = match std::fs::metadata(collection) {
        Ok(m) => m.len(),
        Err(e) => {
            rep.problems
                .push(problem("collection.unreadable", None, e.to_string()));
            return rep;
        }
    };
    rep.size = size;
    let codec = match sniff(collection) {
        Ok(Some(c)) => c,
        Ok(None) => {
            rep.problems.push(problem(
                "collection.not_a_collection",
                None,
                "the file starts like neither a zstd frame nor an .xz stream",
            ));
            return rep;
        }
        Err(e) => {
            rep.problems
                .push(problem("collection.unreadable", None, e.to_string()));
            return rep;
        }
    };
    rep.codec = Some(codec);
    let Some(mpath) = manifest_path(collection) else {
        rep.problems.push(problem(
            "manifest.missing",
            None,
            "the collection's name does not end in .tar.zst or .tar.xz, so its manifest cannot be found beside it",
        ));
        return rep;
    };
    rep.manifest_file = Some(mpath.to_string_lossy().into_owned());
    let mbytes = match std::fs::read(&mpath) {
        Ok(b) => b,
        Err(e) => {
            rep.problems.push(problem(
                "manifest.missing",
                None,
                format!(
                    "cannot read {}: {e}; a collection without its manifest did not finish, or the manifest was not copied with it",
                    mpath.display()
                ),
            ));
            return rep;
        }
    };
    let msha = hex(&Sha256::digest(&mbytes));
    rep.manifest_sha256 = Some(msha.clone());
    if let Some(exp) = &rep.expected_manifest_sha256 {
        if *exp != msha {
            rep.problems.push(problem(
                "manifest.hash_mismatch",
                None,
                format!("the manifest hashes to {msha}, not the expected {exp}"),
            ));
        }
    }
    let manifest: Manifest = match serde_json::from_slice(&mbytes) {
        Ok(m) => m,
        Err(e) => {
            rep.problems
                .push(problem("manifest.unreadable", None, e.to_string()));
            return rep;
        }
    };
    if manifest.format != FORMAT || manifest.format_version != FORMAT_VERSION {
        rep.problems.push(problem(
            "manifest.unsupported_format",
            None,
            format!(
                "format {} version {}; this verifier reads {FORMAT} version {FORMAT_VERSION}",
                manifest.format, manifest.format_version
            ),
        ));
        return rep;
    }
    let fname = collection
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if manifest.file_name != fname {
        rep.problems.push(problem(
            "manifest.file_name_mismatch",
            None,
            format!(
                "the manifest describes {}, this file is {fname}",
                manifest.file_name
            ),
        ));
    }
    let expected_codec = match manifest.compression.method.as_str() {
        "zstd" => Some(Detected::Zstd),
        "xz" => Some(Detected::Xz),
        _ => None,
    };
    if expected_codec != Some(codec) {
        rep.problems.push(problem(
            "manifest.codec_mismatch",
            None,
            format!(
                "the manifest says {}, the file starts like {codec:?}",
                manifest.compression.method
            ),
        ));
        return rep;
    }

    // what each segment should hold
    let mut by_segment: BTreeMap<u32, BTreeMap<&str, (u64, &str)>> = BTreeMap::new();
    let mut stored_paths = BTreeSet::new();
    for f in &manifest.files {
        match f.status {
            FileStatus::Complete => rep.files_complete += 1,
            FileStatus::Partial => {
                rep.files_partial += 1;
                rep.recorded_problems.push(problem(
                    "file.partial",
                    Some(&f.path),
                    f.error.clone().unwrap_or_default(),
                ));
            }
            FileStatus::Failed => {
                rep.files_failed += 1;
                rep.recorded_problems.push(problem(
                    "file.failed",
                    Some(&f.path),
                    f.error.clone().unwrap_or_default(),
                ));
            }
        }
        if f.status == FileStatus::Failed {
            if f.segment.is_some() || f.sha256.is_some() {
                rep.problems.push(problem(
                    "manifest.inconsistent",
                    Some(&f.path),
                    "recorded as failed but given a segment or a hash",
                ));
            }
            continue;
        }
        let (Some(seg), Some(size), Some(sha)) = (f.segment, f.size, f.sha256.as_deref()) else {
            rep.problems.push(problem(
                "manifest.inconsistent",
                Some(&f.path),
                "recorded as stored but without a segment, size or hash",
            ));
            continue;
        };
        if !stored_paths.insert(f.path.as_str()) {
            rep.problems.push(problem(
                "manifest.duplicate_path",
                Some(&f.path),
                "the manifest lists this path twice",
            ));
            continue;
        }
        by_segment
            .entry(seg)
            .or_default()
            .insert(f.path.as_str(), (size, sha));
    }

    let file = match File::open(collection) {
        Ok(f) => f,
        Err(e) => {
            rep.problems
                .push(problem("collection.unreadable", None, e.to_string()));
            return rep;
        }
    };
    let mut expected_offset = 0u64;
    for (i, seg) in manifest.segments.iter().enumerate() {
        if seg.index as usize != i {
            rep.problems.push(problem(
                "segment.order",
                None,
                format!("segment {i} is numbered {}", seg.index),
            ));
        }
        if seg.offset != expected_offset {
            rep.problems.push(problem(
                "segment.gap",
                None,
                format!(
                    "segment {} starts at {}, the previous one ends at {expected_offset}",
                    seg.index, seg.offset
                ),
            ));
        }
        expected_offset = seg.offset.saturating_add(seg.length);
        if expected_offset > size {
            rep.problems.push(problem(
                "segment.missing",
                None,
                format!(
                    "segment {} ends at byte {expected_offset}, the file holds {size}: the collection is truncated",
                    seg.index
                ),
            ));
            continue;
        }
        rep.segments_checked += 1;
        let mut want = by_segment.remove(&seg.index).unwrap_or_default();
        check_segment(
            &file,
            codec,
            seg.offset,
            Some(seg.length),
            &seg.sha256,
            seg.entries,
            &mut want,
            &mut rep,
            visit,
            seg.index,
        );
        for (p, _) in want {
            rep.problems.push(problem(
                "file.missing",
                Some(p),
                format!(
                    "the manifest places it in segment {}, which does not hold it",
                    seg.index
                ),
            ));
        }
    }
    for (seg, files) in by_segment {
        for (p, _) in files {
            rep.problems.push(problem(
                "file.missing",
                Some(p),
                format!(
                    "the manifest places it in segment {seg}, which the manifest does not list"
                ),
            ));
        }
    }
    if manifest.final_segment_offset != expected_offset {
        rep.problems.push(problem(
            "segment.gap",
            None,
            format!(
                "the final segment is recorded at {}, the last data segment ends at {expected_offset}",
                manifest.final_segment_offset
            ),
        ));
    }
    check_final(
        &file,
        codec,
        manifest.final_segment_offset,
        &mbytes,
        &mut rep,
        visit,
    );
    rep
}

/// Reads `len` bytes from `offset` (or to the end), hashing them.
fn range(
    file: &File,
    offset: u64,
    len: Option<u64>,
) -> io::Result<HashRead<BufReader<io::Take<File>>>> {
    let mut f = file.try_clone()?;
    f.seek(SeekFrom::Start(offset))?;
    let take = f.take(len.unwrap_or(u64::MAX));
    Ok(HashRead {
        r: BufReader::with_capacity(1 << 20, take),
        h: Sha256::new(),
        n: 0,
    })
}

#[allow(clippy::too_many_arguments)]
fn check_segment(
    file: &File,
    codec: Detected,
    offset: u64,
    len: Option<u64>,
    sha: &str,
    entries: u64,
    want: &mut BTreeMap<&str, (u64, &str)>,
    rep: &mut Report,
    visit: &mut dyn Visit,
    index: u32,
) {
    match segment_hash(file, offset, len.unwrap_or(u64::MAX)) {
        Ok((got, n)) => {
            if got != sha {
                rep.problems.push(problem(
                    "segment.hash_mismatch",
                    None,
                    format!("segment {index} ({n} bytes) hashes to {got}, the manifest says {sha}"),
                ));
            }
        }
        Err(e) => {
            rep.problems
                .push(problem("collection.unreadable", None, e.to_string()));
            return;
        }
    }
    let raw = match range(file, offset, len) {
        Ok(r) => r,
        Err(e) => {
            rep.problems
                .push(problem("collection.unreadable", None, e.to_string()));
            return;
        }
    };
    let dec = match decoder(codec, raw) {
        Ok(d) => d,
        Err(e) => {
            rep.problems.push(problem(
                "segment.undecodable",
                None,
                format!("segment {index}: {e}"),
            ));
            return;
        }
    };
    let mut tr = Reader::new(dec);
    let mut seen = 0u64;
    loop {
        match tr.next_item() {
            Ok(None) => break,
            Ok(Some(Item::End)) => {
                rep.problems.push(problem(
                    "segment.early_end",
                    None,
                    format!("data segment {index} holds an end-of-archive marker"),
                ));
                break;
            }
            Ok(Some(Item::File { name, size })) => {
                seen += 1;
                rep.entries_checked += 1;
                let mut sink = HashSink {
                    h: Sha256::new(),
                    n: 0,
                };
                let res = {
                    let mut tee = TeeRead {
                        r: &mut tr,
                        h: &mut sink,
                    };
                    visit.file(&name, size, &mut tee)
                };
                if let Err(e) = res {
                    rep.problems
                        .push(problem("visit.failed", Some(&name), e.to_string()));
                }
                // hash whatever the visitor left unread
                if let Err(e) = tr.copy_data(&mut sink) {
                    rep.problems.push(problem(
                        "segment.undecodable",
                        Some(&name),
                        format!("segment {index}: {e}"),
                    ));
                    break;
                }
                rep.bytes_checked += sink.n;
                let got = hex(&sink.h.finalize());
                match want.remove(name.as_str()) {
                    Some((esize, esha)) => {
                        if esize != size || esha != got {
                            rep.problems.push(problem(
                                "file.hash_mismatch",
                                Some(&name),
                                format!(
                                    "stored {size} bytes hashing to {got}; the manifest says {esize} bytes, {esha}"
                                ),
                            ));
                        }
                    }
                    None => rep.problems.push(problem(
                        "file.unlisted",
                        Some(&name),
                        format!("segment {index} holds it; the manifest does not place it there"),
                    )),
                }
            }
            Err(e) => {
                rep.problems.push(problem(
                    "segment.undecodable",
                    None,
                    format!("segment {index}: {e}"),
                ));
                break;
            }
        }
    }
    if seen != entries {
        rep.problems.push(problem(
            "segment.entry_count",
            None,
            format!("segment {index} holds {seen} entries, the manifest says {entries}"),
        ));
    }
}

struct TeeRead<'a, R: Read> {
    r: &'a mut Reader<R>,
    h: &'a mut HashSink,
}

impl<R: Read> Read for TeeRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.r.read_some(buf)?;
        self.h.write_all(&buf[..n])?;
        Ok(n)
    }
}

/// SHA-256 of `len` bytes from `offset`.
fn segment_hash(file: &File, offset: u64, len: u64) -> io::Result<(String, u64)> {
    let mut r = range(file, offset, Some(len))?;
    io::copy(&mut r, &mut io::sink())?;
    Ok((hex(&r.h.finalize()), r.n))
}

fn check_final(
    file: &File,
    codec: Detected,
    offset: u64,
    manifest: &[u8],
    rep: &mut Report,
    visit: &mut dyn Visit,
) {
    let raw = match range(file, offset, None) {
        Ok(r) => r,
        Err(e) => {
            rep.problems
                .push(problem("collection.unreadable", None, e.to_string()));
            return;
        }
    };
    let dec = match decoder(codec, raw) {
        Ok(d) => d,
        Err(e) => {
            rep.problems
                .push(problem("final.undecodable", None, e.to_string()));
            return;
        }
    };
    let mut tr = Reader::new(dec);
    let mut names = Vec::new();
    let mut ended = false;
    loop {
        match tr.next_item() {
            Ok(None) => break,
            Ok(Some(Item::End)) => {
                ended = true;
                // after the marker, only zero blocks may follow (tar writers pad)
                let mut rest = Vec::new();
                if let Err(e) = tr_rest(&mut tr, &mut rest) {
                    rep.problems
                        .push(problem("final.undecodable", None, e.to_string()));
                } else if rest.iter().any(|&b| b != 0) {
                    rep.problems.push(problem(
                        "final.trailing_data",
                        None,
                        "data follows the end-of-archive marker",
                    ));
                }
                break;
            }
            Ok(Some(Item::File { name, size })) => {
                if name == MANIFEST_ENTRY || name == LOG_ENTRY {
                    let mut v = Vec::with_capacity(size.min(64 << 20) as usize);
                    if let Err(e) = tr.copy_data(&mut v) {
                        rep.problems
                            .push(problem("final.undecodable", None, e.to_string()));
                        break;
                    }
                    if name == MANIFEST_ENTRY && v != manifest {
                        rep.problems.push(problem(
                            "manifest.copy_mismatch",
                            None,
                            "the manifest inside the collection differs from the one beside it",
                        ));
                    }
                    if let Err(e) = visit.file(&name, size, &mut &v[..]) {
                        rep.problems
                            .push(problem("visit.failed", Some(&name), e.to_string()));
                    }
                }
                names.push(name);
            }
            Err(e) => {
                rep.problems
                    .push(problem("final.undecodable", None, e.to_string()));
                break;
            }
        }
    }
    if names != [LOG_ENTRY, MANIFEST_ENTRY] {
        rep.problems.push(problem(
            "final.unexpected_entries",
            None,
            format!("the final segment holds {names:?}, not [{LOG_ENTRY:?}, {MANIFEST_ENTRY:?}]"),
        ));
    }
    if !ended {
        rep.problems.push(problem(
            "final.no_end_marker",
            None,
            "the final segment does not end the archive: the collection is truncated",
        ));
    }
}

fn tr_rest<R: Read>(tr: &mut Reader<R>, out: &mut Vec<u8>) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    loop {
        let n = tr.read_raw(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        if out.len() < 1 << 20 {
            out.extend_from_slice(&buf[..n]);
        }
    }
}
