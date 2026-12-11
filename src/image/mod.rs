//! A disk image passed as the input, read in place: E01 (EWF), raw and split
//! raw, VHD, VHDX and VMDK. Its partitions are found (GPT, MBR, or none), and
//! every NTFS, FAT and exFAT volume is listed; each NTFS volume's Volume
//! Shadow Copies are volumes too, and separate evidence instances. The files
//! WLP decodes are chosen by path (see [`targets`]) and handled like the
//! members of a ZIP input: each is copied into a spool file under the output's
//! work directory, with a name WLP chooses, only when a worker is about to
//! decode it, and the spool is deleted when that job is done.
//!
//! Nothing is written to the image: every container file is opened read-only,
//! and its size and modification time are compared before and after the run.
//! See docs/disk-images.md for the rules and eval/disk-image for the checks
//! behind the choice of readers.

pub mod targets;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sootmark_disk::{FatVolume, FileEntry as FsEntry, Filesystem, NtfsVolume, StreamKind};

use crate::discover::{DiscoverError, Discovered, Kind};
use crate::model::Severity;
use crate::zip_input::{SpoolError, SpoolUsage};

/// The libraries that read each layer, for the manifest and `--version`.
pub const READERS: [(&str, &str); 6] = [
    ("E01 (EWF)", "sootmark-ewf 0.1.3"),
    ("VHDX", "sootmark-vhdx 0.1.4"),
    ("VHD", "vhd-core 0.1.4"),
    ("VMDK", "vmdk-core 0.8.4"),
    (
        "raw and split raw images, GPT and MBR partitions, NTFS, FAT and exFAT",
        "sootmark-disk 0.5.0",
    ),
    ("Volume Shadow Copies", "sootmark-vss 0.1.0"),
];

/// Bytes kept of each selected file's start, for the checks run before the
/// files are decoded (a hive's `regf`, a `$MFT`'s record header).
const HEAD_LEN: u64 = 64 * 1024;
/// Size of the copy buffer; a buffer of zeros is written as a hole.
const BUF: usize = 1 << 20;
/// Deepest VMDK delta chain followed.
const MAX_VMDK_CHAIN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Ewf,
    Raw,
    Vhd,
    Vhdx,
    Vmdk,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Ewf => "ewf",
            Format::Raw => "raw",
            Format::Vhd => "vhd",
            Format::Vhdx => "vhdx",
            Format::Vmdk => "vmdk",
        }
    }
}

/// What to take from an image.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Every allocated file, rather than only those [`targets::select`] picks.
    pub all_files: bool,
    /// Read each NTFS volume's shadow copies.
    pub shadow_copies: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            all_files: false,
            shadow_copies: true,
        }
    }
}

fn read_up_to(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        let k = f.read(&mut buf[n..])?;
        if k == 0 {
            break;
        }
        n += k;
    }
    Ok(n)
}

fn ext_lower(p: &Path) -> String {
    p.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

/// Which image format the file at `p` is, from its signature (raw images,
/// which have none, from their extension and a boot sector or partition
/// table): `Ok(None)` when it is not an image, `Err` when it is one WLP does
/// not read (the reason).
pub fn detect(p: &Path) -> Result<Option<Format>, String> {
    let mut f = File::open(p).map_err(|e| e.to_string())?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    let mut head = [0u8; 1024];
    let n = read_up_to(&mut f, &mut head).map_err(|e| e.to_string())?;
    let head = &head[..n];
    if head.starts_with(b"EVF\x09\x0d\x0a\xff\x00") {
        return Ok(Some(Format::Ewf));
    }
    if head.starts_with(b"EVF2\x0d\x0a\x81\x00") {
        return Err("an Ex01 (EWF version 2) image, which WLP does not read; convert it to E01 or raw first (for example with ewfexport)".into());
    }
    if head.starts_with(b"LVF\x09\x0d\x0a\xff\x00") || head.starts_with(b"LEF2\x0d\x0a\x81\x00") {
        return Err("an L01/Lx01 logical evidence file, which WLP does not read".into());
    }
    if head.starts_with(b"vhdxfile") {
        return Ok(Some(Format::Vhdx));
    }
    if head.starts_with(b"KDMV")
        || head.starts_with(b"COWD")
        || head.starts_with(b"# Disk DescriptorFile")
    {
        return Ok(Some(Format::Vmdk));
    }
    if head.starts_with(b"conectix") {
        return Ok(Some(Format::Vhd));
    }
    if len >= 512 {
        let mut foot = [0u8; 8];
        f.seek(SeekFrom::Start(len - 512))
            .map_err(|e| e.to_string())?;
        if read_up_to(&mut f, &mut foot).map_err(|e| e.to_string())? == 8 && &foot == b"conectix" {
            return Ok(Some(Format::Vhd));
        }
    }
    let ext = ext_lower(p);
    let raw_ext = matches!(ext.as_str(), "raw" | "dd" | "img" | "ima" | "000" | "001");
    let boot_sig = head.len() >= 512 && head[510] == 0x55 && head[511] == 0xAA;
    if raw_ext && (boot_sig || head.get(512..520) == Some(b"EFI PART")) {
        return Ok(Some(Format::Raw));
    }
    if matches!(
        ext.as_str(),
        "e01" | "ex01" | "vhd" | "vhdx" | "avhd" | "avhdx" | "vmdk" | "s01" | "l01"
    ) {
        return Err(format!(
            "named like a .{ext} disk image but its signature is not one; the file is damaged or not an image"
        ));
    }
    Ok(None)
}

/// The evidence label an image gets by default: its name without the
/// extension (`HOST.E01` and `HOST.001` both give `HOST`).
pub fn default_label(p: &Path) -> String {
    p.file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "image".into())
}

trait ReadSeekSend: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeekSend for T {}

/// The container's media, shared by every reader of it. Each holder keeps its
/// own position; reads lock the container for one read at a time.
#[derive(Clone)]
struct SharedDisk {
    inner: Arc<Mutex<Box<dyn ReadSeekSend>>>,
    len: u64,
    pos: u64,
}

impl Read for SharedDisk {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.len - self.pos).unwrap_or(usize::MAX));
        let mut g = self
            .inner
            .lock()
            .map_err(|_| io::Error::other("image reader poisoned"))?;
        g.seek(SeekFrom::Start(self.pos))?;
        let k = g.read(&mut buf[..want])?;
        self.pos += k as u64;
        Ok(k)
    }
}

fn seek_to(pos: u64, len: u64, to: SeekFrom) -> io::Result<u64> {
    let p = match to {
        SeekFrom::Start(p) => i128::from(p),
        SeekFrom::End(d) => i128::from(len) + i128::from(d),
        SeekFrom::Current(d) => i128::from(pos) + i128::from(d),
    };
    u64::try_from(p).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "seek before start"))
}

impl Seek for SharedDisk {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.pos = seek_to(self.pos, self.len, to)?;
        Ok(self.pos)
    }
}

/// A byte range of the disk (a partition), as a stream of its own.
#[derive(Clone)]
struct Part {
    disk: SharedDisk,
    start: u64,
    len: u64,
    pos: u64,
}

impl Read for Part {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.len - self.pos).unwrap_or(usize::MAX));
        self.disk.seek(SeekFrom::Start(self.start + self.pos))?;
        let k = self.disk.read(&mut buf[..want])?;
        self.pos += k as u64;
        Ok(k)
    }
}

impl Seek for Part {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        self.pos = seek_to(self.pos, self.len, to)?;
        Ok(self.pos)
    }
}

/// What a volume is read through: the partition itself, or a shadow copy's
/// view of it.
enum Source {
    Live(BufReader<Part>),
    Shadow(BufReader<vss::SnapshotReader<Part>>),
}

impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Source::Live(r) => r.read(buf),
            Source::Shadow(r) => r.read(buf),
        }
    }
}

impl Seek for Source {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        match self {
            Source::Live(r) => r.seek(to),
            Source::Shadow(r) => r.seek(to),
        }
    }
}

enum Fs {
    Ntfs(NtfsVolume),
    Fat(FatVolume),
}

/// A volume opened for reading: its file system and what it reads through.
struct Open {
    fs: Fs,
    src: Source,
}

impl Open {
    fn files(&mut self) -> io::Result<Vec<FsEntry>> {
        match &self.fs {
            Fs::Ntfs(v) => v.files(&mut self.src),
            Fs::Fat(v) => Ok(v.files()),
        }
    }
    fn read(
        &mut self,
        e: &FsEntry,
        consume: &mut dyn FnMut(&mut dyn Read) -> io::Result<()>,
    ) -> io::Result<()> {
        match &self.fs {
            Fs::Ntfs(v) => v.read(&mut self.src, e, consume),
            Fs::Fat(v) => v.read(&mut self.src, e, consume),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FsKind {
    Ntfs,
    Fat,
}

/// Where a volume is and how to open it again.
struct Volume {
    label: String,
    evidence_instance: String,
    part: Part,
    fs: FsKind,
    /// The shadow copies of the partition and which one this is.
    shadow: Option<(Arc<vss::Shadows>, usize)>,
    open: Mutex<Option<Open>>,
    /// Jobs of the current wave that still need this volume; at zero its
    /// file listing (memory proportional to the files on it) is dropped.
    pending: AtomicUsize,
}

impl Volume {
    fn open(&self) -> io::Result<Open> {
        let mut src = match &self.shadow {
            None => Source::Live(BufReader::with_capacity(1 << 16, self.part.clone())),
            Some((shadows, i)) => Source::Shadow(BufReader::with_capacity(
                1 << 16,
                shadows.snapshot_view(self.part.clone(), *i)?,
            )),
        };
        let len = match &src {
            Source::Live(_) => self.part.len,
            Source::Shadow(r) => r.get_ref().len(),
        };
        let fs = match self.fs {
            FsKind::Ntfs => Fs::Ntfs(NtfsVolume::open(&mut src, 0, len)?),
            FsKind::Fat => Fs::Fat(FatVolume::open(&mut src, 0, len)?),
        };
        Ok(Open { fs, src })
    }
}

/// One selected file: its volume, its entry in that volume's listing and
/// the first bytes of its content.
struct Member {
    vol: usize,
    entry: FsEntry,
    head: Vec<u8>,
}

/// An opened disk image, shared by the workers.
pub struct Image {
    volumes: Vec<Volume>,
    by_label: BTreeMap<String, usize>,
    members: BTreeMap<String, Member>,
    /// Container files with their size and modification time when opened.
    files: Vec<(PathBuf, u64, Option<std::time::SystemTime>)>,
    pub usage: SpoolUsage,
    pub spool_dir: PathBuf,
}

/// The result of opening an image.
pub struct Opened {
    pub image: Image,
    pub found: Vec<Discovered>,
    pub run_level: Vec<DiscoverError>,
    /// `input` section of the manifest (beyond kind, name and size).
    pub meta: Value,
}

fn warn(code: &'static str, message: String) -> DiscoverError {
    DiscoverError {
        rel: String::new(),
        code,
        severity: Severity::Warning,
        message,
    }
}

fn error(code: &'static str, message: String) -> DiscoverError {
    DiscoverError {
        rel: String::new(),
        code,
        severity: Severity::Error,
        message,
    }
}

/// Container files beside `p` that belong to it: `.E01`, `.E02`, ... for an
/// E01, `.001`, `.002`, ... for a split raw image.
fn siblings(p: &Path, digits_only: bool) -> Vec<PathBuf> {
    let (Some(dir), Some(stem)) = (p.parent(), p.file_stem()) else {
        return vec![p.to_path_buf()];
    };
    let ext = ext_lower(p);
    let mut out = vec![p.to_path_buf()];
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for e in rd.flatten() {
        let q = e.path();
        if q == p || q.file_stem() != Some(stem) {
            continue;
        }
        let x = ext_lower(&q);
        let ok = if digits_only {
            x.len() == ext.len() && x.chars().all(|c| c.is_ascii_digit())
        } else {
            x.len() == 3 && x.starts_with('e') && x[1..].chars().all(|c| c.is_ascii_alphanumeric())
        };
        if ok {
            out.push(q);
        }
    }
    out.sort();
    out
}

fn parent_hint(descriptor: &str) -> Option<String> {
    descriptor.lines().find_map(|l| {
        let l = l.trim();
        let v = l.strip_prefix("parentFileNameHint")?.trim_start();
        let v = v.strip_prefix('=')?.trim();
        Some(v.trim_matches('"').to_string())
    })
}

fn extent_files(descriptor: &str) -> Vec<String> {
    descriptor
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            let first = l.split_whitespace().next()?;
            if !matches!(first, "RW" | "RDONLY" | "NOACCESS") {
                return None;
            }
            let a = l.find('"')?;
            let b = l[a + 1..].find('"')?;
            Some(l[a + 1..a + 1 + b].to_string())
        })
        .collect()
}

/// A file name a VMDK descriptor gives (an extent or a parent), as a path
/// beside it: names that leave its directory are refused.
fn beside(dir: &Path, name: &str) -> Result<PathBuf, String> {
    let rel = Path::new(name);
    if name.contains('\\') || rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(format!(
            "the descriptor names {name:?}, which is not a file beside it; WLP only opens files in the image's own directory"
        ));
    }
    Ok(dir.join(rel))
}

type Container = (
    Box<dyn ReadSeekSend>,
    u64,
    Value,
    Vec<DiscoverError>,
    Vec<PathBuf>,
);

fn open_container(path: &Path, fmt: Format) -> Result<Container, String> {
    let mut notes = Vec::new();
    match fmt {
        Format::Ewf => {
            let e = sootmark_ewf::Ewf::open_path(path).map_err(|e| format!("E01: {e}"))?;
            let size = e.media_size();
            let acq = e.acquisition().map(|a| {
                json!({
                    "case_number": a.case_number, "evidence_number": a.evidence_number,
                    "description": a.description, "examiner": a.examiner, "notes": a.notes,
                    "acquired": a.acquired, "system_date": a.system_date,
                    "software_version": a.software_version, "operating_system": a.operating_system,
                })
            });
            let files = siblings(path, false);
            Ok((Box::new(e), size, json!({"acquisition": acq}), notes, files))
        }
        Format::Raw => {
            let r = sootmark_disk::SplitImage::open(path).map_err(|e| format!("raw image: {e}"))?;
            let size = r.len();
            let files = if ext_lower(path).chars().all(|c| c.is_ascii_digit()) {
                siblings(path, true)
            } else {
                vec![path.to_path_buf()]
            };
            Ok((Box::new(r), size, json!({}), notes, files))
        }
        Format::Vhdx => {
            let f = File::open(path).map_err(|e| e.to_string())?;
            let v =
                sootmark_vhdx::Vhdx::open(BufReader::new(f)).map_err(|e| format!("VHDX: {e}"))?;
            let pending = v.has_pending_log();
            if pending {
                notes.push(warn(
                    "image.vhdx_pending_log",
                    "the VHDX was not closed cleanly: its log holds writes that have not reached the data blocks, and WLP reads the blocks as they are without replaying the log, so the most recent changes inside the disk may be missing".into(),
                ));
            }
            let size = v.virtual_size();
            Ok((
                Box::new(v),
                size,
                json!({"pending_log": pending}),
                notes,
                vec![path.to_path_buf()],
            ))
        }
        Format::Vhd => {
            let v = vhd::VhdReader::open(path).map_err(|e| format!("VHD: {e}"))?;
            let size = v.virtual_disk_size();
            let kind = format!("{:?}", v.disk_type()).to_lowercase();
            Ok((
                Box::new(v),
                size,
                json!({"disk_type": kind}),
                notes,
                vec![path.to_path_buf()],
            ))
        }
        Format::Vmdk => {
            let dir = path.parent().unwrap_or(Path::new("."));
            let first = vmdk::VmdkFileReader::open_path(path).map_err(|e| format!("VMDK: {e}"))?;
            let mut files = vec![path.to_path_buf()];
            for x in extent_files(first.descriptor_text()) {
                files.push(beside(dir, &x)?);
            }
            if first.parent_cid() == 0xffff_ffff {
                let size = first.virtual_disk_size();
                return Ok((
                    Box::new(first),
                    size,
                    json!({"chain": [path.file_name().map(|n| n.to_string_lossy().into_owned())]}),
                    notes,
                    files,
                ));
            }
            // A delta (snapshot) disk: read through its parents, each checked
            // against the content ID its child expects.
            let mut chain = vec![path.file_name().map(|n| n.to_string_lossy().into_owned())];
            let mut child = first;
            let mut child_path = path.to_path_buf();
            for depth in 0.. {
                if child.parent_cid() == 0xffff_ffff {
                    break;
                }
                if depth == MAX_VMDK_CHAIN {
                    return Err(format!(
                        "VMDK: more than {MAX_VMDK_CHAIN} delta disks in the chain"
                    ));
                }
                let hint = parent_hint(child.descriptor_text()).filter(|h| !h.is_empty()).ok_or_else(|| {
                    format!("VMDK: {} is a delta disk (parentCID {:08x}) without a parentFileNameHint; its parent is needed to read it", child_path.display(), child.parent_cid())
                })?;
                let pdir = child_path.parent().unwrap_or(Path::new("."));
                let ppath = beside(pdir, &hint)?;
                let parent = vmdk::VmdkFileReader::open_path(&ppath).map_err(|e| {
                    format!(
                        "VMDK: the parent {} of delta disk {} cannot be opened: {e}",
                        ppath.display(),
                        child_path.display()
                    )
                })?;
                if parent.cid() != child.parent_cid() {
                    return Err(format!(
                        "VMDK: {} expects a parent with content ID {:08x}, but {} has {:08x} (the parent changed after the delta was made); not read",
                        child_path.display(), child.parent_cid(), ppath.display(), parent.cid()
                    ));
                }
                let ppdir = ppath.parent().unwrap_or(Path::new(".")).to_path_buf();
                files.push(ppath.clone());
                for x in extent_files(parent.descriptor_text()) {
                    files.push(beside(&ppdir, &x)?);
                }
                chain.push(ppath.file_name().map(|n| n.to_string_lossy().into_owned()));
                child = parent;
                child_path = ppath;
            }
            let r = vmdk::VmdkChainReader::open(path).map_err(|e| format!("VMDK: {e}"))?;
            if r.depth() != chain.len() {
                return Err(format!(
                    "VMDK: the chain reader found {} layers where WLP found {}; not read",
                    r.depth(),
                    chain.len()
                ));
            }
            let size = r.virtual_disk_size();
            files.sort();
            files.dedup();
            Ok((Box::new(r), size, json!({"chain": chain}), notes, files))
        }
    }
}

fn stat(p: &Path) -> (u64, Option<std::time::SystemTime>) {
    match fs::metadata(p) {
        Ok(m) => (m.len(), m.modified().ok()),
        Err(_) => (0, None),
    }
}

/// The path WLP gives a file of a volume: the volume's label, the path from
/// its root, and `:stream` for an alternate data stream.
fn rel_of(label: &str, e: &FsEntry) -> String {
    let mut r = format!("{label}/{}", e.path.join("/"));
    if let Some(s) = &e.stream {
        r.push(':');
        r.push_str(s);
    }
    r
}

/// Open the image at `path` and list the files to decode.
pub fn open(
    path: &Path,
    fmt: Format,
    ev: &str,
    spool_dir: &Path,
    opts: Options,
) -> Result<Opened, String> {
    let (reader, size, container_meta, mut run_level, files) = open_container(path, fmt)?;
    let disk = SharedDisk {
        inner: Arc::new(Mutex::new(reader)),
        len: size,
        pos: 0,
    };
    let (scheme, parts) = sootmark_disk::partitions(&mut disk.clone(), size)
        .map_err(|e| format!("the partition table cannot be read: {e}"))?;
    let mut volumes: Vec<Volume> = Vec::new();
    let mut vol_meta = Vec::new();
    for p in &parts {
        let label = if scheme == sootmark_disk::Scheme::None {
            "volume".to_string()
        } else {
            format!("p{}", p.slot + 1)
        };
        let part = Part {
            disk: disk.clone(),
            start: p.offset,
            len: p.length,
            pos: 0,
        };
        let kind = match &p.kind {
            sootmark_disk::PartitionType::Gpt(g) => json!({"gpt_type": g}),
            sootmark_disk::PartitionType::Mbr(t) => json!({"mbr_type": format!("0x{t:02x}")}),
            sootmark_disk::PartitionType::WholeDisk => json!("whole disk"),
        };
        let mut m = json!({
            "label": label, "offset": p.offset, "length": p.length, "type": kind, "name": p.name,
        });
        let fs = match sootmark_disk::identify(&mut disk.clone(), p) {
            Ok(f) => f,
            Err(e) => {
                m["file_system"] = json!("unreadable");
                m["note"] = json!(format!("the boot sector cannot be read: {e}"));
                run_level.push(error(
                    "image.volume_unreadable",
                    format!("volume {label}: the boot sector cannot be read: {e}"),
                ));
                vol_meta.push(m);
                continue;
            }
        };
        let fs_kind = match fs {
            Filesystem::Ntfs => FsKind::Ntfs,
            Filesystem::Fat | Filesystem::ExFat => FsKind::Fat,
            Filesystem::Unknown => {
                let mut boot = [0u8; 16];
                let bitlocker = {
                    let mut r = part.clone();
                    r.read_exact(&mut boot).is_ok() && &boot[3..11] == b"-FVE-FS-"
                };
                m["file_system"] = json!(if bitlocker { "bitlocker" } else { "unknown" });
                if bitlocker {
                    m["note"] = json!("BitLocker-encrypted; WLP does not decrypt volumes, so nothing on it is read");
                    run_level.push(warn("image.volume_encrypted", format!("volume {label} is BitLocker-encrypted; WLP does not decrypt volumes, so nothing on it was read")));
                } else {
                    m["note"] = json!("no NTFS, FAT or exFAT file system; not read");
                }
                vol_meta.push(m);
                continue;
            }
        };
        m["file_system"] = json!(match fs {
            Filesystem::Ntfs => "ntfs",
            Filesystem::Fat => "fat",
            _ => "exfat",
        });
        m["evidence_instance"] = json!(ev);
        volumes.push(Volume {
            label: label.clone(),
            evidence_instance: ev.to_string(),
            part: part.clone(),
            fs: fs_kind,
            shadow: None,
            open: Mutex::new(None),
            pending: AtomicUsize::new(0),
        });
        let live = volumes.len() - 1;
        // shadow copies of an NTFS volume
        let mut snaps = Vec::new();
        if fs_kind == FsKind::Ntfs && opts.shadow_copies {
            match vss::read_catalog(&mut part.clone()) {
                Err(e) => run_level.push(warn("image.vss_unreadable", format!("volume {label}: the shadow copy catalog cannot be read, so no snapshots of it were read: {e}"))),
                Ok(sh) => {
                    for pr in &sh.problems {
                        run_level.push(warn("image.vss_problem", format!("volume {label}: shadow copy metadata at offset {}: {pr}", pr.offset)));
                    }
                    let sh = Arc::new(sh);
                    for (i, s) in sh.snapshots.iter().enumerate() {
                        let slabel = format!("{label}-vss{}", i + 1);
                        let sev = format!("{ev}@{slabel}");
                        let info = s.info.as_ref();
                        snaps.push(json!({
                            "label": slabel, "evidence_instance": sev, "number": i + 1,
                            "created_utc": s.creation_time.to_string(), "store_id": s.store_id.to_string(),
                            "shadow_copy_id": info.map(|x| x.copy_id.to_string()),
                            "shadow_copy_set_id": info.map(|x| x.copy_set_id.to_string()),
                            "attribute_flags": info.map(|x| format!("0x{:08x}", x.attribute_flags)),
                            "operating_machine": info.map(|x| x.operating_machine.clone()),
                            "volume_size": s.volume_size,
                            "has_store": s.store.is_some(),
                        }));
                        volumes.push(Volume {
                            label: slabel,
                            evidence_instance: sev,
                            part: part.clone(),
                            fs: FsKind::Ntfs,
                            shadow: Some((Arc::clone(&sh), i)),
                            open: Mutex::new(None),
                            pending: AtomicUsize::new(0),
                        });
                    }
                    m["shadow_copies"] = json!({
                        "header": sh.header.is_some(),
                        "snapshots": snaps.len(),
                    });
                }
            }
        } else if fs_kind == FsKind::Ntfs {
            m["shadow_copies"] = json!("not read (--no-vss)");
        }
        m["snapshots"] = json!(snaps);
        m["volume_index"] = json!(live);
        vol_meta.push(m);
    }

    if volumes.is_empty() {
        run_level.push(warn(
            "image.no_readable_volume",
            format!(
                "the image holds no NTFS, FAT or exFAT volume WLP can read ({} partition(s) found), so nothing in it was read",
                parts.len()
            ),
        ));
    }

    // ---- list each volume, one at a time, and choose its files ----
    let mut members: BTreeMap<String, Member> = BTreeMap::new();
    let mut found = Vec::new();
    let mut counts: Vec<Value> = Vec::new();
    for (vi, v) in volumes.iter().enumerate() {
        let mut o = match v.open() {
            Ok(o) => o,
            Err(e) => {
                run_level.push(error("image.volume_unreadable", format!("volume {}: its file system cannot be opened, so nothing on it was read: {e}", v.label)));
                counts.push(json!({"label": v.label, "error": e.to_string()}));
                continue;
            }
        };
        let list = match o.files() {
            Ok(l) => l,
            Err(e) => {
                run_level.push(error(
                    "image.volume_unreadable",
                    format!(
                        "volume {}: its files cannot be listed, so nothing on it was read: {e}",
                        v.label
                    ),
                ));
                counts.push(json!({"label": v.label, "error": e.to_string()}));
                continue;
            }
        };
        let (mut listed, mut selected, mut dup) = (0u64, 0u64, 0u64);
        let mut by_rule: BTreeMap<&'static str, u64> = BTreeMap::new();
        for e in list {
            if e.kind != StreamKind::Data {
                continue;
            }
            listed += 1;
            let rule = if opts.all_files {
                Some("all")
            } else {
                targets::select(&e.path, e.stream.as_deref())
            };
            let Some(rule) = rule else { continue };
            let rel = rel_of(&v.label, &e);
            if members.contains_key(&rel) {
                dup += 1;
                continue;
            }
            // the first bytes, for the checks made before decoding
            let mut head = Vec::new();
            let want = HEAD_LEN.min(e.size);
            let _ = o.read(&e, &mut |r| r.take(want).read_to_end(&mut head).map(|_| ()));
            selected += 1;
            *by_rule.entry(rule).or_default() += 1;
            found.push(Discovered {
                rel: rel.clone(),
                abs: spool_dir.join(format!("i{}", members.len())),
                kind: Kind::File,
                size: Some(e.size),
                lossy_name: false,
            });
            members.insert(
                rel,
                Member {
                    vol: vi,
                    entry: e,
                    head,
                },
            );
        }
        if dup > 0 {
            run_level.push(warn("image.duplicate_path", format!("volume {}: {dup} file(s) share a path with another file on it (names that differ only in a way the path cannot show); only the first of each was read", v.label)));
        }
        counts.push(json!({
            "label": v.label, "evidence_instance": v.evidence_instance,
            "files_listed": listed, "files_selected": selected, "selected_by_rule": by_rule,
        }));
        // memory: the listing is rebuilt when the volume is next needed
        drop(o);
    }
    found.sort_by(|a, b| a.rel.cmp(&b.rel));
    let by_label = volumes
        .iter()
        .enumerate()
        .map(|(i, v)| (v.label.clone(), i))
        .collect();
    let files: Vec<(PathBuf, u64, Option<std::time::SystemTime>)> = files
        .into_iter()
        .map(|p| {
            let (n, t) = stat(&p);
            (p, n, t)
        })
        .collect();
    let meta = json!({
        "format": fmt.as_str(),
        "media_size": size,
        "container": container_meta,
        "container_files": files.iter().map(|(p, n, _)| json!({"name": p.file_name().map(|x| x.to_string_lossy().into_owned()), "size": n})).collect::<Vec<_>>(),
        "partition_scheme": format!("{scheme:?}").to_lowercase(),
        "volumes": vol_meta,
        "listing": counts,
        "selection": if opts.all_files { "all allocated files (--image-files all)" } else { "the files WLP decodes, chosen by path (docs/disk-images.md)" },
        "readers": READERS.iter().map(|(what, lib)| json!({"reads": what, "library": lib})).collect::<Vec<_>>(),
    });
    Ok(Opened {
        image: Image {
            volumes,
            by_label,
            members,
            files,
            usage: SpoolUsage::default(),
            spool_dir: spool_dir.to_path_buf(),
        },
        found,
        run_level,
        meta,
    })
}

impl Image {
    fn vol_of(&self, rel: &str) -> Option<usize> {
        self.by_label.get(rel.split('/').next()?).copied()
    }

    /// The evidence instance of the file at `rel`: the image's own label for
    /// a live volume, `<label>@<volume>-vss<n>` for a shadow copy's.
    pub fn evidence_instance(&self, rel: &str) -> Option<&str> {
        self.vol_of(rel)
            .map(|i| self.volumes[i].evidence_instance.as_str())
    }

    /// Up to `len` first bytes of the file at `rel` (at most 64 KiB).
    pub fn head(&self, rel: &str, len: u64) -> Option<&[u8]> {
        let m = self.members.get(rel)?;
        Some(&m.head[..m.head.len().min(usize::try_from(len).unwrap_or(usize::MAX))])
    }

    /// Before a wave of jobs: how many of them need each volume, given the
    /// relative paths of every file each job reads.
    pub fn begin_wave<'a>(&self, jobs: impl Iterator<Item = &'a str>) {
        for v in &self.volumes {
            v.pending.store(0, Ordering::SeqCst);
        }
        for rel in jobs {
            if let Some(i) = self.vol_of(rel) {
                self.volumes[i].pending.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    /// A job of the current wave that read from the volume of `rel` is done;
    /// the volume's listing is dropped when no job of the wave needs it.
    pub fn job_done(&self, rel: &str) {
        let Some(i) = self.vol_of(rel) else { return };
        let v = &self.volumes[i];
        let left = v
            .pending
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                Some(n.saturating_sub(1))
            })
            .unwrap_or(0)
            .saturating_sub(1);
        if left == 0 {
            if let Ok(mut g) = v.open.lock() {
                *g = None;
            }
        }
    }

    /// The container files changed (size or modification time) since the
    /// image was opened: their names.
    pub fn changed_files(&self) -> Vec<String> {
        self.files
            .iter()
            .filter(|(p, n, t)| stat(p) != (*n, *t))
            .map(|(p, _, _)| {
                p.file_name()
                    .map(|x| x.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .collect()
    }

    /// The volumes, for the report: label, evidence instance.
    pub fn instances(&self) -> Vec<(String, String)> {
        self.volumes
            .iter()
            .map(|v| (v.label.clone(), v.evidence_instance.clone()))
            .collect()
    }
}

/// Copies selected files into spool files for one job and deletes them after.
pub struct Spooler<'a> {
    img: &'a Image,
    tag: String,
    seq: u64,
    made: Vec<(PathBuf, u64)>,
}

impl<'a> Spooler<'a> {
    pub fn new(img: &'a Image, worker: usize) -> Spooler<'a> {
        Spooler {
            img,
            tag: format!("w{worker}"),
            seq: 0,
            made: Vec::new(),
        }
    }

    /// A copy of `d` whose `abs` is a spool file holding the file's bytes.
    pub fn local(&mut self, d: &Discovered) -> Result<Discovered, SpoolError> {
        let p = self.spool(&d.rel)?;
        Ok(Discovered {
            abs: p,
            ..d.clone()
        })
    }

    /// Copy the file at `rel` out of the image; the spool file's path.
    pub fn spool(&mut self, rel: &str) -> Result<PathBuf, SpoolError> {
        let img = self.img;
        let m = img
            .members
            .get(rel)
            .ok_or_else(|| SpoolError::Member("not a file chosen from the image".into()))?;
        let v = &img.volumes[m.vol];
        self.seq += 1;
        let p = img.spool_dir.join(format!("{}-{}", self.tag, self.seq));
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(SpoolError::Output)?;
        self.made.push((p.clone(), 0));
        let sparse = make_sparse(&out);
        let mut guard = v
            .open
            .lock()
            .map_err(|_| SpoolError::Member("the volume's reader failed earlier".into()))?;
        if guard.is_none() {
            *guard = Some(v.open().map_err(|e| {
                SpoolError::Member(format!("volume {} cannot be opened again: {e}", v.label))
            })?);
        }
        let o = guard.as_mut().expect("opened above");
        let want = m.entry.size;
        let mut written: u64 = 0;
        let mut hole: u64 = 0;
        let mut write_err: Option<io::Error> = None;
        let usage = &img.usage;
        let idx = self.made.len() - 1;
        let made = &mut self.made;
        let r = o.read(&m.entry, &mut |r| {
            let mut r = r.take(want);
            let mut buf = vec![0u8; BUF];
            loop {
                let mut n = 0;
                while n < buf.len() {
                    let k = r.read(&mut buf[n..])?;
                    if k == 0 {
                        break;
                    }
                    n += k;
                }
                if n == 0 {
                    break;
                }
                let res = if sparse && buf[..n].iter().all(|&b| b == 0) {
                    hole += n as u64;
                    Ok(())
                } else {
                    let s = if hole > 0 {
                        out.seek(SeekFrom::Current(hole as i64)).map(|_| ())
                    } else {
                        Ok(())
                    };
                    hole = 0;
                    s.and_then(|_| out.write_all(&buf[..n]))
                };
                if let Err(e) = res {
                    write_err = Some(e);
                    return Err(io::Error::other("spool write failed"));
                }
                written += n as u64;
                made[idx].1 = written;
                let now = usage.current.fetch_add(n as u64, Ordering::SeqCst) + n as u64;
                usage.peak.fetch_max(now, Ordering::SeqCst);
                usage.bytes.fetch_add(n as u64, Ordering::SeqCst);
                if n < buf.len() {
                    break;
                }
            }
            Ok(())
        });
        drop(guard);
        if let Some(e) = write_err {
            return Err(SpoolError::Output(e));
        }
        if let Err(e) = r {
            return Err(SpoolError::Member(format!(
                "reading it from volume {} failed after {written} of {want} bytes: {e}",
                v.label
            )));
        }
        if written != want {
            return Err(SpoolError::Member(format!(
                "volume {} gave {written} of its {want} bytes",
                v.label
            )));
        }
        // a trailing hole: the file still has its full length
        out.set_len(written).map_err(SpoolError::Output)?;
        out.sync_all().map_err(SpoolError::Output)?;
        usage.members.fetch_add(1, Ordering::SeqCst);
        Ok(p)
    }

    /// Delete this job's spool files. An error is an output problem.
    pub fn cleanup(&mut self) -> io::Result<()> {
        let mut first = None;
        for (p, n) in self.made.drain(..) {
            match fs::remove_file(&p) {
                Ok(()) => {
                    self.img.usage.current.fetch_sub(n, Ordering::SeqCst);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    first.get_or_insert(e);
                }
            }
        }
        match first {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl Drop for Spooler<'_> {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

/// Mark a new spool file sparse, so ranges of zeros (the deallocated start
/// of a `$UsnJrnl:$J`, gigabytes long) take no disk space. On Unix a seek
/// past the end leaves a hole on file systems that have them; on Windows
/// the file must be marked first. Without it zeros are written out.
#[cfg(windows)]
fn make_sparse(f: &File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let mut ret: u32 = 0;
    // SAFETY: a valid handle of a file this process opened for writing; no
    // input or output buffer (FSCTL_SET_SPARSE without one sets the flag).
    let ok = unsafe {
        DeviceIoControl(
            f.as_raw_handle() as _,
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut ret,
            std::ptr::null_mut(),
        )
    };
    ok != 0
}

#[cfg(not(windows))]
fn make_sparse(_: &File) -> bool {
    true
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// The report's "Disk image" section, from the manifest's `input` object of
/// a disk image run; empty for any other input, so the reports of the other
/// inputs are unchanged.
pub fn report_section(input: &Value) -> String {
    use std::fmt::Write as _;
    if input["kind"] != "disk_image" {
        return String::new();
    }
    let mut o = String::new();
    let s = |v: &Value| v.as_str().unwrap_or("-").to_string();
    let _ = writeln!(o, "## Disk image\n");
    let files: Vec<String> = input["container_files"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|f| format!("`{}`", md(&s(&f["name"]))))
                .collect()
        })
        .unwrap_or_default();
    let _ = writeln!(
        o,
        "- Image: {} ({} bytes of media in {} file(s): {})",
        s(&input["format"]).to_uppercase(),
        input["media_size"],
        files.len(),
        files.join(", ")
    );
    if let Some(a) = input["container"]["acquisition"].as_object() {
        let mut parts = Vec::new();
        for (k, what) in [
            ("case_number", "case"),
            ("evidence_number", "evidence"),
            ("examiner", "examiner"),
            ("description", "description"),
            ("acquired", "acquired"),
            ("software_version", "acquired with"),
        ] {
            if let Some(v) = a.get(k).and_then(Value::as_str).filter(|v| !v.is_empty()) {
                // header2 writes dates as POSIX seconds (libyal's EWF format notes)
                let when = (k == "acquired" && v.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| {
                        v.parse::<i64>()
                            .ok()
                            .and_then(|n| jiff::Timestamp::from_second(n).ok())
                    })
                    .flatten()
                    .map(|t| format!(" (POSIX time, {})", t.strftime("%Y-%m-%dT%H:%M:%SZ")))
                    .unwrap_or_default();
                parts.push(format!("{what} `{}`{when}", md(v)));
            }
        }
        if !parts.is_empty() {
            let _ = writeln!(
                o,
                "- E01 acquisition details (as the file states them): {}",
                parts.join(", ")
            );
        }
    }
    if let Some(c) = input["container"]["chain"].as_array() {
        let names: Vec<String> = c.iter().map(|n| format!("`{}`", md(&s(n)))).collect();
        let _ = writeln!(o, "- VMDK layers, newest first: {}", names.join(" on "));
    }
    let _ = writeln!(o, "- Partition table: {}", s(&input["partition_scheme"]));
    let _ = writeln!(o, "- Files read: {}", s(&input["selection"]));
    let readers: Vec<String> = input["readers"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|r| format!("{}: {}", s(&r["reads"]), s(&r["library"])))
                .collect()
        })
        .unwrap_or_default();
    let _ = writeln!(o, "- Readers: {}\n", readers.join("; "));

    let listing: BTreeMap<String, &Value> = input["listing"]
        .as_array()
        .map(|a| a.iter().map(|c| (s(&c["label"]), c)).collect())
        .unwrap_or_default();
    let _ = writeln!(o, "| Volume | Offset | Bytes | File system | Evidence instance | Snapshot created (UTC) | Files listed | Files read |");
    let _ = writeln!(o, "|---|---:|---:|---|---|---|---:|---:|");
    let counts = |label: &str| match listing.get(label) {
        Some(c) if c.get("error").is_some() => ("unreadable".to_string(), "0".to_string()),
        Some(c) => (
            c["files_listed"].to_string(),
            c["files_selected"].to_string(),
        ),
        None => ("-".to_string(), "0".to_string()),
    };
    for v in input["volumes"].as_array().into_iter().flatten() {
        let label = s(&v["label"]);
        let (listed, read) = counts(&label);
        let fs = match v["note"].as_str() {
            Some(n) => format!("{} ({})", s(&v["file_system"]), md(n)),
            None => s(&v["file_system"]),
        };
        let _ = writeln!(
            o,
            "| `{}` | {} | {} | {} | {} | - | {} | {} |",
            md(&label),
            v["offset"],
            v["length"],
            fs,
            v["evidence_instance"]
                .as_str()
                .map(|e| format!("`{}`", md(e)))
                .unwrap_or_else(|| "-".into()),
            listed,
            read
        );
        for sn in v["snapshots"].as_array().into_iter().flatten() {
            let sl = s(&sn["label"]);
            let (listed, read) = counts(&sl);
            let _ = writeln!(
                o,
                "| `{}` | {} | {} | ntfs (shadow copy {}) | `{}` | {} | {} | {} |",
                md(&sl),
                v["offset"],
                v["length"],
                sn["number"],
                md(&s(&sn["evidence_instance"])),
                md(&s(&sn["created_utc"])),
                listed,
                read
            );
        }
        if v["shadow_copies"].is_string() {
            let _ = writeln!(
                o,
                "| `{}-vss*` | | | shadow copies {} | | | | |",
                md(&label),
                md(&s(&v["shadow_copies"]))
            );
        }
    }
    let _ = writeln!(o, "\nA file's relative path starts with its volume: `p<N>/` for partition N, `volume/` for a disk with no partition table, and `p<N>-vss<M>/` for the volume as shadow copy M recorded it (1 is the oldest). An alternate data stream is `<path>:<stream>`. Each shadow copy is its own evidence instance, so its events are never merged with the live volume's. The image is opened read-only and is checked for change by the size and modification time of its files, before and after the run (not by hashing it). A hard link is listed under one of its names only. Differencing VHD and VHDX disks, Ex01 and L01 files, and encrypted volumes are not read. See docs/disk-images.md.\n");
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmdk_descriptor_fields() {
        let d = "# Disk DescriptorFile\nversion=1\nCID=1234abcd\nparentCID=dc80b6c7\nparentFileNameHint=\"base.vmdk\"\n# Extent description\nRW 8192 SPARSE \"child-s001.vmdk\"\nRW 100 FLAT \"child-f001.vmdk\" 0\n";
        assert_eq!(parent_hint(d).as_deref(), Some("base.vmdk"));
        assert_eq!(extent_files(d), vec!["child-s001.vmdk", "child-f001.vmdk"]);
        let dir = Path::new("/case");
        assert!(beside(dir, "base.vmdk").is_ok());
        assert!(beside(dir, "../base.vmdk").is_err());
        assert!(beside(dir, "/etc/passwd").is_err());
        assert!(beside(dir, "C:\\VMs\\base.vmdk").is_err());
    }

    #[test]
    fn default_labels() {
        assert_eq!(default_label(Path::new("/c/HOST01.E01")), "HOST01");
        assert_eq!(default_label(Path::new("/c/HOST01.001")), "HOST01");
        assert_eq!(default_label(Path::new("disk.vhdx")), "disk");
    }
}
