//! Where pounce reads from: a directory tree (the live system volume, a
//! mounted snapshot, or a folder given with `--source`) or an NTFS volume
//! image read by sootmark-disk.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use forensicat_core::targets::{Entry, Lister, Meta};
use sootmark_disk::{FileEntry, NtfsVolume, StreamKind};

/// The five NTFS metadata streams the script collected, with the names it
/// stored them under in `01_FileSystem`.
pub const NTFS_METADATA: &[(&str, &[&str], Option<&str>)] = &[
    ("$MFT", &["$MFT"], None),
    ("$Boot", &["$Boot"], None),
    ("$LogFile", &["$LogFile"], None),
    ("$UsnJrnl", &["$Extend", "$UsnJrnl"], Some("$J")),
    ("$UsnJrnl_$Max", &["$Extend", "$UsnJrnl"], Some("$Max")),
];

pub type Consume<'a> = dyn FnMut(&mut dyn Read, u64, &Meta) -> io::Result<()> + 'a;

pub trait Source: Lister {
    /// Open `path` (relative, `/`-separated) and hand its content, size and
    /// times to `consume`.
    fn read(&self, path: &str, consume: &mut Consume<'_>) -> io::Result<()>;
    /// The path as it is on the host (`C:\Windows\...`).
    fn host_path(&self, path: &str) -> String;
    /// `snapshot`, `live`, `directory` or `image`.
    fn origin(&self) -> &'static str;
}

// ------------------------------------------------------------------ times

/// .NET's round-trip format for a UTC time: seven fractional digits and Z.
pub fn iso_ticks(unix_secs: i64, nanos: u32) -> Option<String> {
    let ts = jiff::Timestamp::new(unix_secs, nanos as i32).ok()?;
    let dt = ts.to_zoned(jiff::tz::TimeZone::UTC).datetime();
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        nanos / 100
    ))
}

fn iso_system(t: io::Result<std::time::SystemTime>) -> (Option<String>, Option<i64>) {
    let Ok(t) = t else { return (None, None) };
    let (secs, nanos) = match t.duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let mut s = -(d.as_secs() as i64);
            let mut n = d.subsec_nanos();
            if n > 0 {
                s -= 1;
                n = 1_000_000_000 - n;
            }
            (s, n)
        }
    };
    (iso_ticks(secs, nanos), Some(secs))
}

pub fn meta_of(md: &std::fs::Metadata) -> Meta {
    let (created_utc, _) = iso_system(md.created());
    let (modified_utc, mtime_unix) = iso_system(md.modified());
    let (accessed_utc, _) = iso_system(md.accessed());
    #[cfg(windows)]
    let attributes = {
        use std::os::windows::fs::MetadataExt;
        Some(md.file_attributes())
    };
    #[cfg(not(windows))]
    let attributes = None;
    Meta {
        created_utc,
        modified_utc,
        accessed_utc,
        mtime_unix,
        attributes,
        mft_record: None,
    }
}

/// `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`: a cloud file (OneDrive and the
/// like) whose content is not on the disk. Reading it would download it.
pub const RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
/// `FILE_ATTRIBUTE_RECALL_ON_OPEN`.
pub const RECALL_ON_OPEN: u32 = 0x0004_0000;
const PLACEHOLDER: &str =
    "cloud placeholder whose content is not on this disk; not read, because reading it would download it";

// ------------------------------------------------------------- directories

/// A directory tree read through the file API.
pub struct DirSource {
    root: PathBuf,
    /// What the root is on the host (`C:`), for host paths.
    host_root: String,
    origin: &'static str,
}

impl DirSource {
    pub fn new(root: PathBuf, host_root: &str, origin: &'static str) -> Self {
        DirSource {
            root,
            host_root: host_root.trim_end_matches(['\\', '/']).to_string(),
            origin,
        }
    }

    /// The OS path for a relative `/`-separated path. Built with `\` on
    /// Windows, because a `\\?\` path is passed to the OS unparsed.
    pub fn os_path(&self, rel: &str) -> PathBuf {
        if rel.is_empty() {
            return self.root.clone();
        }
        let sep = std::path::MAIN_SEPARATOR;
        let mut s = self.root.as_os_str().to_os_string();
        let root = self.root.to_string_lossy();
        if !root.ends_with(['\\', '/']) {
            s.push(sep.to_string());
        }
        s.push(rel.replace('/', &sep.to_string()));
        PathBuf::from(s)
    }
}

impl Lister for DirSource {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(self.os_path(dir))? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            // symlink_metadata: a junction or symbolic link is not followed
            // (a profile's "Application Data" junction loops otherwise)
            let md = match e.metadata() {
                Ok(m) => m,
                Err(_) => match std::fs::symlink_metadata(e.path()) {
                    Ok(m) => m,
                    Err(_) => continue,
                },
            };
            let ft = md.file_type();
            if ft.is_symlink() {
                continue;
            }
            out.push(Entry {
                name,
                is_dir: ft.is_dir(),
                size: if ft.is_dir() { 0 } else { md.len() },
                meta: meta_of(&md),
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
}

impl Source for DirSource {
    fn read(&self, path: &str, consume: &mut Consume<'_>) -> io::Result<()> {
        let p = self.os_path(path);
        // checked before opening: opening a RECALL_ON_OPEN file downloads it
        if crate::win::enumerated_attributes(&p)
            .is_some_and(|a| a & (RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN) != 0)
        {
            return Err(io::Error::other(PLACEHOLDER));
        }
        let mut f = open_for_backup(&p)?;
        let md = f.metadata()?;
        if md.is_dir() {
            return Err(io::Error::other("is a directory"));
        }
        let meta = meta_of(&md);
        if meta
            .attributes
            .is_some_and(|a| a & (RECALL_ON_DATA_ACCESS | RECALL_ON_OPEN) != 0)
        {
            return Err(io::Error::other(PLACEHOLDER));
        }
        consume(&mut f, md.len(), &meta)
    }

    fn host_path(&self, path: &str) -> String {
        if path.is_empty() {
            return format!("{}\\", self.host_root);
        }
        format!("{}\\{}", self.host_root, path.replace('/', "\\"))
    }

    fn origin(&self) -> &'static str {
        self.origin
    }
}

/// Open for reading with backup semantics on Windows, so SeBackupPrivilege
/// lets the read past the file's ACL. Sharing read, write and delete: the
/// live file stays usable by the system.
pub fn open_for_backup(p: &Path) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        File::options()
            .read(true)
            .share_mode(7)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(p)
    }
    #[cfg(not(windows))]
    {
        File::open(p)
    }
}

// ------------------------------------------------------------ NTFS volumes

/// Reads a block device (or anything else) only in whole aligned blocks,
/// which a Windows volume handle requires.
pub struct Aligned<R> {
    inner: R,
    block: u64,
    pos: u64,
    len: u64,
    buf: Vec<u8>,
    buf_at: u64,
}

impl<R: Read + Seek> Aligned<R> {
    /// `block` must be a power of two; `chunk` a multiple of it.
    pub fn new(inner: R, block: u64, chunk: usize, len: u64) -> Self {
        Aligned {
            inner,
            block,
            pos: 0,
            len,
            buf: Vec::with_capacity(chunk),
            buf_at: u64::MAX,
        }
    }

    fn fill(&mut self, at: u64) -> io::Result<()> {
        let start = at & !(self.block - 1);
        let cap = self.buf.capacity();
        self.buf.clear();
        self.buf.resize(cap, 0);
        self.inner.seek(SeekFrom::Start(start))?;
        let mut n = 0;
        while n < cap {
            match self.inner.read(&mut self.buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.buf.truncate(n);
        self.buf_at = start;
        Ok(())
    }
}

impl<R: Read + Seek> Read for Aligned<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || out.is_empty() {
            return Ok(0);
        }
        let inside = self.buf_at != u64::MAX
            && self.pos >= self.buf_at
            && self.pos < self.buf_at + self.buf.len() as u64;
        if !inside {
            self.fill(self.pos)?;
            if self.pos >= self.buf_at + self.buf.len() as u64 {
                return Ok(0);
            }
        }
        let off = (self.pos - self.buf_at) as usize;
        let n = out
            .len()
            .min(self.buf.len() - off)
            .min((self.len - self.pos) as usize);
        out[..n].copy_from_slice(&self.buf[off..off + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for Aligned<R> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let p = match to {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.len as i128 + d as i128,
        };
        if p < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before start",
            ));
        }
        self.pos = p as u64;
        Ok(self.pos)
    }
}

/// The size of the NTFS volume whose boot sector `head` is (512 bytes or
/// more): total sectors plus the backup boot sector after them.
pub fn ntfs_size_from_boot(head: &[u8]) -> Option<u64> {
    if head.len() < 512 || &head[3..11] != b"NTFS    " {
        return None;
    }
    let bps = u16::from_le_bytes([head[11], head[12]]) as u64;
    let total = u64::from_le_bytes(head[40..48].try_into().ok()?);
    if bps == 0 {
        return None;
    }
    total.checked_add(1)?.checked_mul(bps)
}

type Disk = Box<dyn ReadSeek>;
pub trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

/// An NTFS volume read by sootmark-disk: an image file of one volume or of
/// a disk (its first NTFS partition holding a Windows folder, else its
/// first NTFS partition), or a live snapshot device.
pub struct NtfsSource {
    disk: RefCell<Disk>,
    vol: NtfsVolume,
    files: Vec<FileEntry>,
    /// lowercase directory path -> its entries
    dirs: HashMap<String, Vec<Entry>>,
    /// lowercase file path -> index in `files`
    by_path: HashMap<String, usize>,
    host_root: String,
    origin: &'static str,
    pub description: String,
}

fn ts_meta(e: &FileEntry) -> Meta {
    let mtime_unix = e
        .times
        .modified
        .and_then(|t| t.to_iso8601())
        .and_then(|s| s.parse::<jiff::Timestamp>().ok())
        .map(|t| t.as_second());
    Meta {
        created_utc: e.times.created.and_then(|t| t.to_iso8601()),
        modified_utc: e.times.modified.and_then(|t| t.to_iso8601()),
        accessed_utc: e.times.accessed.and_then(|t| t.to_iso8601()),
        mtime_unix,
        attributes: None,
        mft_record: Some(e.record),
    }
}

impl NtfsSource {
    /// Open an image file. Returns the source and a description of what was
    /// opened.
    pub fn open_image(path: &Path, host_root: &str) -> io::Result<NtfsSource> {
        let f = File::open(path)?;
        let size = f.metadata()?.len();
        let mut disk: Disk = Box::new(io::BufReader::with_capacity(1 << 20, f));
        let mut head = [0u8; 512];
        disk.seek(SeekFrom::Start(0))?;
        disk.read_exact(&mut head)?;
        let (start, len, what) = if ntfs_size_from_boot(&head).is_some() {
            (0, size, "NTFS volume image".to_string())
        } else {
            let mut d2 = io::BufReader::new(File::open(path)?);
            let (scheme, parts) = sootmark_disk::partitions(&mut d2, size)?;
            let mut chosen = None;
            for p in &parts {
                if matches!(
                    sootmark_disk::identify(&mut d2, p),
                    Ok(sootmark_disk::Filesystem::Ntfs)
                ) {
                    let mut dd: Disk = Box::new(io::BufReader::new(File::open(path)?));
                    let has_windows = NtfsVolume::open(&mut dd, p.offset, p.length)
                        .and_then(|v| v.files(&mut dd))
                        .map(|fs| {
                            fs.iter().any(|f| {
                                f.path.len() > 2
                                    && f.path[0].eq_ignore_ascii_case("Windows")
                                    && f.path[1].eq_ignore_ascii_case("System32")
                            })
                        })
                        .unwrap_or(false);
                    if chosen.is_none() || has_windows {
                        chosen = Some((p.offset, p.length, has_windows));
                    }
                    if has_windows {
                        break;
                    }
                }
            }
            let Some((s, l, w)) = chosen else {
                return Err(io::Error::other(format!(
                    "no NTFS volume found ({scheme:?} with {} partition(s))",
                    parts.len()
                )));
            };
            (
                s,
                l,
                format!(
                    "NTFS partition at byte {s} of a {scheme:?} disk image{}",
                    if w {
                        ""
                    } else {
                        " (no Windows folder on any NTFS partition)"
                    }
                ),
            )
        };
        Self::open_volume(disk, start, len, host_root, "image", what, true)
    }

    pub fn open_volume(
        mut disk: Disk,
        start: u64,
        len: u64,
        host_root: &str,
        origin: &'static str,
        description: String,
        tree: bool,
    ) -> io::Result<NtfsSource> {
        let vol = NtfsVolume::open(&mut disk, start, len)?;
        let files = vol.files(&mut disk)?;
        if !tree {
            // metadata reads only: no directory tree
            return Ok(NtfsSource {
                disk: RefCell::new(disk),
                vol,
                files,
                dirs: HashMap::new(),
                by_path: HashMap::new(),
                host_root: host_root.trim_end_matches(['\\', '/']).to_string(),
                origin,
                description,
            });
        }
        let mut dirs: HashMap<String, Vec<Entry>> = HashMap::new();
        let mut by_path = HashMap::new();
        let mut seen_dirs = std::collections::HashSet::new();
        dirs.entry(String::new()).or_default();
        for (i, f) in files.iter().enumerate() {
            if f.kind != StreamKind::Data || f.path.is_empty() {
                continue;
            }
            // directories are implied by their files' paths
            for depth in 0..f.path.len() - 1 {
                let parent = f.path[..depth].join("/").to_lowercase();
                let child = f.path[..=depth].join("/").to_lowercase();
                if seen_dirs.insert(child.clone()) {
                    dirs.entry(parent).or_default().push(Entry {
                        name: f.path[depth].clone(),
                        is_dir: true,
                        size: 0,
                        meta: Meta::default(),
                    });
                    dirs.entry(child).or_default();
                }
            }
            if f.stream.is_some() {
                continue; // alternate data streams: by NTFS metadata only
            }
            let parent = f.path[..f.path.len() - 1].join("/").to_lowercase();
            dirs.entry(parent).or_default().push(Entry {
                name: f.path[f.path.len() - 1].clone(),
                is_dir: false,
                size: f.size,
                meta: ts_meta(f),
            });
            by_path.insert(f.path.join("/").to_lowercase(), i);
        }
        for v in dirs.values_mut() {
            v.sort_by(|a, b| a.name.cmp(&b.name));
        }
        Ok(NtfsSource {
            disk: RefCell::new(disk),
            vol,
            files,
            dirs,
            by_path,
            host_root: host_root.trim_end_matches(['\\', '/']).to_string(),
            origin,
            description,
        })
    }

    /// Read a file or stream by its path components (case-insensitive): one
    /// of [`NTFS_METADATA`], or any file, without the directory tree.
    pub fn read_metadata(
        &self,
        path: &[&str],
        stream: Option<&str>,
        consume: &mut Consume<'_>,
    ) -> io::Result<()> {
        let e = self
            .files
            .iter()
            .find(|f| {
                f.kind == StreamKind::Data
                    && f.stream.as_deref() == stream
                    && f.path.len() == path.len()
                    && f.path
                        .iter()
                        .zip(path)
                        .all(|(a, b)| a.eq_ignore_ascii_case(b))
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "not on this volume"))?;
        self.read_entry(e, consume)
    }

    fn read_entry(&self, e: &FileEntry, consume: &mut Consume<'_>) -> io::Result<()> {
        let meta = ts_meta(e);
        let size = e.size;
        let mut disk = self.disk.borrow_mut();
        self.vol.read(&mut *disk, e, &mut |r| {
            consume(&mut r.take(size), size, &meta)
        })
    }
}

impl Lister for NtfsSource {
    fn list(&self, dir: &str) -> io::Result<Vec<Entry>> {
        self.dirs
            .get(&dir.to_lowercase())
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }
}

impl Source for NtfsSource {
    fn read(&self, path: &str, consume: &mut Consume<'_>) -> io::Result<()> {
        let i = *self
            .by_path
            .get(&path.to_lowercase())
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        self.read_entry(&self.files[i], consume)
    }

    fn host_path(&self, path: &str) -> String {
        format!("{}\\{}", self.host_root, path.replace('/', "\\"))
    }

    fn origin(&self) -> &'static str {
        self.origin
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_reads_any_range() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let mut a = Aligned::new(io::Cursor::new(data.clone()), 512, 4096, data.len() as u64);
        let mut got = Vec::new();
        a.read_to_end(&mut got).unwrap();
        assert_eq!(got, data);
        a.seek(SeekFrom::Start(4095)).unwrap();
        let mut two = [0u8; 2];
        a.read_exact(&mut two).unwrap();
        assert_eq!(two, [data[4095], data[4096]]);
        a.seek(SeekFrom::Start(9999)).unwrap();
        let mut b = [0u8; 8];
        assert_eq!(a.read(&mut b).unwrap(), 1);
    }

    #[test]
    fn dotnet_round_trip_times() {
        assert_eq!(
            iso_ticks(1_786_354_130, 123_456_789).as_deref(),
            Some("2026-08-10T09:28:50.1234567Z")
        );
    }
}
