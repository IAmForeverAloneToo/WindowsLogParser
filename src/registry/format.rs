//! WLP's own reading of the registry file format: base blocks, transaction-log
//! headers and log entries, and the hive-bin / cell layout of a primary file.
//!
//! None of this decodes keys or values (that is `notatin`'s job). It exists so
//! WLP can classify files, refuse logs that must not be replayed, account for
//! exactly which log entries were applied, and report structural damage that
//! the decoder passes over silently. Field layouts follow the public
//! specification by Maxim Suhanov:
//! <https://github.com/msuhanov/regf/blob/master/Windows%20registry%20file%20format%20specification.md>

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use serde::Serialize;

pub const BASE_BLOCK_LEN: usize = 4096;
/// Transaction logs hold a 512-byte partial copy of the base block.
pub const LOG_BASE_BLOCK_LEN: usize = 512;
pub const HBIN_HEADER_LEN: usize = 32;
/// Marvin32 seed the hive writer uses for log-entry hashes (spec, "Log entries", note 3).
pub const LOG_ENTRY_SEED: u64 = 0x82EF_4D88_7A4E_55C5;

/// The fields of a base block (or of a log's partial copy of one) that WLP uses.
#[derive(Debug, Clone, Serialize)]
pub struct BaseBlock {
    pub primary_sequence_number: u32,
    pub secondary_sequence_number: u32,
    /// Raw FILETIME of the "last written" field.
    pub last_written_filetime: u64,
    pub major_version: u32,
    pub minor_version: u32,
    /// 0 primary file, 1 or 2 old-format transaction log, 6 new-format transaction log.
    pub file_type: u32,
    pub file_format: u32,
    pub root_cell_offset: u32,
    pub hive_bins_data_size: u32,
    pub clustering_factor: u32,
    /// The 64-byte UTF-16LE "file name" field, cut at the first NUL. It is a
    /// partial path written by Windows for debugging; it identifies the hive.
    pub file_name: String,
    pub checksum_ok: bool,
}

impl BaseBlock {
    pub fn is_dirty_by_sequence(&self) -> bool {
        self.primary_sequence_number != self.secondary_sequence_number
    }
}

/// XOR-32 over the first 508 bytes, with the two adjustments of the
/// specification (0 becomes 1, 0xFFFFFFFF becomes 0xFFFFFFFE).
pub fn base_block_checksum(b: &[u8]) -> u32 {
    let mut x = 0u32;
    for i in (0..508).step_by(4) {
        x ^= u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    }
    match x {
        0 => 1,
        0xFFFF_FFFF => 0xFFFF_FFFE,
        v => v,
    }
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

fn utf16_until_nul(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Parse the first 512 bytes of a registry file. `None` unless it starts with `regf`.
pub fn parse_base_block(b: &[u8]) -> Option<BaseBlock> {
    if b.len() < LOG_BASE_BLOCK_LEN || &b[..4] != b"regf" {
        return None;
    }
    Some(BaseBlock {
        primary_sequence_number: u32_at(b, 4),
        secondary_sequence_number: u32_at(b, 8),
        last_written_filetime: u64::from_le_bytes(b[12..20].try_into().unwrap()),
        major_version: u32_at(b, 20),
        minor_version: u32_at(b, 24),
        file_type: u32_at(b, 28),
        file_format: u32_at(b, 32),
        root_cell_offset: u32_at(b, 36),
        hive_bins_data_size: u32_at(b, 40),
        clustering_factor: u32_at(b, 44),
        file_name: utf16_until_nul(&b[48..112]),
        checksum_ok: base_block_checksum(b) == u32_at(b, 508),
    })
}

/// What a file that starts with `regf` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegfKind {
    /// File type 0: a hive.
    Primary,
    /// File type 6 (Windows 8.1 and later): base block followed by `HvLE` log entries.
    LogNewFormat,
    /// File type 1 or 2 (Windows 2000 to 8.0): base block, `DIRT` dirty vector, dirty pages.
    LogOldFormat,
    /// Any other file type value.
    Unknown,
}

/// Classify by the base block's file type, cross-checked against the
/// signature at offset 512 (`HvLE` for new-format logs, `DIRT` for old).
/// Returns the kind and, when the two disagree, why.
pub fn classify(bb: &BaseBlock, sig512: Option<[u8; 4]>) -> (RegfKind, Option<String>) {
    let sig = sig512.map(|s| String::from_utf8_lossy(&s).into_owned());
    match bb.file_type {
        0 => (RegfKind::Primary, None),
        6 => match sig512 {
            Some(s) if &s == b"DIRT" => (
                RegfKind::LogOldFormat,
                Some(
                    "file type 6 (new-format log) but an old-format DIRT vector at offset 512"
                        .into(),
                ),
            ),
            _ => (RegfKind::LogNewFormat, None),
        },
        1 | 2 => match sig512 {
            Some(s) if &s == b"HvLE" => (
                RegfKind::LogNewFormat,
                Some(format!(
                    "file type {} (old-format log) but a new-format HvLE entry at offset 512",
                    bb.file_type
                )),
            ),
            Some(s) if &s == b"DIRT" => (RegfKind::LogOldFormat, None),
            _ => (
                RegfKind::LogOldFormat,
                Some(format!(
                    "old-format log without a DIRT vector at offset 512 (found {:?})",
                    sig.unwrap_or_default()
                )),
            ),
        },
        _ => (RegfKind::Unknown, None),
    }
}

/// Read up to `n` bytes from the start of a file.
pub fn read_head(p: &Path, n: usize) -> io::Result<Vec<u8>> {
    let mut f = File::open(p)?;
    let mut b = vec![0u8; n];
    let mut got = 0;
    while got < n {
        let k = f.read(&mut b[got..])?;
        if k == 0 {
            break;
        }
        got += k;
    }
    b.truncate(got);
    Ok(b)
}

/// Marvin32 (as used by .NET and by the registry for log-entry hashes).
pub fn marvin32(seed: u64, data: &[u8]) -> u64 {
    let mut s0 = seed as u32;
    let mut s1 = (seed >> 32) as u32;
    fn block(s0: &mut u32, s1: &mut u32) {
        *s1 ^= *s0;
        *s0 = s0.rotate_left(20).wrapping_add(*s1);
        *s1 = s1.rotate_left(9) ^ *s0;
        *s0 = s0.rotate_left(27).wrapping_add(*s1);
        *s1 = s1.rotate_left(19);
    }
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        s0 = s0.wrapping_add(u32::from_le_bytes(c.try_into().unwrap()));
        block(&mut s0, &mut s1);
    }
    let r = chunks.remainder();
    let fin = match r.len() {
        0 => 0x80,
        1 => 0x8000 | r[0] as u32,
        2 => 0x80_0000 | u16::from_le_bytes([r[0], r[1]]) as u32,
        _ => 0x8000_0000 | ((r[2] as u32) << 16) | u16::from_le_bytes([r[0], r[1]]) as u32,
    };
    s0 = s0.wrapping_add(fin);
    block(&mut s0, &mut s1);
    block(&mut s0, &mut s1);
    (s0 as u64) | ((s1 as u64) << 32)
}

/// One `HvLE` entry of a new-format log, as WLP read it.
#[derive(Debug, Clone, Serialize)]
pub struct LogEntry {
    /// Byte offset of the entry in the log file.
    pub file_offset: u64,
    pub size: u32,
    pub sequence_number: u32,
    pub hive_bins_data_size: u32,
    pub dirty_pages: u32,
    pub hashes_ok: bool,
    /// (offset relative to the hive bins data, size) of every dirty page.
    #[serde(skip)]
    pub pages: Vec<(u32, u32)>,
}

/// Every log entry of a new-format log, in file order, up to the first
/// position that does not hold a complete `HvLE` entry.
#[derive(Debug, Clone, Default, Serialize)]
pub struct LogInventory {
    pub entries: Vec<LogEntry>,
    /// Byte offset where reading stopped and why, when it stopped before the end
    /// of the file on something other than zero padding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
}

/// Read the log entries of a new-format log. Mirrors what the decoder accepts
/// as an entry (signature, header, page references and pages present, size not
/// smaller than what they occupy), so WLP's accounting of what was replayed
/// matches what was replayed.
pub fn read_log_entries(p: &Path) -> io::Result<LogInventory> {
    let mut f = File::open(p)?;
    let len = f.metadata()?.len();
    let mut inv = LogInventory::default();
    let mut off = LOG_BASE_BLOCK_LEN as u64;
    while off < len {
        f.seek(SeekFrom::Start(off))?;
        let mut h = [0u8; 40];
        let avail = (len - off).min(40) as usize;
        f.read_exact(&mut h[..avail])?;
        let stop = |inv: &mut LogInventory, why: String, zero: bool| {
            if !zero {
                inv.stopped_at = Some(off);
                inv.stop_reason = Some(why);
            }
        };
        if avail < 40 || &h[..4] != b"HvLE" {
            let zero = h[..avail].iter().all(|&b| b == 0);
            let why = if &h[..4.min(avail)] == b"HvLE" {
                "truncated log entry header".to_string()
            } else {
                "no HvLE signature (remnant data or the end of the log entries)".to_string()
            };
            stop(&mut inv, why, zero);
            break;
        }
        let size = u32_at(&h, 4);
        let seq = u32_at(&h, 12);
        let hbsize = u32_at(&h, 16);
        let count = u32_at(&h, 20);
        let refs_end = 40u64 + 8 * count as u64;
        if off + refs_end > len {
            stop(
                &mut inv,
                "log entry page references run past the end of the file".into(),
                false,
            );
            break;
        }
        let mut refs = vec![0u8; (refs_end - 40) as usize];
        f.read_exact(&mut refs)?;
        let pages: Vec<(u32, u32)> = refs
            .chunks_exact(8)
            .map(|c| (u32_at(c, 0), u32_at(c, 4)))
            .collect();
        let used = refs_end + pages.iter().map(|p| p.1 as u64).sum::<u64>();
        let end = off + used.max(size as u64);
        if end > len {
            stop(
                &mut inv,
                "log entry runs past the end of the file (truncated log?)".into(),
                false,
            );
            break;
        }
        if (size as u64) < 40 {
            stop(
                &mut inv,
                format!("log entry size {size} is smaller than its header"),
                false,
            );
            break;
        }
        // hashes over the bytes the hive writer covered: the first `size` bytes
        f.seek(SeekFrom::Start(off))?;
        let mut entry = vec![0u8; size as usize];
        f.read_exact(&mut entry)?;
        let hash1 = u64::from_le_bytes(entry[24..32].try_into().unwrap());
        let hash2 = u64::from_le_bytes(entry[32..40].try_into().unwrap());
        let hashes_ok = marvin32(LOG_ENTRY_SEED, &entry[40..]) == hash1
            && marvin32(LOG_ENTRY_SEED, &entry[..32]) == hash2;
        inv.entries.push(LogEntry {
            file_offset: off,
            size,
            sequence_number: seq,
            hive_bins_data_size: hbsize,
            dirty_pages: count,
            hashes_ok,
            pages,
        });
        off = end;
    }
    Ok(inv)
}

/// A structural problem in the hive bins of a primary file.
#[derive(Debug, Clone)]
pub struct LayoutProblem {
    /// Byte offset in the primary file.
    pub file_offset: u64,
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LayoutStats {
    pub file_size: u64,
    /// 4096 + the base block's hive bins data size.
    pub expected_size: u64,
    pub hive_bins: u64,
    pub cells: u64,
    /// Hive bins not checked because transaction-log replay replaced some of their pages.
    pub hive_bins_replaced_by_replay: u64,
    /// Bytes after the last hive bin (the specification allows padding or remnant data there).
    pub trailing_bytes: u64,
}

/// Ranges of the hive bins data (relative offsets) overwritten by applied log entries.
#[derive(Debug, Clone, Default)]
pub struct Replaced(pub Vec<(u64, u64)>);

impl Replaced {
    pub fn intersects(&self, start: u64, end: u64) -> bool {
        self.0.iter().any(|&(s, e)| s < end && start < e)
    }
    /// True if every byte of [start, end) is covered.
    pub fn covers(&self, start: u64, end: u64) -> bool {
        let mut v: Vec<_> = self.0.iter().filter(|r| r.1 > start && r.0 < end).collect();
        v.sort();
        let mut at = start;
        for &(s, e) in v {
            if s > at {
                return false;
            }
            at = at.max(e);
            if at >= end {
                return true;
            }
        }
        at >= end
    }
}

/// Walk the hive bins and the cells in each one, as stored in the primary file.
/// Hive bins whose pages were replaced by log replay are not judged on their
/// on-disk bytes. `hbsize` is the hive bins data size after replay.
pub fn check_layout(
    p: &Path,
    hbsize: u64,
    replaced: &Replaced,
) -> io::Result<(LayoutStats, Vec<LayoutProblem>)> {
    let mut f = File::open(p)?;
    let len = f.metadata()?.len();
    let mut st = LayoutStats {
        file_size: len,
        expected_size: BASE_BLOCK_LEN as u64 + hbsize,
        ..Default::default()
    };
    let mut probs = Vec::new();
    if !hbsize.is_multiple_of(4096) {
        probs.push(LayoutProblem {
            file_offset: 40,
            code: "registry.hive_bins_size_invalid",
            message: format!("base block hive bins data size {hbsize} is not a multiple of 4096"),
        });
    }
    let data_end_in_file = len.saturating_sub(BASE_BLOCK_LEN as u64);
    if data_end_in_file < hbsize && !replaced.covers(data_end_in_file, hbsize) {
        probs.push(LayoutProblem {
            file_offset: len,
            code: "registry.hive_truncated",
            message: format!(
                "the base block declares {hbsize} bytes of hive bins but the file holds {data_end_in_file}; {} byte(s) are missing",
                hbsize - data_end_in_file
            ),
        });
    }
    st.trailing_bytes = data_end_in_file.saturating_sub(hbsize);
    let end = hbsize.min(data_end_in_file);
    let mut rel = 0u64;
    let mut buf = Vec::new();
    while rel < end {
        let abs = BASE_BLOCK_LEN as u64 + rel;
        let mut hdr = [0u8; HBIN_HEADER_LEN];
        let have = (end - rel).min(HBIN_HEADER_LEN as u64) as usize;
        f.seek(SeekFrom::Start(abs))?;
        f.read_exact(&mut hdr[..have])?;
        let size = if have == HBIN_HEADER_LEN {
            u32_at(&hdr, 8) as u64
        } else {
            0
        };
        if replaced.intersects(rel, rel + size.max(4096)) {
            // judged after replay by the decoder, not on these bytes
            st.hive_bins_replaced_by_replay += 1;
            rel += if size >= 4096 && size % 4096 == 0 {
                size
            } else {
                4096
            };
            continue;
        }
        let bad = if have < HBIN_HEADER_LEN {
            Some("truncated hive bin header".to_string())
        } else if &hdr[..4] != b"hbin" {
            Some(format!(
                "no hbin signature (found {:?})",
                String::from_utf8_lossy(&hdr[..4])
            ))
        } else if u32_at(&hdr, 4) as u64 != rel {
            Some(format!(
                "hive bin offset field {} does not match its position {rel}",
                u32_at(&hdr, 4)
            ))
        } else if size < 4096 || size % 4096 != 0 {
            Some(format!(
                "hive bin size {size} is not a positive multiple of 4096"
            ))
        } else if rel + size > end {
            Some(format!(
                "hive bin of {size} bytes runs past the end of the hive bins data"
            ))
        } else {
            None
        };
        if let Some(why) = bad {
            probs.push(LayoutProblem {
                file_offset: abs,
                code: "registry.hive_bin_invalid",
                message: format!(
                    "{why}; the rest of the hive bins data ({} bytes) was not checked",
                    end - rel
                ),
            });
            break;
        }
        st.hive_bins += 1;
        buf.resize(size as usize, 0);
        f.seek(SeekFrom::Start(abs))?;
        f.read_exact(&mut buf)?;
        let mut pos = HBIN_HEADER_LEN;
        while pos < buf.len() {
            if pos + 4 > buf.len() {
                break;
            }
            let raw = i32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
            let csize = raw.unsigned_abs() as usize;
            if csize < 8 || !csize.is_multiple_of(8) || pos + csize > buf.len() {
                probs.push(LayoutProblem {
                    file_offset: abs + pos as u64,
                    code: "registry.cell_invalid",
                    message: format!(
                        "cell size {raw} at hive offset {} is invalid (must be a multiple of 8, at least 8, inside its hive bin); the rest of this hive bin was not checked",
                        rel + pos as u64
                    ),
                });
                break;
            }
            st.cells += 1;
            pos += csize;
        }
        rel += size;
    }
    Ok((st, probs))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test vectors from .NET's MarvinTests.cs (also used by notatin's tests).
    #[test]
    fn marvin32_vectors() {
        let s1 = 0x004F_B61A_001B_DBCC;
        let s2 = 0x804F_B61A_001B_DBCC;
        assert_eq!(marvin32(s1, &[]), 0x30ED35C100CD3C7D);
        assert_eq!(marvin32(s1, &[0xAF]), 0x48E73FC77D75DDC1);
        assert_eq!(marvin32(s1, &[0xE7, 0x0F]), 0xB5F6E1FC485DBFF8);
        assert_eq!(marvin32(s1, &[0x37, 0xF4, 0x95]), 0xF0B07C789B8CF7E8);
        assert_eq!(marvin32(s1, &[0x86, 0x42, 0xDC, 0x59]), 0x7008F2E87E9CF556);
        assert_eq!(
            marvin32(s1, &[0xAB, 0x42, 0x7E, 0xA8, 0xD1, 0x0F, 0xC7]),
            0xE11847E4F0678C41
        );
        let d256: Vec<u8> = (0..=255).collect();
        assert_eq!(marvin32(s1, &d256), 0x7DFCAB33FCEAD72C);
        assert_eq!(marvin32(s2, &d256), 0x73B4AE569E0DB919);
    }

    #[test]
    fn checksum_adjustments() {
        let mut b = vec![0u8; 512];
        assert_eq!(base_block_checksum(&b), 1);
        b[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert_eq!(base_block_checksum(&b), 0xFFFF_FFFE);
    }

    #[test]
    fn replaced_ranges() {
        let r = Replaced(vec![(0, 4096), (8192, 12288)]);
        assert!(r.covers(0, 4096));
        assert!(!r.covers(0, 8192));
        assert!(r.intersects(4000, 5000));
        assert!(!r.intersects(4096, 8192));
        let r = Replaced(vec![(4096, 8192), (0, 4096)]);
        assert!(r.covers(0, 8192));
    }
}
