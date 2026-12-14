//! The tar entries a collection is made of, written and read here rather than
//! through a tar library, because a collection's segments must never carry
//! the end-of-archive marker (two zero blocks) except the last one, and a
//! verifier must not quietly skip anything it does not understand.
//!
//! Format: GNU tar headers (magic `ustar  \0`), as GNU tar and Python's
//! `tarfile` read them by default. A name over 100 bytes is carried by a GNU
//! `././@LongLink` entry (type `L`) before the real header. A size of 8 GiB or
//! more is written in GNU's base-256 form (top bit of the first byte set).
//! Only regular files (type `0`) and long-name entries are ever written.
//! References: GNU tar manual, "Basic Tar Format" and "GNU Extensions to the
//! Archive Format" (docs/pounce.md, References).

use std::io::{self, Read, Write};

pub const BLOCK: usize = 512;
const LONGLINK: &[u8] = b"././@LongLink";

/// Largest size octal digits in the 12-byte field can hold (11 digits + NUL).
const OCTAL_SIZE_MAX: u64 = 0o77777777777;

fn put_octal(field: &mut [u8], value: u64) {
    // width-1 digits, then NUL
    let digits = field.len() - 1;
    let s = format!("{value:0digits$o}");
    field[..digits].copy_from_slice(s.as_bytes());
    field[digits] = 0;
}

fn header(name: &[u8], size: u64, mtime: u64, typeflag: u8) -> [u8; BLOCK] {
    let mut h = [0u8; BLOCK];
    let n = name.len().min(100);
    h[..n].copy_from_slice(&name[..n]);
    put_octal(&mut h[100..108], 0o644); // mode
    put_octal(&mut h[108..116], 0); // uid
    put_octal(&mut h[116..124], 0); // gid
    if size <= OCTAL_SIZE_MAX {
        put_octal(&mut h[124..136], size);
    } else {
        // GNU base-256: 0x80 then the value big-endian in the remaining 11 bytes
        h[124] = 0x80;
        let be = size.to_be_bytes();
        h[128..136].copy_from_slice(&be);
    }
    put_octal(&mut h[136..148], mtime.min(OCTAL_SIZE_MAX));
    h[156] = typeflag;
    h[257..265].copy_from_slice(b"ustar  \0");
    // checksum: computed with the checksum field as eight spaces
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
    let s = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(s.as_bytes());
    h
}

/// Bytes of zero padding after `size` bytes of data.
pub fn padding(size: u64) -> usize {
    let r = (size % BLOCK as u64) as usize;
    if r == 0 {
        0
    } else {
        BLOCK - r
    }
}

/// Write the header(s) for a regular file named `name` (`/`-separated, no
/// leading `/`) of `size` bytes. Returns the number of bytes written.
pub fn write_file_header<W: Write>(
    w: &mut W,
    name: &str,
    size: u64,
    mtime: u64,
) -> io::Result<u64> {
    let bytes = name.as_bytes();
    let mut written = 0u64;
    if bytes.len() > 100 {
        let mut long = bytes.to_vec();
        long.push(0);
        w.write_all(&header(LONGLINK, long.len() as u64, 0, b'L'))?;
        w.write_all(&long)?;
        let pad = padding(long.len() as u64);
        w.write_all(&[0u8; BLOCK][..pad])?;
        written += (BLOCK + long.len() + pad) as u64;
    }
    w.write_all(&header(bytes, size, mtime, b'0'))?;
    Ok(written + BLOCK as u64)
}

/// The end-of-archive marker: two zero blocks.
pub fn write_end<W: Write>(w: &mut W) -> io::Result<u64> {
    w.write_all(&[0u8; BLOCK * 2])?;
    Ok((BLOCK * 2) as u64)
}

/// One entry read back.
#[derive(Debug)]
pub enum Item {
    File {
        name: String,
        size: u64,
    },
    /// Two zero blocks.
    End,
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        // base-256
        let mut v: u64 = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            v = v.checked_mul(256)?.checked_add(u64::from(b))?;
        }
        return Some(v);
    }
    let s: Vec<u8> = field
        .iter()
        .copied()
        .take_while(|&b| b != 0 && b != b' ')
        .skip_while(|&b| b == b' ')
        .collect();
    if s.is_empty() {
        return Some(0);
    }
    let s = std::str::from_utf8(&s).ok()?;
    u64::from_str_radix(s.trim(), 8).ok()
}

fn checksum_ok(h: &[u8]) -> bool {
    let Some(stored) = parse_octal(&h[148..156]) else {
        return false;
    };
    let mut sum: u64 = 0;
    for (i, &b) in h.iter().enumerate() {
        sum += if (148..156).contains(&i) {
            32
        } else {
            u64::from(b)
        };
    }
    sum == stored
}

/// Reads entries from a stream of tar blocks. Strict: a bad checksum, an
/// entry type other than a regular file or a GNU long name, or a truncated
/// entry is an error.
pub struct Reader<R: Read> {
    r: R,
    /// Bytes of the current entry's data (and padding) not yet consumed.
    remaining: u64,
    pad: usize,
}

#[derive(Debug)]
pub enum ReadError {
    Io(io::Error),
    Format(String),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Io(e) => write!(f, "{e}"),
            ReadError::Format(s) => f.write_str(s),
        }
    }
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        ReadError::Io(e)
    }
}

/// Fill `buf` completely, or return how many bytes were read before EOF.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

impl<R: Read> Reader<R> {
    pub fn new(r: R) -> Self {
        Reader {
            r,
            remaining: 0,
            pad: 0,
        }
    }

    pub fn into_inner(self) -> R {
        self.r
    }

    fn skip_rest(&mut self) -> Result<(), ReadError> {
        let mut left = self.remaining + self.pad as u64;
        let mut buf = [0u8; 8192];
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            let n = read_full(&mut self.r, &mut buf[..want])?;
            if n < want {
                return Err(ReadError::Format("truncated entry data".into()));
            }
            left -= n as u64;
        }
        self.remaining = 0;
        self.pad = 0;
        Ok(())
    }

    /// The next entry, or `None` at the end of the stream (no more blocks).
    /// The previous entry's unread data is skipped.
    pub fn next_item(&mut self) -> Result<Option<Item>, ReadError> {
        self.skip_rest()?;
        let mut long_name: Option<Vec<u8>> = None;
        loop {
            let mut h = [0u8; BLOCK];
            let n = read_full(&mut self.r, &mut h)?;
            if n == 0 {
                if long_name.is_some() {
                    return Err(ReadError::Format("long name with no entry after it".into()));
                }
                return Ok(None);
            }
            if n < BLOCK {
                return Err(ReadError::Format(format!(
                    "truncated header ({n} of 512 bytes)"
                )));
            }
            if h.iter().all(|&b| b == 0) {
                let mut h2 = [0u8; BLOCK];
                let n2 = read_full(&mut self.r, &mut h2)?;
                if n2 == BLOCK && h2.iter().all(|&b| b == 0) {
                    return Ok(Some(Item::End));
                }
                return Err(ReadError::Format(
                    "a zero block not followed by a second one".into(),
                ));
            }
            if !checksum_ok(&h) {
                return Err(ReadError::Format("header checksum mismatch".into()));
            }
            let size = parse_octal(&h[124..136])
                .ok_or_else(|| ReadError::Format("unreadable size field".into()))?;
            match h[156] {
                b'L' => {
                    if size > 65536 {
                        return Err(ReadError::Format("long name over 64 KiB".into()));
                    }
                    let mut name = vec![0u8; size as usize];
                    if read_full(&mut self.r, &mut name)? < name.len() {
                        return Err(ReadError::Format("truncated long name".into()));
                    }
                    let pad = padding(size);
                    let mut p = [0u8; BLOCK];
                    if read_full(&mut self.r, &mut p[..pad])? < pad {
                        return Err(ReadError::Format("truncated long name padding".into()));
                    }
                    while name.last() == Some(&0) {
                        name.pop();
                    }
                    long_name = Some(name);
                }
                b'0' | 0 => {
                    let name = match long_name.take() {
                        Some(n) => n,
                        None => h[..100].iter().copied().take_while(|&b| b != 0).collect(),
                    };
                    let name = String::from_utf8(name)
                        .map_err(|_| ReadError::Format("entry name is not UTF-8".into()))?;
                    self.remaining = size;
                    self.pad = padding(size);
                    return Ok(Some(Item::File { name, size }));
                }
                t => {
                    return Err(ReadError::Format(format!(
                        "entry type {:?} is not one a collection contains",
                        t as char
                    )))
                }
            }
        }
    }

    /// Read some of the current entry's data; 0 once it is all read. A
    /// stream that ends inside the entry is an error.
    pub fn read_some(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = self.remaining.min(buf.len() as u64) as usize;
        let n = self.r.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated entry data",
            ));
        }
        self.remaining -= n as u64;
        Ok(n)
    }

    /// Read from the underlying stream directly (after the end marker).
    pub fn read_raw(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.r.read(buf)
    }

    /// Read the current entry's data into `sink` (all of it).
    pub fn copy_data<W: Write>(&mut self, sink: &mut W) -> Result<u64, ReadError> {
        let mut buf = vec![0u8; 1 << 16];
        let mut total = 0u64;
        while self.remaining > 0 {
            let want = self.remaining.min(buf.len() as u64) as usize;
            let n = read_full(&mut self.r, &mut buf[..want])?;
            if n == 0 {
                return Err(ReadError::Format("truncated entry data".into()));
            }
            sink.write_all(&buf[..n])?;
            self.remaining -= n as u64;
            total += n as u64;
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_short_long_and_huge_size() {
        let mut v = Vec::new();
        write_file_header(&mut v, "a/b.txt", 3, 1).unwrap();
        v.extend_from_slice(b"abc");
        v.extend_from_slice(&[0u8; 509]);
        let long = "x/".repeat(80) + "end.bin";
        write_file_header(&mut v, &long, 0, 1).unwrap();
        write_end(&mut v).unwrap();
        let mut r = Reader::new(&v[..]);
        match r.next_item().unwrap() {
            Some(Item::File { name, size }) => {
                assert_eq!(name, "a/b.txt");
                assert_eq!(size, 3);
                let mut d = Vec::new();
                r.copy_data(&mut d).unwrap();
                assert_eq!(d, b"abc");
            }
            o => panic!("{o:?}"),
        }
        match r.next_item().unwrap() {
            Some(Item::File { name, size }) => {
                assert_eq!(name, long);
                assert_eq!(size, 0);
            }
            o => panic!("{o:?}"),
        }
        assert!(matches!(r.next_item().unwrap(), Some(Item::End)));
        assert!(r.next_item().unwrap().is_none());

        let big = 20u64 << 30;
        let h = header(b"big", big, 0, b'0');
        assert_eq!(parse_octal(&h[124..136]), Some(big));
        assert!(checksum_ok(&h));
    }

    #[test]
    fn rejects_bad_checksum_and_other_types() {
        let mut h = header(b"f", 0, 0, b'0');
        h[0] = b'g';
        assert!(Reader::new(&h[..]).next_item().is_err());
        let h = header(b"d", 0, 0, b'5');
        assert!(Reader::new(&h[..]).next_item().is_err());
    }
}
