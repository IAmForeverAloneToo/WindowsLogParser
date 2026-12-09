//! Output files: written under a temporary name, flushed to disk, then renamed,
//! so a reader never sees a half-written file under its final name. Every
//! write error is returned; nothing is ignored.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::discover::hex;

pub struct OutFile {
    tmp: PathBuf,
    dst: PathBuf,
    w: BufWriter<File>,
    h: Sha256,
    pub lines: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Written {
    pub lines: u64,
    pub bytes: u64,
    pub sha256: String,
}

impl OutFile {
    pub fn create(dir: &Path, name: &str) -> io::Result<OutFile> {
        let tmp = dir.join(format!("{name}.partial"));
        let f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        Ok(OutFile {
            tmp,
            dst: dir.join(name),
            w: BufWriter::with_capacity(1 << 20, f),
            h: Sha256::new(),
            lines: 0,
            bytes: 0,
        })
    }

    pub fn write_all(&mut self, b: &[u8]) -> io::Result<()> {
        self.w.write_all(b)?;
        self.h.update(b);
        self.bytes += b.len() as u64;
        self.lines += b.iter().filter(|&&c| c == b'\n').count() as u64;
        Ok(())
    }

    pub fn line(&mut self, b: &[u8]) -> io::Result<()> {
        if b.contains(&b'\n') {
            return Err(io::Error::other(
                "internal: serialized line contains a newline",
            ));
        }
        self.write_all(b)?;
        self.write_all(b"\n")?;
        Ok(())
    }

    /// Flush, fsync and rename into place.
    pub fn finish(mut self) -> io::Result<Written> {
        self.w.flush()?;
        let f = self.w.into_inner().map_err(|e| e.into_error())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&self.tmp, &self.dst)?;
        Ok(Written {
            lines: self.lines,
            bytes: self.bytes,
            sha256: hex(&self.h.finalize()),
        })
    }
}

/// Read a file back line by line, hashing it, for the post-write reconciliation.
pub fn read_lines(
    p: &Path,
    mut each: impl FnMut(u64, &[u8]) -> Result<(), String>,
) -> Result<Written, String> {
    let f = File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut r = BufReader::with_capacity(1 << 20, f);
    let mut h = Sha256::new();
    let mut buf = Vec::new();
    let (mut lines, mut bytes) = (0u64, 0u64);
    loop {
        buf.clear();
        let n = r.read_until(b'\n', &mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf);
        bytes += n as u64;
        if buf.last() != Some(&b'\n') {
            return Err(format!(
                "line {} is not newline-terminated (truncated file?)",
                lines + 1
            ));
        }
        lines += 1;
        each(lines, &buf[..buf.len() - 1])?;
    }
    Ok(Written {
        lines,
        bytes,
        sha256: hex(&h.finalize()),
    })
}

pub fn sha256_of(p: &Path) -> io::Result<String> {
    let mut f = File::open(p)?;
    let mut h = Sha256::new();
    let mut b = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut b)?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    Ok(hex(&h.finalize()))
}
