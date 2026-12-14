//! Writes a collection: tar entries in a sequence of stand-alone compressed
//! segments, then a final segment holding the collection log, the manifest
//! and the end-of-archive marker.
//!
//! Concatenated zstd frames and concatenated .xz streams each decompress as
//! one stream (RFC 8878 section 3: "Zstandard compressed data is made of one
//! or more frames"; xz(1): concatenated files decompress "as if they were a
//! single .xz file"), and only the final segment ends the tar archive, so
//! `zstd -dc c.tar.zst | tar -x` (or `xz -dc`) unpacks a finished collection
//! with no Forensicat tool at all.
//!
//! Output errors (a full disk, a write refused) end the collection: every
//! method returns them. Errors reading a source are not output errors: the
//! entry is padded with zeros to its declared size and reported partial.

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::manifest::Segment;
use crate::tar;

/// A segment is closed once it holds this many uncompressed tar bytes.
pub const DEFAULT_SEGMENT_TARGET: u64 = 256 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// zstd at this level (the default is 3).
    Zstd { level: i32 },
    /// xz at this preset, with or without `-e`.
    Xz { preset: u32, extreme: bool },
}

impl Codec {
    pub fn method(&self) -> &'static str {
        match self {
            Codec::Zstd { .. } => "zstd",
            Codec::Xz { .. } => "xz",
        }
    }
    /// The file extension of a collection written with it.
    pub fn extension(&self) -> &'static str {
        match self {
            Codec::Zstd { .. } => ".tar.zst",
            Codec::Xz { .. } => ".tar.xz",
        }
    }
}

/// The output file, counting and hashing what goes through it.
struct Sink {
    f: BufWriter<File>,
    pos: u64,
    hasher: Sha256,
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.f.write(buf)?;
        self.pos += n as u64;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.f.flush()
    }
}

enum Enc {
    Zstd(Box<zstd::stream::write::Encoder<'static, Sink>>),
    Xz(Box<liblzma::write::XzEncoder<Sink>>),
}

impl Enc {
    fn new(codec: Codec, sink: Sink) -> io::Result<Enc> {
        Ok(match codec {
            Codec::Zstd { level } => {
                let mut e = zstd::stream::write::Encoder::new(sink, level)?;
                e.include_checksum(true)?;
                Enc::Zstd(Box::new(e))
            }
            Codec::Xz { preset, extreme } => {
                let p = if extreme {
                    preset | liblzma::stream::PRESET_EXTREME
                } else {
                    preset
                };
                let stream =
                    liblzma::stream::Stream::new_easy_encoder(p, liblzma::stream::Check::Crc64)
                        .map_err(io::Error::other)?;
                Enc::Xz(Box::new(liblzma::write::XzEncoder::new_stream(
                    sink, stream,
                )))
            }
        })
    }
    fn finish(self) -> io::Result<Sink> {
        match self {
            Enc::Zstd(e) => e.finish(),
            Enc::Xz(e) => e.finish(),
        }
    }
}

impl Write for Enc {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Enc::Zstd(e) => e.write(buf),
            Enc::Xz(e) => e.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Enc::Zstd(e) => e.flush(),
            Enc::Xz(e) => e.flush(),
        }
    }
}

struct Open {
    enc: Enc,
    index: u32,
    offset: u64,
    entries: u64,
    tar_bytes: u64,
}

/// Where a stored entry went and what it holds.
#[derive(Debug, Clone)]
pub struct Stored {
    /// Bytes stored (always the declared size).
    pub size: u64,
    /// Bytes the source gave before it ended or failed.
    pub bytes_read: u64,
    /// SHA-256 of the stored bytes.
    pub sha256: String,
    pub segment: u32,
    /// Why fewer than `size` bytes were read, or why the source had more.
    pub source_error: Option<String>,
}

pub struct CollectionWriter {
    codec: Codec,
    segment_target: u64,
    sink: Option<Sink>,
    open: Option<Open>,
    segments: Vec<Segment>,
    next_index: u32,
}

impl CollectionWriter {
    /// Create the collection file; it must not exist yet.
    pub fn create(path: &Path, codec: Codec, segment_target: u64) -> io::Result<Self> {
        let f = File::options().write(true).create_new(true).open(path)?;
        Ok(CollectionWriter {
            codec,
            segment_target: segment_target.max(1),
            sink: Some(Sink {
                f: BufWriter::with_capacity(1 << 20, f),
                pos: 0,
                hasher: Sha256::new(),
            }),
            open: None,
            segments: Vec::new(),
            next_index: 0,
        })
    }

    /// Data segments closed so far.
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Compressed bytes written so far.
    pub fn bytes_written(&self) -> u64 {
        match (&self.sink, &self.open) {
            (Some(s), _) => s.pos,
            (None, Some(o)) => match &o.enc {
                Enc::Zstd(e) => e.get_ref().pos,
                Enc::Xz(e) => e.get_ref().pos,
            },
            _ => 0,
        }
    }

    fn open_segment(&mut self) -> io::Result<&mut Open> {
        if self.open.is_none() {
            let mut sink = self
                .sink
                .take()
                .expect("sink present when no segment is open");
            sink.hasher = Sha256::new();
            let offset = sink.pos;
            let enc = Enc::new(self.codec, sink)?;
            self.open = Some(Open {
                enc,
                index: self.next_index,
                offset,
                entries: 0,
                tar_bytes: 0,
            });
            self.next_index += 1;
        }
        Ok(self.open.as_mut().expect("just opened"))
    }

    /// Close the open data segment, if any. Returns it.
    pub fn close_segment(&mut self) -> io::Result<Option<Segment>> {
        let Some(open) = self.open.take() else {
            return Ok(None);
        };
        let mut sink = open.enc.finish()?;
        sink.f.flush()?;
        let sha = hex(&std::mem::take(&mut sink.hasher).finalize());
        let seg = Segment {
            index: open.index,
            offset: open.offset,
            length: sink.pos - open.offset,
            sha256: sha,
            entries: open.entries,
            tar_bytes: open.tar_bytes,
        };
        self.sink = Some(sink);
        self.segments.push(seg.clone());
        Ok(Some(seg))
    }

    /// Store one file of `size` bytes read from `src`. Returns the closed
    /// segment too, when adding this entry closed one first.
    pub fn add(
        &mut self,
        name: &str,
        size: u64,
        mtime: u64,
        src: &mut dyn Read,
    ) -> io::Result<(Stored, Option<Segment>)> {
        let mut closed = None;
        if self
            .open
            .as_ref()
            .is_some_and(|o| o.entries > 0 && o.tar_bytes >= self.segment_target)
        {
            closed = self.close_segment()?;
        }
        let open = self.open_segment()?;
        let hdr = tar::write_file_header(&mut open.enc, name, size, mtime)?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1 << 16];
        let mut read = 0u64;
        let mut source_error = None;
        while read < size {
            let want = (size - read).min(buf.len() as u64) as usize;
            match src.read(&mut buf[..want]) {
                Ok(0) => {
                    source_error = Some(format!("the source ended after {read} of {size} bytes"));
                    break;
                }
                Ok(n) => {
                    open.enc.write_all(&buf[..n])?;
                    hasher.update(&buf[..n]);
                    read += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    source_error = Some(format!("read failed after {read} of {size} bytes: {e}"));
                    break;
                }
            }
        }
        // pad what could not be read, so the entry keeps its declared size
        let zeros = vec![0u8; 1 << 16];
        let mut left = size - read;
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            open.enc.write_all(&zeros[..n])?;
            hasher.update(&zeros[..n]);
            left -= n as u64;
        }
        if source_error.is_none() {
            // a live file can grow while it is read: say so rather than
            // store a silently truncated copy
            let mut probe = [0u8; 1];
            match src.read(&mut probe) {
                Ok(0) => {}
                Ok(_) => {
                    source_error = Some(format!(
                        "the source holds more than the {size} bytes it declared when the read began; the first {size} were stored"
                    ))
                }
                Err(_) => {}
            }
        }
        let pad = tar::padding(size);
        open.enc.write_all(&[0u8; tar::BLOCK][..pad])?;
        open.entries += 1;
        open.tar_bytes += hdr + size + pad as u64;
        Ok((
            Stored {
                size,
                bytes_read: read,
                sha256: hex(&hasher.finalize()),
                segment: open.index,
                source_error,
            },
            closed,
        ))
    }

    /// Close the last data segment, then write the final segment: the
    /// collection log, the manifest `build` returns for the closed segments
    /// and the final segment's offset, and the end-of-archive marker.
    /// Returns the manifest's bytes.
    pub fn finish(
        mut self,
        log: &[u8],
        build: impl FnOnce(&[Segment], u64) -> Vec<u8>,
    ) -> io::Result<Vec<u8>> {
        self.close_segment()?;
        let final_offset = self.sink.as_ref().map(|s| s.pos).unwrap_or(0);
        let manifest = build(&self.segments, final_offset);
        let open = self.open_segment()?;
        let now = 0;
        tar::write_file_header(
            &mut open.enc,
            crate::manifest::LOG_ENTRY,
            log.len() as u64,
            now,
        )?;
        open.enc.write_all(log)?;
        open.enc
            .write_all(&[0u8; tar::BLOCK][..tar::padding(log.len() as u64)])?;
        tar::write_file_header(
            &mut open.enc,
            crate::manifest::MANIFEST_ENTRY,
            manifest.len() as u64,
            now,
        )?;
        open.enc.write_all(&manifest)?;
        open.enc
            .write_all(&[0u8; tar::BLOCK][..tar::padding(manifest.len() as u64)])?;
        tar::write_end(&mut open.enc)?;
        let open = self.open.take().expect("final segment open");
        let mut sink = open.enc.finish()?;
        sink.f.flush()?;
        let f = sink.f.into_inner().map_err(|e| e.into_error())?;
        f.sync_all()?;
        Ok(manifest)
    }
}

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

pub fn sha256_bytes(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

/// SHA-256 of a file's content.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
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
