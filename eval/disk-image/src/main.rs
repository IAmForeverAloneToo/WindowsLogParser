//! Evaluation only. Reads a disk image, an NTFS volume or a volume's shadow
//! copies with one candidate library and prints what it read as text, so the
//! output can be compared line for line with the references (reference.py:
//! libewf, libvhdi, libvmdk, libvshadow, libfsntfs and The Sleuth Kit).
//!
//!   disk-image-eval media <lib> <image>             size and SHA-256 of the media stream
//!   disk-image-eval files <lib> <image> [<offset>]  path, size, SHA-256 of every allocated file
//!   disk-image-eval vss <lib> <image> [<offset>]    every snapshot: size and SHA-256 of its view
//!
//! <lib> for media: sootmark-ewf, ewf, sootmark-vhdx, vhdx-core, vhd-core,
//! vmdk-core, raw. For files: sootmark-disk, ntfs. For vss: sootmark-vss,
//! vsc-core. `files` and `vss` read <image> as raw (use `media` first, or
//! name a container with `ewf:`, `vhdx:`, `vhd:`, `vmdk:` before the path).

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};

trait Disk: Read + Seek {}
impl<T: Read + Seek> Disk for T {}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hash_all(r: &mut dyn Read) -> io::Result<(u64, String)> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = r.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((n, hex(&h.finalize())))
}

fn err<E: std::fmt::Display>(e: E) -> io::Error {
    io::Error::other(e.to_string())
}

/// Open a container with the named library; (reader, declared media size).
fn open_media(lib: &str, path: &Path) -> io::Result<(Box<dyn Disk>, u64)> {
    Ok(match lib {
        "raw" => {
            let f = File::open(path)?;
            let n = f.metadata()?.len();
            (Box::new(BufReader::new(f)), n)
        }
        "sootmark-ewf" => {
            let e = sootmark_ewf::Ewf::open_path(path)?;
            let n = e.media_size();
            (Box::new(e), n)
        }
        "ewf" => {
            let e = ewf::EwfReader::open(path).map_err(err)?;
            let n = e.total_size();
            (Box::new(e), n)
        }
        "sootmark-vhdx" => {
            let v = sootmark_vhdx::Vhdx::open(BufReader::new(File::open(path)?))?;
            let n = v.virtual_size();
            (Box::new(v), n)
        }
        "vhdx-core" => {
            let v = vhdx::VhdxReader::open(path).map_err(err)?;
            let n = v.virtual_disk_size();
            (Box::new(v), n)
        }
        "vhd-core" => {
            let v = vhd::VhdReader::open(path).map_err(err)?;
            let n = v.virtual_disk_size();
            (Box::new(v), n)
        }
        "vmdk-core" => {
            let v = vmdk::VmdkFileReader::open_path(path).map_err(err)?;
            let n = v.virtual_disk_size();
            (Box::new(v), n)
        }
        "vmdk-core-chain" => {
            let v = vmdk::VmdkChainReader::open(path).map_err(err)?;
            let n = v.virtual_disk_size();
            (Box::new(v), n)
        }
        "vhd-core-diff" | "vhdx-core-diff" => return Err(err("not offered")),
        other => return Err(err(format!("unknown media library {other}"))),
    })
}

/// `ewf:path` and friends pick the container library WLP would use;
/// a bare path is raw.
fn open_spec(spec: &str) -> io::Result<(Box<dyn Disk>, u64)> {
    let (lib, p) = match spec.split_once(':') {
        Some(("ewf", p)) => ("sootmark-ewf", p),
        Some(("vhdx", p)) => ("sootmark-vhdx", p),
        Some(("vhd", p)) => ("vhd-core", p),
        Some(("vmdk", p)) => ("vmdk-core", p),
        _ => ("raw", spec),
    };
    open_media(lib, Path::new(p))
}

/// A byte range of a reader, as its own stream.
struct Window<R> {
    inner: R,
    start: u64,
    len: u64,
    pos: u64,
}

impl<R: Read + Seek> Read for Window<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let want = buf.len().min((self.len - self.pos) as usize);
        self.inner.seek(SeekFrom::Start(self.start + self.pos))?;
        let k = self.inner.read(&mut buf[..want])?;
        self.pos += k as u64;
        Ok(k)
    }
}

impl<R: Read + Seek> Seek for Window<R> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let p = match to {
            SeekFrom::Start(p) => p as i128,
            SeekFrom::End(d) => self.len as i128 + d as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
        };
        if p < 0 {
            return Err(err("seek before start"));
        }
        self.pos = p as u64;
        Ok(self.pos)
    }
}

fn files_sootmark(disk: &mut dyn Disk, size: u64, offset: Option<u64>) -> io::Result<Vec<String>> {
    let mut disk = disk;
    let disk = &mut disk;
    let mut out = Vec::new();
    let parts = match offset {
        Some(o) => vec![(o, size - o)],
        None => {
            let (_, ps) = sootmark_disk::partitions(disk, size)?;
            ps.iter().map(|p| (p.offset, p.length)).collect()
        }
    };
    for (off, len) in parts {
        let vol = match sootmark_disk::NtfsVolume::open(disk, off, len) {
            Ok(v) => v,
            Err(_) => continue,
        };
        for f in vol.files(disk)? {
            let mut res = None;
            let r = vol.read(disk, &f, &mut |r| {
                res = Some(hash_all(r)?);
                Ok(())
            });
            let line = match (r, res) {
                (Ok(()), Some((n, h))) => format!("{off}\t{}\t{n}\t{h}", f.display_path().replace('\\', "/")),
                (Err(e), _) => format!("{off}\t{}\terror\t{e}", f.display_path().replace('\\', "/")),
                _ => unreachable!(),
            };
            out.push(line);
        }
    }
    Ok(out)
}

fn files_ntfs(disk: &mut dyn Disk, size: u64, offset: Option<u64>) -> io::Result<Vec<String>> {
    let off = match offset {
        Some(o) => o,
        None => 0,
    };
    let mut fs = Window {
        inner: disk,
        start: off,
        len: size - off,
        pos: 0,
    };
    let mut nt = ntfs::Ntfs::new(&mut fs).map_err(err)?;
    nt.read_upcase_table(&mut fs).map_err(err)?;
    let mut out = Vec::new();
    let root = nt.root_directory(&mut fs).map_err(err)?;
    let mut stack = vec![(root.file_record_number(), String::new())];
    let mut seen = std::collections::BTreeSet::new();
    while let Some((rec, path)) = stack.pop() {
        let dir = nt.file(&mut fs, rec).map_err(err)?;
        let index = dir.directory_index(&mut fs).map_err(err)?;
        let mut it = index.entries();
        while let Some(e) = it.next(&mut fs) {
            let e = e.map_err(err)?;
            let Some(key) = e.key() else { continue };
            let name = key.map_err(err)?;
            if name.namespace() == ntfs::structured_values::NtfsFileNamespace::Dos {
                continue;
            }
            let n = name.name().to_string_lossy();
            if n == "." {
                continue;
            }
            let fref = e.file_reference().file_record_number();
            let p = if path.is_empty() { n.clone() } else { format!("{path}/{n}") };
            if name.is_directory() {
                if seen.insert(fref) {
                    stack.push((fref, p));
                }
                continue;
            }
            let file = nt.file(&mut fs, fref).map_err(err)?;
            let line = match file.data(&mut fs, "") {
                None => format!("{off}\t{p}\terror\tno $DATA"),
                Some(Err(e)) => format!("{off}\t{p}\terror\t{e}"),
                Some(Ok(item)) => {
                    let attr = item.to_attribute().map_err(err)?;
                    match attr.value(&mut fs) {
                        Err(e) => format!("{off}\t{p}\terror\t{e}"),
                        Ok(mut v) => {
                            let mut h = Sha256::new();
                            let mut buf = vec![0u8; 1 << 16];
                            let mut total = 0u64;
                            let mut bad = None;
                            loop {
                                match ntfs::NtfsReadSeek::read(&mut v, &mut fs, &mut buf) {
                                    Ok(0) => break,
                                    Ok(k) => {
                                        h.update(&buf[..k]);
                                        total += k as u64;
                                    }
                                    Err(e) => {
                                        bad = Some(e.to_string());
                                        break;
                                    }
                                }
                            }
                            match bad {
                                Some(e) => format!("{off}\t{p}\terror\t{e}"),
                                None => format!("{off}\t{p}\t{total}\t{}", hex(&h.finalize())),
                            }
                        }
                    }
                }
            };
            out.push(line);
        }
    }
    Ok(out)
}

fn vss_sootmark(disk: &mut dyn Disk, size: u64, offset: u64) -> io::Result<Vec<String>> {
    let mut vol = Window {
        inner: disk,
        start: offset,
        len: size - offset,
        pos: 0,
    };
    let shadows = vss::read_catalog(&mut vol)?;
    let mut out = Vec::new();
    for p in &shadows.problems {
        out.push(format!("problem\t{p}"));
    }
    for (i, s) in shadows.snapshots.iter().enumerate() {
        let mut view = shadows.snapshot_view(&mut vol, i)?;
        let n = view.len();
        let (k, h) = hash_all(&mut view)?;
        out.push(format!(
            "{}\t{}\t{}\t{n}\t{k}\t{h}\tproblems={}",
            i + 1,
            s.store_id,
            s.creation_time,
            view.problems().len()
        ));
    }
    Ok(out)
}

fn vss_vsc(disk: &mut dyn Disk, size: u64, offset: u64) -> io::Result<Vec<String>> {
    let vol = Window {
        inner: disk,
        start: offset,
        len: size - offset,
        pos: 0,
    };
    let mut v = vsc::VssVolume::open(vol).map_err(err)?;
    let n = v.store_count();
    let mut out = Vec::new();
    for i in 0..n {
        let len = v.volume_size();
        let mut snap = v.snapshot(i).map_err(err)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut pos = 0u64;
        while pos < len {
            let k = (len - pos).min(buf.len() as u64) as usize;
            snap.read_at(pos, &mut buf[..k]).map_err(err)?;
            h.update(&buf[..k]);
            pos += k as u64;
        }
        out.push(format!("{}\t{len}\t{pos}\t{}", i + 1, hex(&h.finalize())));
    }
    Ok(out)
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let r = (|| -> io::Result<Vec<String>> {
        match a.first().map(String::as_str) {
            Some("media") => {
                let (mut d, n) = open_media(&a[1], Path::new(&a[2]))?;
                let (k, h) = hash_all(&mut d)?;
                Ok(vec![format!("{n}\t{k}\t{h}")])
            }
            Some("files") => {
                let (mut d, n) = open_spec(&a[2])?;
                let off = a.get(3).map(|s| s.parse().unwrap());
                let mut v = match a[1].as_str() {
                    "sootmark-disk" => files_sootmark(&mut d, n, off)?,
                    "ntfs" => files_ntfs(&mut d, n, off)?,
                    o => return Err(err(format!("unknown files library {o}"))),
                };
                v.sort();
                Ok(v)
            }
            Some("vss") => {
                let (mut d, n) = open_spec(&a[2])?;
                let off = a.get(3).map(|s| s.parse().unwrap()).unwrap_or(0);
                match a[1].as_str() {
                    "sootmark-vss" => vss_sootmark(&mut d, n, off),
                    "vsc-core" => vss_vsc(&mut d, n, off),
                    o => Err(err(format!("unknown vss library {o}"))),
                }
            }
            _ => Err(err("usage: media|files|vss <lib> <image> [offset]")),
        }
    })();
    match r {
        Ok(lines) => {
            for l in lines {
                println!("{l}");
            }
        }
        Err(e) => {
            println!("ERROR\t{e}");
            std::process::exit(1);
        }
    }
}
