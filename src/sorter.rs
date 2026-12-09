//! Bounded-memory external sort of (key, line) pairs.
//!
//! Each producer buffers at most `limit` bytes, then sorts and spills a run file.
//! Runs are merged k-way (in passes of at most `FAN_IN` runs), so memory stays
//! bounded however many events the inputs hold.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

pub const FAN_IN: usize = 64;

pub struct SpillSorter {
    dir: PathBuf,
    prefix: String,
    limit: usize,
    buf: Vec<(Vec<u8>, Vec<u8>)>,
    bytes: usize,
    pub runs: Vec<PathBuf>,
    counter: usize,
    pub items: u64,
}

fn write_rec(w: &mut impl Write, k: &[u8], v: &[u8]) -> io::Result<()> {
    w.write_all(&(k.len() as u32).to_le_bytes())?;
    w.write_all(k)?;
    w.write_all(&(v.len() as u32).to_le_bytes())?;
    w.write_all(v)
}

fn read_rec(r: &mut impl Read) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut n = [0u8; 4];
    match r.read_exact(&mut n) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let mut k = vec![0u8; u32::from_le_bytes(n) as usize];
    r.read_exact(&mut k)?;
    r.read_exact(&mut n)?;
    let mut v = vec![0u8; u32::from_le_bytes(n) as usize];
    r.read_exact(&mut v)?;
    Ok(Some((k, v)))
}

impl SpillSorter {
    pub fn new(dir: &Path, prefix: &str, limit: usize) -> SpillSorter {
        SpillSorter {
            dir: dir.to_path_buf(),
            prefix: prefix.to_string(),
            limit: limit.max(1),
            buf: Vec::new(),
            bytes: 0,
            runs: Vec::new(),
            counter: 0,
            items: 0,
        }
    }

    pub fn push(&mut self, k: Vec<u8>, v: Vec<u8>) -> io::Result<()> {
        if k.len() > u32::MAX as usize || v.len() > u32::MAX as usize {
            return Err(io::Error::other("record too large to sort"));
        }
        self.bytes += k.len() + v.len() + 64;
        self.buf.push((k, v));
        self.items += 1;
        if self.bytes >= self.limit {
            self.spill()?;
        }
        Ok(())
    }

    fn next_path(&mut self) -> PathBuf {
        self.counter += 1;
        self.dir
            .join(format!("{}-{:06}.run", self.prefix, self.counter))
    }

    pub fn spill(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.buf.sort_unstable();
        let p = self.next_path();
        let mut w = BufWriter::new(File::create(&p)?);
        for (k, v) in self.buf.drain(..) {
            write_rec(&mut w, &k, &v)?;
        }
        w.flush()?;
        drop(w);
        self.runs.push(p);
        self.bytes = 0;
        Ok(())
    }

    /// Spill what is buffered and hand back the runs.
    pub fn finish(mut self) -> io::Result<Vec<PathBuf>> {
        self.spill()?;
        Ok(self.runs)
    }
}

/// Merge runs into one stream, calling `out` for each value in key order.
/// Removes the run files it consumed.
pub fn merge_runs(
    dir: &Path,
    prefix: &str,
    mut runs: Vec<PathBuf>,
    out: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut pass = 0;
    // Reduce to at most FAN_IN runs so the final merge holds few buffers.
    while runs.len() > FAN_IN {
        pass += 1;
        let mut next = Vec::new();
        for (i, group) in runs.chunks(FAN_IN).enumerate() {
            let p = dir.join(format!("{prefix}-merge{pass}-{i:06}.run"));
            let mut w = BufWriter::new(File::create(&p)?);
            merge_group(group, &mut |k, v| write_rec(&mut w, k, v))?;
            w.flush()?;
            next.push(p);
        }
        for r in &runs {
            fs::remove_file(r)?;
        }
        runs = next;
    }
    merge_group(&runs, &mut |_, v| out(v))?;
    for r in &runs {
        fs::remove_file(r)?;
    }
    Ok(())
}

/// Receives each merged record as (key, line), in key order.
type RecordSink<'a> = dyn FnMut(&[u8], &[u8]) -> io::Result<()> + 'a;

fn merge_group(runs: &[PathBuf], out: &mut RecordSink<'_>) -> io::Result<()> {
    let mut readers = Vec::with_capacity(runs.len());
    let mut heap = BinaryHeap::new();
    for (i, p) in runs.iter().enumerate() {
        let mut r = BufReader::with_capacity(1 << 16, File::open(p)?);
        if let Some((k, v)) = read_rec(&mut r)? {
            heap.push(Reverse((k, v, i)));
        }
        readers.push(r);
    }
    while let Some(Reverse((k, v, i))) = heap.pop() {
        out(&k, &v)?;
        if let Some((k2, v2)) = read_rec(&mut readers[i])? {
            heap.push(Reverse((k2, v2, i)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_tiny_runs_merge_in_order() {
        let dir = std::env::temp_dir().join(format!("wlp-sorter-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut s = SpillSorter::new(&dir, "t", 1); // spill on every push
        let mut expect = Vec::new();
        for i in 0..1000u32 {
            let k = (i.wrapping_mul(2654435761) % 997).to_be_bytes().to_vec();
            let v = format!("{i}").into_bytes();
            expect.push((k.clone(), v.clone()));
            s.push(k, v).unwrap();
        }
        expect.sort();
        let runs = s.finish().unwrap();
        assert_eq!(runs.len(), 1000);
        let mut got = Vec::new();
        merge_runs(&dir, "t", runs, &mut |v| {
            got.push(v.to_vec());
            Ok(())
        })
        .unwrap();
        let want: Vec<_> = expect.into_iter().map(|(_, v)| v).collect();
        assert_eq!(got, want);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "run files removed");
        fs::remove_dir(&dir).unwrap();
    }
}
