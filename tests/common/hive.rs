//! Builds small synthetic registry hives and transaction logs for tests, laid
//! out as the public format specification describes (base block, one hive
//! bin, nk/vk/li/value-list cells; new-format log entries with Marvin32
//! hashes; old-format logs with a DIRT vector). Test fixtures only.

use wlp::registry::format::{base_block_checksum, marvin32, LOG_ENTRY_SEED};

#[derive(Clone)]
pub struct Key {
    pub name: String,
    pub last_write: u64,
    pub values: Vec<(String, u32, Vec<u8>)>,
    pub children: Vec<Key>,
}

pub fn key(name: &str, lw: u64) -> Key {
    Key {
        name: name.into(),
        last_write: lw,
        values: vec![],
        children: vec![],
    }
}

impl Key {
    pub fn child(mut self, k: Key) -> Key {
        self.children.push(k);
        self
    }
    pub fn dword(mut self, name: &str, v: u32) -> Key {
        self.values.push((name.into(), 4, v.to_le_bytes().to_vec()));
        self
    }
    pub fn sz(mut self, name: &str, s: &str) -> Key {
        let b: Vec<u8> = s
            .encode_utf16()
            .chain([0])
            .flat_map(|u| u.to_le_bytes())
            .collect();
        self.values.push((name.into(), 1, b));
        self
    }
    pub fn bin(mut self, name: &str, b: &[u8]) -> Key {
        self.values.push((name.into(), 3, b.to_vec()));
        self
    }
}

struct Bins {
    data: Vec<u8>,
}

impl Bins {
    fn alloc(&mut self, payload: usize) -> usize {
        let size = (payload + 4).div_ceil(8) * 8;
        let off = self.data.len();
        self.data.resize(off + size, 0);
        self.data[off..off + 4].copy_from_slice(&(-(size as i32)).to_le_bytes());
        off
    }
    fn put(&mut self, off: usize, b: &[u8]) {
        self.data[off + 4..off + 4 + b.len()].copy_from_slice(b);
    }
}

fn add_key(b: &mut Bins, k: &Key, parent: u32, root: bool) -> u32 {
    let nk = b.alloc(76 + k.name.len());
    let mut kids: Vec<&Key> = k.children.iter().collect();
    kids.sort_by_key(|c| c.name.to_ascii_uppercase());
    let child_offs: Vec<u32> = kids
        .iter()
        .map(|c| add_key(b, c, nk as u32, false))
        .collect();
    let list = if child_offs.is_empty() {
        u32::MAX
    } else {
        let l = b.alloc(4 + 4 * child_offs.len());
        let mut v = b"li".to_vec();
        v.extend((child_offs.len() as u16).to_le_bytes());
        for o in &child_offs {
            v.extend(o.to_le_bytes());
        }
        b.put(l, &v);
        l as u32
    };
    let mut voffs = Vec::new();
    for (name, t, data) in &k.values {
        let vk = b.alloc(20 + name.len());
        let (size, doff) = if data.len() <= 4 {
            let mut d = [0u8; 4];
            d[..data.len()].copy_from_slice(data);
            (data.len() as u32 | 0x8000_0000, u32::from_le_bytes(d))
        } else {
            let c = b.alloc(data.len());
            b.put(c, data);
            (data.len() as u32, c as u32)
        };
        let mut v = b"vk".to_vec();
        v.extend((name.len() as u16).to_le_bytes());
        v.extend(size.to_le_bytes());
        v.extend(doff.to_le_bytes());
        v.extend(t.to_le_bytes());
        v.extend(1u16.to_le_bytes()); // ASCII name
        v.extend(0u16.to_le_bytes());
        v.extend(name.as_bytes());
        b.put(vk, &v);
        voffs.push(vk as u32);
    }
    let vlist = if voffs.is_empty() {
        u32::MAX
    } else {
        let l = b.alloc(4 * voffs.len());
        let v: Vec<u8> = voffs.iter().flat_map(|o| o.to_le_bytes()).collect();
        b.put(l, &v);
        l as u32
    };
    let mut v = b"nk".to_vec();
    let flags: u16 = 0x20 | if root { 0x04 | 0x08 } else { 0 };
    v.extend(flags.to_le_bytes());
    v.extend(k.last_write.to_le_bytes());
    v.extend(0u32.to_le_bytes()); // access bits
    v.extend(parent.to_le_bytes());
    v.extend((child_offs.len() as u32).to_le_bytes());
    v.extend(0u32.to_le_bytes());
    v.extend(list.to_le_bytes());
    v.extend(u32::MAX.to_le_bytes());
    v.extend((voffs.len() as u32).to_le_bytes());
    v.extend(vlist.to_le_bytes());
    v.extend(u32::MAX.to_le_bytes()); // security
    v.extend(u32::MAX.to_le_bytes()); // class name
    v.extend([0u8; 20]); // largest sizes, work var
    v.extend((k.name.len() as u16).to_le_bytes());
    v.extend(0u16.to_le_bytes());
    v.extend(k.name.as_bytes());
    b.put(nk, &v);
    nk as u32
}

/// A complete primary file. `seq` = (primary, secondary) sequence numbers.
pub fn hive(root: &Key, seq: (u32, u32), file_name: &str) -> Vec<u8> {
    let mut b = Bins {
        data: vec![0u8; 32],
    };
    let root_off = add_key(&mut b, root, u32::MAX, true);
    let size = b.data.len().div_ceil(4096) * 4096;
    // the free rest of the bin is one free cell
    let used = b.data.len();
    b.data.resize(size, 0);
    if size > used {
        b.data[used..used + 4].copy_from_slice(&((size - used) as i32).to_le_bytes());
    }
    b.data[..4].copy_from_slice(b"hbin");
    b.data[4..8].copy_from_slice(&0u32.to_le_bytes());
    b.data[8..12].copy_from_slice(&(size as u32).to_le_bytes());
    let mut f = base_block(seq, 0, root_off as u32, size as u32, file_name);
    f.extend(b.data);
    f
}

pub fn base_block(
    seq: (u32, u32),
    file_type: u32,
    root: u32,
    hbsize: u32,
    file_name: &str,
) -> Vec<u8> {
    let mut bb = vec![0u8; 4096];
    bb[..4].copy_from_slice(b"regf");
    bb[4..8].copy_from_slice(&seq.0.to_le_bytes());
    bb[8..12].copy_from_slice(&seq.1.to_le_bytes());
    bb[12..20].copy_from_slice(&131_000_000_000_000_000u64.to_le_bytes());
    bb[20..24].copy_from_slice(&1u32.to_le_bytes());
    bb[24..28].copy_from_slice(&5u32.to_le_bytes());
    bb[28..32].copy_from_slice(&file_type.to_le_bytes());
    bb[32..36].copy_from_slice(&1u32.to_le_bytes());
    bb[36..40].copy_from_slice(&root.to_le_bytes());
    bb[40..44].copy_from_slice(&hbsize.to_le_bytes());
    bb[44..48].copy_from_slice(&1u32.to_le_bytes());
    let name: Vec<u8> = file_name
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .take(64)
        .collect();
    bb[48..48 + name.len()].copy_from_slice(&name);
    fix_checksum(&mut bb);
    bb
}

pub fn fix_checksum(b: &mut [u8]) {
    let c = base_block_checksum(b);
    b[508..512].copy_from_slice(&c.to_le_bytes());
}

/// A new-format (type 6) log of `new_hive` with one entry holding every
/// 4096-byte page of the hive bins that differs from `old_hive`.
pub fn new_format_log(old_hive: &[u8], new_hive: &[u8], seq: u32) -> Vec<u8> {
    let mut f = log_base_block(new_hive, seq);
    f.extend(log_entry(old_hive, new_hive, seq));
    f
}

/// The 512-byte base block of a new-format log.
pub fn log_base_block(hive: &[u8], seq: u32) -> Vec<u8> {
    let mut bb = hive[..512].to_vec();
    bb[4..8].copy_from_slice(&seq.to_le_bytes());
    bb[8..12].copy_from_slice(&seq.to_le_bytes());
    bb[28..32].copy_from_slice(&6u32.to_le_bytes());
    fix_checksum(&mut bb);
    bb
}

/// One HvLE entry taking `old_hive`'s bins to `new_hive`'s.
pub fn log_entry(old_hive: &[u8], new_hive: &[u8], seq: u32) -> Vec<u8> {
    let mut pages = Vec::new();
    for (i, page) in new_hive[4096..].chunks(4096).enumerate() {
        if old_hive.get(4096 + i * 4096..4096 + (i + 1) * 4096) != Some(page) {
            pages.push(((i * 4096) as u32, page.to_vec()));
        }
    }
    let mut e = b"HvLE".to_vec();
    e.extend(0u32.to_le_bytes()); // size, patched below
    e.extend(0u32.to_le_bytes()); // flags
    e.extend(seq.to_le_bytes());
    e.extend(((new_hive.len() - 4096) as u32).to_le_bytes());
    e.extend((pages.len() as u32).to_le_bytes());
    e.extend([0u8; 16]); // hashes, patched below
    for (o, p) in &pages {
        e.extend(o.to_le_bytes());
        e.extend((p.len() as u32).to_le_bytes());
    }
    for (_, p) in &pages {
        e.extend(p);
    }
    let size = e.len().div_ceil(512) * 512;
    e.resize(size, 0);
    e[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    let h1 = marvin32(LOG_ENTRY_SEED, &e[40..]);
    e[24..32].copy_from_slice(&h1.to_le_bytes());
    let h2 = marvin32(LOG_ENTRY_SEED, &e[..32]);
    e[32..40].copy_from_slice(&h2.to_le_bytes());
    e
}

/// An old-format (type 1) log: base block, DIRT vector, dirty pages.
pub fn old_format_log(hive: &[u8], seq: u32) -> Vec<u8> {
    let mut bb = hive[..512].to_vec();
    bb[4..8].copy_from_slice(&seq.to_le_bytes());
    bb[8..12].copy_from_slice(&seq.to_le_bytes());
    bb[28..32].copy_from_slice(&1u32.to_le_bytes());
    fix_checksum(&mut bb);
    let mut v = b"DIRT".to_vec();
    v.push(0xFF); // first 8 sectors dirty
    v.resize(512, 0);
    bb.extend(v);
    bb.extend_from_slice(&hive[4096..4096 + 4096]);
    bb
}

pub const T0: u64 = 133_500_000_000_000_000; // 2024-01-17T21:20:00Z
