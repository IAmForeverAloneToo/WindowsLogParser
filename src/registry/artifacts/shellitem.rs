//! Shell item lists (ITEMIDLIST), as stored in shellbags.
//!
//! Layouts from libyal libfwsi, "Windows Shell Item format" (Joachim Metz,
//! documentation/Windows Shell Item format.asciidoc at commit 8baccd6). The
//! item types read here are the class-type-indicator items (root folder,
//! volume, file entry, network location, URI, control panel item) and the
//! users property view; any other item keeps its class type and raw bytes and
//! is shown as `<UNKNOWN: 0xNN>` in the path, as Plaso does.

use super::*;

pub const FIELD_MTIME: &str = "shell item modification time";
pub const FIELD_CTIME: &str = "shell item creation time";
pub const FIELD_ATIME: &str = "shell item access time";

#[derive(Debug, Clone)]
pub struct ShellItem {
    pub class_type: u8,
    pub kind: &'static str,
    /// The item's contribution to the displayed path.
    pub segment: String,
    pub fields: Map<String, Json>,
    /// (name in `fields`, time)
    pub times: Vec<(&'static str, TimeField)>,
}

fn shell_folder_name(g: &str) -> Option<&'static str> {
    folders::SHELL_FOLDERS
        .binary_search_by(|e| e.0.cmp(g))
        .ok()
        .map(|i| folders::SHELL_FOLDERS[i].1)
}

fn known_folder(g: &str) -> Option<(&'static str, &'static str)> {
    folders::KNOWN_FOLDERS
        .binary_search_by(|e| e.0.cmp(g))
        .ok()
        .map(|i| (folders::KNOWN_FOLDERS[i].1, folders::KNOWN_FOLDERS[i].2))
}

/// Parse a shell item list. Returns the items read and, if the list could not
/// be read to its terminator, why.
pub fn parse_list(d: &[u8]) -> (Vec<ShellItem>, Option<String>) {
    let mut items = Vec::new();
    let mut o = 0usize;
    loop {
        let Some(size) = u16_at(d, o).map(|s| s as usize) else {
            return (items, Some(format!("no terminator: list ends at {o}")));
        };
        if size == 0 {
            return (items, None);
        }
        if size < 3 || o + size > d.len() {
            return (
                items,
                Some(format!("item at {o} declares {size} bytes, past the data")),
            );
        }
        items.push(parse_item(&d[o..o + size]));
        o += size;
    }
}

fn base(class: u8, kind: &'static str) -> ShellItem {
    ShellItem {
        class_type: class,
        kind,
        segment: String::new(),
        fields: Map::new(),
        times: Vec::new(),
    }
}

pub fn parse_item(it: &[u8]) -> ShellItem {
    let class = it[2];
    let r = match class {
        0x01 => control_panel_category(it),
        0x1f => root_folder(it),
        c if c & 0x70 == 0x20 => volume(it),
        c if c & 0x70 == 0x30 => file_entry(it),
        c if c & 0x70 == 0x40 => network(it),
        0x61 => uri(it),
        0x74 => delegate(it),
        0x71 => control_panel_item(it),
        _ => users_property_view(it),
    };
    let mut item = r.unwrap_or_else(|| {
        let mut s = base(class, "unknown");
        s.segment = format!("<UNKNOWN: 0x{class:02x}>");
        s
    });
    item.fields
        .insert("class_type".into(), format!("0x{class:02x}").into());
    item.fields.insert("kind".into(), item.kind.into());
    if item.kind == "unknown" || item.kind == "users_property_view" {
        item.fields.insert("raw".into(), raw_json(it));
    }
    item
}

fn root_folder(it: &[u8]) -> Option<ShellItem> {
    let g = guid_at(it, 4)?;
    let mut s = base(0x1f, "root_folder");
    s.fields
        .insert("sort_index".into(), format!("0x{:02x}", it[3]).into());
    let name = shell_folder_name(&g);
    s.segment = match name {
        Some(n) => format!("<{n}>"),
        None => format!("<{{{g}}}>"),
    };
    if let Some(n) = name {
        s.fields.insert("name".into(), n.into());
    }
    s.fields.insert("shell_folder_id".into(), g.into());
    Some(s)
}

fn volume(it: &[u8]) -> Option<ShellItem> {
    let class = it[2];
    let mut s = base(class, "volume");
    if class & 0x01 != 0 {
        let raw = it.get(3..(3 + 20).min(it.len()))?;
        let (name, _) = ansiz(raw);
        s.segment = name.clone();
        s.fields.insert("name".into(), name.into());
    } else {
        let g = guid_at(it, 4)?;
        s.segment = format!("{{{g}}}");
        if let Some(n) = shell_folder_name(&g) {
            s.fields.insert("shell_folder_name".into(), n.into());
        }
        s.fields.insert("identifier".into(), g.into());
    }
    Some(s)
}

fn file_entry(it: &[u8]) -> Option<ShellItem> {
    let class = it[2];
    if it.len() < 14 {
        return None;
    }
    let mut s = base(class, "file_entry");
    s.fields
        .insert("is_directory".into(), (class & 0x01 != 0).into());
    s.fields.insert("file_size".into(), u32_at(it, 4)?.into());
    s.fields.insert(
        "file_attributes".into(),
        format!("0x{:04x}", u16_at(it, 12)?).into(),
    );
    let mtime = fat_time(u32_at(it, 8)?, FIELD_MTIME);
    // the primary name: UTF-16 when flag 0x04 is set, otherwise 8-bit, 16-bit aligned
    let (primary, used) = if class & 0x04 != 0 {
        utf16z(&it[14..])
    } else {
        let (n, u) = ansiz(&it[14..]);
        (n, u + (u & 1))
    };
    s.fields
        .insert("primary_name".into(), primary.clone().into());
    let mut long_name = None;
    // the first extension block's offset is in the item's last two bytes
    let ext_at = u16_at(it, it.len() - 2)
        .map(|x| x as usize)
        .filter(|&a| a >= 14 + used && a + 8 <= it.len());
    if let Some(a) = ext_at {
        if u32_at(it, a + 4) == Some(0xbeef_0004) {
            let size = u16_at(it, a)? as usize;
            let blk = it.get(a..(a + size).min(it.len()))?;
            let version = u16_at(blk, 2)?;
            s.fields.insert("extension_version".into(), version.into());
            if let (Some(c), Some(ac)) = (u32_at(blk, 8), u32_at(blk, 12)) {
                s.times.push(("creation_time", fat_time(c, FIELD_CTIME)));
                s.times.push(("access_time", fat_time(ac, FIELD_ATIME)));
            }
            let long_off = u16_at(blk, 16).unwrap_or(0);
            let mut q = 18usize;
            if version >= 7 {
                q += 2;
                if let Some(fr) = u64_at(blk, q) {
                    let entry = fr & 0xffff_ffff_ffff;
                    let seq = fr >> 48;
                    if fr != 0 {
                        s.fields
                            .insert("file_reference".into(), format!("{entry}-{seq}").into());
                    }
                }
                q += 16;
            }
            q += 2; // localized name offset
            if version >= 9 {
                q += 4;
            }
            if version >= 8 {
                q += 4;
            }
            if long_off > 0 && q < blk.len() {
                let (n, _) = utf16z(&blk[q..blk.len().saturating_sub(2).max(q)]);
                if !n.is_empty() {
                    s.fields.insert("long_name".into(), n.clone().into());
                    long_name = Some(n);
                }
            }
        }
    }
    s.times.insert(0, ("modification_time", mtime));
    s.segment = long_name.unwrap_or(primary);
    Some(s)
}

fn network(it: &[u8]) -> Option<ShellItem> {
    let class = it[2];
    let mut s = base(class, "network_location");
    let flags = *it.get(4)?;
    let (loc, used) = ansiz(it.get(5..)?);
    s.fields.insert("location".into(), loc.clone().into());
    let mut q = 5 + used;
    if flags & 0x80 != 0 {
        let (d, u) = ansiz(it.get(q..).unwrap_or(&[]));
        s.fields.insert("description".into(), d.into());
        q += u;
    }
    if flags & 0x40 != 0 {
        let (c, _) = ansiz(it.get(q..).unwrap_or(&[]));
        s.fields.insert("comments".into(), c.into());
    }
    s.segment = loc;
    Some(s)
}

fn uri(it: &[u8]) -> Option<ShellItem> {
    let mut s = base(0x61, "uri");
    let flags = *it.get(3)?;
    let data_size = u16_at(it, 4)? as usize;
    // after the data block comes the URI string (libfwsi: UTF-16 when flag 0x80 is set)
    let at = 6 + data_size;
    let rest = it.get(at..)?;
    let (u, _) = if flags & 0x80 != 0 {
        utf16z(rest)
    } else {
        ansiz(rest)
    };
    s.fields.insert("uri".into(), u.clone().into());
    s.segment = u;
    Some(s)
}

/// Delegate folder item (class 0x74) whose inner data is a file entry
/// ("CFSF"), as libfwsi documents for delegate folder
/// dffacdc5-679f-4156-8947-c5c76bc0b67f: inner data size at 4, "CFSF" at 6,
/// the file entry item at 10 (its own size first), then the delegate class
/// and folder GUIDs, then the file entry's extension block, whose offset is
/// in the item's last two bytes as for a file entry.
fn delegate(it: &[u8]) -> Option<ShellItem> {
    if it.get(6..10)? != b"CFSF" {
        return None;
    }
    let inner = u16_at(it, 4)? as usize;
    let fe_size = u16_at(it, 10)? as usize;
    let core = it.get(10..10 + fe_size)?;
    let guids = 6 + inner;
    let class_id = guid_at(it, guids)?;
    let folder_id = guid_at(it, guids + 16)?;
    let ext_at = u16_at(it, it.len() - 2)? as usize;
    // the file entry as if it stood alone: its bytes, the extension block,
    // and the block's offset in the last two bytes
    let mut fe = core.to_vec();
    if ext_at >= guids + 32 && ext_at < it.len() - 2 {
        let at = fe.len() as u16;
        fe.extend_from_slice(&it[ext_at..it.len() - 2]);
        fe.extend_from_slice(&at.to_le_bytes());
    } else {
        fe.extend_from_slice(&[0, 0]);
    }
    if fe.len() < 14 || fe[2] & 0x70 != 0x30 {
        return None;
    }
    let mut s = file_entry(&fe)?;
    s.class_type = 0x74;
    s.kind = "delegate_file_entry";
    s.fields
        .insert("inner_class_type".into(), format!("0x{:02x}", fe[2]).into());
    s.fields.insert("delegate_class_id".into(), class_id.into());
    if let Some(n) = shell_folder_name(&folder_id) {
        s.fields.insert("delegate_folder_name".into(), n.into());
    }
    s.fields
        .insert("delegate_folder_id".into(), folder_id.into());
    Some(s)
}

fn control_panel_category(it: &[u8]) -> Option<ShellItem> {
    if u32_at(it, 4)? != 0x39de_2184 {
        return None;
    }
    let id = u32_at(it, 8)?;
    let mut s = base(0x01, "control_panel_category");
    s.segment = format!("<Control panel category: {id}>");
    s.fields.insert("identifier".into(), id.into());
    Some(s)
}

fn control_panel_item(it: &[u8]) -> Option<ShellItem> {
    let g = guid_at(it, 14)?;
    let mut s = base(0x71, "control_panel_item");
    s.segment = format!("<Control panel item: {g}>");
    s.fields.insert("identifier".into(), g.into());
    Some(s)
}

fn users_property_view(it: &[u8]) -> Option<ShellItem> {
    let sig = u32_at(it, 6)?;
    let known = [
        0x1014_1981u32,
        0x23a3_dfd5,
        0x23fe_bbee,
        0x3b93_afbb,
        0x4950_5241,
        0xbeeb_ee00,
    ];
    if !known.contains(&sig) {
        return None;
    }
    let mut s = base(it[2], "users_property_view");
    s.fields
        .insert("data_signature".into(), format!("0x{sig:08x}").into());
    s.segment = "<Users property view>".into();
    if sig == 0x23fe_bbee {
        let idsize = u16_at(it, 12)? as usize;
        if idsize >= 16 {
            if let Some(g) = guid_at(it, 14) {
                if let Some((id, name)) = known_folder(&g) {
                    s.fields.insert("known_folder".into(), id.into());
                    s.fields.insert("known_folder_name".into(), name.into());
                }
                s.fields.insert("known_folder_id".into(), g.into());
            }
        }
    }
    Some(s)
}

/// Join path segments for display: `\` between segments, none after a segment
/// that already ends in one (a volume such as `C:\`).
pub fn join(segments: &[String]) -> String {
    let mut out = String::new();
    for s in segments {
        if !out.is_empty() && !out.ends_with('\\') {
            out.push('\\');
        }
        out.push_str(s);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_volume_file_entry() {
        // root folder: My Computer
        let mut l = vec![0x14, 0x00, 0x1f, 0x50];
        l.extend([
            0xe0, 0x4f, 0xd0, 0x20, 0xea, 0x3a, 0x69, 0x10, 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30,
            0x30, 0x9d,
        ]);
        // volume "C:\"
        let mut v = vec![0x19, 0x00, 0x2f];
        let mut nm = b"C:\\".to_vec();
        nm.resize(22, 0);
        v.extend(nm);
        l.extend(&v);
        // file entry, directory, ASCII name "WINDOWS" with a beef0004 v3 block
        let mut f = vec![0u8, 0, 0x31, 0];
        f.extend(0u32.to_le_bytes());
        let date = (30u32 << 9) | (3 << 5) | 4;
        let time = (5u32 << 11) | (6 << 5) | 4;
        f.extend((date | time << 16).to_le_bytes());
        f.extend(0x10u16.to_le_bytes());
        f.extend(b"WINDOWS\0");
        let ext_at = f.len();
        let long: Vec<u8> = "Windows"
            .encode_utf16()
            .chain([0])
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let mut blk = Vec::new();
        blk.extend(0u16.to_le_bytes());
        blk.extend(3u16.to_le_bytes());
        blk.extend(0xbeef_0004u32.to_le_bytes());
        blk.extend((date | time << 16).to_le_bytes());
        blk.extend(0u32.to_le_bytes());
        blk.extend(20u16.to_le_bytes()); // long name offset
        blk.extend(0u16.to_le_bytes()); // localized name offset
        blk.extend(&long);
        blk.extend((ext_at as u16).to_le_bytes());
        let bl = blk.len() as u16;
        blk[0..2].copy_from_slice(&bl.to_le_bytes());
        f.extend(blk);
        let fl = f.len() as u16;
        f[0..2].copy_from_slice(&fl.to_le_bytes());
        l.extend(&f);
        l.extend([0, 0]);
        let (items, err) = parse_list(&l);
        assert!(err.is_none());
        let segs: Vec<String> = items.iter().map(|i| i.segment.clone()).collect();
        assert_eq!(segs, ["<My Computer>", "C:\\", "Windows"]);
        assert_eq!(join(&segs), "<My Computer>\\C:\\Windows");
        let fe = &items[2];
        assert_eq!(
            fe.times[0].1.value.as_deref(),
            Some("2010-03-04T05:06:08.0000000Z")
        );
        assert_eq!(fe.times[1].0, "creation_time");
        assert_eq!(fe.times[2].1.status, TimeStatus::Missing);
    }

    #[test]
    fn delegate_file_entry() {
        // inner file entry: size, class 0x31, 0, file size, FAT mtime, attributes, name
        let mut fe = vec![0, 0, 0x31, 0];
        fe.extend(0u32.to_le_bytes());
        let date = (30u32 << 9) | (3 << 5) | 4;
        fe.extend(date.to_le_bytes());
        fe.extend(0x10u16.to_le_bytes());
        fe.extend(b"Dropbox\0");
        let n = fe.len() as u16;
        fe[0..2].copy_from_slice(&n.to_le_bytes());
        let mut it = vec![0, 0, 0x74, 0];
        let inner = 4 + fe.len();
        it.extend((inner as u16).to_le_bytes());
        it.extend(b"CFSF");
        it.extend(&fe);
        // delegate class 5e591a74-df96-48d3-8d67-1733bcee28ba, folder dffacdc5-679f-4156-8947-c5c76bc0b67f
        it.extend([
            0x74, 0x1a, 0x59, 0x5e, 0x96, 0xdf, 0xd3, 0x48, 0x8d, 0x67, 0x17, 0x33, 0xbc, 0xee,
            0x28, 0xba,
        ]);
        it.extend([
            0xc5, 0xcd, 0xfa, 0xdf, 0x9f, 0x67, 0x56, 0x41, 0x89, 0x47, 0xc5, 0xc7, 0x6b, 0xc0,
            0xb6, 0x7f,
        ]);
        let ext_at = it.len() as u16;
        let mut blk = vec![0, 0, 3, 0, 0x04, 0x00, 0xef, 0xbe];
        blk.extend(date.to_le_bytes());
        blk.extend(date.to_le_bytes());
        blk.extend(20u16.to_le_bytes());
        blk.extend(0u16.to_le_bytes());
        blk.extend(
            "Dropbox"
                .encode_utf16()
                .chain([0])
                .flat_map(|u| u.to_le_bytes()),
        );
        blk.extend(0u16.to_le_bytes());
        let bl = blk.len() as u16;
        blk[0..2].copy_from_slice(&bl.to_le_bytes());
        it.extend(blk);
        it.extend(ext_at.to_le_bytes());
        let l = it.len() as u16;
        it[0..2].copy_from_slice(&l.to_le_bytes());
        let item = parse_item(&it);
        assert_eq!(item.kind, "delegate_file_entry");
        assert_eq!(item.segment, "Dropbox");
        assert_eq!(item.times.len(), 3);
        assert!(item
            .times
            .iter()
            .all(|(_, t)| t.status == TimeStatus::Valid));
        assert_eq!(
            item.fields["delegate_folder_id"],
            "dffacdc5-679f-4156-8947-c5c76bc0b67f"
        );
    }

    #[test]
    fn bad_list_reports() {
        let (items, err) = parse_list(&[0x10, 0x00, 0x1f]);
        assert!(items.is_empty());
        assert!(err.unwrap().contains("past the data"));
    }
}
