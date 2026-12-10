//! Amcache.hve: the program inventory Windows keeps for compatibility
//! appraisal.
//!
//! Formats:
//! - Windows 10 and 11: `Root\InventoryApplicationFile\<id>` (one key per
//!   file, named values such as `LowerCaseLongPath`, `FileId`, `LinkDate`) and
//!   `Root\InventoryApplication\<id>` (installed programs).
//! - Windows 8 and early Windows 10: `Root\File\<volume GUID>\<file
//!   reference>` with numbered values, and `Root\Programs\<id>`.
//!
//! Value meanings from Plaso's `amcache` plugin and regipy's `amcache`
//! plugin, which agree on them (see docs/registry-artifacts.md for where they
//! do not). Every entry is placed at its key's last-write time, which is the
//! only time every entry has, plus one event per time stored in its values.

use super::*;

pub const FIELD_LINK: &str = "amcache link time";
pub const FIELD_FILE_MTIME: &str = "amcache file modification time";
pub const FIELD_FILE_CTIME: &str = "amcache file creation time";
pub const FIELD_V17: &str = "amcache value 17 time";
pub const FIELD_INSTALL: &str = "amcache program installation time";

/// Numbered values of `Root\File\<volume>\<reference>` keys.
const FILE_VALUES: &[(&str, &str)] = &[
    ("0", "product_name"),
    ("1", "company_name"),
    ("2", "file_version_number"),
    ("3", "language_code"),
    ("5", "file_version"),
    ("6", "file_size"),
    ("c", "file_description"),
    ("15", "full_path"),
    ("100", "program_id"),
    ("101", "sha1"),
];

/// Numbered values of `Root\Programs\<id>` keys.
const PROGRAM_VALUES: &[(&str, &str)] = &[
    ("0", "name"),
    ("1", "version"),
    ("2", "publisher"),
    ("3", "language_code"),
    ("6", "entry_type"),
    ("7", "uninstall_key"),
    ("d", "file_paths"),
    ("f", "product_code"),
    ("10", "package_code"),
    ("11", "msi_product_code"),
    ("12", "msi_package_code"),
    ("Files", "files"),
];

fn all_values(k: &KeyView) -> Json {
    let mut m = Map::new();
    for v in k.values {
        m.insert(v.name.to_string(), value_json(v));
    }
    Json::Object(m)
}

fn text(k: &KeyView, name: &str) -> Option<String> {
    k.value(name).and_then(value_text)
}

/// `FileId` and value 101 are the SHA-1 of the file prefixed with `0000`.
fn sha1_of(id: &str) -> Option<String> {
    let rest = id.strip_prefix("0000")?;
    (rest.len() == 40 && rest.bytes().all(|c| c.is_ascii_hexdigit())).then(|| rest.to_lowercase())
}

fn depth(lower: &str) -> usize {
    lower.split('\\').count()
}

pub fn on_key(k: &KeyView, out: &mut Emitted) {
    let Some(rest) = k.lower.strip_prefix("root\\") else {
        return;
    };
    if let Some(id) = rest.strip_prefix("inventoryapplicationfile\\") {
        if !id.contains('\\') {
            inventory_file(k, out);
        }
    } else if let Some(id) = rest.strip_prefix("inventoryapplication\\") {
        if !id.contains('\\') {
            inventory_application(k, out);
        }
    } else if rest.starts_with("file\\") && depth(rest) == 3 {
        old_file(k, out);
    } else if let Some(id) = rest.strip_prefix("programs\\") {
        if !id.contains('\\') {
            old_program(k, out);
        }
    }
}

fn inventory_file(k: &KeyView, out: &mut Emitted) {
    let mut b = EntryBuilder::new("amcache_file", k, k.file_offset);
    b.set("format", "InventoryApplicationFile");
    b.set_opt("path", text(k, "LowerCaseLongPath"));
    b.set_opt("name", text(k, "Name"));
    if let Some(id) = text(k, "FileId") {
        b.set_opt("sha1", sha1_of(&id));
        b.set("file_id", id);
    }
    b.set_opt("product_name", text(k, "ProductName"));
    b.set_opt("product_version", text(k, "ProductVersion"));
    b.set_opt("publisher", text(k, "Publisher"));
    b.set_opt("version", text(k, "Version"));
    b.set_opt("program_id", text(k, "ProgramId"));
    b.set_opt("binary_type", text(k, "BinaryType"));
    if let Some(v) = k.value("Size") {
        b.set("size", value_json(v));
    }
    b.time("key_last_write", filetime(k.last_write, KEY_LW_FIELD));
    if let (Some(ld), Some(v)) = (text(k, "LinkDate"), k.value("LinkDate")) {
        if !ld.is_empty() {
            b.time_of("link_time", amcache_date(&ld, FIELD_LINK), v);
        }
    }
    b.set("values", all_values(k));
    b.finish(out, KEY_LW_FIELD, "the key's last-write time is not valid");
}

fn inventory_application(k: &KeyView, out: &mut Emitted) {
    let mut b = EntryBuilder::new("amcache_program", k, k.file_offset);
    b.set("format", "InventoryApplication");
    b.set_opt("name", text(k, "Name"));
    b.set_opt("version", text(k, "Version"));
    b.set_opt("publisher", text(k, "Publisher"));
    b.set_opt("program_id", text(k, "ProgramId"));
    b.set_opt("root_dir_path", text(k, "RootDirPath"));
    b.set_opt("uninstall_string", text(k, "UninstallString"));
    b.set_opt("source", text(k, "Source"));
    // InstallDate is kept as text: neither reference parser places it on a
    // timeline and its time zone is not documented.
    b.set_opt("install_date_text", text(k, "InstallDate"));
    b.time("key_last_write", filetime(k.last_write, KEY_LW_FIELD));
    b.set("values", all_values(k));
    b.finish(out, KEY_LW_FIELD, "the key's last-write time is not valid");
}

fn qword(k: &KeyView, name: &str) -> Option<u64> {
    let v = k.value(name)?;
    match v.data.len() {
        8 => u64_at(v.data, 0),
        4 => u32_at(v.data, 0).map(|x| x as u64),
        _ => None,
    }
}

fn old_file(k: &KeyView, out: &mut Emitted) {
    let mut b = EntryBuilder::new("amcache_file", k, k.file_offset);
    b.set("format", "File");
    // key name: file reference, `<sequence>0000<entry>` in hex (Plaso) or a plain number
    let name = k.name;
    let fref = match name.split_once("0000") {
        Some((seq, entry)) => {
            match (u64::from_str_radix(entry, 16), u64::from_str_radix(seq, 16)) {
                (Ok(e), Ok(s)) => Some(format!("{e}-{s}")),
                _ => None,
            }
        }
        None => u64::from_str_radix(name, 16).ok().map(|e| e.to_string()),
    };
    b.set_opt("file_reference", fref);
    if let Some(vol) = k.path.split('\\').nth(2) {
        b.set("volume_id", vol);
    }
    for (vn, field) in FILE_VALUES {
        if let Some(v) = k.value(vn) {
            let j = value_json(v);
            if *field == "sha1" {
                if let Some(s) = j.as_str().and_then(sha1_of) {
                    b.set("sha1", s);
                }
                b.set("file_id", j);
            } else {
                b.set(field, j);
            }
        }
    }
    if let Some(p) = text(k, "15") {
        b.set("path", p);
    }
    b.time("key_last_write", filetime(k.last_write, KEY_LW_FIELD));
    if let (Some(t), Some(v)) = (qword(k, "11"), k.value("11")) {
        b.time_of("file_modification_time", filetime(t, FIELD_FILE_MTIME), v);
    }
    if let (Some(t), Some(v)) = (qword(k, "12"), k.value("12")) {
        b.time_of("file_creation_time", filetime(t, FIELD_FILE_CTIME), v);
    }
    if let (Some(t), Some(v)) = (qword(k, "17"), k.value("17")) {
        b.time_of("value_17_time", filetime(t, FIELD_V17), v);
    }
    if let (Some(t), Some(v)) = (qword(k, "f"), k.value("f")) {
        b.time_of("link_time", posix_time(t, FIELD_LINK), v);
    }
    b.set("values", all_values(k));
    b.finish(out, KEY_LW_FIELD, "the key's last-write time is not valid");
}

fn old_program(k: &KeyView, out: &mut Emitted) {
    let mut b = EntryBuilder::new("amcache_program", k, k.file_offset);
    b.set("format", "Programs");
    for (vn, field) in PROGRAM_VALUES {
        if let Some(v) = k.value(vn) {
            b.set(field, value_json(v));
        }
    }
    b.time("key_last_write", filetime(k.last_write, KEY_LW_FIELD));
    if let (Some(t), Some(v)) = (qword(k, "a"), k.value("a")) {
        b.time_of("installation_time", posix_time(t, FIELD_INSTALL), v);
    }
    b.set("values", all_values(k));
    b.finish(out, KEY_LW_FIELD, "the key's last-write time is not valid");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sz(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(|u| u.to_le_bytes())
            .collect()
    }

    #[test]
    fn inventory_application_file() {
        let path = sz("c:\\windows\\notepad.exe");
        let id = sz("0000aabbccddeeff00112233445566778899aabbccdd");
        let ld = sz("08/22/2013 13:27:48");
        let vals = [
            ValueView {
                name: "LowerCaseLongPath",
                type_code: 1,
                data: &path,
                file_offset: 10,
            },
            ValueView {
                name: "FileId",
                type_code: 1,
                data: &id,
                file_offset: 11,
            },
            ValueView {
                name: "LinkDate",
                type_code: 1,
                data: &ld,
                file_offset: 12,
            },
        ];
        let p = "Root\\InventoryApplicationFile\\notepad.exe|abc";
        let lower = p.to_lowercase();
        let k = KeyView {
            path: p,
            lower: &lower,
            name: "notepad.exe|abc",
            last_write: 130_000_000_000_000_000,
            file_offset: 4096,
            values: &vals,
            path_status: "valid",
        };
        let mut out = Emitted::default();
        on_key(&k, &mut out);
        assert_eq!(out.events.len(), 2);
        assert_eq!(out.events[0].time.field, KEY_LW_FIELD);
        assert_eq!(
            out.events[1].time.value.as_deref(),
            Some("2013-08-22T13:27:48.0000000Z")
        );
        assert_eq!(
            out.events[0].parsed["sha1"],
            "aabbccddeeff00112233445566778899aabbccdd"
        );
        assert_eq!(out.events[0].parsed["path"], "c:\\windows\\notepad.exe");
    }

    #[test]
    fn old_file_reference_names() {
        let vals: [ValueView; 0] = [];
        let p = "Root\\File\\{guid}\\a0000b";
        let lower = p.to_lowercase();
        let k = KeyView {
            path: p,
            lower: &lower,
            name: "a0000b",
            last_write: 0,
            file_offset: 4096,
            values: &vals,
            path_status: "valid",
        };
        let mut out = Emitted::default();
        on_key(&k, &mut out);
        assert_eq!(out.events[0].parsed["file_reference"], "11-10");
        assert_eq!(out.events[0].time.status, TimeStatus::Missing);
    }
}
