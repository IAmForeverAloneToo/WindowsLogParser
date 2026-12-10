//! Shellbags: the `BagMRU` trees Explorer keeps in NTUSER.DAT and
//! UsrClass.dat.
//!
//! Each numbered value of a `BagMRU` key (`0`, `1`, ...) holds a shell item
//! list that adds one folder to the path of the key it is in, and the subkey of
//! the same number holds the folders below that one. `MRUListEx` orders the
//! numbers, most recent first, ending at `0xffffffff` (libyal winreg-kb, "MRU
//! keys"; Plaso `bagmru` and `mru.yaml`).
//!
//! One `shellbag_entry` event per numbered value: one per valid time the value's
//! own shell items carry (file entry modification, creation and access times,
//! FAT date and time in UTC), or one event whose time is `missing` when they
//! carry none. The key's last-write time is the key's own `key_last_write`
//! event; this parser does not say what it means for any one entry.

use std::collections::BTreeMap;

use super::shellitem::{self, ShellItem};
use super::*;

pub const FIELD_NONE: &str = "shellbag entry time";

/// `BagMRU` roots relative to the hive root, lower case. NTUSER.DAT has the
/// `software\...` ones; UsrClass.dat (mounted as `HKCU\Software\Classes`) has
/// `local settings\...`.
const ROOTS: &[&str] = &[
    "software\\microsoft\\windows\\shell\\bagmru",
    "software\\microsoft\\windows\\shellnoroam\\bagmru",
    "software\\classes\\local settings\\software\\microsoft\\windows\\shell\\bagmru",
    "software\\classes\\local settings\\software\\microsoft\\windows\\shellnoroam\\bagmru",
    "local settings\\software\\microsoft\\windows\\shell\\bagmru",
    "local settings\\software\\microsoft\\windows\\shellnoroam\\bagmru",
];

/// Shellbag state for one hive: the path each pending subkey continues.
#[derive(Default)]
pub struct State {
    /// Lower-case key path of a `BagMRU` subkey to the path segments of the
    /// value that names it in its parent.
    prefix: BTreeMap<String, Vec<String>>,
}

fn under_root(lower: &str) -> Option<&'static str> {
    ROOTS.iter().copied().find(|r| {
        lower == *r || (lower.starts_with(r) && lower.as_bytes().get(r.len()) == Some(&b'\\'))
    })
}

/// `MRUListEx`: little-endian 32-bit entry numbers ending at 0xffffffff.
fn mrulistex(d: &[u8]) -> (Vec<u32>, bool) {
    let mut out = Vec::new();
    let mut terminated = false;
    for c in d.chunks_exact(4) {
        let n = u32::from_le_bytes(c.try_into().unwrap());
        if n == u32::MAX {
            terminated = true;
            break;
        }
        out.push(n);
    }
    (out, terminated)
}

impl State {
    pub fn on_key(&mut self, k: &KeyView, out: &mut Emitted) {
        let Some(root) = under_root(k.lower) else {
            return;
        };
        let at_root = k.lower.len() == root.len();
        let (parent_segments, parent_known) = match self.prefix.get(k.lower) {
            Some(s) => (s.clone(), true),
            None => (Vec::new(), at_root),
        };
        let mru = k.value("MRUListEx").map(|v| mrulistex(v.data));
        let mut numbered: Vec<(u32, &ValueView)> = k
            .values
            .iter()
            .filter_map(|v| {
                (!v.name.is_empty() && v.name.bytes().all(|c| c.is_ascii_digit()))
                    .then(|| v.name.parse::<u32>().ok().map(|n| (n, v)))
                    .flatten()
            })
            .collect();
        numbered.sort_by_key(|(n, _)| *n);
        if let Some((list, _)) = &mru {
            for n in list {
                if !numbered.iter().any(|(m, _)| m == n) {
                    out.warn(
                        "registry.artifact_missing_value",
                        k.file_offset,
                        format!(
                            "BagMRU key {:?}: MRUListEx lists entry {n} but there is no value {n}",
                            k.path
                        ),
                    );
                }
            }
        }
        for (n, v) in numbered {
            let mut b = EntryBuilder::new("shellbag_entry", k, v.file_offset).value(v);
            b.set("bagmru_root", root);
            b.set("entry_number", n);
            let position = mru
                .as_ref()
                .and_then(|(l, _)| l.iter().position(|m| *m == n))
                .map(|p| p as u64 + 1);
            b.base.entry_index = position;
            b.set_opt("mru_position", position);
            let (items, problem) = shellitem::parse_list(v.data);
            if let Some(p) = &problem {
                out.warn(
                    "registry.artifact_unparsed",
                    v.file_offset,
                    format!("BagMRU value {:?} of key {:?}: {p}", v.name, k.path),
                );
                b.set("list_problem", p.as_str());
            }
            let mut segments = parent_segments.clone();
            segments.extend(items.iter().map(|i| i.segment.clone()));
            let item_path = shellitem::join(&segments);
            b.set("path", item_path);
            if !parent_known {
                b.set(
                    "path_note",
                    "the parent key's value naming this key was not found, so the path holds only this key's own items",
                );
            }
            b.set(
                "items",
                Json::Array(
                    items
                        .iter()
                        .map(|i| Json::Object(i.fields.clone()))
                        .collect(),
                ),
            );
            add_item_times(&mut b, &items);
            if items.is_empty() {
                b.set("data", raw_json(v.data));
            }
            b.finish(
                out,
                FIELD_NONE,
                "the entry's shell items carry no timestamp",
            );
            self.prefix.insert(format!("{}\\{n}", k.lower), segments);
        }
    }

    /// The walk has left key `lower`: forget the prefixes of its subkeys.
    pub fn on_close(&mut self, lower: &str) {
        if self.prefix.is_empty() {
            return;
        }
        let start = format!("{lower}\\");
        let gone: Vec<String> = self
            .prefix
            .range(start.clone()..)
            .take_while(|(p, _)| p.starts_with(&start))
            .map(|(p, _)| p.clone())
            .collect();
        for p in gone {
            self.prefix.remove(&p);
        }
    }
}

/// Times of the value's own items. The item a value adds is normally its only
/// item; when a list holds more, each file entry's times are kept, named by the
/// item's position.
fn add_item_times(b: &mut EntryBuilder, items: &[ShellItem]) {
    let with_times: Vec<(usize, &ShellItem)> = items
        .iter()
        .enumerate()
        .filter(|(_, i)| !i.times.is_empty())
        .collect();
    let single = with_times.len() == 1;
    for (idx, it) in with_times {
        for (name, t) in &it.times {
            let key = if single {
                (*name).to_string()
            } else {
                format!("item{}_{name}", idx + 1)
            };
            b.time(&key, t.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item_file_entry(name: &str, mtime: u32) -> Vec<u8> {
        // file entry, directory, 8-bit name, no extension block
        let mut it = vec![0, 0, 0x31, 0];
        it.extend(0u32.to_le_bytes());
        it.extend(mtime.to_le_bytes());
        it.extend(0x10u16.to_le_bytes());
        it.extend(name.as_bytes());
        it.push(0);
        if it.len() % 2 == 1 {
            it.push(0);
        }
        it.extend([0, 0]); // no extension block
        let n = it.len() as u16;
        it[0..2].copy_from_slice(&n.to_le_bytes());
        it
    }

    #[test]
    fn builds_paths_from_parent_values() {
        let mut st = State::default();
        let mut out = Emitted::default();
        let mut root_item = vec![0x14, 0x00, 0x1f, 0x50];
        root_item.extend([
            0xe0, 0x4f, 0xd0, 0x20, 0xea, 0x3a, 0x69, 0x10, 0xa2, 0xd8, 0x08, 0x00, 0x2b, 0x30,
            0x30, 0x9d,
        ]);
        root_item.extend([0, 0]);
        let mru = [0u8, 0, 0, 0, 0xff, 0xff, 0xff, 0xff];
        let vals = [
            ValueView {
                name: "0",
                type_code: 3,
                data: &root_item,
                file_offset: 100,
            },
            ValueView {
                name: "MRUListEx",
                type_code: 3,
                data: &mru,
                file_offset: 200,
            },
        ];
        let root = "Software\\Microsoft\\Windows\\Shell\\BagMRU";
        let lower = root.to_lowercase();
        st.on_key(
            &KeyView {
                path: root,
                lower: &lower,
                name: "BagMRU",
                last_write: 0,
                file_offset: 50,
                values: &vals,
                path_status: "valid",
            },
            &mut out,
        );
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].parsed["path"], "<My Computer>");
        assert_eq!(out.events[0].entry_index, Some(1));
        assert_eq!(out.events[0].time.status, TimeStatus::Missing);
        // child 0 adds a folder with a modification time
        let date = (32u32 << 9) | (3 << 5) | 4;
        let mut fe = item_file_entry("WINDOWS", date);
        fe.extend([0, 0]);
        let vals = [ValueView {
            name: "0",
            type_code: 3,
            data: &fe,
            file_offset: 300,
        }];
        let child = format!("{root}\\0");
        let clower = child.to_lowercase();
        st.on_key(
            &KeyView {
                path: &child,
                lower: &clower,
                name: "0",
                last_write: 0,
                file_offset: 60,
                values: &vals,
                path_status: "valid",
            },
            &mut out,
        );
        assert_eq!(out.events.len(), 2);
        assert_eq!(out.events[1].parsed["path"], "<My Computer>\\WINDOWS");
        assert_eq!(out.events[1].time.status, TimeStatus::Valid);
        assert_eq!(out.events[1].entry_index, None);
        st.on_close(&lower);
        assert!(st.prefix.is_empty());
    }

    #[test]
    fn mrulistex_terminator() {
        let d = [2u8, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0];
        assert_eq!(mrulistex(&d), (vec![2, 0], true));
    }

    #[test]
    fn roots() {
        assert!(under_root("software\\microsoft\\windows\\shell\\bagmru\\0\\1").is_some());
        assert!(under_root("software\\microsoft\\windows\\shell\\bagmrux").is_none());
        assert!(
            under_root("local settings\\software\\microsoft\\windows\\shell\\bagmru").is_some()
        );
    }
}
