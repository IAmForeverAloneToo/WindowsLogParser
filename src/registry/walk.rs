//! Walk every key of a (replayed) hive through `notatin`, write one
//! `key_last_write` timeline event per key, and check the tree for the
//! structural problems the decoder passes over without a word: subkeys or
//! values it could not read, duplicate subkey names, parent pointers that do
//! not point at the parent, and subkey lists out of order.

use std::collections::{BTreeMap, HashSet};
use std::io;

use notatin::cell_key_node::CellKeyNode;
use notatin::parser::{Parser, ParserIterator};
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::artifacts::{self, ArtifactEvent, Emitted, KeyView, ValueView};
use super::timezone::{utf16_string, Capture};
use super::{time_from_filetime, Acc, Out};
use crate::model::*;
use crate::timefmt::{TimeField, TimeStatus};

/// Value data longer than this is given as its SHA-256 only.
pub const MAX_HEX_BYTES: usize = 4096;
/// Decoded strings longer than this many characters are cut (and flagged).
pub const MAX_TEXT_CHARS: usize = 8192;

#[derive(Debug, Clone, Default, Serialize)]
pub struct WalkStats {
    pub keys: u64,
    pub values: u64,
    pub keys_with_invalid_time: u64,
    pub subkeys_missing: u64,
    pub values_missing: u64,
    pub duplicate_subkeys: u64,
    pub parent_mismatches: u64,
    pub order_problems: u64,
    pub names_past_cell: u64,
    pub decoder_warnings: u64,
    pub max_depth: u64,
    /// Events decoded from values of well-known keys, by `event_type`
    /// (see `registry::artifacts`).
    pub artifact_events: BTreeMap<&'static str, u64>,
    /// `registry.artifact_*` warnings written.
    pub artifact_warnings: u64,
}

#[derive(Serialize)]
struct KeyLocator {
    /// Byte offset of the key's `nk` cell in the hive image (4096 + cell_offset).
    file_offset: u64,
    /// Cell offset relative to the start of the hive bins data, as the registry stores it.
    cell_offset: u64,
    /// `primary`: the hive file as collected. `recovered`: the hive after
    /// transaction-log replay in memory; the offset is in that image, whose
    /// bytes may come from a log rather than from the primary file.
    image: &'static str,
}

#[derive(Serialize)]
struct ValueOut {
    /// Value name; "" is the key's default value.
    name: String,
    #[serde(rename = "type")]
    type_name: String,
    type_code: u32,
    /// Data size declared in the value cell.
    size: u32,
    /// Bytes the decoder returned (differs from `size` when it truncated or could not read the data).
    data_length: usize,
    data_sha256: String,
    /// Raw data as hex, when at most MAX_HEX_BYTES.
    #[serde(skip_serializing_if = "Option::is_none")]
    data_hex: Option<String>,
    /// Interpretation by type: text for REG_SZ/REG_EXPAND_SZ/REG_LINK, a list for
    /// REG_MULTI_SZ, a number for REG_DWORD/REG_DWORD_BIG_ENDIAN/REG_QWORD.
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

#[derive(Serialize)]
struct KeyBody {
    event_type: &'static str,
    /// Full path from the hive's root key, `\`-separated, without the root key's own name ("" is the root).
    key_path: String,
    key_name: String,
    /// `valid`, or `past_cell`: the name runs past the end of the key's cell
    /// (error `registry.key_name_past_cell` at the same offset), so the bytes
    /// shown as `key_name` are not a reliable name.
    name_status: &'static str,
    /// `valid`; `name_past_cell` when this key's own name is unreliable; or
    /// `ancestor_name_past_cell` when a key above it has an unreliable name,
    /// so `key_path` contains that name.
    path_status: &'static str,
    root_key_name: String,
    /// The hive's file name as recorded in its base block (a partial path written by Windows).
    hive_file_name: String,
    subkey_count: u32,
    value_count: u32,
    flags: u16,
    values: Vec<ValueOut>,
}

#[derive(Serialize)]
struct KeyEventLine<'a> {
    wlp_schema: &'static str,
    time: TimeField,
    source: &'a SourceRef,
    locator: KeyLocator,
    registry: KeyBody,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

#[derive(Serialize)]
struct ArtifactLocator {
    /// Byte offset of the `vk` cell of the value the event was decoded from, or
    /// of the key's `nk` cell when the event describes the key as a whole.
    file_offset: u64,
    cell_offset: u64,
    image: &'static str,
    /// Byte offset of the key's `nk` cell.
    key_file_offset: u64,
    /// Byte offset of the entry inside the value's data.
    #[serde(skip_serializing_if = "Option::is_none")]
    data_offset: Option<u64>,
    /// 1-based position of the entry in its list.
    #[serde(skip_serializing_if = "Option::is_none")]
    entry_index: Option<u64>,
}

#[derive(Serialize)]
struct ArtifactBody<'a> {
    event_type: &'static str,
    key_path: &'a str,
    path_status: &'static str,
    root_key_name: &'a str,
    hive_file_name: &'a str,
    /// The key's own last-write time, whatever time this event is placed at.
    key_last_write: TimeField,
    /// Value the entry came from; absent when the event describes the key.
    #[serde(skip_serializing_if = "Option::is_none")]
    value_name: Option<&'a str>,
    parsed: &'a serde_json::Map<String, serde_json::Value>,
}

#[derive(Serialize)]
struct ArtifactLine<'a> {
    wlp_schema: &'static str,
    time: &'a TimeField,
    source: &'a SourceRef,
    locator: ArtifactLocator,
    registry: ArtifactBody<'a>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: &'a Vec<String>,
}

fn type_name(t: u32) -> String {
    match t {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        8 => "REG_RESOURCE_LIST",
        9 => "REG_FULL_RESOURCE_DESCRIPTOR",
        10 => "REG_RESOURCE_REQUIREMENTS_LIST",
        11 => "REG_QWORD",
        _ => return format!("0x{t:08x}"),
    }
    .to_string()
}

fn cut(s: String, notes: &mut Vec<String>) -> String {
    if s.chars().count() > MAX_TEXT_CHARS {
        notes.push(format!(
            "text cut to {MAX_TEXT_CHARS} characters; the full data is identified by data_sha256"
        ));
        s.chars().take(MAX_TEXT_CHARS).collect()
    } else {
        s
    }
}

fn interpret(t: u32, size: u32, b: &[u8], notes: &mut Vec<String>) -> Option<serde_json::Value> {
    use serde_json::Value;
    match t {
        1 | 2 | 6 => {
            let (s, extra) = utf16_string(b);
            if extra > 0 {
                notes.push(format!(
                    "{extra} non-zero byte(s) after the string terminator (not in `data`)"
                ));
            }
            Some(Value::String(cut(s, notes)))
        }
        7 => {
            let units: Vec<u16> = b
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let mut out = Vec::new();
            let mut cur = Vec::new();
            let mut i = 0;
            while i < units.len() {
                if units[i] == 0 {
                    if cur.is_empty() {
                        break;
                    }
                    out.push(Value::String(cut(String::from_utf16_lossy(&cur), notes)));
                    cur.clear();
                } else {
                    cur.push(units[i]);
                }
                i += 1;
            }
            if !cur.is_empty() {
                out.push(Value::String(cut(String::from_utf16_lossy(&cur), notes)));
                notes.push("REG_MULTI_SZ without a terminating empty string".into());
            }
            let rest = units
                .get(i + 1..)
                .map_or(0, |r| r.iter().filter(|&&u| u != 0).count());
            if rest > 0 || b.len() % 2 == 1 {
                notes.push("data after the REG_MULTI_SZ terminator (not in `data`)".into());
            }
            Some(Value::Array(out))
        }
        4 | 5 | 11 => {
            let want = if t == 11 { 8 } else { 4 };
            if size as usize != want {
                notes.push(format!(
                    "{} declared as {size} byte(s), not the {want} its type needs, so no number is given; data_hex and data_sha256 cover the {} byte(s) stored",
                    type_name(t),
                    b.len()
                ));
                return None;
            }
            if b.len() != want {
                // the note on the value already says what the decoder returned
                return None;
            }
            Some(match t {
                4 => Value::from(u32::from_le_bytes(b.try_into().unwrap())),
                5 => Value::from(u32::from_be_bytes(b.try_into().unwrap())),
                _ => Value::from(u64::from_le_bytes(b.try_into().unwrap())),
            })
        }
        _ => None,
    }
}

struct Frame {
    path: String,
    offset: u64,
    declared_subkeys: u32,
    seen_subkeys: u32,
    names: HashSet<String>,
    last_name: Option<String>,
    depth: u64,
    /// This key's name, or an ancestor's, runs past its cell, so the path is unreliable.
    path_unreliable: bool,
}

fn ascii_upper_cmp(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    if a.is_ascii() && b.is_ascii() {
        Some(a.to_ascii_uppercase().cmp(&b.to_ascii_uppercase()))
    } else {
        None
    }
}

/// Paths of interest for the time-zone derivation, relative to the root.
fn tz_control_set(key_path: &str) -> Option<u32> {
    let lower = key_path.to_ascii_lowercase();
    let rest = lower.strip_prefix("controlset")?;
    let (num, tail) = rest.split_at(rest.find('\\')?);
    if num.len() != 3 || !num.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if tail == "\\control\\timezoneinformation" {
        num.parse().ok()
    } else {
        None
    }
}

pub struct WalkCtx<'a, 'b, S: crate::evtx_source::Sink> {
    pub out: &'b mut Out<'a, S>,
    pub acc: &'b mut Acc,
    pub image: &'static str,
    pub hive_file_name: String,
    pub capture: Capture,
    pub stats: WalkStats,
    pub parsers: artifacts::Parsers,
    pub root_name: String,
}

impl<S: crate::evtx_source::Sink> WalkCtx<'_, '_, S> {
    fn warn(
        &mut self,
        code: &'static str,
        msg: String,
        file_offset: Option<u64>,
    ) -> io::Result<()> {
        self.out.error(
            self.acc,
            Severity::Warning,
            "decode",
            code,
            msg,
            file_offset,
        )
    }
    fn err(&mut self, code: &'static str, msg: String, file_offset: Option<u64>) -> io::Result<()> {
        self.out
            .error(self.acc, Severity::Error, "decode", code, msg, file_offset)
    }

    fn close(&mut self, f: Frame) -> io::Result<()> {
        let mut em = Emitted::default();
        self.parsers.on_close(&f.path.to_lowercase(), &mut em);
        self.emit(em)?;
        if f.seen_subkeys < f.declared_subkeys {
            self.stats.subkeys_missing += (f.declared_subkeys - f.seen_subkeys) as u64;
            self.err(
                "registry.subkeys_unreadable",
                format!(
                    "key {:?} declares {} subkey(s) but only {} could be read; the missing subkeys and everything below them are not in the timeline",
                    display_path(&f.path),
                    f.declared_subkeys,
                    f.seen_subkeys
                ),
                Some(f.offset),
            )?;
        } else if f.seen_subkeys > f.declared_subkeys {
            self.warn(
                "registry.subkey_count_mismatch",
                format!(
                    "key {:?} declares {} subkey(s) but {} were read",
                    display_path(&f.path),
                    f.declared_subkeys,
                    f.seen_subkeys
                ),
                Some(f.offset),
            )?;
        }
        Ok(())
    }

    fn emit(&mut self, em: Emitted) -> io::Result<()> {
        for p in em.problems {
            self.stats.artifact_warnings += 1;
            self.warn(p.code, p.message, Some(p.file_offset))?;
        }
        for e in em.events {
            *self.stats.artifact_events.entry(e.event_type).or_default() += 1;
            self.artifact_line(&e)?;
        }
        Ok(())
    }

    fn artifact_line(&mut self, e: &ArtifactEvent) -> io::Result<()> {
        let line = ArtifactLine {
            wlp_schema: EVENT_SCHEMA,
            time: &e.time,
            source: self.out.src,
            locator: ArtifactLocator {
                file_offset: e.file_offset,
                cell_offset: e.file_offset.saturating_sub(4096),
                image: self.image,
                key_file_offset: e.key_file_offset,
                data_offset: e.data_offset,
                entry_index: e.entry_index,
            },
            registry: ArtifactBody {
                event_type: e.event_type,
                key_path: &e.key_path,
                path_status: e.path_status,
                root_key_name: &self.root_name,
                hive_file_name: &self.hive_file_name,
                key_last_write: time_from_filetime(e.key_last_write, artifacts::KEY_LW_FIELD),
                value_name: e.value_name.as_deref(),
                parsed: &e.parsed,
            },
            notes: &e.notes,
        };
        self.out.event(self.acc, &e.time, e.file_offset, &line)
    }

    fn library_logs(&mut self, what: &str, logs: &notatin::log::Logs, off: u64) -> io::Result<()> {
        self.library_logs_except(what, logs, off, |_| false)
    }

    /// `library_logs`, leaving out the messages `skip` accepts.
    fn library_logs_except(
        &mut self,
        what: &str,
        logs: &notatin::log::Logs,
        off: u64,
        skip: impl Fn(&str) -> bool,
    ) -> io::Result<()> {
        if let Some(v) = logs.get() {
            for l in v {
                if skip(&l.text) {
                    continue;
                }
                self.stats.decoder_warnings += 1;
                self.warn(
                    "registry.decoder_warning",
                    format!("{what}: {:?}: {}", l.code, l.text),
                    Some(off),
                )?;
            }
        }
        Ok(())
    }

    pub fn walk(&mut self, parser: &Parser) -> io::Result<()> {
        let mut stack: Vec<Frame> = Vec::new();
        let mut root_prefix: Option<String> = None;
        let mut root_name = String::new();
        for key in ParserIterator::new(parser).iter() {
            let off = key.file_offset_absolute as u64;
            let (key_path, depth) = match &root_prefix {
                None => {
                    root_prefix = Some(key.path.clone());
                    root_name = key.key_name.clone();
                    self.root_name = root_name.clone();
                    (String::new(), 0u64)
                }
                Some(rp) => {
                    let rel = key
                        .path
                        .strip_prefix(rp.as_str())
                        .map(|r| r.trim_start_matches('\\').to_string())
                        .unwrap_or_else(|| key.path.clone());
                    // pop frames that are not ancestors of this key
                    while let Some(top) = stack.last() {
                        let is_parent = if top.depth == 0 {
                            true
                        } else {
                            rel.len() > top.path.len()
                                && rel.starts_with(top.path.as_str())
                                && rel.as_bytes()[top.path.len()] == b'\\'
                        };
                        if is_parent {
                            break;
                        }
                        let f = stack.pop().unwrap();
                        self.close(f)?;
                    }
                    let d = stack.last().map_or(1, |t| t.depth + 1);
                    (rel, d)
                }
            };
            self.stats.max_depth = self.stats.max_depth.max(depth);
            let path_unreliable = self.key(&key, &key_path, &root_name, off, &mut stack)?;
            stack.push(Frame {
                path: key_path,
                offset: off,
                declared_subkeys: key.detail.number_of_sub_keys(),
                seen_subkeys: 0,
                names: HashSet::new(),
                last_name: None,
                depth,
                path_unreliable,
            });
        }
        while let Some(f) = stack.pop() {
            self.close(f)?;
        }
        if root_prefix.is_none() {
            self.err(
                "registry.root_unreadable",
                "the decoder found no root key; no keys could be read".into(),
                None,
            )?;
        }
        Ok(())
    }

    fn key(
        &mut self,
        key: &CellKeyNode,
        key_path: &str,
        root_name: &str,
        off: u64,
        stack: &mut [Frame],
    ) -> io::Result<bool> {
        let disp = display_path(key_path);
        // structure: relation to the parent frame
        if let Some(parent) = stack.last_mut() {
            parent.seen_subkeys += 1;
            let lname = key.key_name.to_lowercase();
            let dup = !parent.names.insert(lname);
            let order = match &parent.last_name {
                Some(prev) => ascii_upper_cmp(prev, &key.key_name),
                None => None,
            };
            parent.last_name = Some(key.key_name.clone());
            let parent_off = parent.offset;
            let parent_rel = key.detail.parent_key_offset_relative() as i64 + 4096;
            if dup {
                self.stats.duplicate_subkeys += 1;
                self.warn(
                    "registry.duplicate_subkey",
                    format!("key {disp:?} appears more than once under its parent (names compared without case)"),
                    Some(off),
                )?;
            }
            if order == Some(std::cmp::Ordering::Greater) {
                self.stats.order_problems += 1;
                self.warn(
                    "registry.subkey_order",
                    format!("key {disp:?} is out of order in its parent's subkey list (lists are sorted by upper-case name)"),
                    Some(off),
                )?;
            }
            if parent_rel != parent_off as i64 {
                self.stats.parent_mismatches += 1;
                self.warn(
                    "registry.parent_mismatch",
                    format!(
                        "key {disp:?} records its parent at file offset {parent_rel}, but it is listed under the key at {parent_off}"
                    ),
                    Some(off),
                )?;
            }
        }
        self.library_logs(&format!("key {disp:?}"), &key.logs, off)?;
        // the name must fit in the key's cell (4-byte size + 76-byte nk header)
        let cell_len = key.detail.size().unsigned_abs() as u64;
        let name_end = 80 + key.detail.key_name_size() as u64;
        let name_past_cell = name_end > cell_len;
        let ancestor_unreliable = stack.last().is_some_and(|f| f.path_unreliable);
        if name_past_cell {
            self.stats.names_past_cell += 1;
            self.err(
                "registry.key_name_past_cell",
                format!(
                    "the name of key {disp:?} ({} bytes) runs past the end of its {cell_len}-byte cell, so the name (and the key) is unreliable",
                    key.detail.key_name_size()
                ),
                Some(off),
            )?;
        }

        let lw = key.detail.last_key_written_date_and_time();
        let time = time_from_filetime(lw, "key last-write time");
        if time.status != TimeStatus::Valid {
            self.stats.keys_with_invalid_time += 1;
        }
        let declared_values = key.detail.number_of_key_values();
        let mut values = Vec::new();
        let mut raw_vals: Vec<(String, u32, u32, Vec<u8>, u64)> = Vec::new();
        for v in key.value_iter() {
            let size = v.detail.data_size_raw() & 0x7FFF_FFFF;
            // A value with no data (declared size 0) has no data cell, and
            // its data offset is commonly 0xFFFFFFFF; the decoder still tries
            // to read there and complains. Nothing is missing, so that
            // message is not passed on.
            self.library_logs_except(
                &format!("value {:?} of key {disp:?}", v.detail.value_name()),
                &v.logs,
                v.file_offset_absolute as u64,
                |text| size == 0 && text.contains("read_value_bytes_direct"),
            )?;
            let bytes = v.detail.value_bytes().unwrap_or_default();
            let t = v.detail.data_type_raw();
            let mut notes = Vec::new();
            if bytes.len() != size as usize {
                notes.push(format!(
                    "declared data size {size} but the decoder returned {} byte(s)",
                    bytes.len()
                ));
            }
            let data = interpret(t, size, &bytes, &mut notes);
            let name = v.detail.value_name();
            values.push(ValueOut {
                name: name.clone(),
                type_name: type_name(t),
                type_code: t,
                size,
                data_length: bytes.len(),
                data_sha256: crate::discover::hex(&Sha256::digest(&bytes)),
                data_hex: (bytes.len() <= MAX_HEX_BYTES).then(|| crate::discover::hex(&bytes)),
                data,
                notes,
            });
            raw_vals.push((name, t, size, bytes, v.file_offset_absolute as u64));
        }
        let got_values = values.len() as u32;
        self.stats.values += got_values as u64;
        let mut notes = Vec::new();
        if got_values < declared_values {
            self.stats.values_missing += (declared_values - got_values) as u64;
            notes.push(format!(
                "{} of {declared_values} value(s) could not be read",
                declared_values - got_values
            ));
            self.err(
                "registry.values_unreadable",
                format!(
                    "key {disp:?} declares {declared_values} value(s) but only {got_values} could be read"
                ),
                Some(off),
            )?;
        }
        // time-zone capture
        let capture_vals = || -> Vec<_> {
            raw_vals
                .iter()
                .map(|(n, t, s, b, _)| (n.clone(), *t, *s, b.clone()))
                .collect()
        };
        if key_path.eq_ignore_ascii_case("Select") {
            self.capture.select_present = true;
            self.capture.select = capture_vals()
                .iter()
                .map(|(n, t, _, b)| {
                    let d = (b.len() == 4 && (*t == 4 || *t == 0))
                        .then(|| u32::from_le_bytes(b[..4].try_into().unwrap()));
                    (n.clone(), d)
                })
                .collect();
        } else if let Some(cs) = tz_control_set(key_path) {
            self.capture.tz_keys.push((cs, lw, off, capture_vals()));
        } else {
            crate::srum::capture_key(&mut self.capture.software, key_path, off, &raw_vals);
        }
        let path_status = if ancestor_unreliable {
            "ancestor_name_past_cell"
        } else if name_past_cell {
            "name_past_cell"
        } else {
            "valid"
        };
        let line = KeyEventLine {
            wlp_schema: EVENT_SCHEMA,
            source: self.out.src,
            locator: KeyLocator {
                file_offset: off,
                cell_offset: off.saturating_sub(4096),
                image: self.image,
            },
            registry: KeyBody {
                event_type: "key_last_write",
                key_path: key_path.to_string(),
                key_name: key.key_name.clone(),
                name_status: if name_past_cell { "past_cell" } else { "valid" },
                path_status,
                root_key_name: root_name.to_string(),
                hive_file_name: self.hive_file_name.clone(),
                subkey_count: key.detail.number_of_sub_keys(),
                value_count: declared_values,
                flags: key.detail.key_node_flag_bits(),
                values,
            },
            notes,
            time,
        };
        self.stats.keys += 1;
        self.out.event(self.acc, &line.time, off, &line)?;
        drop(line);
        // values of well-known keys
        let lower = key_path.to_lowercase();
        let views: Vec<ValueView> = raw_vals
            .iter()
            .map(|(n, t, _, b, o)| ValueView {
                name: n,
                type_code: *t,
                data: b,
                file_offset: *o,
            })
            .collect();
        let mut em = Emitted::default();
        self.parsers.on_key(
            &KeyView {
                path: key_path,
                lower: &lower,
                name: &key.key_name,
                last_write: lw,
                file_offset: off,
                values: &views,
                path_status,
            },
            &mut em,
        );
        self.emit(em)?;
        Ok(name_past_cell || ancestor_unreliable)
    }
}

pub fn display_path(p: &str) -> String {
    if p.is_empty() {
        "(root)".into()
    } else {
        p.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_set_paths() {
        assert_eq!(
            tz_control_set("ControlSet001\\Control\\TimeZoneInformation"),
            Some(1)
        );
        assert_eq!(
            tz_control_set("controlset002\\control\\timezoneinformation"),
            Some(2)
        );
        assert_eq!(
            tz_control_set("ControlSet1\\Control\\TimeZoneInformation"),
            None
        );
        assert_eq!(
            tz_control_set("ControlSet001\\Control\\TimeZoneInformation\\x"),
            None
        );
    }

    #[test]
    fn value_interpretation() {
        let mut n = vec![];
        let sz: Vec<u8> = "ab"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .chain([0, 0, 7, 0])
            .collect();
        assert_eq!(interpret(1, 8, &sz, &mut n), Some(serde_json::json!("ab")));
        assert_eq!(n.len(), 1);
        n.clear();
        let multi: Vec<u8> = "a\0bc\0\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(
            interpret(7, 12, &multi, &mut n),
            Some(serde_json::json!(["a", "bc"]))
        );
        assert!(n.is_empty());
        assert_eq!(
            interpret(4, 4, &[1, 0, 0, 0], &mut n),
            Some(serde_json::json!(1))
        );
        assert_eq!(
            interpret(5, 4, &[0, 0, 0, 1], &mut n),
            Some(serde_json::json!(1))
        );
        assert_eq!(interpret(4, 8, &[1, 0, 0, 0, 2, 0, 0, 0], &mut n), None);
        assert_eq!(n.len(), 1);
        assert!(n[0].starts_with("REG_DWORD declared as 8 byte(s), not the 4"));
        // declared right but not all read: no number, and the value's own
        // note says what the decoder returned
        n.clear();
        assert_eq!(interpret(11, 8, &[1, 0, 0, 0], &mut n), None);
        assert!(n.is_empty());
    }
}
