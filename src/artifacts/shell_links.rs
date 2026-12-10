//! Windows shortcuts (`[MS-SHLLINK]`) and the jump lists built from them:
//! automatic (`*.automaticDestinations-ms`, a compound file holding a
//! `DestList` stream and one shortcut per entry) and custom
//! (`*.customDestinations-ms`, categories of shortcuts one after another).
//!
//! Decoder: `sootmark-shell`. Events, for every shortcut (alone or in a jump
//! list):
//!
//! - `target_times`: the target's creation, access and modification times as
//!   the link header recorded them. Equal values share one event and `macb`
//!   says which they are. A link whose three times are all zero gets one
//!   event with an invalid time, so its target and arguments still appear.
//! - `tracker_created`: the time inside each distinct version 1 UUID of the
//!   distributed link tracker block (`droid_file`, `birth_droid_file`),
//!   which is when that identifier was made (RFC 9562 section 5.1).
//! - `shell_item_times`: the FAT times of each file or folder shell item of
//!   the link target (UTC, 2-second resolution; libyal libfwsi, "Windows
//!   Shell Item format", file entry shell item and extension block 0xbeef0004).
//!
//! and for each `DestList` entry of an automatic jump list:
//!
//! - `destlist_entry`: when the entry was last used;
//! - `destlist_tracker_created`: as above, for the entry's own identifiers.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use serde_json::{json, Map, Value};
use shell::item::Kind as ItemKind;
use shell::lnk::Link;

use super::{filetime_text, hex32, ticks_from_unix_seconds, u32_at, uuid_v1, Emitter, LNK_HEADER};
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::{format_ticks, TimeField};

const HEADER_FIELD: &str = "LNK header target times";
const TRACKER_FIELD: &str = "LNK tracker UUID time";
const SHELL_ITEM_FIELD: &str = "Shell item FAT times";
const DESTLIST_FIELD: &str = "DestList entry last used time";
const DESTLIST_TRACKER_FIELD: &str = "DestList tracker UUID time";

/// `[MS-SHLLINK]` 2.5.10 TrackerDataBlock: BlockSize 0x60, signature
/// 0xA0000003; Length 0x58 and Version 0 follow; then MachineID (16 bytes)
/// and the Droid (volume, file) and DroidBirth (volume, file) GUIDs.
const TRACKER_PREFIX: [u8; 16] = [0x60, 0, 0, 0, 0x03, 0, 0, 0xa0, 0x58, 0, 0, 0, 0, 0, 0, 0];

fn guid(b: &[u8]) -> Option<String> {
    shell::item::guid(b)
}

/// The birth droid identifiers of a link's tracker block, which the decoder
/// does not return. Found by the block's fixed prefix and accepted only when
/// its droid identifiers equal the decoder's.
fn birth_droids(data: &[u8], link: &Link) -> Option<(String, String)> {
    let t = link.tracker.as_ref()?;
    let mut found = None;
    let mut from = LNK_HEADER.len();
    while let Some(i) = data
        .get(from..)?
        .windows(TRACKER_PREFIX.len())
        .position(|w| w == TRACKER_PREFIX)
    {
        let at = from + i;
        let b = data.get(at..at + 0x60)?;
        if guid(&b[32..48]).as_deref() == Some(t.volume_id.as_str())
            && guid(&b[48..64]).as_deref() == Some(t.object_id.as_str())
        {
            if found.is_some() {
                return None; // two matching blocks: do not guess
            }
            found = Some((guid(&b[64..80])?, guid(&b[80..96])?));
        }
        from = at + 1;
    }
    found
}

fn put(m: &mut Map<String, Value>, k: &str, v: &str) {
    if !v.is_empty() {
        m.insert(k.into(), json!(v));
    }
}

/// Everything WLP reports about one shortcut, written on each of its events.
fn link_body(link: &Link, birth: Option<&(String, String)>) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert(
        "target_times".into(),
        json!({
            "created": filetime_text(link.created),
            "accessed": filetime_text(link.accessed),
            "modified": filetime_text(link.modified),
        }),
    );
    m.insert("file_size".into(), json!(link.size));
    m.insert("file_attributes".into(), json!(hex32(link.attributes)));
    m.insert("link_flags".into(), json!(link.flag_names()));
    put(&mut m, "description", &link.name);
    // [MS-SHLLINK] 2.3: the full path is LocalBasePath followed by
    // CommonPathSuffix; a network path is the share name, a separator and
    // the suffix.
    if !link.local_path.is_empty() {
        m.insert(
            "local_path".into(),
            json!(format!("{}{}", link.local_path, link.common_path)),
        );
    }
    if !link.network_path.is_empty() {
        let p = if link.common_path.is_empty() {
            link.network_path.clone()
        } else {
            format!("{}\\{}", link.network_path, link.common_path)
        };
        m.insert("network_path".into(), json!(p));
    }
    if let Some(v) = &link.volume {
        m.insert("drive_type".into(), json!(v.drive_type));
        m.insert("drive_serial_number".into(), json!(hex32(v.serial)));
        put(&mut m, "volume_label", &v.label);
    }
    put(&mut m, "relative_path", &link.relative_path);
    put(&mut m, "working_directory", &link.working_dir);
    put(&mut m, "arguments", &link.arguments);
    put(&mut m, "icon_location", &link.icon_location);
    put(&mut m, "environment_target", &link.environment_target);
    put(&mut m, "link_target", &link.target_path());
    if let Some(t) = &link.tracker {
        let mut tm = Map::new();
        put(&mut tm, "machine_id", &t.machine_id);
        put(&mut tm, "droid_volume", &t.volume_id);
        put(&mut tm, "droid_file", &t.object_id);
        if let Some((v, f)) = birth {
            put(&mut tm, "birth_droid_volume", v);
            put(&mut tm, "birth_droid_file", f);
        }
        put(&mut tm, "mac_address", &t.mac);
        m.insert("tracker".into(), Value::Object(tm));
    }
    m.insert(
        "extra_blocks".into(),
        json!(link
            .blocks
            .iter()
            .map(|b| shell::lnk::block_name(*b))
            .collect::<Vec<_>>()),
    );
    m
}

fn macb(names: &BTreeSet<&str>) -> String {
    let c = |n: &str, l: char| if names.contains(n) { l } else { '.' };
    format!(
        "{}{}{}{}",
        c("modified", 'M'),
        c("accessed", 'A'),
        '.',
        c("created", 'B')
    )
}

/// Where a link sits: `{file_offset}` of a standalone shortcut or of one in a
/// custom jump list, or `{stream}` of one in an automatic jump list.
type Loc = Map<String, Value>;

/// The `target_times`, `tracker_created` and `shell_item_times` events of
/// one shortcut. `wrap` turns the link body into the artifact's event body.
/// The `0xbeef0004` extension block of a file entry shell item, found the
/// way the format records it: the item's last two bytes are the offset of
/// its first extension block from the start of the item (libyal libfwsi,
/// "Windows Shell Item format", file entry extension block). `None` unless
/// that offset is sane and a 0xbeef0004 block of version 3 or later is there.
fn recorded_beef0004(item: &[u8]) -> Option<&[u8]> {
    let n = item.len();
    let at = usize::from(u16::from_le_bytes(
        item.get(n.checked_sub(2)?..)?.try_into().ok()?,
    ));
    if at < 14 || at + 8 > n {
        return None;
    }
    let size = usize::from(u16::from_le_bytes(item.get(at..at + 2)?.try_into().ok()?));
    let block = item.get(at..at + size)?;
    let version = u16::from_le_bytes(block.get(2..4)?.try_into().ok()?);
    (size >= 22 && u32_at(block, 4) == Some(0xbeef_0004) && version >= 3).then_some(block)
}

/// Created and accessed FILETIMEs, (MFT entry, sequence) and long name.
type Beef0004 = (Option<i64>, Option<i64>, Option<(u64, u16)>, String);

/// Creation and access times, file reference and long name of a 0xbeef0004
/// block (same source): the times at 8 and 12; from version 7 the file
/// reference at 20; the long name at 20 (version 3 to 6), 38 (7), 42 (8)
/// or 46 (9 and later), UTF-16 up to its end-of-string character.
fn read_beef0004(block: &[u8]) -> Beef0004 {
    let version = u16::from_le_bytes([block[2], block[3]]);
    let created = block.get(8..12).and_then(shell::item::fat_time);
    let accessed = block.get(12..16).and_then(shell::item::fat_time);
    let mft = if version >= 7 {
        block
            .get(20..28)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
            .filter(|&r| r != 0)
            .map(|r| (r & 0x0000_ffff_ffff_ffff, (r >> 48) as u16))
    } else {
        None
    };
    let name_at = match version {
        v if v >= 9 => 46,
        8 => 42,
        7 => 38,
        _ => 20,
    };
    let units: Vec<u16> = block
        .get(name_at..block.len().saturating_sub(2))
        .unwrap_or_default()
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    (created, accessed, mft, String::from_utf16_lossy(&units))
}

/// The link's target shell items, with each file entry's extension block
/// re-read from where the item records it and compared with the decoder.
/// sootmark-shell 0.3.0 instead looks for the block right after the 8.3
/// name, which goes wrong when that name is not what it expects: measured
/// by its UTF-8 length when it holds bytes of 0x80 or more, or written
/// without an end-of-string character (both in the Windows XP samples
/// native.xp.15 and .16, whose folder is "Échantillons d'images"). Where
/// they differ, WLP's reading replaces the decoder's times, file reference
/// and long name. `None` when they agree everywhere; otherwise the items
/// and which were replaced.
fn redecoded_target(data: &[u8], link: &Link) -> Option<(Vec<shell::item::Item>, Vec<usize>)> {
    // [MS-SHLLINK] 2.1.1 HasLinkTargetIDList; 2.2 IDListSize at 0x4C.
    if u32_at(data, 20)? & 1 == 0 {
        return None;
    }
    let size = usize::from(u16::from_le_bytes(data.get(76..78)?.try_into().ok()?));
    let raw = shell::item::items(data.get(78..78 + size)?);
    if raw.len() != link.target.len() {
        return None;
    }
    let mut items = link.target.clone();
    let mut fixed = Vec::new();
    for (i, r) in raw.iter().enumerate() {
        let it = &mut items[i];
        if !matches!(it.kind, ItemKind::File | ItemKind::Directory) {
            continue;
        }
        let Some(block) = recorded_beef0004(r) else {
            continue;
        };
        let (created, accessed, mft, long) = read_beef0004(block);
        let name = if long.is_empty() {
            it.name.clone()
        } else {
            long
        };
        if (created, accessed, mft, &name) != (it.created, it.accessed, it.mft, &it.name) {
            it.created = created;
            it.accessed = accessed;
            it.mft = mft;
            it.name = name;
            fixed.push(i);
        }
    }
    if fixed.is_empty() {
        None
    } else {
        Some((items, fixed))
    }
}

fn link_events<S: Sink>(
    em: &mut Emitter<'_, S>,
    data: &[u8],
    link: &Link,
    loc: &Loc,
    wrap: &dyn Fn(&str, Map<String, Value>) -> Value,
) -> io::Result<()> {
    let redone = redecoded_target(data, link);
    let fixed: Vec<usize> = redone.as_ref().map(|r| r.1.clone()).unwrap_or_default();
    let owned;
    let link = match redone {
        Some((items, _)) => {
            let mut l = link.clone();
            l.target = items;
            owned = l;
            &owned
        }
        None => link,
    };
    let birth = birth_droids(data, link);
    let body = link_body(link, birth.as_ref());

    // ---- header times, equal values grouped ----
    let mut by_value: BTreeMap<u64, BTreeSet<&str>> = BTreeMap::new();
    for (name, v) in [
        ("created", link.created),
        ("accessed", link.accessed),
        ("modified", link.modified),
    ] {
        if v != 0 {
            by_value.entry(v).or_default().insert(name);
        }
    }
    if by_value.is_empty() {
        let mut b = body.clone();
        b.insert("macb".into(), json!("...."));
        em.event(
            TimeField::from_filetime(0, HEADER_FIELD),
            loc.clone(),
            "target_times",
            wrap("target_times", b),
            vec!["the link header records no target times (all three are zero)".into()],
        )?;
    }
    for (v, names) in &by_value {
        let mut b = body.clone();
        b.insert("macb".into(), json!(macb(names)));
        b.insert("times".into(), json!(names.iter().collect::<Vec<_>>()));
        em.event(
            TimeField::from_filetime(*v, HEADER_FIELD),
            loc.clone(),
            "target_times",
            wrap("target_times", b),
            Vec::new(),
        )?;
    }

    // ---- tracker UUID times ----
    if let Some(t) = &link.tracker {
        let mut ids: Vec<(&str, String)> = vec![("droid_file", t.object_id.clone())];
        if let Some((_, f)) = &birth {
            ids.push(("birth_droid_file", f.clone()));
        }
        tracker_events(em, &ids, loc, &body, TRACKER_FIELD, "tracker_created", wrap)?;
    }

    // ---- shell item FAT times ----
    let mut path = Vec::new();
    for (i, item) in link.target.iter().enumerate() {
        path.push(item.name.clone());
        // File entries, and the file entry a "Users Files" delegate wraps.
        if !matches!(
            item.kind,
            ItemKind::File | ItemKind::Directory | ItemKind::UsersFilesFolder
        ) {
            continue;
        }
        let notes = if fixed.contains(&i) {
            vec!["re-read by WLP from the extension block offset the item records; the decoder looked for the block elsewhere (see docs/shell-artifacts.md)".to_string()]
        } else {
            Vec::new()
        };
        let mut times: BTreeMap<i64, BTreeSet<&str>> = BTreeMap::new();
        for (name, v) in [
            ("created", item.created),
            ("accessed", item.accessed),
            ("modified", item.modified),
        ] {
            if let Some(s) = v {
                times.entry(s).or_default().insert(name);
            }
        }
        for (secs, names) in &times {
            let mut b = body.clone();
            b.insert("macb".into(), json!(macb(names)));
            b.insert("times".into(), json!(names.iter().collect::<Vec<_>>()));
            let mut si = Map::new();
            si.insert("index".into(), json!(i));
            si.insert("name".into(), json!(item.name));
            si.insert("path".into(), json!(path.join("\\")));
            if let Some((e, s)) = item.mft {
                si.insert("file_reference".into(), json!({"entry": e, "sequence": s}));
            }
            b.insert("shell_item".into(), Value::Object(si));
            let time = match ticks_from_unix_seconds(*secs) {
                Some(t) => TimeField::from_ticks(t, SHELL_ITEM_FIELD),
                None => TimeField::from_filetime(u64::MAX, SHELL_ITEM_FIELD),
            };
            let mut l = loc.clone();
            l.insert("shell_item".into(), json!(i));
            em.event(
                time,
                l,
                "shell_item_times",
                wrap("shell_item_times", b),
                notes.clone(),
            )?;
        }
    }
    Ok(())
}

/// One event per distinct version 1 UUID among `ids`, naming every role it
/// holds. Other UUID versions hold no time.
fn tracker_events<S: Sink>(
    em: &mut Emitter<'_, S>,
    ids: &[(&str, String)],
    loc: &Loc,
    body: &Map<String, Value>,
    field: &'static str,
    kind: &'static str,
    wrap: &dyn Fn(&str, Map<String, Value>) -> Value,
) -> io::Result<()> {
    let mut seen: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    let mut order = Vec::new();
    for (role, id) in ids {
        if id.is_empty() {
            continue;
        }
        let k = id.to_ascii_lowercase();
        if !seen.contains_key(&k) {
            order.push(k.clone());
        }
        seen.entry(k).or_default().push(role);
    }
    for k in order {
        let Some((ticks, mac)) = uuid_v1(&k) else {
            continue;
        };
        let mut b = body.clone();
        b.insert(
            "uuid".into(),
            json!(k.trim_matches(|c| c == '{' || c == '}')),
        );
        b.insert("uuid_roles".into(), json!(seen[&k]));
        b.insert("uuid_mac_address".into(), json!(mac));
        em.event(
            TimeField::from_filetime(ticks, field),
            loc.clone(),
            kind,
            wrap(kind, b),
            Vec::new(),
        )?;
    }
    Ok(())
}

fn lnk_wrap(kind: &str, mut b: Map<String, Value>) -> Value {
    let mut m = Map::new();
    m.insert("kind".into(), json!(kind));
    m.append(&mut b);
    Value::Object(m)
}

pub fn decode_lnk<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    let link = match shell::lnk::parse(data) {
        Ok(l) => l,
        Err(e) => {
            em.stats.unreadable = true;
            return em.error(
                Severity::Error,
                "decode",
                "lnk.unreadable",
                format!("not decoded: {} (at byte {})", e.reason, e.offset),
                Some(e.offset as u64),
            );
        }
    };
    em.stats.format = "shell link".into();
    em.stats.records = 1;
    let mut loc = Map::new();
    loc.insert("file_offset".into(), json!(0));
    link_events(em, data, &link, &loc, &lnk_wrap)
}

pub fn decode_automatic<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    let list = match shell::jumplist::automatic(data) {
        Ok(l) => l,
        Err(e) => {
            em.stats.unreadable = true;
            return em.error(
                Severity::Error,
                "decode",
                "jump_list.unreadable",
                format!("not decoded: {}", e.reason),
                None,
            );
        }
    };
    let cf = shell::compound::CompoundFile::parse(data).ok();
    // The decoder gives version 0, no entries and no problem when the
    // DestList stream is missing or shorter than its 32-byte header, so look
    // at the stream and say which.
    let dest_len = cf
        .as_ref()
        .map(|c| c.stream("DestList").ok().flatten().map(|d| d.len()));
    em.stats.format = match dest_len {
        Some(None) => "automatic, no DestList stream".into(),
        Some(Some(0)) => "automatic, empty DestList".into(),
        Some(Some(n)) if n < 32 => format!("automatic, DestList of {n} bytes"),
        _ => format!("automatic, DestList version {}", list.version),
    };
    match dest_len {
        Some(None) => em.error(
            Severity::Warning,
            "decode",
            "jump_list.no_destlist",
            "no DestList stream: shortcut streams are read, but no entry carries a last-used time"
                .to_string(),
            None,
        )?,
        Some(Some(n)) if (1..32).contains(&n) => em.error(
            Severity::Error,
            "decode",
            "jump_list.damaged",
            format!("DestList stream is {n} bytes, shorter than its 32-byte header"),
            None,
        )?,
        _ => {}
    }
    for p in &list.problems {
        em.error(
            Severity::Error,
            "decode",
            "jump_list.damaged",
            p.clone(),
            None,
        )?;
    }
    // Every shortcut stream, whether or not a DestList entry names it (as
    // Plaso reads them): stream names are the entry numbers in hexadecimal.
    let mut streams: BTreeMap<u32, String> = BTreeMap::new();
    if let Some(cf) = &cf {
        for e in &cf.entries {
            if e.kind == 2 && e.name != "DestList" {
                if let Ok(n) = u32::from_str_radix(&e.name, 16) {
                    if format!("{n:x}") == e.name.to_ascii_lowercase() {
                        streams.insert(n, e.name.clone());
                    }
                }
            }
        }
    }
    let mut entries_by_number: BTreeMap<u32, &shell::jumplist::Destination> = BTreeMap::new();
    for d in &list.destinations {
        entries_by_number.entry(d.entry).or_insert(d);
    }
    em.stats.records = (list.destinations.len() + streams.len()) as u64;

    for d in &list.destinations {
        let mut body = Map::new();
        body.insert("entry_number".into(), json!(d.entry));
        body.insert("list_position".into(), json!(d.position));
        body.insert("pinned".into(), json!(d.pin.is_some()));
        body.insert("pin_position".into(), json!(d.pin));
        body.insert("access_count".into(), json!(d.access_count));
        put(&mut body, "hostname", &d.hostname);
        put(&mut body, "path", &d.path);
        let mut ids = Map::new();
        put(&mut ids, "droid_volume", &d.volume_droid);
        put(&mut ids, "droid_file", &d.file_droid);
        put(&mut ids, "birth_droid_volume", &d.volume_birth_droid);
        put(&mut ids, "birth_droid_file", &d.file_birth_droid);
        body.insert("tracker".into(), Value::Object(ids));
        body.insert(
            "link_stream_present".into(),
            json!(streams.contains_key(&d.entry)),
        );
        let mut loc = Map::new();
        loc.insert("stream".into(), json!("DestList"));
        loc.insert("entry_number".into(), json!(d.entry));
        loc.insert("list_position".into(), json!(d.position));
        let wrap = |kind: &str, b: Map<String, Value>| lnk_wrap(kind, b);
        em.event(
            TimeField::from_filetime(d.last_used, DESTLIST_FIELD),
            loc.clone(),
            "destlist_entry",
            wrap("destlist_entry", body.clone()),
            Vec::new(),
        )?;
        let ids = [
            ("droid_volume", d.volume_droid.clone()),
            ("droid_file", d.file_droid.clone()),
            ("birth_droid_volume", d.volume_birth_droid.clone()),
            ("birth_droid_file", d.file_birth_droid.clone()),
        ];
        tracker_events(
            em,
            &ids,
            &loc,
            &body,
            DESTLIST_TRACKER_FIELD,
            "destlist_tracker_created",
            &wrap,
        )?;
    }

    let Some(cf) = &cf else { return Ok(()) };
    for (n, name) in &streams {
        let bytes = match cf.stream(name) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(e) => {
                em.error(
                    Severity::Error,
                    "decode",
                    "jump_list.damaged",
                    format!("stream {name}: {e}"),
                    None,
                )?;
                continue;
            }
        };
        let link = match shell::lnk::parse(&bytes) {
            Ok(l) => l,
            Err(e) => {
                // automatic() already reported the streams a DestList entry names
                if !entries_by_number.contains_key(n) {
                    em.error(
                        Severity::Error,
                        "decode",
                        "jump_list.damaged",
                        format!("stream {name}: {}", e.reason),
                        None,
                    )?;
                }
                continue;
            }
        };
        let mut loc = Map::new();
        loc.insert("stream".into(), json!(name));
        loc.insert("entry_number".into(), json!(n));
        let entry = entries_by_number.get(n).copied();
        let notes = if entry.is_none() {
            vec!["no DestList entry names this shortcut stream".to_string()]
        } else {
            Vec::new()
        };
        let wrap = |kind: &str, b: Map<String, Value>| -> Value {
            let mut m = Map::new();
            m.insert("kind".into(), json!(kind));
            m.insert("entry_number".into(), json!(n));
            if let Some(d) = entry {
                put(&mut m, "destlist_path", &d.path);
                m.insert("destlist_last_used".into(), filetime_text(d.last_used));
            }
            m.insert("link".into(), Value::Object(b));
            Value::Object(m)
        };
        let before = em.stats.events_by_kind.values().sum::<u64>();
        link_events(em, &bytes, &link, &loc, &wrap)?;
        if !notes.is_empty() {
            // Recorded once per stream in errors.jsonl as well, so it is
            // counted where analysts look for anomalies.
            let after = em.stats.events_by_kind.values().sum::<u64>();
            em.error(
                Severity::Warning,
                "decode",
                "jump_list.stream_without_entry",
                format!("stream {name}: {} ({} event(s))", notes[0], after - before),
                None,
            )?;
        }
    }
    Ok(())
}

/// Each shortcut's position in a custom jump list: the decoder returns the
/// links in order with their lengths, so the k-th starts at the first LNK
/// header at or after the end of the (k-1)-th. Positions are given only
/// when every link is found that way.
fn link_offsets(data: &[u8], links: &[&Link]) -> Option<Vec<usize>> {
    let mut out = Vec::with_capacity(links.len());
    let mut from = 0usize;
    for l in links {
        let i = data
            .get(from..)?
            .windows(LNK_HEADER.len())
            .position(|w| w == LNK_HEADER)?;
        let at = from + i;
        out.push(at);
        from = at.checked_add(l.length.max(1))?;
    }
    Some(out)
}

pub fn decode_custom<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    let list = shell::jumplist::custom(data);
    em.stats.format = format!(
        "custom, format version {}",
        u32_at(data, 0).unwrap_or_default()
    );
    for p in &list.problems {
        em.error(
            Severity::Error,
            "decode",
            "jump_list.damaged",
            p.clone(),
            None,
        )?;
    }
    let flat: Vec<(usize, &shell::jumplist::Category, usize, &Link)> = list
        .categories
        .iter()
        .enumerate()
        .flat_map(|(ci, c)| {
            c.links
                .iter()
                .enumerate()
                .map(move |(li, l)| (ci, c, li, l))
        })
        .collect();
    em.stats.records = flat.len() as u64;
    let offsets = link_offsets(data, &flat.iter().map(|x| x.3).collect::<Vec<_>>());
    if offsets.is_none() && !flat.is_empty() {
        em.error(
            Severity::Warning,
            "verify",
            "jump_list.link_offsets_unknown",
            "the shortcuts' positions in the file could not be matched to the decoder's links; their locators carry category and index only".into(),
            None,
        )?;
    }
    for (k, (ci, cat, li, link)) in flat.iter().enumerate() {
        let (cat_kind, cat_name) = match &cat.kind {
            shell::jumplist::Kind::Custom(n) => ("custom", Value::String(n.clone())),
            shell::jumplist::Kind::Known(1) => ("frequent", Value::Null),
            shell::jumplist::Kind::Known(2) => ("recent", Value::Null),
            shell::jumplist::Kind::Known(_) => ("known", Value::Null),
            shell::jumplist::Kind::Tasks => ("tasks", Value::Null),
        };
        let mut loc = Map::new();
        let start = offsets.as_ref().map(|o| o[k]);
        if let Some(at) = start {
            loc.insert("file_offset".into(), json!(at));
        }
        loc.insert("category".into(), json!(ci));
        loc.insert("link_index".into(), json!(li));
        let wrap = |kind: &str, b: Map<String, Value>| -> Value {
            let mut m = Map::new();
            m.insert("kind".into(), json!(kind));
            m.insert("category_index".into(), json!(ci));
            m.insert("category_type".into(), json!(cat_kind));
            if !cat_name.is_null() {
                m.insert("category_name".into(), cat_name.clone());
            }
            m.insert("link".into(), Value::Object(b));
            Value::Object(m)
        };
        let bytes = match start {
            Some(at) => data.get(at..at + link.length).unwrap_or_default(),
            None => &[][..],
        };
        link_events(em, bytes, link, &loc, &wrap)?;
    }
    Ok(())
}

/// For tests and the reference checks: a FILETIME as WLP renders it.
pub fn render(ticks: i64) -> Option<String> {
    format_ticks(ticks)
}
