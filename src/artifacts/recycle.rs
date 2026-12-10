//! The Recycle Bin's index files: `$I…` (Windows Vista and later, one per
//! deleted file; version 1 up to Windows 8.1, version 2 from Windows 10) and
//! `INFO2` (Windows XP and earlier, one 800-byte record per deleted file).
//!
//! The decoder (`sootmark-recyclebin`) gives the original path, size and
//! deletion time. WLP reads the deletion FILETIME again at its offset ($I: 16;
//! INFO2 record: 268) so an unusable value keeps its raw form, and checks it
//! against the decoder.

use std::io;

use serde_json::{json, Map, Value};

use super::{u64_at, Emitter};
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::{TimeField, FILETIME_UNIX_DIFF_TICKS};

const FIELD: &str = "Recycle Bin deletion time";
const INFO2_HEADER: usize = 20;
const INFO2_RECORD: usize = 800;

fn agrees(decoded: Option<i64>, raw: u64) -> bool {
    // The decoder keeps no value for 0 and the sentinels; WLP shows those
    // as invalid with the raw value.
    match decoded {
        Some(unix_ticks) => {
            unix_ticks.checked_add(FILETIME_UNIX_DIFF_TICKS) == i64::try_from(raw).ok()
        }
        None => i64::try_from(raw).map_or(true, |r| r == 0 || r == i64::MAX),
    }
}

fn drive_letter(n: u32) -> Value {
    if n < 26 {
        json!(char::from(b'A' + n as u8).to_string())
    } else {
        Value::Null
    }
}

pub fn decode_index<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    let d = match recyclebin::parse_index(data) {
        Ok(d) => d,
        Err(e) => {
            em.stats.unreadable = true;
            return em.error(
                Severity::Error,
                "decode",
                "recycle_bin.unreadable",
                format!("not decoded: {e}"),
                None,
            );
        }
    };
    em.stats.format = format!("$I version {}", d.version);
    em.stats.records = 1;
    let raw = u64_at(data, 16).unwrap_or(0);
    let decoded = d.deleted.and_then(|t| t.ticks());
    if !agrees(decoded, raw) {
        em.error(
            Severity::Error,
            "verify",
            "recycle_bin.decoder_disagreement",
            format!("deletion time {raw} at offset 16 differs from the decoder's {decoded:?}"),
            Some(16),
        )?;
    }
    let mut loc = Map::new();
    loc.insert("file_offset".into(), json!(16));
    em.event(
        TimeField::from_filetime(raw, FIELD),
        loc,
        "deleted",
        json!({
            "kind": "deleted",
            "format": em.stats.format,
            "original_path": d.path,
            "file_size": d.size,
        }),
        Vec::new(),
    )
}

pub fn decode_info2<S: Sink>(data: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    let info = match recyclebin::parse_info2(data) {
        Ok(i) => i,
        Err(e) => {
            em.stats.unreadable = true;
            return em.error(
                Severity::Error,
                "decode",
                "recycle_bin.unreadable",
                format!("not decoded: {e}"),
                None,
            );
        }
    };
    em.stats.format = format!("INFO2 version {}", info.version);
    em.stats.records = info.entries.len() as u64;
    for p in &info.problems {
        em.error(
            Severity::Error,
            "decode",
            "recycle_bin.truncated",
            p.clone(),
            Some((INFO2_HEADER + info.entries.len() * INFO2_RECORD) as u64),
        )?;
    }
    for (i, d) in info.entries.iter().enumerate() {
        let rec = INFO2_HEADER + i * INFO2_RECORD;
        let raw = u64_at(data, rec + 268).unwrap_or(0);
        let decoded = d.deleted.and_then(|t| t.ticks());
        if !agrees(decoded, raw) {
            em.error(
                Severity::Error,
                "verify",
                "recycle_bin.decoder_disagreement",
                format!("record {i}: deletion time {raw} differs from the decoder's {decoded:?}"),
                Some(rec as u64),
            )?;
        }
        let mut loc = Map::new();
        loc.insert("file_offset".into(), json!(rec));
        loc.insert("record_number".into(), json!(i));
        em.event(
            TimeField::from_filetime(raw, FIELD),
            loc,
            "deleted",
            json!({
                "kind": "deleted",
                "format": em.stats.format,
                "original_path": d.path,
                "file_size": d.size,
                "record_index": d.index,
                "drive_number": d.drive,
                "drive_letter": d.drive.map_or(Value::Null, drive_letter),
            }),
            Vec::new(),
        )?;
    }
    Ok(())
}
