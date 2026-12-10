//! Prefetch (`*.pf`, SCCA versions 17, 23, 26, 30 and 31; the `MAM`
//! compressed form of Windows 8 and later included).
//!
//! The decoder (`sootmark-prefetch`) gives the executable, run count, run
//! times, volumes and loaded files. WLP reads the run-time slots and each
//! volume's creation time again at their documented offsets in the SCCA data
//! (libyal libscca, "Windows Prefetch File (PF) format"), so each event can
//! name the exact slot and offset, and checks the two agree.
//!
//! Events: one per non-zero run-time slot (`run`; slot 0 is the most recent
//! run) and one per volume (`volume_created`). Slot 0's event also lists the
//! loaded files and each volume's directories; the others only count them,
//! so a file with eight run times does not repeat the lists eight times.

use std::borrow::Cow;
use std::io;

use serde_json::{json, Map, Value};

use super::{filetime_text, hex32, u32_at, u64_at, Emitter};
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::TimeField;

const RUN_FIELDS: [&str; 8] = [
    "Prefetch last run time [0]",
    "Prefetch last run time [1]",
    "Prefetch last run time [2]",
    "Prefetch last run time [3]",
    "Prefetch last run time [4]",
    "Prefetch last run time [5]",
    "Prefetch last run time [6]",
    "Prefetch last run time [7]",
];
const VOLUME_FIELD: &str = "Prefetch volume creation time";

/// SCCA file information: where the run-time slots start, how many there
/// are, and each volume entry's size (libscca, "File information" and
/// "Volume information").
fn layout(version: u32) -> Option<(usize, usize, usize)> {
    match version {
        17 => Some((120, 1, 40)),
        23 => Some((128, 1, 104)),
        26 => Some((128, 8, 104)),
        30 | 31 => Some((128, 8, 96)),
        _ => None,
    }
}

/// The SCCA data: the file itself, or its `MAM` payload decompressed
/// (`MAM\x04`: size at 4, data at 8; `MAM\x84`: a CRC-32 at 8, data at 12).
fn scca_data(file: &[u8]) -> Result<Cow<'_, [u8]>, String> {
    if !file.starts_with(b"MAM") {
        return Ok(Cow::Borrowed(file));
    }
    let size = u32_at(file, 4).ok_or("MAM header truncated")? as usize;
    let at = match file.get(3) {
        Some(0x04) => 8,
        Some(0x84) => 12,
        _ => return Err("unknown MAM compression".into()),
    };
    prefetch::xpress::decompress(file.get(at..).unwrap_or_default(), size)
        .map(Cow::Owned)
        .map_err(|e| format!("compressed data: {e}"))
}

fn file_reference(r: Option<u64>) -> Value {
    match r {
        Some(r) => json!({"entry": r & 0xFFFF_FFFF_FFFF, "sequence": r >> 48}),
        None => Value::Null,
    }
}

pub fn decode<S: Sink>(file: &[u8], em: &mut Emitter<'_, S>) -> io::Result<()> {
    let compressed = file.starts_with(b"MAM");
    let p = match prefetch::parse(file) {
        Ok(p) => p,
        Err(e) => {
            em.stats.unreadable = true;
            let (where_, off) = if compressed {
                (" of the decompressed data", None)
            } else {
                ("", Some(e.offset as u64))
            };
            return em.error(
                Severity::Error,
                "decode",
                "prefetch.unreadable",
                format!("not decoded: {} (at byte {}{where_})", e.reason, e.offset),
                off,
            );
        }
    };
    em.stats.format = format!(
        "SCCA version {}{}",
        p.version,
        if compressed { ", MAM compressed" } else { "" }
    );
    let scca = match scca_data(file) {
        Ok(d) => d,
        Err(e) => {
            // The decoder read it, so this cannot happen unless the two
            // decompressions differ; say so rather than guess offsets.
            em.stats.unreadable = true;
            return em.error(
                Severity::Error,
                "verify",
                "prefetch.decoder_disagreement",
                format!("the decoder read this file but WLP could not decompress it again: {e}"),
                None,
            );
        }
    };
    let (runs_at, slots, volume_size) = layout(p.version).unwrap_or((128, 0, 96));
    let loc = |scca_offset: usize| {
        let mut m = Map::new();
        if !compressed {
            m.insert("file_offset".into(), Value::from(scca_offset as u64));
        }
        m.insert("scca_offset".into(), Value::from(scca_offset as u64));
        m
    };

    // ---- run-time slots, re-read and checked against the decoder ----
    let mut runs: Vec<(usize, usize, u64)> = Vec::new();
    for slot in 0..slots {
        let at = runs_at + 8 * slot;
        match u64_at(&scca, at) {
            Some(0) => {}
            Some(v) => runs.push((slot, at, v)),
            None => break,
        }
    }
    let ours: Vec<u64> = runs.iter().map(|r| r.2).collect();
    if ours != p.last_runs {
        em.error(
            Severity::Error,
            "verify",
            "prefetch.decoder_disagreement",
            format!(
                "run times at their offsets {ours:?} differ from the decoder's {:?}; the decoder's are not used",
                p.last_runs
            ),
            None,
        )?;
    }

    // ---- volumes, re-read and checked ----
    let vol_table = u32_at(&scca, 108).unwrap_or(0) as usize;
    let mut volumes = Vec::new();
    for (i, v) in p.volumes.iter().enumerate() {
        let entry = vol_table + i * volume_size;
        let created = u64_at(&scca, entry + 8);
        let serial = u32_at(&scca, entry + 16);
        if created != Some(v.created) || serial != Some(v.serial) {
            em.error(
                Severity::Error,
                "verify",
                "prefetch.decoder_disagreement",
                format!(
                    "volume {i}: creation time {created:?} and serial {serial:?} at offset {entry} differ from the decoder's {} and {}",
                    v.created, v.serial
                ),
                None,
            )?;
        }
        volumes.push((entry + 8, v));
    }
    for problem in &p.problems {
        em.error(
            Severity::Error,
            "decode",
            "prefetch.table_damaged",
            format!("{problem}; that table's entries are missing from the events"),
            None,
        )?;
    }
    em.stats.records = (runs.len() + volumes.len()) as u64;

    let vol_summary = |with_dirs: bool| -> Value {
        Value::Array(
            p.volumes
                .iter()
                .map(|v| {
                    let mut m = Map::new();
                    m.insert("device_path".into(), json!(v.device_path));
                    m.insert("serial_number".into(), json!(hex32(v.serial)));
                    m.insert("created".into(), filetime_text(v.created));
                    m.insert("directory_count".into(), json!(v.directories.len()));
                    if with_dirs {
                        m.insert("directories".into(), json!(v.directories));
                    }
                    Value::Object(m)
                })
                .collect(),
        )
    };
    let common = |kind: &str| -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("kind".into(), json!(kind));
        m.insert("executable".into(), json!(p.executable));
        m.insert("prefetch_hash".into(), json!(hex32(p.hash)));
        m.insert("format_version".into(), json!(p.version));
        m.insert("compressed".into(), json!(compressed));
        m.insert("run_count".into(), json!(p.run_count));
        m.insert("run_times_recorded".into(), json!(runs.len()));
        m.insert("loaded_file_count".into(), json!(p.files.len()));
        m
    };
    let disagree = ours != p.last_runs;
    if !disagree {
        for &(slot, at, raw) in &runs {
            let mut b = common("run");
            b.insert("run_slot".into(), json!(slot));
            b.insert("volumes".into(), vol_summary(slot == 0));
            if slot == 0 {
                b.insert(
                    "loaded_files".into(),
                    Value::Array(
                        p.files
                            .iter()
                            .map(|f| json!({"path": f.path, "file_reference": file_reference(f.file_reference)}))
                            .collect(),
                    ),
                );
            }
            em.event(
                TimeField::from_filetime(raw, RUN_FIELDS[slot]),
                loc(at),
                "run",
                Value::Object(b),
                Vec::new(),
            )?;
        }
    }
    for (at, v) in &volumes {
        let mut b = common("volume_created");
        b.insert(
            "volume".into(),
            json!({"device_path": v.device_path, "serial_number": hex32(v.serial), "directory_count": v.directories.len()}),
        );
        em.event(
            TimeField::from_filetime(v.created, VOLUME_FIELD),
            loc(*at),
            "volume_created",
            Value::Object(b),
            Vec::new(),
        )?;
    }
    Ok(())
}
