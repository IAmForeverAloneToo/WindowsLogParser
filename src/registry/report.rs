//! The registry and time-zone sections of `report.md`.

use std::fmt::Write;

use super::timezone::EvidenceTimeZone;
use crate::run::FileEntry;

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// Events decoded from the values of well-known keys, per hive and type
/// (docs/registry-artifacts.md).
fn values_table(o: &mut String, hives: &[&FileEntry]) {
    let mut types = std::collections::BTreeSet::new();
    for f in hives {
        if let Some(w) = f.registry.as_ref().and_then(|r| r.walk.as_ref()) {
            types.extend(w.artifact_events.keys().copied());
        }
    }
    if types.is_empty() {
        return;
    }
    let _ = writeln!(
        o,
        "### Registry values parsed
"
    );
    let _ = writeln!(o, "Events decoded from the values of well-known keys, in addition to one `key_last_write` event per key (see docs/registry-artifacts.md). Warnings are `registry.artifact_*` lines in errors.jsonl.\n");
    let _ = write!(o, "| Hive |");
    for t in &types {
        let _ = write!(o, " `{t}` |");
    }
    let _ = writeln!(o, " Warnings |");
    let _ = write!(o, "|---|");
    for _ in &types {
        let _ = write!(o, "---:|");
    }
    let _ = writeln!(o, "---:|");
    for f in hives {
        let Some(w) = f.registry.as_ref().and_then(|r| r.walk.as_ref()) else {
            continue;
        };
        if w.artifact_events.is_empty() && w.artifact_warnings == 0 {
            continue;
        }
        let _ = write!(o, "| `{}` |", md(&f.relative_path));
        for t in &types {
            let _ = write!(o, " {} |", w.artifact_events.get(t).copied().unwrap_or(0));
        }
        let _ = writeln!(o, " {} |", w.artifact_warnings);
    }
    let _ = writeln!(o);
}

pub fn section(files: &[FileEntry], tz: &EvidenceTimeZone) -> String {
    let mut o = String::new();
    let hives: Vec<&FileEntry> = files
        .iter()
        .filter(|f| f.registry.as_ref().is_some_and(|r| r.role == "hive"))
        .collect();
    let logs: Vec<&FileEntry> = files
        .iter()
        .filter(|f| {
            f.registry
                .as_ref()
                .is_some_and(|r| r.role == "transaction_log")
        })
        .collect();
    if !hives.is_empty() || !logs.is_empty() {
        let _ = writeln!(o, "## Registry hives\n");
        if !hives.is_empty() {
            let _ = writeln!(
                o,
                "| Hive | Dirty | Log replay | Entries applied | Keys from | Keys | Errors |"
            );
            let _ = writeln!(o, "|---|---|---|---:|---|---:|---:|");
            for f in &hives {
                let r = f.registry.as_ref().unwrap();
                let _ = writeln!(
                    o,
                    "| `{}` | {} | {} | {} | {} | {} | {} |",
                    md(&f.relative_path),
                    match r.dirty {
                        Some(true) =>
                            format!("yes ({})", md(r.dirty_reason.as_deref().unwrap_or(""))),
                        Some(false) => "no".into(),
                        None => "-".into(),
                    },
                    r.log_replay.unwrap_or("-"),
                    r.log_entries_applied.unwrap_or(0),
                    r.image.unwrap_or("-"),
                    f.events,
                    f.errors
                );
            }
            let _ = writeln!(o);
            let _ = writeln!(o, "Log replay: `applied` (every usable entry applied), `partly_applied` (replay stopped at a bad entry, as Windows would), `not_applied` (the hive is dirty but nothing could be applied; reported as an error), `not_needed` (the hive is not dirty), `none` (no logs and not dirty). \"Keys from\" `recovered` means the keys were read from the hive after replay in memory.\n");
        }
        values_table(&mut o, &hives);
        if !logs.is_empty() {
            let _ = writeln!(o, "| Transaction log | Disposition | What happened |");
            let _ = writeln!(o, "|---|---|---|");
            for f in &logs {
                let _ = writeln!(
                    o,
                    "| `{}` | {} | {} |",
                    md(&f.relative_path),
                    f.disposition.as_str(),
                    md(&f.reason)
                );
            }
            let _ = writeln!(o);
        }
    }

    let _ = writeln!(o, "## Evidence time zone\n");
    let _ = writeln!(o, "- Evidence instance: `{}`", md(&tz.evidence_instance));
    let _ = writeln!(o, "- Status: **{}**", tz.status);
    let _ = writeln!(o, "- {}", tz.note);
    if let Some(s) = &tz.settings {
        let _ = writeln!(
            o,
            "- Time zone: {} (standard name `{}`)",
            s.time_zone_key_name
                .as_deref()
                .map(md)
                .unwrap_or_else(|| "(no TimeZoneKeyName)".into()),
            md(s.standard_name.as_deref().unwrap_or("-"))
        );
        let _ = writeln!(
            o,
            "- UTC offset: {} standard, {}",
            s.utc_offset_standard.as_deref().unwrap_or("?"),
            match &s.utc_offset_daylight {
                Some(d) => format!("{d} daylight saving time"),
                None => "no daylight saving time rule".into(),
            }
        );
        if let (Some(a), Some(b)) = (&s.daylight_start, &s.standard_start) {
            if a.kind != "none" {
                let _ = writeln!(
                    o,
                    "- Daylight saving time starts {}, ends {}",
                    a.description, b.description
                );
            }
        }
        if let Some(v) = s.dynamic_daylight_time_disabled {
            let _ = writeln!(o, "- DynamicDaylightTimeDisabled: {v}");
        }
        if let Some(a) = &s.active_utc_offset {
            let _ = writeln!(
                o,
                "- Offset in effect when the key was last written (ActiveTimeBias): {a}"
            );
        }
    }
    if tz.sources.is_empty() {
        let _ = writeln!(o, "- No hive in the input holds time-zone settings (no SYSTEM hive was collected or decoded).");
    } else {
        let _ = writeln!(o, "\n| SYSTEM hive | Status | Control set | Time zone | Standard | Daylight | Key last written (UTC) |");
        let _ = writeln!(o, "|---|---|---|---|---|---|---|");
        for s in &tz.sources {
            let st = s.settings.as_ref();
            let _ = writeln!(
                o,
                "| `{}` | {} | {} | {} | {} | {} | {} |",
                md(&s.relative_path),
                s.status,
                md(&format!(
                    "{} ({})",
                    s.control_set.as_deref().unwrap_or("-"),
                    s.control_set_basis
                )),
                md(st
                    .and_then(|x| x.time_zone_key_name.as_deref())
                    .unwrap_or("-")),
                st.and_then(|x| x.utc_offset_standard.as_deref())
                    .unwrap_or("-"),
                st.and_then(|x| x.utc_offset_daylight.as_deref())
                    .unwrap_or("-"),
                s.key_last_write
                    .as_ref()
                    .and_then(|t| t.value.as_deref())
                    .unwrap_or("-")
            );
            for n in &s.notes {
                let _ = writeln!(o, "|  | note: {} | | | | | |", md(n));
            }
            if !s.other_control_sets_differ.is_empty() {
                let _ = writeln!(
                    o,
                    "|  | note: other control sets with different settings: {} | | | | | |",
                    s.other_control_sets_differ.join(", ")
                );
            }
        }
        if tz.status == "conflicting" {
            let _ = writeln!(o, "\nThe SYSTEM hives disagree, so no single time zone is given for this evidence instance; see each source above.");
        }
    }
    let _ = writeln!(o);
    o
}
