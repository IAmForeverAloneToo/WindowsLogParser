//! `report.md`: a human-readable coverage report. It holds no run metadata
//! (times, paths, worker count), so identical inputs give an identical report.

use std::collections::BTreeMap;
use std::fmt::Write;

use crate::discover::DiscoverError;
use crate::output::Written;
use crate::run::{Disposition, FileEntry};

pub struct ReportInput<'a> {
    pub evidence_instance: &'a str,
    pub tool_version: &'a str,
    pub decoder: &'a str,
    pub decoder_source: &'a str,
    pub files: &'a [FileEntry],
    pub timeline: &'a Written,
    pub errors: &'a Written,
    pub error_codes: &'a BTreeMap<(String, String), u64>,
    pub problems: &'a [String],
    pub run_level_errors: &'a [DiscoverError],
    /// Artifact-specific sections (Markdown), placed before "Outputs".
    pub extra_sections: &'a [String],
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

pub fn render(r: &ReportInput) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# WLP timeline report\n");
    let _ = writeln!(o, "- Evidence instance: `{}`", md(r.evidence_instance));
    let _ = writeln!(o, "- WLP version: {}", r.tool_version);
    let _ = writeln!(o, "- EVTX decoder: {} (`{}`)", r.decoder, r.decoder_source);
    let _ = writeln!(
        o,
        "- $MFT decoder: {} (`{}`)",
        crate::mft_source::DECODER,
        crate::mft_source::DECODER_SOURCE
    );
    let _ = writeln!(
        o,
        "- USN journal decoder: {} (`{}`); paths from a collected $MFT with {}",
        crate::usn_source::DECODER,
        crate::usn_source::DECODER_SOURCE,
        crate::usn_source::PATH_RESOLVER
    );
    let _ = writeln!(
        o,
        "- Registry decoder: {} (`{}`)",
        crate::registry::DECODER,
        crate::registry::DECODER_SOURCE
    );
    for (decoder, source, what) in crate::artifacts::DECODERS {
        let what = match what {
            "prefetch" => "Prefetch",
            "recycle_bin" => "Recycle Bin ($I, INFO2)",
            "lnk, jump_list" => "LNK and jump list",
            "defender_detection" => "Defender DetectionHistory",
            "pca, setupapi, firewall_log, powershell_transcript" => {
                "PCA, SetupAPI, Windows Firewall log and PowerShell transcript"
            }
            other => other,
        };
        let _ = writeln!(o, "- {what} decoder: {decoder} (`{source}`)");
    }
    let _ = writeln!(
        o,
        "- Browser database reader (Chromium History, Cookies, Web Data autofill, Extension Activity; Firefox places, cookies, downloads): {} (`{}`)",
        crate::browser::DECODER,
        crate::browser::DECODER_SOURCE
    );
    let _ = writeln!(
        o,
        "- SRUM database reader (SRUDB.dat, ESE; names from the SOFTWARE hive): {} (`{}`)",
        crate::srum::DECODER,
        crate::srum::DECODER_SOURCE
    );
    let _ = writeln!(
        o,
        "- Outlook PST and OST reader (messages, appointments, attachments and recipients; never bodies or attachment data): {} (`{}`)",
        crate::pst::DECODER,
        crate::pst::DECODER_SOURCE
    );
    let _ = writeln!(
        o,
        "- ETL trace log reader (buffers, record headers, TraceLogging, kernel Process and Image events): {} (`{}`)",
        crate::etl::DECODER,
        crate::etl::DECODER_SOURCE
    );
    let _ = writeln!(
        o,
        "- Output verification: {}",
        if r.problems.is_empty() {
            "passed (timeline.jsonl and errors.jsonl were read back from disk and reconciled with every file's counts)"
        } else {
            "**FAILED** (see below); do not use these outputs"
        }
    );
    let _ = writeln!(
        o,
        "- Run metadata (start/finish time, workers, paths) is in `manifest.json` under `run`.\n"
    );

    let _ = writeln!(o, "## Coverage\n");
    let _ = writeln!(o, "| Disposition | Files | Events |");
    let _ = writeln!(o, "|---|---:|---:|");
    for d in Disposition::ALL {
        let n = r.files.iter().filter(|f| f.disposition == d).count();
        let e: u64 = r
            .files
            .iter()
            .filter(|f| f.disposition == d)
            .map(|f| f.events)
            .sum();
        let _ = writeln!(o, "| {} | {} | {} |", d.as_str(), n, e);
    }
    let _ = writeln!(
        o,
        "| **total** | {} | {} |\n",
        r.files.len(),
        r.timeline.lines
    );
    let _ = writeln!(
        o,
        "A discovered file is not necessarily a decoded file: only files with disposition `parsed_with_events`, `parsed_no_events` or `partial` were decoded. `partial` files contributed events but also have errors; `failed` files contributed none.\n"
    );

    let _ = writeln!(o, "## Files\n");
    let _ = writeln!(o, "| Relative path | Source ID | Disposition | Events | Errors | Warnings | First event (UTC) | Last event (UTC) |");
    let _ = writeln!(o, "|---|---|---|---:|---:|---:|---|---|");
    for f in r.files {
        let _ = writeln!(
            o,
            "| `{}` | `{}` | {} | {} | {} | {} | {} | {} |",
            md(&f.relative_path),
            f.source_id,
            f.disposition.as_str(),
            f.events,
            f.errors,
            f.warnings,
            f.first_event_time.as_deref().unwrap_or("-"),
            f.last_event_time.as_deref().unwrap_or("-")
        );
    }
    let _ = writeln!(o);
    let notes: Vec<&FileEntry> = r
        .files
        .iter()
        .filter(|f| !matches!(f.disposition, Disposition::ParsedWithEvents))
        .collect();
    if !notes.is_empty() {
        let _ = writeln!(
            o,
            "Reasons for files that did not decode cleanly into events:\n"
        );
        for f in notes {
            let _ = writeln!(
                o,
                "- `{}`: {} ({})",
                md(&f.relative_path),
                f.disposition.as_str(),
                md(&f.reason)
            );
        }
        let _ = writeln!(o);
    }

    let usn: Vec<&FileEntry> = r.files.iter().filter(|f| f.usn.is_some()).collect();
    if !usn.is_empty() {
        let _ = writeln!(o, "## USN journals\n");
        let _ = writeln!(o, "| Journal | Records (V2/V3/V4) | Unreadable bytes | Truncated | Invalid times | $MFT for paths | Paths resolved | Unresolved |");
        let _ = writeln!(o, "|---|---|---:|---:|---:|---|---:|---:|");
        for f in &usn {
            let u = f.usn.as_ref().unwrap();
            let resolved = u.path_status.get("resolved").copied().unwrap_or(0);
            let unresolved: Vec<String> = u
                .path_status
                .iter()
                .filter(|(k, _)| **k != "resolved")
                .map(|(k, v)| format!("{k}: {v}"))
                .collect();
            let mft = match (u.mft.status, &u.mft.relative_path) {
                ("paired", Some(p)) => format!("`{}`", md(p)),
                (s, Some(p)) => format!("{s} (`{}`)", md(p)),
                ("ambiguous", None) => format!(
                    "ambiguous ({})",
                    u.mft
                        .candidates
                        .iter()
                        .map(|c| format!("`{}`", md(c)))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                (s, None) => s.to_string(),
            };
            let _ = writeln!(
                o,
                "| `{}` | {}/{}/{} | {} | {} | {} | {} | {} | {} |",
                md(&f.relative_path),
                u.records_v2,
                u.records_v3,
                u.records_v4,
                u.unreadable_bytes,
                u.truncated_records,
                u.invalid_times,
                mft,
                resolved,
                if unresolved.is_empty() {
                    "-".to_string()
                } else {
                    unresolved.join(", ")
                }
            );
        }
        let _ = writeln!(o, "\nA journal is paired with the one `$MFT` in the nearest directory at or above it (a final `$Extend` is skipped). Paths are the parent directory's location when the `$MFT` was collected, joined with the name in the USN record; an unresolved path names the reference it stopped at (`<unresolved:ENTRY-SEQ>`).\n");
    }

    let _ = writeln!(o, "## Errors and warnings\n");
    if r.error_codes.is_empty() {
        let _ = writeln!(o, "None.\n");
    } else {
        let _ = writeln!(o, "| Code | Severity | Lines |");
        let _ = writeln!(o, "|---|---|---:|");
        for ((code, sev), n) in r.error_codes {
            let _ = writeln!(o, "| `{}` | {} | {} |", md(code), sev, n);
        }
        let _ = writeln!(o, "\nEvery line in `errors.jsonl` names its source file (or is a run-level discovery error) and, where known, its file offset and its EVTX chunk and record number or $MFT entry.\n");
    }
    let (zip_level, walk_level): (Vec<&DiscoverError>, Vec<&DiscoverError>) = r
        .run_level_errors
        .iter()
        .partition(|e| e.code.starts_with("zip."));
    if !zip_level.is_empty() {
        let _ = writeln!(o, "Problems with the ZIP archive as a whole:\n");
        for e in zip_level {
            let _ = writeln!(
                o,
                "- `{}` ({}): {}",
                e.code,
                if e.severity == crate::model::Severity::Error {
                    "error"
                } else {
                    "warning"
                },
                md(&e.message)
            );
        }
        let _ = writeln!(o);
    }
    if !walk_level.is_empty() {
        let _ = writeln!(
            o,
            "Directories or entries that could not be read during discovery:\n"
        );
        for e in walk_level {
            let _ = writeln!(
                o,
                "- `{}`: {}",
                md(if e.rel.is_empty() { "." } else { &e.rel }),
                md(&e.message)
            );
        }
        let _ = writeln!(o);
    }

    for sec in r.extra_sections {
        o.push_str(sec);
    }

    let _ = writeln!(o, "## Outputs\n");
    let _ = writeln!(o, "| File | Lines | SHA-256 |");
    let _ = writeln!(o, "|---|---:|---|");
    let _ = writeln!(
        o,
        "| timeline.jsonl | {} | `{}` |",
        r.timeline.lines, r.timeline.sha256
    );
    let _ = writeln!(
        o,
        "| errors.jsonl | {} | `{}` |\n",
        r.errors.lines, r.errors.sha256
    );

    if !r.problems.is_empty() {
        let _ = writeln!(o, "## Verification problems\n");
        for p in r.problems {
            let _ = writeln!(o, "- {}", md(p));
        }
        let _ = writeln!(o);
    }

    let _ = writeln!(o, "## Scope and limits of this release\n");
    let _ = writeln!(o, "- Windows XML Event Logs (EVTX), collected `$MFT` files, USN change journals (`$J`, recognised by name), registry hives with their transaction logs (one `key_last_write` event per key, plus events from the values of well-known keys: ShimCache, Amcache, BAM/DAM, UserAssist, shellbags, autostarts, services and USB devices), Prefetch files, shortcuts (LNK), jump lists, Recycle Bin `$I` and `INFO2` files, Program Compatibility Assistant databases, SetupAPI logs, the Windows Firewall log, PowerShell transcripts and Defender DetectionHistory files are decoded. Every other file is listed as `unsupported`; nothing in it is in the timeline. `$MFTMirr` is listed as `unsupported` so its records are not duplicated.");
    let _ = writeln!(o, "- Times are UTC. The evidence's time zone (see above) is applied only to times that SetupAPI logs, the Windows Firewall log and PowerShell transcripts write in local time; each keeps the time as written, its UTC offset and zone. Without a derived zone such a time stays local (`status` `local`) and is not in the UTC exports. The analysis host's time zone is never used.");
    let _ = writeln!(o, "- Registry: transaction logs are replayed in memory only (inputs are never modified). Old-format logs (Windows XP to 8.0) are not replayed. Deleted keys and values are not recovered. Security descriptors and class names are not output.");
    let _ = writeln!(o, "- `time` is the event's `System/TimeCreated/@SystemTime`; `written_time` is the record header's FILETIME. Events whose `time` is missing or invalid are placed after all timed events and keep `status` `missing` or `invalid`.");
    let _ = writeln!(o, "- `$MFT`: one event per distinct time of each `$STANDARD_INFORMATION` and `$FILE_NAME` attribute of every `FILE` record, in use or not, with MACB flags. A zero FILETIME, one above the signed 64-bit range or one past year 9999 has `status` `invalid` and its raw value, never a date. Paths are rebuilt from the `$MFT` alone; one that cannot reach the root says why in `path_status`. `$ATTRIBUTE_LIST` data that is non-resident, `$DATA` runs, `$I30` index entries and `$LogFile` are not read.");
    let _ = writeln!(o, "- USN events: `time` is the record's FILETIME. V4 (range tracking) records have no time and keep `status` `missing`. USN records are read from the 8-byte boundaries of the file as collected; a `$J` whose collector shifted it off that alignment is not supported. Records in unallocated space or slack are not carved. Paths come from the `$MFT` collected with the journal and show where each parent directory was when that `$MFT` was collected.");
    let _ = writeln!(o, "- Message strings are not resolved (no provider DLLs or MTA archives are read). Records carved from unallocated chunk space are not recovered.");
    let _ = writeln!(
        o,
        "- Symbolic links are not followed and are listed as `excluded`."
    );
    o
}
