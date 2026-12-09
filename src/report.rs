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
        "- Registry decoder: {} (`{}`)",
        crate::registry::DECODER,
        crate::registry::DECODER_SOURCE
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
    if !r.run_level_errors.is_empty() {
        let _ = writeln!(
            o,
            "Directories or entries that could not be read during discovery:\n"
        );
        for e in r.run_level_errors {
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
    let _ = writeln!(o, "- Decoded: Windows XML Event Logs (EVTX), collected `$MFT` files, and registry hives with their transaction logs (one `key_last_write` event per key). Every other file is listed as `unsupported`; nothing in it is in the timeline. `$MFTMirr` is listed as `unsupported` so its records are not duplicated.");
    let _ = writeln!(o, "- Times are UTC as recorded in the artifacts. No time zone of the analysis host or of the evidence is applied; the evidence's own time-zone settings are only reported (see above).");
    let _ = writeln!(o, "- Registry: transaction logs are replayed in memory only (inputs are never modified). Old-format logs (Windows XP to 8.0) are not replayed. Deleted keys and values are not recovered. Security descriptors and class names are not output.");
    let _ = writeln!(o, "- `time` is the event's `System/TimeCreated/@SystemTime`; `written_time` is the record header's FILETIME. Events whose `time` is missing or invalid are placed after all timed events and keep `status` `missing` or `invalid`.");
    let _ = writeln!(o, "- `$MFT`: one event per distinct time of each `$STANDARD_INFORMATION` and `$FILE_NAME` attribute of every `FILE` record, in use or not, with MACB flags. A zero FILETIME, one above the signed 64-bit range or one past year 9999 has `status` `invalid` and its raw value, never a date. Paths are rebuilt from the `$MFT` alone; one that cannot reach the root says why in `path_status`. `$ATTRIBUTE_LIST` data that is non-resident, `$DATA` runs, `$I30` index entries, `$LogFile` and `$UsnJrnl` are not read.");
    let _ = writeln!(o, "- Message strings are not resolved (no provider DLLs or MTA archives are read). Records carved from unallocated chunk space are not recovered.");
    let _ = writeln!(
        o,
        "- Symbolic links are not followed and are listed as `excluded`."
    );
    o
}
