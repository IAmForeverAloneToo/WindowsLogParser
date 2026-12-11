//! Which transaction logs are handed to the decoder, and exactly which of their
//! log entries it applies.
//!
//! WLP decides what may be replayed (never an old-format log, a log whose base
//! block checksum is wrong, or a log whose file type and contents disagree),
//! then predicts, entry by entry, what `notatin` will apply by following the
//! same rules it follows (its `Parser::apply_transaction_logs` and
//! `TransactionLog::update_parser`, which implement the specification's
//! "new format" recovery). After the decoder runs, the sequence number it
//! reports is checked against this prediction, so the per-log accounting in
//! the manifest describes what really happened, not what was hoped for.

use serde::Serialize;

use super::format::{BaseBlock, LogInventory, RegfKind, Replaced};

/// What WLP found in one transaction-log file next to a hive.
#[derive(Debug, Clone)]
pub struct LogCandidate {
    pub rel: String,
    pub len: u64,
    pub base_block: Option<BaseBlock>,
    pub kind: Option<RegfKind>,
    pub kind_problem: Option<String>,
    pub inventory: Option<LogInventory>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStatus {
    /// At least one log entry was applied to the hive.
    Applied,
    /// A valid new-format log, but none of its entries were applied (see `detail`).
    NotApplied,
    /// Zero-length file.
    Empty,
    /// Old-format (Windows XP to 8.0) log: WLP's decoder does not replay this format.
    OldFormatNotReplayed,
    /// Not a usable transaction log (bad base block, unknown type, inconsistent contents).
    Invalid,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogOutcome {
    pub status: LogStatus,
    pub detail: String,
    pub entries_total: usize,
    pub entries_applied: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_sequence_applied: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_sequence_applied: Option<u32>,
    /// Problems with individual entries (hash mismatch, sequence gap, ...): warnings.
    #[serde(skip)]
    pub entry_warnings: Vec<(u64, &'static str, String)>,
    /// Passed to the decoder (with only the bytes WLP read as entries).
    #[serde(skip)]
    pub passed: bool,
    /// Bytes of the log handed to the decoder.
    #[serde(skip)]
    pub pass_len: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayPlan {
    /// The primary file needs recovery: sequence numbers differ or the base block checksum is wrong.
    pub hive_dirty: bool,
    pub dirty_reason: Option<String>,
    /// One per log candidate, same order.
    pub logs: Vec<LogOutcome>,
    /// Total log entries applied.
    pub entries_applied: usize,
    /// The sequence number the decoder is expected to report after replay
    /// (`None` when it is not expected to replay anything).
    #[serde(skip)]
    pub expected_reported_sequence: Option<u32>,
    /// Hive bins data size after replay.
    pub hive_bins_data_size_after: u32,
    #[serde(skip)]
    pub replaced: Replaced,
}

fn outcome(status: LogStatus, detail: String, total: usize) -> LogOutcome {
    LogOutcome {
        status,
        detail,
        entries_total: total,
        entries_applied: 0,
        first_sequence_applied: None,
        last_sequence_applied: None,
        entry_warnings: Vec::new(),
        passed: false,
        pass_len: 0,
    }
}

pub fn plan(hive: &BaseBlock, logs: &[LogCandidate]) -> ReplayPlan {
    let seq_dirty = hive.is_dirty_by_sequence();
    let hive_dirty = seq_dirty || !hive.checksum_ok;
    let dirty_reason = match (seq_dirty, hive.checksum_ok) {
        (true, true) => Some(format!(
            "primary sequence number {} differs from secondary sequence number {}",
            hive.primary_sequence_number, hive.secondary_sequence_number
        )),
        (false, false) => Some("base block checksum is wrong".to_string()),
        (true, false) => Some(format!(
            "base block checksum is wrong and sequence numbers differ ({} / {})",
            hive.primary_sequence_number, hive.secondary_sequence_number
        )),
        (false, true) => None,
    };
    let mut outs: Vec<LogOutcome> = Vec::with_capacity(logs.len());
    // 1. what each log is, and whether it may be replayed at all
    let mut usable: Vec<usize> = Vec::new();
    for (i, l) in logs.iter().enumerate() {
        let total = l.inventory.as_ref().map_or(0, |v| v.entries.len());
        let o = if l.len == 0 {
            outcome(
                LogStatus::Empty,
                "empty file (0 bytes); nothing to apply".into(),
                0,
            )
        } else {
            match (&l.base_block, l.kind) {
                (None, _) => outcome(
                    LogStatus::Invalid,
                    "no registry base block (regf signature) at the start of the file".into(),
                    0,
                ),
                (Some(_), Some(RegfKind::LogOldFormat)) => outcome(
                    LogStatus::OldFormatNotReplayed,
                    format!(
                        "old-format transaction log (Windows XP to 8.0){}; WLP's registry decoder does not replay this format, so it was not applied",
                        l.kind_problem.as_ref().map(|p| format!(" ({p})")).unwrap_or_default()
                    ),
                    0,
                ),
                (Some(_), Some(RegfKind::Primary)) => outcome(
                    LogStatus::Invalid,
                    "named like a transaction log but its base block says it is a primary hive file".into(),
                    0,
                ),
                (Some(_), Some(RegfKind::Unknown)) | (Some(_), None) => outcome(
                    LogStatus::Invalid,
                    format!(
                        "unknown registry file type {}",
                        l.base_block.as_ref().map_or(0, |b| b.file_type)
                    ),
                    0,
                ),
                (Some(bb), Some(RegfKind::LogNewFormat)) => {
                    if let Some(p) = &l.kind_problem {
                        outcome(LogStatus::Invalid, format!("inconsistent log: {p}; not applied"), total)
                    } else if !bb.checksum_ok {
                        outcome(
                            LogStatus::Invalid,
                            "the log's base block checksum is wrong, so the log is not valid and was not applied".into(),
                            total,
                        )
                    } else {
                        usable.push(i);
                        outcome(LogStatus::NotApplied, String::new(), total)
                    }
                }
            }
        };
        outs.push(o);
    }

    let mut plan = ReplayPlan {
        hive_dirty,
        dirty_reason,
        logs: Vec::new(),
        entries_applied: 0,
        expected_reported_sequence: None,
        hive_bins_data_size_after: hive.hive_bins_data_size,
        replaced: Replaced::default(),
    };

    // 2. cases where nothing is replayed
    if !hive_dirty {
        for &i in &usable {
            outs[i].detail = "valid new-format log; not needed: the hive is not dirty (its sequence numbers match), so its entries are ignored, as the specification requires".into();
        }
        plan.logs = outs;
        return plan;
    }
    if !hive.checksum_ok {
        for &i in &usable {
            outs[i].detail = "not applied: the hive's own base block checksum is wrong; recovering a base block from a log is not supported by WLP's registry decoder".into();
        }
        plan.logs = outs;
        return plan;
    }

    // 3. mirror the decoder: logs oldest to newest by the base block's primary
    // sequence number (a stable sort), entries in file order.
    let mut order = usable.clone();
    order.sort_by_key(|&i| logs[i].base_block.as_ref().unwrap().primary_sequence_number);
    let hive_secondary = hive.secondary_sequence_number;
    let mut new_seq: u32 = 0;
    let mut any_passed = false;
    for &i in &order {
        let l = &logs[i];
        let bb = l.base_block.as_ref().unwrap();
        let inv = l.inventory.as_ref().cloned().unwrap_or_default();
        let o = &mut outs[i];
        o.passed = true;
        o.pass_len = inv.stopped_at.unwrap_or(l.len);
        any_passed = true;
        if bb.primary_sequence_number < hive_secondary {
            o.detail = format!(
                "not applied: the log's sequence number {} is older than the hive's {}",
                bb.primary_sequence_number, hive_secondary
            );
            continue;
        }
        if new_seq != 0 && bb.primary_sequence_number != new_seq + 1 {
            o.detail = format!(
                "not applied: the log's sequence number {} does not follow the previous log's last applied entry {}",
                bb.primary_sequence_number, new_seq
            );
            continue;
        }
        let mut local: u32 = 0;
        let mut stop: Option<String> = None;
        let mut skipped_old = 0usize;
        for e in &inv.entries {
            if !e.hashes_ok {
                o.entry_warnings.push((
                    e.file_offset,
                    "registry.log_entry_hash_mismatch",
                    format!(
                        "log entry with sequence number {} fails its Marvin32 hash check; replay of this log stops here",
                        e.sequence_number
                    ),
                ));
                stop = Some(format!(
                    "hash mismatch at the entry with sequence number {}",
                    e.sequence_number
                ));
                break;
            }
            if e.sequence_number < hive_secondary {
                skipped_old += 1;
                continue;
            }
            if e.hive_bins_data_size % 4096 != 0 {
                o.entry_warnings.push((
                    e.file_offset,
                    "registry.log_entry_invalid",
                    format!(
                        "log entry with sequence number {} has a hive bins data size {} that is not a multiple of 4096; replay of this log stops here",
                        e.sequence_number, e.hive_bins_data_size
                    ),
                ));
                stop = Some("invalid hive bins data size in an entry".into());
                break;
            }
            if local != 0 && e.sequence_number <= local {
                // An entry no newer than the last one applied is an old,
                // already applied entry left in the log (Suhanov's
                // specification, log entry notes 4 and 7): the log's new
                // entries end here, as they normally do. Not a warning.
                stop = Some(format!(
                    "the next entry (sequence number {}) is an older one already applied, so the log's new entries end after {local}",
                    e.sequence_number
                ));
                break;
            }
            if local != 0 && e.sequence_number != local + 1 {
                o.entry_warnings.push((
                    e.file_offset,
                    "registry.log_entry_sequence_gap",
                    format!(
                        "log entry with sequence number {} does not follow {}; replay of this log stops here",
                        e.sequence_number, local
                    ),
                ));
                stop = Some(format!("sequence gap after {local}"));
                break;
            }
            local = e.sequence_number;
            o.entries_applied += 1;
            o.first_sequence_applied.get_or_insert(e.sequence_number);
            o.last_sequence_applied = Some(e.sequence_number);
            plan.hive_bins_data_size_after =
                plan.hive_bins_data_size_after.max(e.hive_bins_data_size);
            for &(off, size) in &e.pages {
                plan.replaced.0.push((off as u64, off as u64 + size as u64));
            }
        }
        // the decoder carries the sequence number of the last log it ran, even 0
        new_seq = local;
        plan.entries_applied += o.entries_applied;
        let mut d = format!(
            "{} of {} log entries applied",
            o.entries_applied, o.entries_total
        );
        if skipped_old > 0 {
            d.push_str(&format!(
                "; {skipped_old} older entries already in the hive were skipped"
            ));
        }
        if let Some(s) = stop {
            d.push_str(&format!("; replay of this log stopped: {s}"));
        }
        if let Some(r) = &inv.stop_reason {
            d.push_str(&format!(
                "; reading entries stopped at byte {}: {r}",
                inv.stopped_at.unwrap_or(0)
            ));
        }
        o.status = if o.entries_applied > 0 {
            LogStatus::Applied
        } else {
            LogStatus::NotApplied
        };
        o.detail = d;
    }
    if any_passed {
        plan.expected_reported_sequence = Some(new_seq);
    }
    plan.logs = outs;
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::format::LogEntry;

    fn bb(p: u32, s: u32, ft: u32) -> BaseBlock {
        BaseBlock {
            primary_sequence_number: p,
            secondary_sequence_number: s,
            last_written_filetime: 0,
            major_version: 1,
            minor_version: 5,
            file_type: ft,
            file_format: 1,
            root_cell_offset: 32,
            hive_bins_data_size: 4096,
            clustering_factor: 1,
            file_name: String::new(),
            checksum_ok: true,
        }
    }
    fn entry(seq: u32, ok: bool) -> LogEntry {
        LogEntry {
            file_offset: 512,
            size: 512,
            sequence_number: seq,
            hive_bins_data_size: 8192,
            dirty_pages: 1,
            hashes_ok: ok,
            pages: vec![(4096, 4096)],
        }
    }
    fn log(p: u32, entries: Vec<LogEntry>) -> LogCandidate {
        LogCandidate {
            rel: "x.LOG1".into(),
            len: 4096,
            base_block: Some(bb(p, p, 6)),
            kind: Some(RegfKind::LogNewFormat),
            kind_problem: None,
            inventory: Some(LogInventory {
                entries,
                stopped_at: None,
                stop_reason: None,
            }),
        }
    }

    #[test]
    fn applies_in_sequence_order_and_stops_on_bad_hash() {
        let hive = bb(5, 4, 0);
        let l2 = log(6, vec![entry(6, true), entry(7, false), entry(8, true)]);
        let l1 = log(4, vec![entry(3, true), entry(4, true), entry(5, true)]);
        let p = plan(&hive, &[l2, l1]);
        assert!(p.hive_dirty);
        assert_eq!(p.logs[1].entries_applied, 2); // 4, 5 (3 is older than the hive)
        assert_eq!(p.logs[0].entries_applied, 1); // 6, then a bad hash
        assert_eq!(p.logs[0].entry_warnings.len(), 1);
        assert_eq!(p.expected_reported_sequence, Some(6));
        assert_eq!(p.hive_bins_data_size_after, 8192);
    }

    #[test]
    fn an_older_entry_ends_the_log_without_a_warning_and_a_jump_warns() {
        let hive = bb(5, 4, 0);
        // 4, 5, 6 are new; the second 5 is an old entry left from an earlier round
        let p = plan(
            &hive,
            &[log(
                4,
                vec![
                    entry(4, true),
                    entry(5, true),
                    entry(6, true),
                    entry(5, true),
                ],
            )],
        );
        assert_eq!(p.logs[0].entries_applied, 3);
        assert!(p.logs[0].entry_warnings.is_empty());
        assert_eq!(p.logs[0].status, LogStatus::Applied);
        assert!(p.logs[0].detail.contains("older one already applied"));
        assert_eq!(p.expected_reported_sequence, Some(6));
        // 4, 5, then 9: entries 6 to 8 are missing, which is a warning
        let p = plan(
            &hive,
            &[log(4, vec![entry(4, true), entry(5, true), entry(9, true)])],
        );
        assert_eq!(p.logs[0].entries_applied, 2);
        assert_eq!(p.logs[0].entry_warnings.len(), 1);
        assert_eq!(
            p.logs[0].entry_warnings[0].1,
            "registry.log_entry_sequence_gap"
        );
        assert_eq!(p.expected_reported_sequence, Some(5));
    }

    #[test]
    fn clean_hive_and_old_format_are_not_replayed() {
        let mut old = log(5, vec![]);
        old.kind = Some(RegfKind::LogOldFormat);
        let p = plan(&bb(5, 5, 0), &[log(6, vec![entry(6, true)]), old.clone()]);
        assert!(!p.hive_dirty);
        assert_eq!(p.entries_applied, 0);
        assert_eq!(p.expected_reported_sequence, None);
        assert_eq!(p.logs[1].status, LogStatus::OldFormatNotReplayed);
        let p = plan(&bb(5, 4, 0), &[old]);
        assert!(p.hive_dirty && p.entries_applied == 0);
        assert!(!p.logs[0].passed);
    }

    #[test]
    fn bad_log_checksum_is_not_passed() {
        let mut l = log(4, vec![entry(4, true)]);
        l.base_block.as_mut().unwrap().checksum_ok = false;
        let p = plan(&bb(5, 4, 0), &[l]);
        assert_eq!(p.logs[0].status, LogStatus::Invalid);
        assert!(!p.logs[0].passed);
        assert_eq!(p.expected_reported_sequence, None);
    }
}
