#!/usr/bin/env python3
"""Generate docs/pivots.md from the pivot rule set and its test evidence.

    python3 -I tools/gen_pivot_docs.py > docs/pivots.md

Inputs (paths relative to the repository root):
  src/pivots/rules.json             the rules, their notes and references
  tests/fixtures/pivots/cases.jsonl the synthetic cases (true matches, look-alikes)
  tests/pivots.rs                   EAS_EXPECT / EAS_KNOWN_GAPS (public attack samples)

tests/pivots.rs checks that docs/pivots.md equals this script's output, so the
rule tables, sources and evidence in the document cannot drift from the code.
"""

import json
import os
import re
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


RULES = json.loads(read("src/pivots/rules.json"))
CASES = [json.loads(l) for l in read("tests/fixtures/pivots/cases.jsonl").splitlines() if l.strip()]
TESTS = read("tests/pivots.rs")


def table_block(name):
    m = re.search(r"const %s: [^=]*= &\[(.*?)\n\];" % name, TESTS, re.S)
    if not m:
        sys.exit("tests/pivots.rs: %s not found" % name)
    return m.group(1)


EAS_EXPECT = [
    (f, r, int(n))
    for f, r, n in re.findall(
        r'\(\s*"([^"]+)",\s*"([^"]+)",\s*(\d+),?\s*\)', table_block("EAS_EXPECT")
    )
]
# (file, rule, comment above the entry)
EAS_GAPS = [
    (f, r, why.strip())
    for why, f, r in re.findall(
        r'//([^\n]*)\n\s*\(\s*"([^"]+)",\s*"([^"]+)",?\s*\)', table_block("EAS_KNOWN_GAPS")
    )
]
if len(EAS_GAPS) != len(re.findall(r'\(\s*"', table_block("EAS_KNOWN_GAPS"))):
    sys.exit("tests/pivots.rs: every EAS_KNOWN_GAPS entry needs a comment line above it")

# Evidence from the other ignored sample tests (tests/pivots.rs, logs_samples.rs, browser_samples.rs, srum_samples.rs), by rule.
OTHER_SAMPLE_EVIDENCE = {
    "execution.prefetch_file_mft": "omerbenamram `$MFT` sample: every `\\Windows\\Prefetch\\*.pf` record, no other",
    "persistence.service_installed_system": "omerbenamram system.evtx: every 7045 record",
    "lateral_movement.service_installed": "omerbenamram system.evtx: every 7045 record",
    "persistence.autostart_registry_key": "regipy NTUSER.DAT and SOFTWARE: exactly their 10 Run, RunOnce, Winlogon and Shell Folders keys",
    "persistence.autostart_registry_subkey": "regipy SOFTWARE: the IFEO key and all its subkeys (33 keys), no other",
    "persistence.startup_folder_usn": "SZECHUAN USN journal (DFIR Artifact Museum): its 7 Startup folder records, no other",
    "persistence.startup_folder_mft": "omerbenamram `$MFT` sample: every Startup folder record (Windows XP layout), no other",
    "execution.prefetch_run": "Plaso and Eric Zimmerman Prefetch samples (Windows XP to 10, MAM compressed included): every one of their 124 run times, no other",
    "execution.pca_app_launch": "Plaso and DFIR Artifact Museum PcaAppLaunchDic.txt samples: every one of their 59 entries, no other",
    "powershell.transcript_command": "Plaso transcript samples (English and German): their 2 session starts and 2 command starts, no other",
    "network.firewall_log_connection": "Plaso pfirewall.log sample: every one of its 15 lines, no other",
    "network.browser_download_chromium": "Plaso and Hindsight Chrome History samples (schemas 20 to 60 and later): every one of their 16 downloads, no other",
    "network.browser_download_firefox": "Plaso and Hindsight places.sqlite samples: every one of their 9 download annotations, no other",
    "network.browser_download_firefox_legacy": "Plaso downloads.sqlite sample: its one download, no other",
    "network.srum_network_usage": "Plaso and DFIR Artifact Museum SRUDB.dat samples (Windows 10, 11, Server 2022): every one of their 3,198 network usage records, no other",
    "network.srum_network_connectivity": "Plaso and DFIR Artifact Museum SRUDB.dat samples: every one of their 390 connection starts, no other",
}

OPS = {
    "equals": "equals",
    "starts_with": "starts with",
    "ends_with": "ends with",
    "contains": "contains",
    "path_suffix": "path ends with",
    "path_within": "path is or is under",
}


def code(s):
    s = str(s)
    tick = "``" if "`" in s else "`"
    pad = " " if tick == "``" else ""
    return f"{tick}{pad}{s}{pad}{tick}"


def esc(s):
    return str(s).replace("|", "\\|")


def ids(xs):
    return ", ".join(xs)


def match_text(r):
    parts = []
    if r["artifact"] == "evtx":
        parts.append("provider " + " or ".join(code(p) for p in r["provider"]))
        parts.append("log " + " or ".join(code(c) for c in r["channel"]))
        if r.get("event_id"):
            parts.append("event ID " + ", ".join(r["event_id"]))
        else:
            parts.append("any event ID")
    else:
        parts.append({"mft": "`$MFT` record", "usn": "USN record", "registry_hive": "registry key",
                      "prefetch": "Prefetch event", "lnk": "LNK event", "jump_list": "jump list event",
                      "recycle_bin": "Recycle Bin record", "pca": "PCA event",
                      "powershell_transcript": "PowerShell transcript event", "firewall_log": "Windows Firewall log line",
                  "chromium_history": "Chromium History row", "firefox_places": "Firefox places.sqlite row",
                  "firefox_downloads": "Firefox downloads.sqlite row",
                  "srum": "SRUM record"}[
            r["artifact"]
        ])
    for c in r.get("where", []):
        vals = " or ".join(code(v) for v in c["values"])
        parts.append(
            "%s%s %s %s" % (code(c["field"]), " not" if c.get("negate") else "", OPS[c["op"]], vals)
        )
    return "; ".join(parts)


def evidence(rule_id):
    pos = sum(1 for c in CASES if rule_id in c["expect"])
    look = sum(1 for c in CASES if rule_id in c["lookalike_of"])
    out = [f"{pos} case{'s' if pos != 1 else ''}, {look} look-alike{'s' if look != 1 else ''}"]
    eas = [f"{f} ({n})" for f, r, n in EAS_EXPECT if r == rule_id]
    if eas:
        out.append("EVTX-ATTACK-SAMPLES: " + "; ".join(eas))
    if rule_id in OTHER_SAMPLE_EVIDENCE:
        out.append(OTHER_SAMPLE_EVIDENCE[rule_id])
    if len(out) == 1:
        out.append("no labelled public sample")
    return "<br>".join(esc(x) for x in out)


def main():
    rules = RULES["rules"]
    refs = RULES["references"]
    w = []
    p = w.append
    by_pivot = defaultdict(list)
    for r in rules:
        by_pivot[r["pivot"]].append(r)
    synthetic_only = [r["id"] for r in rules if evidence(r["id"]).endswith("no labelled public sample")]

    p(f"""# Analyst pivots

<!-- Generated by tools/gen_pivot_docs.py from src/pivots/rules.json, tests/fixtures/pivots/cases.jsonl
     and tests/pivots.rs. Do not edit by hand: change those and regenerate. tests/pivots.rs fails if
     this file differs from the generator's output. -->

Every `wlp timeline` run writes six filtered views of the timeline it has just written:
{", ".join("`pivots/%s.jsonl`" % pv["name"] for pv in RULES["pivots"])}.
Each row points at one timeline line that a pivot rule matched. Rule set version
**{RULES["version"]}** ({len(rules)} rules, schema `{RULES["schema"]}`).

A pivot row is a lead for an analyst to read, not a detection: most rules select a kind of
event (a network logon, a service install), and almost all such events are routine. The rules
are written from public documentation only, cited below for each rule. WLP does not claim
compatibility with any private filter set, commercial tool, Sigma rule set, or collector's
directory layout; it reads the artifacts it finds by content and filters the events it
decoded. Sigma rules are a separate, optional input: `--sigma`, see [sigma.md](sigma.md).

## What a run writes

- `pivots/<name>.jsonl`, one file per pivot, always written (empty when nothing matched),
  in timeline order. Each line is a JSON object:

  | Field | Meaning |
  |---|---|
  | `wlp_schema` | `wlp.pivot/1` |
  | `pivot` | the pivot's name |
  | `rules` | IDs of every rule of this pivot that matched the event (one event is one row, even when several rules match) |
  | `timeline_line` | 1-based line number in `timeline.jsonl` |
  | `timeline_line_sha256` | SHA-256 of that timeline line's bytes (without the newline) |
  | `time`, `source`, `locator` | copied unchanged from the timeline event: the source ID, relative path, artifact and the record's location in the file |
  | `summary` | EVTX only: provider, log, event ID, record ID and computer |
  | `fields` | the rule's chosen fields with their values (a string, or a list when the event has several values for one field; a field the event lacks is left out). When several rules match, their fields are merged. |

  The full event is the timeline line itself; `timeline_line` and its hash lead back to it.
- `report.md` gains an **Analyst pivots** section: rows per pivot and per source, and for
  every rule its matches and its *candidates* (events from the rule's provider and log, or of
  its artifact). A rule whose source is absent from the timeline says `0 (source not in
  timeline)`, so an empty pivot is explained rather than silent.
- `manifest.json` gains `pivots`: the rule set version and its SHA-256, the number of timeline
  lines read, and for each pivot its file, rows, matches and candidates per rule, and rows per
  source. Each pivot file is listed under `outputs` with its line count, bytes and SHA-256, and
  `verification.pivot_readback` says whether the read-back below passed.

### How pivots are built and checked

The pivots are built after the timeline is written and reconciled: WLP streams
`timeline.jsonl` from disk one line at a time, evaluates every rule on each line and appends
rows to the six files (each written to a `.partial` file, flushed and renamed when complete).
Memory does not grow with the input: the only state is six output buffers and per-rule
counters. While streaming, WLP hashes the timeline again and refuses to continue if its hash
or line count differs from what it wrote.

Then it reads the timeline and all six pivot files back together and checks that every row is
well formed, names only rules of its pivot, points at a later timeline line than the row
before, and carries that line's hash, time, source and locator; that each file's lines, bytes
and hash match what was written; and that the row counts per rule and per source equal those
in the manifest. Any difference is a run problem (the run is not `complete`).

`tools/verify_pivots.py` is an independent check written separately in Python: it
reimplements the rule semantics below from `rules.json`, recomputes every row from the
timeline, and compares rows, counts and output hashes with the run's files and manifest.

## Rule semantics

The rules are data (`src/pivots/rules.json`, compiled into the binary); the semantics are:

- **Artifact.** A rule applies to one artifact: `evtx`, `mft`, `usn`, `registry_hive`, `prefetch`,
  `lnk`, `jump_list`, `recycle_bin`, `pca`, `powershell_transcript`, `firewall_log`,
  `chromium_history`, `firefox_places`, `firefox_downloads` or `srum`.
- **EVTX candidates.** An EVTX event is a candidate for a rule when its provider name is one
  of the rule's providers and its log (channel) is one of the rule's logs, both compared
  ignoring ASCII case. An event with no provider or no channel is never a candidate. The rule's
  event IDs, when given, must equal the event's ID exactly; when absent, every event of that
  provider and log matches (used for logs whose public documentation describes the whole log).
- **Conditions** (`where`) must all hold. One condition holds when any of its values holds;
  `negate` inverts it. Comparisons ignore ASCII case only.
  - `equals`, `starts_with`, `ends_with`, `contains`: plain string comparisons.
  - `path_suffix`: the value ends with the rule's value (which starts with `\\`), or equals it
    without the leading `\\` (so `\\powershell.exe` matches both `C:\\...\\powershell.exe` and a
    bare `powershell.exe`).
  - `path_within`: `path_suffix`, or the value contains the rule's value followed by `\\`, or
    starts with it (without its leading `\\`) followed by `\\`. It matches a key or folder and
    everything under it.
- **Field selectors.** For EVTX events a field name selects the payload entries with that
  name (EventData `Data Name=` or a UserData element; an unnamed entry by the last segment of
  its path), and `#N` selects the N-th payload entry (1-based) whatever its name, for logs
  whose values are unnamed. A selector starting with `/` is a JSON pointer into the timeline
  event; non-EVTX rules use pointers (`/event/path` for `$MFT`, `/usn/path/full_path` for USN,
  `/registry/key_path` for hives, `/prefetch/...`, `/lnk/...`, `/pca/...`,
  `/powershell_transcript/...`, `/firewall_log/...`, `/chromium_history/...`, `/firefox_places/...`,
  `/firefox_downloads/...` and `/srum/...` for the other artifacts' bodies, and
  `/source/relative_path` for the file's path in the input, which uses `/`). A field with several
  values holds when any value does.
- **Paths.** `$MFT` and USN paths are volume-rooted (`\\Windows\\Prefetch\\X.pf`). Registry key
  paths have no root name: SOFTWARE keys start `Microsoft\\...`, NTUSER keys `Software\\...`,
  so registry rules use `path_suffix` or `path_within` and match in any hive.

The rule set itself is checked when WLP starts: pivot names and order, unique rule IDs under
their pivot, providers and logs on every EVTX rule, numeric event IDs, conditions on every
non-EVTX rule, path values starting with `\\`, and that every cited reference exists and every
reference is cited.

## Rules
""")
    for pv in RULES["pivots"]:
        rs = by_pivot[pv["name"]]
        p(f"### {pv['title']} (`pivots/{pv['name']}.jsonl`)\n")
        p(f"{pv['summary']}\n")
        p("| Rule | Matches | Fields shown | Sources | Evidence |")
        p("|---|---|---|---|---|")
        for r in rs:
            fields = ", ".join(code(f) for f in r["fields"]) or "none"
            srcs = ", ".join("[%s](#ref-%s)" % (k, k) for k in r["refs"])
            p(
                f"| {code(r['id'])}<br>{esc(r['title'])} | {esc(match_text(r))} | {esc(fields)} | {srcs} | {evidence(r['id'])} |"
            )
        notes = [r for r in rs if r.get("note")]
        if notes:
            p("")
            p("Notes:\n")
            for r in notes:
                p(f"- {code(r['id'])}: {r['note']}")
        p("")

    p(
        """## Verification

Every check below runs on Linux and, in CI, natively on Windows x64 (except the pivot write
failure, which uses a Unix shell file-size limit).

- **Synthetic cases** (`tests/fixtures/pivots/cases.jsonl`, generated by `make_cases.py`
  beside it): %d timeline events, each naming exactly the rules it must match (often none).
  Every rule has at least one true match and at least one look-alike: the same event ID from
  another provider or log (several taken from real records in the pinned benign samples), a
  neighbouring event ID, a near-miss path or value. `tests/pivots.rs` evaluates every case
  with the Rust rules and `tools/verify_pivots.py --cases` with the Python reimplementation,
  and both must give exactly the expected rule set for every case. The cases are also run
  end to end as a timeline (build, read-back, and tampering with a row, a hash, a count or
  a file must each be caught), and a pivot write that fails (a file size limit) must fail the
  run.
- **Public attack samples**: %d EVTX files from
  [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) at commit
  `4ceed2f4706daf601c212a8f91c113dd85349a2c`, pinned by SHA-256 in
  `tests/fixtures/pivot-samples.lock`. Each file's name is its author's label for the technique
  it shows; the test requires the exact number of rows from the rule that label names (the
  Evidence column above), and that the known gaps below still do not match, so a change in
  either direction is noticed. The repository is GPL-3.0 licensed (its `LICENSE.GPL`), so the
  files are not committed here: `scripts/fetch-samples.sh .samples-pivots
  tests/fixtures/pivot-samples.lock` downloads them from that commit and refuses any whose hash
  differs.
- **Benign public samples**: omerbenamram's Application.evtx, system.evtx, windows/types.evtx
  and `$MFT` sample (pinned in `tests/fixtures/samples.lock`) contain events with the same IDs
  as pivot rules from other providers (EventSystem 4625, Winlogon 4104, UserModePowerService 22,
  Kernel-Boot 25, Kernel-General 1). The logon, PowerShell and network pivots must be empty on
  them, and the execution pivot must hold exactly the `$MFT`'s Prefetch files.
- **Public hives**: regipy's NTUSER.DAT and SOFTWARE (pinned in
  `tests/fixtures/registry-samples.lock`) must give exactly their autostart keys and IFEO
  subkeys.
- **Public USN journals**: the tree built from `tests/fixtures/usn-samples.lock` must give
  exactly the SZECHUAN journal's Startup folder records and no other pivot row.
- **Whole sample runs**: CI runs `tools/verify_pivots.py` on the full runs over every pinned
  EVTX, `$MFT`, USN and registry sample, so every row of those runs is recomputed independently.
- **Determinism**: the pivot files are part of the byte-for-byte comparison of repeated runs
  and of the Linux and Windows runs.

Rules with no labelled public sample, which rest on the synthetic cases and the cited
documentation (some of them still produce rows in the sample runs, recomputed by the checker): %s.
"""
        % (len(CASES), len({f for f, _, _ in EAS_EXPECT} | {f for f, _, _ in EAS_GAPS}), ", ".join(code(x) for x in synthetic_only))
    )

    p("## Known gaps\n")
    p("Public samples whose technique the rules do not see (checked to stay unmatched, so a fix updates this list):\n")
    for f, r, why in EAS_GAPS:
        p(f"- {f}: {code(r)} does not match; {why}.")
    p(
        """
Other limits, by choice or for lack of a public source WLP could verify:

- Named pipes `\\PIPE\\svcctl` (remote service control) and `\\PIPE\\atsvc` (remote task
  scheduling) on `IPC$` have no rule: the Microsoft protocol pages that would name them could
  not be read to verify them. Remote services and tasks are still seen through 7045, 4697,
  4698 and TaskScheduler 106 on the destination.
- `wsmprovhost.exe` (the PowerShell Remoting host process) has no rule: no Microsoft page that
  could be read names it. PowerShell Remoting is still seen through the WinRM log and script
  block logging.
- Task files under `System32\\Tasks` have no `$MFT` or USN rule, for the same reason.
- The Windows PowerShell log's event IDs (400, 403, 600, 800) are not used: no public source
  read for this work defines them, so `powershell.classic_log` takes every event of that log.
- `lateral_movement.rdp_session`: the UserData element names (`User`, `SessionID`, `Address`)
  are those the references describe; no pinned sample holds these events. Missing names only
  leave `fields` empty; the row still matches by provider, log and event ID.
- `PowerShellCore` is taken as the provider and log name of PowerShell 7's events from
  Microsoft's PowerShell 7 logging page; no pinned sample holds PowerShell 7 events.
- Security 4688 records from Windows 7 / Server 2008 R2 have no `ParentProcessName`, so the
  WMI and WinRS child-process rules cannot match them.
- Rules match by provider, log, event ID and simple string tests on decoded values. Renamed
  binaries, renamed services and pipes, and values hidden in encoded command lines are not
  seen.
"""
    )

    p("## References\n")
    p("Each reference was read for this work; *Used for* says what each rule takes from it.\n")
    for k, v in refs.items():
        users = [r["id"] for r in rules if k in r["refs"]]
        p(f'<a id="ref-{k}"></a>**{k}**: [{v["title"]}]({v["url"]})  ')
        p(f"Used for: {v['used_for']}  ")
        p(f"Cited by: {', '.join(code(u) for u in users)}\n")

    p(
        """## Changing the rules

1. Edit `src/pivots/rules.json`; give every new rule at least one reference that was read and
   says what the rule relies on, and bump `version`.
2. Add true matches and look-alikes for it to `tests/fixtures/pivots/make_cases.py`, then
   regenerate: `python3 -I tests/fixtures/pivots/make_cases.py > tests/fixtures/pivots/cases.jsonl`.
3. Regenerate this file: `python3 -I tools/gen_pivot_docs.py > docs/pivots.md`.
4. Run `cargo test` (the cases, docs and rule set checks) and the sample tests
   (`cargo test -- --include-ignored` with the samples fetched), and update the expectations in
   `tests/pivots.rs` only for a change the new rule explains."""
    )
    # bytes, so the output is UTF-8 with \n line ends on every platform
    sys.stdout.buffer.write(("\n".join(w) + "\n").encode("utf-8"))


main()
