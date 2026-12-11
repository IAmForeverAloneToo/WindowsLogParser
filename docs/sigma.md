# Sigma rules

`wlp timeline <input> --out <dir> --sigma <rules>` runs Sigma rules over the Windows event log
records of the timeline it has just written. `--sigma` names a rule file or a directory (read
recursively, `*.yml` and `*.yaml`, directory links not followed) and can be given more than once.
The rules are the user's: WLP ships none and downloads none. Without `--sigma` nothing on this
page happens and no output changes.

A hit is an event a rule selected. It is a lead for an analyst to read, not a verdict: most
SigmaHQ rules describe activity that is also done legitimately, and a rule's own
`falsepositives` list says by whom.

## What a run writes

- `sigma/hits.jsonl`, one row per (rule, event) match, in timeline order (schema
  `wlp.sigma.hit/1`):

  | Field | Meaning |
  |---|---|
  | `rule` | `id`, `title`, `level`, `status`, `tags` as the rule gives them, and `path` and `doc` (which rule document, see below) |
  | `branch` | which log source mapping selected the event: `sysmon`, `security_4688`, `security_4689`, `powershell`, `channel` or `any_windows_event` (see [Log sources](#log-sources)) |
  | `timeline_line`, `timeline_line_sha256` | the 1-based line in `timeline.jsonl` and the SHA-256 of its bytes |
  | `time`, `source`, `locator` | copied from that timeline line: the event time, source ID, relative path, artifact, and the record's place in the file |
  | `summary` | provider, channel, event ID, record ID and computer |

  The event itself is the timeline line. A rule matches an event at most once.
- `sigma/rules.jsonl`, one row per rule document, in the order read (schema
  `wlp.sigma.rule/1`): `path` (the `--sigma` argument as given, with `\` written `/`, then the
  path below it for a directory), `doc` (the document number in a file that holds several,
  separated by `---`), the file's SHA-256, `id`, `title`, `kind` (`rule`, `correlation` or
  `filter`), `level`, `status`, `logsource`, the **disposition**, `reasons`, `notes`,
  `branches`, `matches` and `candidates`. Every rule document is listed, whatever happened to it.

  | Disposition | Meaning |
  |---|---|
  | `evaluated` | the rule ran over every event its log source selects |
  | `unsupported` | valid Sigma that WLP does not evaluate; `reasons` says what (below) |
  | `invalid` | not valid Sigma, unreadable, not UTF-8, or not YAML; `reasons` says where |
  | `not_applicable` | `logsource.product` is not `windows`, or names no product: WLP holds no such events |

  `candidates` counts the events the rule's log source selected. A rule with 0 candidates had
  nothing to look at, so its 0 matches say nothing about whether the activity happened.
  `notes` records anything that narrowed a rule without stopping it, such as one branch left
  out (a `process_creation` rule that names a field the 4688 event cannot express still runs
  on Sysmon event 1).
- `report.md` gains a **Sigma rules** section: rule documents per disposition, how many
  evaluated rules had candidates, the reasons rules were not evaluated, and the rules with hits
  by level.
- `manifest.json` gains `sigma` (the rule arguments, file and document counts, a SHA-256 over
  every rule file's path and hash, counts per disposition, events evaluated, hits) and
  `verification.sigma_readback`.

Before the manifest is written, both files are read back from disk and reconciled: every hit
names a timeline line that exists, with the same SHA-256, time, source and locator; rows are in
timeline order; each rule's hits on disk equal its `matches`; and both files' line counts and
hashes equal what was written. The timeline itself is hashed as Sigma reads it and must equal
what was written.

Exit status: an `invalid` rule document makes the run exit 3 (outputs complete and valid), as an
input problem does; a `--sigma` path that cannot be read at all stops the run before it starts
(exit 64, nothing written). `unsupported` and `not_applicable` do not change the exit status.

## Which events

Sigma rules run on Windows event log records only (timeline events whose artifact is `evtx`).
Sigma's Windows log sources are event log channels and Sysmon events, and SigmaHQ's rules are
written against their fields; the other artifacts WLP reads (registry values, Prefetch, LNK,
browser history, SRUM, the USN journal, `$MFT`) have no Sigma log source, and fitting them to one
would be WLP's invention, not the rule author's. They stay in the timeline and in the analyst
pivots ([pivots.md](pivots.md)).

## Fields

Field names follow the Sigma specification 2.1.0,
[Field Usage](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/specification/sigma-rules-specification.md#field-usage),
item 3:

- a `System` element is the field of its element name (`EventID`, `Channel`, `Computer`), and
  each of its attributes is the element and attribute names joined with `_` (`Provider_Name`,
  `Execution_ProcessID`, `Security_UserID`);
- an `EventData/Data` value is the field its `Name` attribute names;
- an `EventData/Data` value without a name is the field `Data` (several stay separate values),
  which is how SigmaHQ's rules for classic application logs (MSSQL, ESENT, MsiInstaller) address
  them;
- any other `EventData` or `UserData` leaf is the field of its element name (event 1102's
  `UserData/LogFileCleared/SubjectUserName` is `SubjectUserName`).

Field names are matched without regard to case, as pySigma's SQLite backend does through SQLite
column names. A field with several values matches when any value does.

## Matching

WLP implements the Sigma rules specification 2.1.0 and its
[modifiers appendix](https://github.com/SigmaHQ/sigma-specification/blob/ba9251aa834b11a70dbf80836b453dba99c5159e/specification/sigma-appendix-modifiers.md),
and follows [pySigma](https://github.com/SigmaHQ/pySigma) 2.4.0 where the specification leaves
a choice to the backend, because pySigma is SigmaHQ's reference implementation and the
converter behind Zircolite and most SIEM backends.

- **Values** are compared as text without regard to case (Unicode case folding; see
  [What is not verified](#what-is-not-verified)). `*` and `?` are wildcards; `\*`, `\?` and
  `\\` are the literal characters, and any other backslash is literal (specification,
  "String Wildcard" and "Escape Character"). A list of values is OR; a map of fields is AND;
  `|all` makes a list AND. A number in a rule matches the same digits as text, so `EventID: 4624`
  matches the record's `4624`.
- **Keywords** (a list or value without a field) match anywhere in any field value of the event.
- **`null`** matches when the field is absent; `''` matches an empty value. This is what
  pySigma's SQLite backend generates (`IS NULL`), and what Chainsaw does; an
  event log record that has the element with no text has an empty value, not a null one.
- **`|exists: true|false`** tests whether the field is present.
- **`not`** of a condition on a field the event lacks is true: `selection and not filter` keeps
  an event that has no field for the filter to test. pySigma's SQLite backend wraps every `not`
  in `COALESCE(..., 0)` for this; Chainsaw differs ([below](#verification)).
- **Conditions**: `and`, `or`, `not`, parentheses, `1 of x*`, `any of x*`, `all of x*`,
  `1 of them`, `all of them`, with pySigma's precedence (`or` < `and` < `not` < `x of` <
  parentheses) and lowercase keywords. As in pySigma, a pattern that does not start with `_`
  never selects an identifier that does. A list of conditions is OR.

| Modifier | Status |
|---|---|
| `contains`, `startswith`, `endswith`, `all`, `cased`, `exists`, `neq` | supported (`neq` is "not equal", true for an absent field, as in pySigma) |
| `re` with `i`, `m`, `s` | supported, with Rust's `regex` crate: a pattern the crate does not accept (look-around, back-references, or any other error) makes the rule `unsupported` rather than silently different |
| `base64`, `base64offset`, `utf16le`/`wide`, `utf16be`, `utf16`, `windash` | supported; the generated values were checked against pySigma 2.4.0's for the same input (unit tests in `src/sigma/value.rs`) |
| `cidr` | supported, IPv4 and IPv6 |
| `lt`, `lte`, `gt`, `gte` | supported (numeric) |
| `fieldref` | supported, with `contains`, `startswith`, `endswith`; the referenced field is mapped like any field |
| `expand` | **unsupported**: placeholders need values WLP is not given |
| `minute`, `hour`, `day`, `week`, `month`, `year` | **unsupported** |
| anything else | the rule is `invalid` |

Also `unsupported`: correlation rules (`correlation:`), Sigma filters (`filter:`),
`action: global` collections, Sigma 1 aggregations (`condition: ... | count() ...`) and `near`.
A `timeframe` in `detection` is Sigma 1 aggregation syntax; it is noted and ignored.

## Log sources

A rule's `logsource` decides which events it reads. WLP uses SigmaHQ's own pipelines, pinned:
[pySigma 2.4.0](https://pypi.org/project/pySigma/2.4.0/) `windows_logsource_mapping`
(service to channel, as the `windows-logsources` pipeline uses it),
[pySigma-pipeline-sysmon 3.0.0](https://github.com/SigmaHQ/pySigma-pipeline-sysmon/blob/ea8dabdc6fb802ccdfbee84dfe4ff205baa35707/sigma/pipelines/sysmon/sysmon.py)
(category to Sysmon event ID) and
[pySigma-pipeline-windows 3.0.0](https://github.com/SigmaHQ/pySigma-pipeline-windows/blob/aa9aae2d2fe40090bc66dc61777823ffa28af97f/sigma/pipelines/windows/windows.py)
(PowerShell categories, and the `windows-audit` pipeline for Security events 4688 and 4689).
The tables are in `src/sigma/logsource.rs`.

- `service` selects its channels (`security`: `Security`; `sysmon`:
  `Microsoft-Windows-Sysmon/Operational`; 47 more). A service with no mapping makes the rule
  `unsupported`.
- `category` on Sysmon selects the Sysmon channel and event IDs (`process_creation`: 1,
  `network_connection`: 3, `registry_event`: 12, 13 and 14, ...). `registry_add` adds
  `EventType: CreateKey` and `registry_delete` adds `EventType: DeleteKey` or `DeleteValue`, as
  the Sysmon pipeline does.
- `process_creation` also runs on Security event 4688 and `process_termination` on 4689, with
  the windows-audit field renames: `Image` is `NewProcessName` (4688) or `ProcessName` (4689),
  `ParentImage` is `ParentProcessName`, `LogonId` is `SubjectLogonId`, `Details` is `NewValue`;
  `User` is tested against `TargetUserName` and `TargetDomainName` (a value `*\name` against the
  name, `domain\*` against the domain, any other value with a backslash refuses the branch, as the
  pipeline does); `IntegrityLevel` is translated to the `MandatoryLabel` SID. Fields the pipeline
  refuses (on 4689: `ProcessGuid`, `ProcessId`, `User`) refuse that branch, and the rule still
  runs on Sysmon. Other Sysmon field names stay as they are on 4688, as the pipeline leaves them.
- `ps_module`, `ps_script` select PowerShell 4103 and 4104; `ps_classic_start`,
  `ps_classic_provider_start`, `ps_classic_script` select Windows PowerShell 400, 600, 800.
- `file_access` and `file_rename` are ETW providers (Microsoft-Windows-Kernel-File), not event
  log channels: `unsupported`. So is any other category no pipeline maps (`antivirus`,
  `webserver`, ...).
- A `logsource` with `product: windows` and neither category nor service reads every Windows
  event log record.

The windows-audit pipeline also maps registry categories to Security event 4657, comparing
`OperationType` with English text; the records WLP reads carry the message-table reference
(`%%1905`), so that branch is left out rather than run against a value it can never equal.

## Verification

The comparison runs in CI (job `sigma-reference`) and locally with
`tools/sigma-eval/run-references.sh <wlp> <work-dir>`. It is pinned throughout:

| What | Version | Pin |
|---|---|---|
| Event logs | [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), 278 files, 37,364 records | commit `4ceed2f4706daf601c212a8f91c113dd85349a2c`; SHA-256 per file in `tests/fixtures/sigma-samples.lock` |
| Rules | [SigmaHQ](https://github.com/SigmaHQ/sigma) `r2026-07-01`: `rules`, `rules-threat-hunting`, `rules-emerging-threats`, `rules-dfir`, `rules-compliance`, `rules-placeholder` (3,769 documents) | commit `552f3fee420ef232a8e5790c4fae591847e32347` |
| [Zircolite](https://github.com/wagga40/Zircolite) | v4.10.2, with pySigma 2.4.0, pySigma-backend-sqlite 2.3.0, both pipelines 3.0.0 | commit `c392a005c786950f7b1d4b2dffa396820c5df4c1`; packages in `tools/sigma-eval/requirements-zircolite.txt` |
| [Chainsaw](https://github.com/WithSecureLabs/chainsaw) | v2.18.1 (tau-engine 1.16.1), `mappings/sigma-event-logs-all.yml` | release SHA-256 `903c993d...f901`, source commit `a9501263afe05c6ecc7bb9d04e492f9492dfadb4` |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | v4.5.2 and the converted Sigma rules in its release zip (4,824 documents) | release SHA-256 `2e8b61c3...680f`, source commit `53b2985fa269a231bbb7c7019322474dcfb886c4` |

None of these is shipped with WLP or committed here: the samples are GPL-3.0, SigmaHQ's rules
are under the Detection Rule License 1.1, Zircolite is LGPL-3.0, Chainsaw GPL-3.0, Hayabusa's
release RPL-1.5. They are downloaded and checked by hash when the comparison runs.

A hit is keyed by (rule ID, EVTX file name, record ID), counted with multiplicity (one file is
present twice in the samples). `tools/sigma-eval/compare.py` fails on any difference that is not
listed in `tests/fixtures/sigma-expected-differences.json`, and on any listed difference whose
count moves. Results on 2026-12-11:

**Zircolite (pySigma), SigmaHQ rules: 1,545 hits each, all 1,545 the same.** Zircolite runs
once with the `sysmon` and `windows-logsources` pipelines and once with `windows-audit` and
`windows-logsources`; the second run is used for the two categories that pipeline maps
(`process_creation`, `process_termination`), because it leaves every other category with no log
source condition at all. WLP evaluated 2,834 rule documents, reported 27 unsupported (15 ETW
categories, 2 unmapped services, 10 `expand`), 908 not applicable and 0 invalid. Two
differences found on the way were WLP's and are fixed: a `fieldref` target was not renamed on
the 4688 branch (pySigma renames it), and `null` matched an empty value (pySigma, Chainsaw and
Zircolite's data model treat only an absent field as null).

**Chainsaw, SigmaHQ rules: 1,252 hits in common, 293 only WLP (24 rules), 46 only Chainsaw (2
rules).** Each rule's cause, checked against Chainsaw's source and mapping file:

- Chainsaw does not load the rule (`chainsaw lint`: unsupported modifiers `fieldref`, `cidr`):
  4 rules, 92 hits. One rule title is in the mapping's exclusion list: 14 hits.
- tau-engine evaluates `not` of a missing field as false
  ([`solver.rs`, `Expression::Negate`](https://github.com/WithSecureLabs/tau-engine/blob/0dea380c53f96f498511990a1cd500e8249d2561/src/solver.rs#L701-L709)),
  so a filter on a field the record lacks (older Sysmon records have no `SourceParentImage` or
  `SourceUser`) or that the mapping file does not list (`FilterOrigin`, `IpPort`) drops the hit:
  4 rules, 114 hits.
- Fields the mapping file does not list (`ObjectDN`, `TaskContentNew`), and `Provider_Name`,
  which it maps to `Event.System.Provider` while its documents carry the name in
  `Provider_attributes.Name`: 7 rules, 35 hits.
- Chainsaw selects `service: security` by provider Microsoft-Windows-Security-Auditing; event
  1102 in the Security log comes from Microsoft-Windows-Eventlog: 1 rule, 24 hits.
- Chainsaw runs `process_creation` rules on 4688 without the windows-audit renames: 4 rules, 4
  hits. Its documents carry Sysmon's `Initiated` as a JSON boolean, which `'true'` does not
  match: 3 rules, 10 hits.
- Only Chainsaw: `registry_delete` without the `EventType` condition (24 CreateKey records), and
  a `product: linux` rule applied to Sysmon event 11 because Chainsaw selects by category alone
  (22 records).

**Hayabusa, on Hayabusa's converted rules (WLP run on the same rule files): 2,001 hits in
common, 1 only WLP, 35 only Hayabusa (7 rules), and 8 aggregation alerts.** Hayabusa ships its
own conversion of SigmaHQ's rules (with new IDs, the channel and event ID written into each
rule, and 4688 variants with renamed fields), so WLP was run on those files rather than comparing
different rule sets.

- Hayabusa trims trailing whitespace from event values
  ([`utils.rs`, `value_to_string`](https://github.com/Yamato-Security/hayabusa/blob/53b2985fa269a231bbb7c7019322474dcfb886c4/src/detections/utils.rs#L99-L112));
  two 4624 records carry `LogonProcessName` `NtLmSsp ` with a trailing space: 2 hits.
- The converted `registry_delete` rule has no `EventType` condition; WLP adds the Sysmon
  pipeline's: 24 hits.
- The converter retargets a `network_connection` rule to Security event 5156; no pySigma pipeline
  maps that category to 5156: 2 hits.
- `category: antivirus` has no pipeline mapping, so WLP reports those 4 rules unsupported: 7
  hits.
- Only WLP: the converted 4688 rule renamed `Image` but not its `fieldref: ParentImage`, so
  Hayabusa compares with a field 4688 lacks; Zircolite reports the same record WLP does.
- 8 alerts from 3 Sigma 1 aggregation (`| count()`) rules, which WLP reports unsupported.

So every difference is either a documented choice of the other tool, a rule the other tool did
not load, or a rule WLP reports as unsupported; none is a hit WLP missed or added under the
pySigma semantics it follows.

The crate tests cover the parts the comparison cannot isolate: escapes and wildcards, base64 and
base64offset (vectors from RFC 4648 and from pySigma 2.4.0), `windash`, `cidr`, numeric
comparisons, the condition grammar and precedence, the log source branches and 4688 field
handling, field naming on timeline events, dispositions and outputs (`tests/sigma.rs`), and, on
the pinned samples, rules whose hits the test counts from the timeline independently, with
byte-identical output for 1 and 4 workers.

## Cost

On the pinned samples (278 files, 37,364 records) with the 3,769 SigmaHQ rule documents, on a
4-CPU Linux x86_64 machine: 12.2 s and 155 MiB peak RSS, against 7.2 s and 98 MiB for the same
run without `--sigma` (`tools/peak_rss.py`). The rules are evaluated in one pass over the
finished timeline, on one thread, after the timeline is verified; only the rules whose log source
can select an event's channel are tried on it.

## Why WLP evaluates rules itself

[sigma-rust](https://github.com/jopohl/sigma-rust) 0.7.0 (MIT/Apache-2.0) was evaluated as the
engine and not used: it compares typed values (an integer 42 is not the text `"42"`, while every
event log value WLP holds is text), it has no log source mapping, and it has no correlation
support, so WLP would have needed the mapping, the field translation and a value conversion
around it anyway. The YAML reader is `yaml-rust2` 0.13.2 (YAML 1.2, rejects duplicate keys) and
regular expressions use the `regex` crate.

## What is not verified

- **Unicode case.** WLP folds case with Unicode rules; SQLite's `LIKE` and `NOCASE`, which
  pySigma's SQLite backend uses, fold ASCII letters only. A rule value with non-ASCII letters can
  therefore match more in WLP than in Zircolite. The pinned comparison agrees on every hit, so no
  rule and record pair in it depends on this; it is not otherwise tested against a reference.
- **Regular expressions.** Rust's `regex` and Python's `re` (pySigma) differ in details beyond
  look-around and back-references (which WLP refuses); the SigmaHQ `re` rules that fired on the
  samples agree.
- **Logs not in the samples.** The samples are mostly Sysmon and Security, with some
  PowerShell, System and Application logs; mappings for channels absent from them are checked
  against the pipeline source only.
- **Correlations, aggregations, `expand` and time modifiers** are not evaluated at all.
