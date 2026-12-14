# pounce: the Forensicat collector

`pounce` is the collector half of Forensicat. It copies a Windows host's
artifacts into one compressed, hashed collection that `wlp` reads directly.
This is phase 1: the Windows target lists, a manifest with a SHA-256 for every
file, a chain-of-custody log, a detached run with a status file, and verify.
The collection format is in [collection-format.md](collection-format.md).

Not in phase 1, on purpose: deduplication, the clock check, the fast priority
mode, memory acquisition, Linux collection, upload, encryption and chunked
parts. The design doc has the plan for each.

## Running it

Run it as administrator or SYSTEM. With no options it collects the
`standard` profile into the folder `pounce.exe` sits in, detached:

```
pounce.exe --profile standard --sensitive exclude --case IR-123 --operator brenda
```

It prints the run name, the collector's process ID, the status file and the
log, waits up to three seconds for the collector to report that it started,
and exits 0. The collector carries on in the background and writes:

```
pounce_<HOST>_<yyyymmddThhmmssZ>.tar.zst            the collection
pounce_<HOST>_<yyyymmddThhmmssZ>.manifest.json      the manifest (a copy is inside)
pounce_<HOST>_<yyyymmddThhmmssZ>.status.json        progress, then the result
pounce_<HOST>_<yyyymmddThhmmssZ>.log                the chain-of-custody log
```

`pounce status [file-or-folder]` prints the newest status file in a folder
(default: pounce's own) and returns 0 complete, 3 complete with partial or
failed files, 5 still running, 1 failed or interrupted. A run whose state says
running but whose process is gone is reported as interrupted, with the
segments that were written whole before it stopped.

`pounce verify <collection>` checks a collection against its manifest and
prints the result as JSON: 0 intact and complete, 3 intact with files the
collector recorded as partial or failed, 2 not intact. `wlp verify` runs the
same check.

`--foreground` runs the collection in the calling process instead, which is
what a test or a script that waits for the result wants.

### Options

| Option | Meaning |
|---|---|
| `--profile quick\|standard\|full` | What to take. With the built-in list: quick 34 targets, standard 147, full 153 (`pounce targets --profile <p> --sensitive include` lists them). |
| `--sensitive include\|exclude` | Required whenever the profile selects a target marked sensitive (credentials, private keys, DPAPI material). There is no default yet; that decision is still open. Without it pounce stops with exit 64 and names the targets. |
| `--compression zstd\|xz` | zstd level 3 (default) or xz preset 9 extreme. |
| `--case`, `--operator` | Written to the manifest and the log. |
| `--include <group>` | Add an opt-in group: `search_index`, `browser_cache`, `recall_images`. The full profile includes them. |
| `--skip <group>` | Leave out `windows_old` or `credential_hives`. |
| `--targets <file.yaml>` | Add targets, or replace built-in ones with the same `id`. |
| `--out <dir>` | Where the collection goes. If it is on the volume being collected, the manifest and log say so. |
| `--no-vss` | Read the live volume without a snapshot. Locked files fail and hives fall back to `reg save`. |
| `--source <dir\|ntfs-image>`, `--volume X:` | Read a copied tree or an NTFS image instead of this host. No commands run and no snapshot is taken. Used by the tests. |

`pounce targets [same options]` prints every target with `take`, `skip` and
the reason, or `ask` for a sensitive target when `--sensitive` is missing.

## How a live run reads the host

1. Checks it is elevated, enables `SeBackupPrivilege`, and lowers its own I/O
   and CPU priority (`PROCESS_MODE_BACKGROUND_BEGIN`).
2. Creates a shadow copy of the system volume with `Win32_ShadowCopy.Create`
   (context `ClientAccessible`) and reads files from its device path with
   backup semantics. If the snapshot cannot be made, it reads the live volume
   and the log and manifest say so.
3. Reads `$MFT`, `$Boot`, `$LogFile` and `$UsnJrnl:$J` / `$Max` from the same
   snapshot through the raw device with the `sootmark-disk` NTFS reader, since
   those cannot be opened through the file API.
4. Finds user profiles from the registry's `ProfileList` (skipping the
   service accounts), and the hives loaded under `HKEY_USERS` for per-user
   commands.
5. Runs the network and live-state commands from `System32` with a timeout
   (300 seconds unless the target says otherwise). Output goes to one text
   file per target; a non-zero exit code or a timeout is recorded.
6. Deletes the snapshot and checks it is gone.

It does not follow junctions or symbolic links, and it does not open cloud
placeholder files (OneDrive files whose content is not on the disk), because
reading one would download it. Those are recorded as skipped.

Every file goes into the collection as it is read, with its SHA-256, size,
times, attributes and where it came from (`snapshot`, `live`, `raw`). A file
that could not be read whole is stored with what was read and marked
partial; one that could not be opened is marked failed. Neither stops the
run.

## Targets

The built-in list is `crates/pounce/targets/windows.yaml`, compiled into the
binary. Every target names its `upstream`: the list it was ported from and
the commit. Keys:

| Key | Meaning |
|---|---|
| `id`, `description` | Name (`phase.what`) and a sentence. |
| `upstream` | Where it was ported from, with the commit. |
| `phase` | The run phase it belongs to; phases run in a fixed order, credential hives last. |
| `scope` | `system`, `user` (each profile), `windows_old`, `windows_old_user`, `host` (commands). |
| `kind` | `file`, `dir`, `ntfs_metadata`, `listing`, `command`, `recycle_bin`. |
| `path`, `items`, `roots` | What to match. `*` and `?` match within one path component and `{a,b}` is an alternation within one component (an alternation containing `/` is refused; use `items`). |
| `dest` | Where it goes in the collection. |
| `exclude` | Globs left out of a `dir` target. |
| `sidecars` | `hive_logs` (`.LOG`, `.LOG1`, `.LOG2`) or `sqlite` (`-wal`, `-shm`, `-journal`, 512 MiB at most each). |
| `max_file_bytes`, `cap_bytes`, `listing_dest` | Size limits; a Recycle Bin over `cap_bytes` keeps its `$I` records and a listing instead. |
| `profiles`, `opt_in`, `unless_included`, `skip_option` | Selection, as above. |
| `sensitive` | Holds secrets; runs only with `--sensitive include`. Five targets carry it: `userdata.credentials`, `userdata.dpapi`, `userdata.ssh`, `userdata.cloud_cli_dirs`, `userdata.credential_files`. |
| `fallback_reg_save` | On a live run, `reg save` this key when the hive file could not be copied. |
| `depth`, `list_matches` | Listing depth, and whether to list the matches rather than their content. |
| `exe`, `runs`, `runs_per_sid`, `capture_file`, `timeout_secs` | Commands: the program in `System32`, its argument lists, lists repeated for each loaded user hive, and whether it writes `{outfile}` itself. |

Placeholders are listed at the top of `windows.yaml`.

## Port status

The list was ported from `Invoke-DFIRCollector.ps1` 1.34.0 in the DFIR
repository. The scripts there are unchanged. Same artifacts, same collection
paths (`01_FileSystem` to `10_WindowsOld`), same order. Not ported, or done
differently:

- **Live data the script gathers with PowerShell cmdlets or WMI**: processes
  with command lines, loaded modules, live services, WMI event subscriptions,
  Defender status and exclusions, hotfixes, installed software, environment
  variables, clipboard, named pipes, the shadow copy list, the
  `_COLLECTION_CONTEXT` summary and the Autoruns run. These need their own
  readers in Rust rather than a shell, so they are a later step. The
  `System32` command targets (ipconfig, netstat, arp, DNS cache, routes,
  firewall, Wi-Fi profiles, sessions, shares, tasks, local users and groups
  and the rest) are ported.
- **Memory**: not in phase 1.
- **`11_OtherVolumes`** and the script's `ParseEventLogs` step: not ported.
- **`collection_metadata.json`**: replaced by the manifest.
- **The BAM/DAM text fallback**: not ported; the hives are collected.
- **Command output encoding**: stored as the program wrote it. The script
  re-encodes it as UTF-8 with a BOM.
- **`reg save` for SOFTWARE and DEFAULT**: the script saves these with
  `reg save` first. pounce copies them from the snapshot with their logs and
  uses `reg save` only when the copy fails.
- **Free-space check before starting, 7-Zip compression, `pounce.toml`, a
  cleanup option**: not in phase 1.
- **Listings**: one set of columns for every listing (`FullName`,
  `Attributes`, `Length`, `CreationTimeUtc`, `LastWriteTimeUtc`,
  `LastAccessTimeUtc`), where the script used different columns for a few.
- **`$UsnJrnl:$J`** is stored at its full logical size, with the sparse
  start as zeros, the way a file copy of it reads.

## Checks

What the tests show, and on what:

- `crates/forensicat-core/tests/roundtrip.rs`: collections in both codecs
  verify; GNU tar and Python's `tarfile` list and extract them; a header for a
  9 GiB file with a name over 100 characters reads back in GNU tar; every
  kind of damage is caught.
- `crates/pounce/tests/collect.rs`: the built-in list parses and every target
  names its upstream; sensitive targets need an explicit choice; a synthetic
  profile tree collected with the standard profile lands at the expected
  paths with the expected hashes, verifies, and lists with `zstd -dc | tar
  -t`; a detached run reports through its status file; and, with
  `FCAT_NTFS_IMAGE` pointing at an NTFS image, `$MFT`, `$LogFile` and `$Boot`
  are byte-identical to Sleuth Kit's `icat` of inodes 0, 2 and 7.
- `tests/collection.rs` (wlp): a collection gives the same outputs as the
  folder it unpacks to; recorded problems and damage are reported.

On Windows, the CI workflow `collector.yml` runs on GitHub's Windows Server
2025 runner: `selftest-vss`, a live `standard` collection with a shadow copy
(the first one took 674 files and read 5.7 GB, all complete, verified, with
the snapshot removed afterwards), `wlp.exe` on that collection, and a
detached run. What has not run: the two field tests below, which need a real
Windows 10 or 11 machine and Falcon RTR.

During a long read, such as a large `$MFT` under xz, the status file names
the file being read (`file`) and moves `bytes_read` every two seconds or so.

## Field tests

Two things in the design could only be settled on real systems. Both are
prepared; neither has been run.

### 1. Detached run under Falcon RTR

Question: does the detached collector keep running after the RTR command
returns and after the session closes?

On the RTR console (Windows host), with `pounce.exe` uploaded to the cloud
file store:

```
mkdir C:\Windows\Temp\pounce
cd C:\Windows\Temp\pounce
put "pounce.exe"
runscript -Raw=```& 'C:\Windows\Temp\pounce\pounce.exe' --profile quick --sensitive exclude --case RTR-TEST``` -Timeout=120
```

Expect the four lines (run, pid, status, log) and `state Running`. Then:

```
runscript -Raw=```& 'C:\Windows\Temp\pounce\pounce.exe' status 'C:\Windows\Temp\pounce'``` -Timeout=60
```

Close the RTR session. Wait a few minutes, open a new session, and run the
status command again. A pass is `"state": "complete"` (or
`complete_with_problems`) and exit 0 or 3. Then fetch the results (`get` is
limited to 4 GB a file):

```
get "C:\Windows\Temp\pounce\pounce_<HOST>_<time>.tar.zst"
get "C:\Windows\Temp\pounce\pounce_<HOST>_<time>.manifest.json"
get "C:\Windows\Temp\pounce\pounce_<HOST>_<time>.log"
```

and run `wlp verify` on the collection. If the status says interrupted,
the detach does not survive RTR, and the log shows how far it got. If the
launcher could not break away from RTR's job object, the status file and the
log have a line saying it retried without `CREATE_BREAKAWAY_FROM_JOB`; that
line matters for the result either way. On GitHub's Windows runner the
breakaway is refused ("Access is denied") and the run carries on inside the
runner's job, so the same may happen under RTR; whether RTR then ends the
job when the command returns is what this test finds out.

The RTR commands follow UAC's published RTR instructions for `put`,
`runscript -Raw` and `get`, and its note that RTR sessions time out after ten
minutes: <https://tclahr.github.io/uac-docs/using_uac_with_cs_falcon_rtr/>.

### 2. Reading a live snapshot through the raw device

Question: on a real Windows 10 or 11 install, do `sootmark-disk` reads of the
snapshot device agree with file API reads of the same snapshot?

In an elevated PowerShell:

```
.\pounce.exe selftest-vss --out .\selftest
```

It creates a snapshot of the system drive, reads `$MFT`, `$Boot`, `$LogFile`
and the USN journal raw, reads SYSTEM, SOFTWARE, SAM, SECURITY, the System,
Security and Application event logs and `hosts` both raw and through the file
API, compares the hashes, deletes the snapshot and checks it is gone. It
prints JSON ending in `"result": "pass"` or `"FAIL"` and writes it to
`selftest\selftest-vss.json`. The timings in it are the first real numbers
for snapshot creation and raw reads.
