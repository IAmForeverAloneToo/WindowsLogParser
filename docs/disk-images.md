# Disk images and Volume Shadow Copies

`wlp timeline` also takes an already acquired disk image. It finds the partitions, reads every NTFS,
FAT and exFAT volume in place, and decodes the same artifacts it decodes in a collected folder.
Each NTFS volume's Volume Shadow Copies are read too, each as a separate evidence instance.

```
wlp timeline HOST.E01 --out case-out                 # E01 (+ .E02 ...), found beside it
wlp timeline HOST.vhdx --out case-out --no-vss       # the live volumes only
wlp timeline HOST.raw --out case-out --image-files all
```

WLP never opens a live disk, a live volume or a live shadow copy: device and shadow copy paths
(`\\.\PhysicalDrive0`, `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1`, `/dev/sda`) are refused
before anything is read (exit status 64, nothing written), as for any input. An image file is opened
read-only and never written.

## Formats

| Layer | Read | Library (exact version pinned in `Cargo.toml`) |
|---|---|---|
| Container | E01 (EnCase / EWF, one or more segments `.E01`, `.E02`, ...) | sootmark-ewf 0.1.3 |
| | raw (`.raw`, `.dd`, `.img`, `.ima`) and split raw (`.001`, `.002`, ...) | sootmark-disk 0.5.0 |
| | VHD, fixed and dynamic | vhd-core 0.1.4 |
| | VHDX, fixed and dynamic | sootmark-vhdx 0.1.4 |
| | VMDK: monolithic sparse, stream-optimized, split sparse, monolithic flat, and a delta (snapshot) disk on its parents | vmdk-core 0.8.4 |
| Partitions | GPT, MBR (extended partitions included), or none (a volume image) | sootmark-disk 0.5.0 |
| File systems | NTFS (compressed, sparse and resident files, alternate data streams), FAT12/16/32, exFAT | sootmark-disk 0.5.0 |
| Snapshots | Volume Shadow Copies of each NTFS volume | sootmark-vss 0.1.0 |

All are MIT or Apache-2.0. Why these and not the alternatives is measured, not assumed:
[eval/disk-image/README.md](../eval/disk-image/README.md) has the commands and results. In short,
`ewf` 0.4.10 returns a damaged chunk's data without an error where sootmark-ewf refuses it, `ntfs`
0.4.0 returns wrong bytes for LZNT1-compressed files and for `$Boot`, and `vsc-core` 0.2.2 gives a
wrong view of the older of two snapshots; libvshadow-based readers are AGPL or LGPL C libraries.

What is **not** read, and says so:

| Input | What WLP does |
|---|---|
| Ex01 (EWF2) and L01/Lx01 (logical evidence files) | refused before reading (exit 64), with the format named |
| A file with an image extension but no image signature | refused (exit 64) |
| Differencing VHD and VHDX disks | the run completes with one error, `image.unreadable`, naming the format; nothing is read without its parent |
| A VHD whose footer checksum does not match | `image.unreadable` (libvhdi reads such a file, qemu-img and vhd-core do not) |
| A VMDK delta whose parent has a different content ID (`CID`) than the delta's `parentCID` | `image.unreadable`: the parent changed after the delta was made |
| A VMDK descriptor naming an extent or parent outside its own directory | `image.unreadable` (vmdk-core refuses extents itself; WLP checks the parent name too) |
| A VHDX with writes still in its log | read as the blocks stand, with the warning `image.vhdx_pending_log` (the log is not replayed) |
| A BitLocker volume | listed, not read, warning `image.volume_encrypted` |
| A volume with no NTFS, FAT or exFAT file system (ext4, an empty partition) | listed in the report and manifest, not read; `image.no_readable_volume` when nothing in the image can be read |
| A shadow copy catalog that cannot be read | the live volume is still read; warning `image.vss_unreadable` (or `image.vss_problem` for one bad entry) |

## Names and evidence instances

A file's relative path starts with its volume:

| Prefix | Volume |
|---|---|
| `p<N>/` | partition N, in partition table order from 1 (for GPT and MBR) |
| `volume/` | the whole image, when it has no partition table |
| `p<N>-vss<M>/` (`volume-vss<M>/`) | that volume as shadow copy M recorded it, M counted from 1 for the oldest, as libvshadow and Plaso's `image_export` (`vss1`, `vss2`, ...) number them |

An alternate data stream is `<path>:<stream>`, so the USN journal is `p<N>/$Extend/$UsnJrnl:$J` and
the volume's `$MFT` is `p<N>/$MFT`; the journal is paired with that `$MFT` for paths, as in a
collection.

The live volumes' evidence instance is the image's label (`--evidence-instance`, or by default the
image's file name without its extension, so `HOST.E01` is `HOST`). Each shadow copy's is
`<label>@p<N>-vss<M>`: its events are never merged with the live volume's, and a pivot or an export
row says which one it came from. The manifest lists each snapshot with its creation time, store ID,
shadow copy ID and set ID, attributes and originating machine, as recorded in the volume's catalog.

## Which files are read

By default only the files WLP decodes are taken from each volume, chosen by path and name
(`src/image/targets.rs`), case-insensitively:

| Rule | Files |
|---|---|
| `mft` | `$MFT` at the volume root |
| `usn_journal` | `$Extend\$UsnJrnl`, stream `$J` |
| `event_log` | `*.evtx` anywhere |
| `registry` | `NTUSER.DAT`, `UsrClass.dat`, `Amcache.hve` anywhere; `SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `DEFAULT` in a `config` or `RegBack` folder; and the `.LOG`, `.LOG1`, `.LOG2` beside each |
| `prefetch`, `lnk`, `jump_list` | `*.pf`, `*.lnk`, `*.automaticDestinations-ms`, `*.customDestinations-ms` anywhere, and every file in a `CustomDestinations` folder (Explorer's temporary copies; the decoder keeps only those with the custom jump list header and footer) |
| `recycle_bin` | `$Recycle.Bin\<SID>\$I*`, and `INFO2` under `RECYCLER` or `RECYCLED` |
| `pca`, `setupapi`, `firewall_log`, `powershell_transcript` | `PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt`, `PcaGeneralDb1.txt`; `setupapi*.log`; `pfirewall.log*` and `*.log*` in a `Firewall` folder; `PowerShell_transcript.*.txt` |
| `defender_detection_history` | everything under `Windows Defender\Scans\History\Service\DetectionHistory` |
| `browser` | Chromium `History`, `Cookies`, `Web Data`, `Extension Activity` under a `User Data` (or `Opera Software`) folder; Firefox `places.sqlite`, `cookies.sqlite`, `downloads.sqlite` under `Profiles`; with their `-wal`, `-journal` and `-shm` files |
| `srum` | every file in a folder named `sru` (`SRUDB.dat` and its ESE logs) |
| `windows_timeline`, `windows_push_notifications` | `ActivitiesCache.db` under a `ConnectedDevicesPlatform` folder; `wpndatabase.db` in a `Notifications` folder; with their `-wal`, `-journal` and `-shm` files ([windows-sqlite.md](windows-sqlite.md)) |
| `webcache` | `WebCacheV*.dat` and `V01*` files (ESE logs, checkpoint, reserve logs) in a `WebCache` folder ([webcache.md](webcache.md)) |
| `outlook_pst` | `*.pst` and `*.ost` anywhere (Outlook keeps them under `AppData\Local\Microsoft\Outlook` and `Documents\Outlook Files`, but a PST can be saved anywhere). In a folder a store is recognised by its `!BDN` header whatever its name; from an image, a store renamed to another extension is read only with `--image-files all` |
| `etl` | `*.etl` anywhere (the WDI boot and shutdown traces, ReadyBoot's beside Prefetch, Windows Error Reporting's, and any an administrator or a tool recorded, see [etl.md](etl.md)). In a folder a trace is recognised by its buffer header whatever its name; from an image, a trace renamed to another extension is read only with `--image-files all` |

A selected file is then checked by content exactly as in a folder, so a file that only has the
right name is `unsupported`. `--image-files all` takes every allocated file and stream instead
(every one is hashed into the manifest; only decodable ones add events). The manifest's
`input.listing` gives, per volume, the files listed, the files selected and the count per rule.
A decoder added later needs a rule here to be read from images.

Deleted files and slack are not carved; the snapshots are where earlier versions of files come from.

## How files are read

- **One volume listing at a time.** At the start every volume is listed in turn and only the
  selected files are kept; the listing is then dropped. When a file is decoded its volume is
  opened again, and closed once no job of the current wave needs it. The listing of a volume is
  the largest memory cost: about 440 MB peak for a generated volume of 200,000 files, measured with
  `/usr/bin/time` on the evaluation harness. A full Windows system volume can hold more.
- **Spooled like ZIP members.** A selected file is copied into a spool file under the output's work
  directory (`.wlp-work/image/`, a name WLP chooses) when a worker is about to decode it, and deleted
  as soon as that job is done; the manifest's `run.image_spool` gives the files and bytes spooled and
  the peak on disk. A 1 MiB block of zeros is left as a hole, so a `$J` stream whose first gigabytes
  are deallocated (sparse) does not take that space; on Windows the spool file is marked sparse
  first (`FSCTL_SET_SPARSE`). Extraction from one volume is serialized; decoding is parallel.
- **The image is checked for change** by the size and modification time of each of its files
  (all E01 segments, split raw parts, VMDK extents and parents) before and after the run, not by
  hashing it: hashing a large image would cost as much as reading it twice. A change is a
  verification problem naming the file, and the run is marked `failed` (exit status 2), as when a
  file in a folder changes while it is read.
- **A file that cannot be read** from the image (a damaged E01 chunk, a cluster outside the volume)
  is an `image.file_unreadable` error on that file, which is `failed`; the rest of the image is read.
  CI flips one byte inside an E01 segment and checks that exactly one file fails this way and every
  other file is read with the same SHA-256 as from the intact image.

## Report and manifest

`report.md` gets a **Disk image** section only on image runs: the container files, the E01
acquisition details as the file states them (its acquisition date is POSIX seconds, per libyal's
[EWF format notes](https://github.com/libyal/libewf/blob/main/documentation/Expert%20Witness%20Compression%20Format%20(EWF).asciidoc),
and is also shown as UTC), the VMDK layers, the partition table, the selection, the readers, and
one row per volume and snapshot (offset, size, file system, evidence instance, snapshot time, files
listed and read). The rest of the report is unchanged, so a run on a folder's report is unchanged
too. The manifest's `input` has the same in full (`kind: "disk_image"`).

## Known limits

- A file with several hard links is listed under one of its names only (the Sleuth Kit and
  `image_export` list every name).
- `$BadClus:$Bad` is read at its full size, as zeros (as `image_export` does; TSK's `icat` reads 0 bytes).
- A symbolic link or junction is read as its own (empty) data, never followed.
- The evidence time zone is one per run: if the live and snapshot SYSTEM hives disagree, the report
  says the zone is conflicting, as for two hives in a folder.
- Files compressed by the Windows Overlay Filter (CompactOS, `compact /exe`) keep their content in
  a `WofCompressedData` stream that WLP does not decompress, so such a file is read as its empty
  main stream. This is from how WOF stores files, not from a test: no sample with WOF files was
  available. It mostly concerns program files, not logs.
- Speed: one volume's files are extracted one at a time; a faster path is future work.

## How it is verified

`.github/workflows/disk-image.yml`, on every pull request:

1. **Same output as the files copied out.** `tools/disk-image/make-disk.sh` puts 34 pinned public
   samples (`tests/fixtures/image-tree.lock`: EVTX, hives with logs, Prefetch, LNK, jump lists,
   `$I`, PCA, SetupAPI, firewall log, transcript, Defender, Chromium, Firefox, SRUM, a PST and an
   OST) at their Windows paths on an NTFS partition written by ntfs-3g, with a FAT16 partition
   beside it, and writes the disk as E01 (libewf, three segments), split raw, raw, fixed and dynamic VHD, dynamic VHDX,
   monolithic sparse, stream-optimized and split sparse VMDK (qemu-img), each read back by qemu-img or
   `ewfexport` first. `tools/disk-image/reference_tree.py` copies the same files out of the raw disk
   with the Sleuth Kit (`fls`, `icat`). WLP's `timeline.jsonl`, `errors.jsonl`, `report.md` (apart
   from the Disk image section), exports, pivots and manifest (apart from `input`) are
   byte-identical between the folder run and each of the nine image runs. Locally: identical in all
   nine.
2. **Every file against the Sleuth Kit and libvshadow.** `tools/disk-image/tsk_check.py` compares
   every allocated file and stream of a `--image-files all` run with TSK, and every snapshot with
   libvshadow (pyvshadow) then TSK. Locally: the generated disk (48 + 1 files), the evaluation volume
   with compressed, sparse, fragmented and resident files, ADS and a hard link (286 files identical,
   the hard link's second name and `$Bad` as the known differences), and dfVFS's `vss.raw` (86 files
   in the live volume and both snapshots).
3. **Against Plaso's `image_export`.** `tools/disk-image/image_export_check.py`: on `vss.raw`, 84 of
   84 files both export are identical; the known differences are a symbolic link WLP lists as an
   empty file and two live files named `vss1` and `vss2` whose names `image_export` uses for its
   snapshot folders.
4. **How the sample was made.** dfVFS made `vss.raw` with diskpart, then twice a shadow copy and
   `echo VSS<n> > x:\vss<n>` (`utils/generate_test_data_windows.bat`). `tests/image_samples.rs` checks
   that the first snapshot has neither file, the second has `vss1`, the live volume both, each with
   the bytes `echo` writes, and that the store IDs, shadow copy IDs and times are libvshadow's.
5. **Windows itself.** On a Windows Server runner, `tools/disk-image/windows-vhdx.ps1` makes a VHDX
   with diskpart, copies the same samples onto it, creates a USN journal (`fsutil`), hashes every file
   (`Get-FileHash`), takes a shadow copy (`Win32_ShadowCopy`), changes three files, hashes again and
   reads the journal with `fsutil usn readjournal`, then detaches the disk. `windows_check.py` checks
   WLP's run on the VHDX against all of it: the shadow copy ID and time, every file of the snapshot
   and of the live volume against Windows' hashes, and every USN record. `wlp.exe` must also refuse
   the live shadow copy's device path while the disk is attached. A Linux job then reads the same
   VHDX: byte-identical to the Windows run, and every file against libvshadow + TSK and `image_export`.
6. **Built in the test.** `tests/image.rs` writes a FAT12 volume in an MBR disk byte by byte, as raw,
   fixed VHD and monolithic flat VMDK, and checks the runs equal the folder run; and it builds the
   refused cases (Ex01, L01, a fake E01 and raw, a bad VHD checksum, VMDK path escapes, a VMDK parent
   with the wrong content ID).
