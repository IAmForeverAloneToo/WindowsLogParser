# Portable Windows x64 release

WLP ships as one zip, `wlp-<version>-windows-x64.zip`, with a SHA-256 file beside it. Unzip it
anywhere and run `wlp.exe`: there is no installer, no admin rights are needed, and nothing else
has to be installed (no Visual C++ redistributable, Python, .NET, Docker or WSL). It never uses
the network.

The zip holds one folder, `wlp-<version>-windows-x64\`:

| File | What it is |
|---|---|
| `wlp.exe` | the program; the only executable in the zip |
| `README.md`, `docs\*.md` | usage, output formats, verification and limits (this file is `docs\release.md`) |
| `THIRD-PARTY-LICENSES.txt` | license expression and license, notice and copyright files of every Rust crate linked into `wlp.exe`, and the notice of the C code one of them compiles in (SQLite, public domain) |
| `BUILD-INFO.txt` | commit, workflow run, runner image, `rustc -vV`, and the SHA-256 of `wlp.exe` |
| `SHA256SUMS.txt` | SHA-256 of every other file in the folder |

The zip's own SHA-256 is in `wlp-<version>-windows-x64.zip.sha256`, in the `sha256sum` format.

## Where it comes from

Every CI run of `.github/workflows/ci.yml` builds it; nothing is built by hand.

1. The **windows** job builds `wlp.exe` natively on GitHub's `windows-2025` image
   (`cargo build --locked --release`, target `x86_64-pc-windows-msvc`, C runtime linked
   statically by `.cargo/config.toml`), runs every native test on it, and checks that its import
   table lists only Windows system DLLs and no networking DLL (`tools/check_pe_imports.py
   --no-network`).
2. The **package** job takes that same `wlp.exe` (the job artifact, not a rebuild), writes
   `THIRD-PARTY-LICENSES.txt` from `cargo metadata` (`tools/third_party_licenses.py`; it fails on
   any license outside a permissive set, or on a crate with no license text), and builds the zip
   with `tools/package_release.py`. Zip entries are sorted and carry the commit's time, so the
   same inputs give the same zip bytes; the job builds it twice and compares.
3. The zip is kept as the workflow artifact **`wlp-windows-x64-release`** (90 days). Publishing a
   GitHub Release or tag is a separate decision: a release request, `release/<tag>.json`, names
   the CI run and artifact, the commit to tag and the expected SHA-256 of the zip and of
   `wlp.exe`, with the notes beside it. When the request reaches `main`,
   `.github/workflows/release.yml` downloads that exact artifact (it rebuilds nothing), checks the
   hashes, the zip layout, and that the commit to tag has the same source tree as the commit the
   zip was built from, then creates the tag and the release and reads both assets back. On a pull
   request it runs every check and creates nothing.

   GitHub will not let the workflow's own token create a tag on a commit whose
   `.github/workflows` files differ from `main`'s, and that token can never be given the
   `workflows` permission. So the tag is pushed with the repository secret **`RELEASE_TOKEN`**: a
   fine-grained personal access token limited to this repository, with *Contents* and
   *Workflows* set to read and write. Without that secret, the tag must already exist at the
   requested commit, and the workflow then only creates the release on it.

## How the release is checked

The **release-smoke** job runs on three GitHub-hosted images: `windows-2025` and `windows-2022`
(Windows Server, x64) and `windows-11-arm` (Windows 11 on ARM64, where the x64 `wlp.exe` runs
under Windows' built-in x64 emulation). It checks out only the test scripts; it builds nothing,
and no Rust toolchain is used. On each:

- The zip matches its `.sha256` file (with Python and with `Get-FileHash`), holds exactly the
  layout above, and every file matches `SHA256SUMS.txt`, before and after Windows' own
  `Expand-Archive` unpacks it.
- `wlp.exe --version` runs with only `C:\Windows\System32` and `C:\Windows` on `PATH`.
- **Offline.** Windows Firewall blocks all outbound traffic of `wlp.exe`. A copy of `curl.exe`
  under the same kind of rule is the control: it must fail to reach github.com while the normal
  `curl.exe` succeeds, so the rule is known to be in force.
- **No admin rights.** `wlp.exe` runs as a newly created standard local user. `whoami /groups`,
  captured in the same process, must show no Administrators membership (or only "deny only") and
  a Medium (non-elevated) integrity level.
- In that offline, non-admin run, `wlp.exe` reads all pinned public samples (EVTX and `$MFT`)
  and must exit 3 (complete, some sample files are deliberately damaged). `tools/verify_output.py`
  and `tools/verify_pivots.py` check the output independently, and `tools/compare_runs.py`
  requires it to equal the Linux run's output, apart from the documented run metadata.
- It refuses `C:\Windows\System32\winevt\Logs` (exit 64) and writes nothing.
- The PC check below gives the hashes written there.

## Not verified

- **Windows 11 on x64.** GitHub has no Windows 10 or Windows 11 x64 runner image for this
  repository (its x64 Windows images are Windows Server; the Windows 11 Desktop image exists only
  for paid larger runners of organizations). Windows 11 is covered only on ARM64, with `wlp.exe`
  emulated. Windows 10 was checked by hand once (below); later builds are not re-checked there.

## Checked on a Windows 10 PC

On 2026-12-10 the 0.1.0 zip from CI run
[48477691125](https://github.com/IAmForeverAloneToo/WindowsLogParser/actions/runs/48477691125)
(zip SHA-256 `4e4d4a65cc8ba75a02000b94a4a9a06007996aabd07373f5eee08269a8ecb433`, built from commit
`8ee4d97`) was run by hand with the steps below on a Windows 10 Pro x64 PC, version 10.0.19045
(22H2), as the signed-in user from a normal PowerShell window: the zip hash matched,
`wlp.exe --version` ran, and the PC check exited 0 with `wlp: complete: 1 file(s), 2261
event(s)`; the sample, `timeline.jsonl` (`7d243d8f…`) and `report.md` (`8643d8b2…`, the 0.1.0
value) hashes all matched. That PC's output is byte-for-byte the output of Linux and of the CI
Windows runners for that input.
- **Code signing.** `wlp.exe` is not signed. Windows SmartScreen may warn when it is started from
  Explorer after a download; running it from a PowerShell or Command Prompt window is the
  expected use.
- **WLP's own license.** The repository has no license file yet; `THIRD-PARTY-LICENSES.txt` covers
  only the third-party code in `wlp.exe`.

## Check it on your own Windows 10 or 11 PC

About five minutes, in PowerShell (no admin window needed). Step 4 needs the internet once, to
fetch a public sample; everything after it can run with the network off.

1. Open the latest green CI run on `main` in the repository's **Actions** tab, and under
   **Artifacts** download **wlp-windows-x64-release** (GitHub needs you signed in). Unzip that
   download; it holds `wlp-0.1.0-windows-x64.zip` and `wlp-0.1.0-windows-x64.zip.sha256`.
2. In PowerShell, in that folder, check the zip:
   ```powershell
   (Get-FileHash .\wlp-0.1.0-windows-x64.zip -Algorithm SHA256).Hash.ToLower()
   Get-Content .\wlp-0.1.0-windows-x64.zip.sha256
   ```
   The two hashes must be the same.
3. Unpack it and ask for the version:
   ```powershell
   Expand-Archive .\wlp-0.1.0-windows-x64.zip -DestinationPath $HOME\wlp-check
   & $HOME\wlp-check\wlp-0.1.0-windows-x64\wlp.exe --version
   ```
   It prints a line that starts with `wlp 0.1.0`.
4. Fetch one public sample log (pinned, the same file the tests use) and check it:
   ```powershell
   New-Item -ItemType Directory $HOME\wlp-check\in | Out-Null
   Invoke-WebRequest https://raw.githubusercontent.com/omerbenamram/evtx/b8f839c0e655d7b8235c846ca2e442c48e346abe/samples/security.evtx -OutFile $HOME\wlp-check\in\Security.evtx
   (Get-FileHash $HOME\wlp-check\in\Security.evtx).Hash.ToLower()
   ```
   Expected: `5f29a03cf8c1b4bfbd82c4074ccc81ecfe85d7ee15375afc352ed5025c9a4d8d`.
5. Optionally turn the network off now. Then run WLP and look at the result:
   ```powershell
   & $HOME\wlp-check\wlp-0.1.0-windows-x64\wlp.exe timeline $HOME\wlp-check\in --out $HOME\wlp-check\out --evidence-instance pc-check
   "exit status: $LASTEXITCODE"
   (Get-FileHash $HOME\wlp-check\out\timeline.jsonl).Hash.ToLower()
   (Get-FileHash $HOME\wlp-check\out\report.md).Hash.ToLower()
   (Get-CimInstance Win32_OperatingSystem) | Format-List Caption, Version, OSArchitecture
   ```
   Expected: `wlp: complete: 1 file(s), 2261 event(s), 0 error line(s), ...`, exit status `0`,
   timeline.jsonl `7d243d8fb73e3aa476479f8313aaff2a47be621eba1a93f9ca2017f015999844`, and report.md
   `cdb4f09ee05cd2217155f22640b866dd2d265a089e65b299afcad8583bcb310b`. The zip from run
   48477691125, built before the Prefetch, LNK and jump list input (PR 14), the registry value
   parsers (PR 15), the text logs (PR 16), the browser databases and SRUM, gives the same
   timeline.jsonl and report.md `8643d8b24f503716a06800e29c2c92777552cc6c1cde56baadcd107846b6588c`;
   a build with the text logs but not the browser databases gives report.md
   `d51ab753dd9a3e1477420e1c1f0f3000d46a3df9714e7db68ac52e6809a6db72`, and one with the browser
   databases but not SRUM `3e1dbd50d9322f13e3c805edf8116fade429b5fb59349354bc7eb7ce8deb1cf3`,
   because the report names the decoders and pivot rules of the build that wrote it.
6. Send back the Windows edition, version and architecture from the last command, the exit
   status and the two hashes. Matching hashes mean the PC produced byte-for-byte the output that
   Linux and the CI Windows runners produce. Delete `$HOME\wlp-check` afterwards.
