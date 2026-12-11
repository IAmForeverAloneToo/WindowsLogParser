# Make a VHDX the way Windows does it, with a real Volume Shadow Copy, and
# record what Windows itself says is on it (test tooling only; run as
# Administrator on a Windows Server runner). WLP never runs this.
#
# usage: windows-vhdx.ps1 -Tree <folder> -Work <folder>
#
#  1. diskpart: a 2 GiB expandable VHDX, MBR, one NTFS partition (letter W:)
#  2. copy <Tree> to W:\ and create a USN change journal (fsutil)
#  3. SHA-256 of every file on W:   -> <Work>\before.json
#  4. a persistent, client-accessible shadow copy (WMI Win32_ShadowCopy)
#                                   -> <Work>\shadow.json (its ID and time)
#  5. change the volume: append a line to the firewall log, delete one
#     Prefetch file, add another
#  6. SHA-256 of every file on W:   -> <Work>\after.json
#     the USN journal as Windows reads it (fsutil usn readjournal)
#                                   -> <Work>\usn.csv
#  (with -Wlp: wlp.exe must refuse the live shadow copy's device path)
#  7. diskpart: detach. <Work>\win.vhdx is then a closed image file.
#
# Paths in the JSON files are relative to the volume root with "/" and
# leave out "System Volume Information" (Windows' own, not readable here).
param(
  [Parameter(Mandatory = $true)][string]$Tree,
  [Parameter(Mandatory = $true)][string]$Work,
  # wlp.exe: when given, it is pointed at the live shadow copy's device path
  # while the disk is attached, and must refuse it (exit status 64, nothing written)
  [string]$Wlp = ''
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Work | Out-Null
$vhdx = Join-Path $Work 'win.vhdx'
if (Test-Path $vhdx) { Remove-Item $vhdx }

function Invoke-Diskpart([string[]]$lines) {
  $f = Join-Path $Work 'diskpart.txt'
  Set-Content -Path $f -Value $lines -Encoding ascii
  $o = diskpart /s $f
  $o | Write-Host
  if ($LASTEXITCODE -ne 0) { throw "diskpart failed ($LASTEXITCODE)" }
}

function Get-Hashes([string]$file) {
  $root = 'W:\'
  $h = [ordered]@{}
  # "System Volume Information" is left out before descending: even listing it
  # is denied to an administrator, so -Recurse from the root stops on it.
  Get-ChildItem -LiteralPath $root -Force |
    Where-Object { $_.Name -ne 'System Volume Information' } |
    ForEach-Object {
      if ($_.PSIsContainer) { Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Force } else { $_ }
    } |
    Sort-Object FullName |
    ForEach-Object {
      $rel = $_.FullName.Substring($root.Length).Replace('\', '/')
      $h[$rel] = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower()
    }
  $h | ConvertTo-Json | Set-Content -Path (Join-Path $Work $file) -Encoding utf8
  Write-Host "$file`: $($h.Count) files"
}

Invoke-Diskpart @(
  "create vdisk file=`"$vhdx`" maximum=2048 type=expandable",
  "select vdisk file=`"$vhdx`"",
  'attach vdisk',
  'convert mbr',
  'create partition primary',
  'format fs=ntfs label=WLPWIN quick',
  'assign letter=W'
)
try {
  robocopy $Tree 'W:\' /E /COPY:DAT /R:0 /W:0 /NFL /NDL /NP | Write-Host
  if ($LASTEXITCODE -ge 8) { throw "robocopy failed ($LASTEXITCODE)" }
  fsutil usn createjournal m=33554432 a=4194304 W: | Write-Host
  if ($LASTEXITCODE -ne 0) { throw "fsutil usn createjournal failed" }
  Get-Hashes 'before.json'

  # Shadow storage on the volume itself, then the snapshot.
  vssadmin add shadowstorage /for=W: /on=W: /maxsize=UNBOUNDED | Write-Host
  $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create `
         -Arguments @{ Volume = 'W:\'; Context = 'ClientAccessible' }
  if ($r.ReturnValue -ne 0) { throw "Win32_ShadowCopy.Create returned $($r.ReturnValue)" }
  $sc = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }
  if (-not $sc) { throw "the new shadow copy $($r.ShadowID) is not listed" }
  [ordered]@{
    id = $sc.ID
    set_id = $sc.SetID
    created_utc = $sc.InstallDate.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ')
    device_object = $sc.DeviceObject
    originating_machine = $sc.OriginatingMachine
  } | ConvertTo-Json | Set-Content -Path (Join-Path $Work 'shadow.json') -Encoding utf8
  Get-Content (Join-Path $Work 'shadow.json') | Write-Host
  if ($Wlp) {
    $o = Join-Path $Work 'out-live-shadow'
    # Its own guard must refuse the path before opening anything; an exit
    # status 64 from an open that failed would not show that.
    $ErrorActionPreference = 'Continue'
    $msg = (& $Wlp timeline $sc.DeviceObject --out $o 2>&1 | Out-String)
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    Write-Host $msg
    if ($code -ne 64) { throw "wlp read the live shadow copy $($sc.DeviceObject) (exit $code)" }
    if ($msg -notmatch 'refusing input .*shadow-copy or device paths are not read') {
      throw "wlp did not refuse $($sc.DeviceObject) by its live-source check"
    }
    if (Test-Path $o) { throw "wlp wrote $o for a live shadow copy" }
    Write-Host "wlp refused the live shadow copy $($sc.DeviceObject), as it must"
  }

  # Changes after the snapshot.
  $fw = 'W:\Windows\System32\LogFiles\Firewall\pfirewall.log'
  $last = (Get-Content -LiteralPath $fw | Where-Object { $_ -and -not $_.StartsWith('#') } | Select-Object -Last 1)
  Add-Content -LiteralPath $fw -Value $last -Encoding ascii
  Remove-Item -LiteralPath 'W:\Windows\Prefetch\CMD.EXE-4A81B364.pf'
  Copy-Item -LiteralPath 'W:\Windows\Prefetch\CALC.EXE-3FBEF7FD.pf' 'W:\Windows\Prefetch\COPY.EXE-12345678.pf'
  Get-Hashes 'after.json'
  fsutil usn readjournal W: csv | Set-Content -Path (Join-Path $Work 'usn.csv') -Encoding utf8
  Write-Host "usn.csv: $((Get-Content (Join-Path $Work 'usn.csv')).Count) lines"
}
finally {
  Invoke-Diskpart @("select vdisk file=`"$vhdx`"", 'detach vdisk')
}
Get-Item $vhdx | Format-List FullName, Length | Out-String | Write-Host
