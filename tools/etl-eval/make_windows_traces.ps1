# Record fresh ETL trace logs on the Windows CI runner, for the ETL comparison with tracerpt.
#
# Usage (Windows PowerShell 5.1, as an administrator): make_windows_traces.ps1 OUT_DIR
#
# Writes three files with logman, Windows' own trace controller, so none of them depends on a
# sample from elsewhere:
#   kernel.etl      the NT Kernel Logger with the process and image-load flags: Process and Image
#                   MOF events (start, end, rundown, load, unload) written by this Windows build
#   tracelogging.etl a .NET EventSource in self-describing (TraceLogging) format, with integer,
#                   string, boolean, GUID and nested-struct fields
#   powershell.etl  the Microsoft-Windows-PowerShell manifest provider, which WLP does not decode
#                   (the header fields are still compared)
# Every session is stopped before the next one starts. Nothing is read from outside the runner.

param([Parameter(Mandatory = $true)][string]$Out)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$Out = (Resolve-Path $Out).Path

function Invoke-Logman {
    & logman.exe @args
    if ($LASTEXITCODE -ne 0) { throw "logman $args failed with exit status $LASTEXITCODE" }
}

# 1. Kernel: process and image load events.
$k = Join-Path $Out 'kernel.etl'
Invoke-Logman start 'NT Kernel Logger' -p 'Windows Kernel Trace' '(process,img)' -o $k -ets
try {
    for ($i = 0; $i -lt 3; $i++) {
        Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/c', 'ver' -Wait -WindowStyle Hidden
        Start-Process -FilePath "$env:SystemRoot\System32\whoami.exe" -Wait -WindowStyle Hidden
    }
} finally {
    Invoke-Logman stop 'NT Kernel Logger' -ets
}

# 2. TraceLogging from a self-describing .NET EventSource.
Add-Type -TypeDefinition @'
using System;
using System.Diagnostics.Tracing;

[EventSource(Name = "WLP-Test-TraceLogging")]
public sealed class WlpTestSource : EventSource
{
    public WlpTestSource() : base(EventSourceSettings.EtwSelfDescribingEventFormat) { }

    public void Emit(int n)
    {
        Write("Counter", new EventSourceOptions { Level = EventLevel.Informational },
              new { Number = n, Big = 1234567890123L, Text = "line " + n, Flag = (n % 2) == 0,
                    Id = new Guid("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"), Ratio = 0.5 });
        Write("Nested", new EventSourceOptions { Level = EventLevel.Warning },
              new { Outer = "o" + n, Inner = new { A = (byte)n, B = (ushort)(n * 300) } });
    }
}
'@
$guid = [System.Diagnostics.Tracing.EventSource]::GetGuid([WlpTestSource])
$t = Join-Path $Out 'tracelogging.etl'
Invoke-Logman start 'wlp-tracelogging' -p "{$guid}" -o $t -ets
try {
    $src = New-Object WlpTestSource
    for ($i = 1; $i -le 5; $i++) { $src.Emit($i); Start-Sleep -Milliseconds 20 }
    $src.Dispose()
} finally {
    Invoke-Logman stop 'wlp-tracelogging' -ets
}

# 3. A manifest-based provider WLP does not decode.
$p = Join-Path $Out 'powershell.etl'
Invoke-Logman start 'wlp-powershell' -p 'Microsoft-Windows-PowerShell' -o $p -ets
try {
    & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command 'Get-Date | Out-Null' | Out-Null
} finally {
    Invoke-Logman stop 'wlp-powershell' -ets
}

Get-ChildItem $Out -Filter *.etl | ForEach-Object { '{0}  {1} bytes' -f $_.Name, $_.Length }
