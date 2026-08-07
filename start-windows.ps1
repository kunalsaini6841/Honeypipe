<#
    start-windows.ps1 — HoneyPipe v7 launcher for Windows / localhost

    Starts the dashboard API on http://localhost:5000, opens a browser, and
    watches PCAP_data\<YYYY-MM-DD>\ for new captures (see run_all.py).

    Usage (from the project root):
        .\start-windows.ps1              # API + browser + auto-ingest watcher
        .\start-windows.ps1 -ApiOnly     # dashboard only, no watcher
        .\start-windows.ps1 -Batch       # process pending PCAPs once, then exit

    Ctrl+C stops everything.

    First-time setup is documented in WINDOWS_SETUP.md.
#>
[CmdletBinding()]
param(
    [switch]$ApiOnly,
    [switch]$Batch
)

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

$Python = Join-Path $PSScriptRoot '.venv-win\Scripts\python.exe'

if (-not (Test-Path $Python)) {
    Write-Error @"
Windows virtualenv not found at .venv-win\

The bundled venv\ is a LINUX virtualenv and cannot run on Windows.
Create the Windows one first:

    & "C:\Program Files\Python310\python.exe" -m venv .venv-win
    .\.venv-win\Scripts\python.exe -m pip install --upgrade pip
    .\.venv-win\Scripts\python.exe -m pip install -r requirements.txt

See WINDOWS_SETUP.md for the full checklist.
"@
}

# The pipeline writes here on first run; create up front so a fresh clone
# doesn't fail on a missing directory.
foreach ($d in 'output', 'PCAP_data', 'PCAP_uploads', 'honeypipe_output\logs') {
    New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot $d) | Out-Null
}

if ($Batch) {
    Write-Host '[*] One-shot batch over PCAP_data\ ...' -ForegroundColor Cyan
    & $Python main.py --watch ./PCAP_data --config config.yaml -j 1 --no-watch -v
    exit $LASTEXITCODE
}

if ($ApiOnly) {
    Write-Host '[*] Dashboard only -> http://localhost:5000' -ForegroundColor Cyan
    & $Python api.py --output ./output --port 5000
    exit $LASTEXITCODE
}

Write-Host '[*] Starting HoneyPipe (API + dashboard + PCAP watcher) ...' -ForegroundColor Cyan
& $Python run_all.py
exit $LASTEXITCODE
