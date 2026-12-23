# Deploy or remove RDR2TAI.asi / RDR2TAI.ini in the RDR2 game folder.
# Any same name file already there is copied to backups\<timestamp>\ first.
# No other game file is touched.
[CmdletBinding()]
param(
  [string]$GameDir = 'C:\Program Files (x86)\Steam\steamapps\common\Red Dead Redemption 2',
  [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupDir = Join-Path $root "backups\$stamp"
$names = 'RDR2TAI.asi', 'RDR2TAI.ini'

function Backup-IfExists([string]$path) {
  if (Test-Path $path) {
    New-Item -ItemType Directory -Force $backupDir | Out-Null
    Copy-Item $path (Join-Path $backupDir (Split-Path $path -Leaf)) -Force
    Write-Host "backed up $(Split-Path $path -Leaf) -> $backupDir"
  }
}

if (-not (Test-Path $GameDir)) {
  throw "game folder not found: $GameDir (pass -GameDir)"
}

if ($Remove) {
  foreach ($name in $names) {
    $p = Join-Path $GameDir $name
    if (Test-Path $p) {
      Backup-IfExists $p
      Remove-Item $p -Force
      Write-Host "removed $name"
    }
  }
  exit 0
}

$sources = @{
  'RDR2TAI.asi' = Join-Path $root 'build\out\RDR2TAI.asi'
  'RDR2TAI.ini' = Join-Path $root 'RDR2TAI.ini'
}
foreach ($name in $names) {
  if (-not (Test-Path $sources[$name])) {
    throw "missing $name ($($sources[$name])). Build it first, see the README."
  }
}

foreach ($name in $names) {
  Backup-IfExists (Join-Path $GameDir $name)
  Copy-Item $sources[$name] (Join-Path $GameDir $name) -Force
  Write-Host "deployed $name"
}

Get-FileHash (Join-Path $GameDir 'RDR2TAI.asi') -Algorithm SHA256 |
  Select-Object Hash, Path
