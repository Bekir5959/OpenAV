# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Acceptance of install.ps1 and uninstall.ps1 (Phase 13 WP 9) on a DISPOSABLE Windows machine
# (the CI runner): it installs services, writes HKLM and removes %ProgramFiles%\OpenAV and
# %ProgramData%\OpenAV. Never run it on a computer you use.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\installer-acceptance.ps1 -Bin <release dir> -IAmOnADisposableMachine
#
# Checks, in this order: a folder %ProgramData%\OpenAV owned by another account is refused
# before anything is installed; a fresh install ends with the service answering and exactly one
# Run value that names an existing program; a second run upgrades in place (same checks, the
# data folder's event log kept); uninstall.ps1 removes the services, the Run value and the
# programs and keeps the data folder; a second uninstall is harmless; -RemoveData removes it.
param(
    [Parameter(Mandatory = $true)][string]$Bin,
    [switch]$IAmOnADisposableMachine
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IAmOnADisposableMachine) { throw 'This script installs and removes OpenAV system-wide: pass -IAmOnADisposableMachine on a throw-away machine only.' }

$install = Join-Path $env:ProgramFiles 'OpenAV'
$data = Join-Path $env:ProgramData 'OpenAV'
$runKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
if ((Get-Service -Name 'OpenAV' -ErrorAction SilentlyContinue) -or (Test-Path $install) -or (Test-Path $data)) {
    throw 'OpenAV is already present on this machine; the acceptance needs a clean machine.'
}
$work = Join-Path $env:TEMP "openav-installer-acceptance-$PID"
$dist = Join-Path $work 'dist'
$watch = Join-Path $work 'watch'
$protect = Join-Path $work 'protect'
New-Item -ItemType Directory -Force $dist, $watch, $protect | Out-Null
foreach ($name in 'av-service', 'av-worker', 'av-cli', 'av-rar-worker', 'av-emu-worker', 'av-tray') {
    $src = Join-Path $Bin "$name.exe"
    if (-not (Test-Path $src)) { throw "$src is missing (build it first)." }
    Copy-Item $src (Join-Path $dist "$name.exe")
}
$installer = Join-Path $PSScriptRoot 'install.ps1'
$uninstaller = Join-Path $PSScriptRoot 'uninstall.ps1'
$installArgs = @{ From = $dist; Watch = @($watch); Protect = @($protect); NoNetworkMonitor = $true }

function Get-RunValues {
    $props = Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue
    if (-not $props) { return @() }
    return @($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and "$($_.Value)" -match 'OpenAV' })
}
function Assert-Installed([string]$What) {
    $status = & (Join-Path $install 'av-cli.exe') service status 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "${What}: the service does not answer: $status" }
    foreach ($name in 'OpenAV', 'OpenAVWatchdog') {
        $s = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $s -or $s.Status -ne 'Running') { throw "${What}: service $name is not running." }
        $start = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$name").Start
        $delayed = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name DelayedAutostart -ErrorAction SilentlyContinue)
        if ($start -ne 2 -or ($delayed -and $delayed.DelayedAutostart -ne 0)) { throw "${What}: service $name is not an automatic, non-delayed start (Start=$start)." }
    }
    $run = @(Get-RunValues)
    if ($run.Count -ne 1) { throw "${What}: expected exactly one OpenAV Run value, found $($run.Count): $($run | ForEach-Object { "$($_.Name)=$($_.Value)" })" }
    $exe = ([string]$run[0].Value) -replace '^"([^"]+)".*$', '$1'
    if (-not (Test-Path $exe)) { throw "${What}: the Run value names a missing program: $($run[0].Value)" }
    Write-Output "OK (${What}): service answering, both services automatic and running, one Run value ($exe)."
}

try {
    # 1. Directory squatting: a data folder owned by another account is refused.
    New-Item -ItemType Directory -Force $data | Out-Null
    # icacls enables the restore privilege that giving the folder to another owner needs.
    & icacls.exe $data /setowner '*S-1-5-32-545' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls /setowner failed ($LASTEXITCODE)." }
    if ((Get-Acl $data).GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-545') { throw 'The test folder did not get the Users group as its owner.' }
    $refused = $false
    try { & $installer @installArgs } catch { $refused = "$_" -match 'is owned by' ; Write-Output "Refused as expected: $_" }
    if (-not $refused) { throw 'install.ps1 accepted a data folder owned by the Users group.' }
    if (Get-Service -Name 'OpenAV' -ErrorAction SilentlyContinue) { throw 'The service was installed despite the refused data folder.' }
    Remove-Item -Recurse -Force $data
    Write-Output 'OK: a pre-created data folder of another owner is refused before anything is installed.'

    # 2. Fresh install.
    & $installer @installArgs
    Assert-Installed 'fresh install'
    $logDir = Join-Path $data 'log'
    $before = @(Get-ChildItem -Recurse -File $logDir).Count
    if ($before -eq 0) { throw 'The fresh install wrote no event log.' }

    # 3. A second run upgrades in place.
    $out = & $installer @installArgs | Out-String
    Write-Output $out
    if ($out -notmatch 'upgrading in place') { throw 'The second install.ps1 run did not upgrade in place.' }
    Assert-Installed 'upgrade'
    if (@(Get-ChildItem -Recurse -File $logDir).Count -lt $before) { throw 'The upgrade lost event-log files.' }
    # The service re-opened the kept log with the kept key and reports it intact.
    $status = & (Join-Path $install 'av-cli.exe') service status 2>&1 | Out-String
    $line = @($status -split "`r?`n" | Where-Object { $_ -match '^event log:' }) | Select-Object -First 1
    if (-not $line -or $line -notmatch 'intact yes') { throw "The event log is not intact after the upgrade: $status" }
    Write-Output "OK: the event log continues after the upgrade ($line)"

    # 4. Uninstall keeps the data folder; a second run is harmless; -RemoveData removes it.
    & $uninstaller
    foreach ($name in 'OpenAV', 'OpenAVWatchdog') {
        if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw "Service $name is still installed after uninstall.ps1." }
    }
    if (@(Get-RunValues).Count -ne 0) { throw 'The Run value is still present after uninstall.ps1.' }
    if (Test-Path $install) { throw "$install is still present after uninstall.ps1." }
    if (-not (Test-Path $data)) { throw 'uninstall.ps1 removed the data folder without -RemoveData.' }
    & $uninstaller -RemoveData
    if (Test-Path $data) { throw "$data is still present after uninstall.ps1 -RemoveData." }
    Write-Output 'OK: uninstall removes the services, the Run value and the programs; the data folder only with -RemoveData.'
} finally {
    if (Get-Service -Name 'OpenAV' -ErrorAction SilentlyContinue) {
        try { & $uninstaller -RemoveData } catch { Write-Output "cleanup: $_" }
    }
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
Write-Output 'OK: installer acceptance passed.'
