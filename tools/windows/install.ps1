# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Installs OpenAV on this Windows 10/11 x64 machine from a folder built by build-release.ps1.
# Run in an elevated PowerShell (Administrator). See docs/INSTALL.md.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\install.ps1 [-From dist\OpenAV]
#       [-Watch C:\Users] [-Protect <dir>,...] [-Passive] [-Driver <package dir> [-Enforce]]
#       [-NoNetworkMonitor]
#
# What it does:
#   1. copies the programs into %ProgramFiles%\OpenAV (only administrators can change that
#      folder; the service refuses any other location, D-231);
#   2. runs `av-service install`: the OpenAV service and its watchdog, real-time protection on
#      -Watch, the ransomware guard and behaviour engine on -Protect, the desktop app started in
#      every user session;
#   3. waits for the service and prints its status.
# Nothing is downloaded and nothing leaves the machine.
param(
    [string]$From = '',
    [string[]]$Watch = @(),
    [string[]]$Protect = @(),
    [switch]$Passive,
    [string]$Driver = '',
    [switch]$Enforce,
    [switch]$NoNetworkMonitor
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated PowerShell (Run as administrator).'
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $From) { $From = Join-Path $repo 'dist\OpenAV' }
$From = (Resolve-Path $From).Path
if (-not (Test-Path (Join-Path $From 'av-service.exe'))) {
    throw "No av-service.exe in ${From}: run tools\windows\build-release.ps1 first."
}
if (Get-Service -Name 'OpenAV' -ErrorAction SilentlyContinue) {
    throw 'OpenAV is already installed: run tools\windows\uninstall.ps1 first.'
}

# Defaults: real-time protection on every user profile; the ransomware guard on the current
# user's documents, pictures and desktop.
if ($Watch.Count -eq 0) { $Watch = @("$env:SystemDrive\Users") }
if ($Protect.Count -eq 0) {
    $Protect = @(
        [Environment]::GetFolderPath('MyDocuments'),
        [Environment]::GetFolderPath('MyPictures'),
        [Environment]::GetFolderPath('Desktop')
    ) | Where-Object { $_ -and (Test-Path $_) }
}

# 1. Programs.
$install = Join-Path $env:ProgramFiles 'OpenAV'
New-Item -ItemType Directory -Force $install | Out-Null
foreach ($f in Get-ChildItem $From -File) {
    Copy-Item $f.FullName (Join-Path $install $f.Name) -Force
}
# Network indicator lists for the app's "Analyse a capture" and `av-cli net` (D-318): one folder
# next to the programs, readable by users, changeable by administrators only. The imported
# third-party lists (rules\net\thirdparty_*.txt, D-284) are installed; add your own `*.txt` lists
# here (format: rules\net\README.md).
$lists = Join-Path $install 'net-lists'
New-Item -ItemType Directory -Force $lists | Out-Null
$netFiles = @(Get-Item (Join-Path $repo 'rules\net\README.md')) + @(Get-ChildItem (Join-Path $repo 'rules\net') -Filter 'thirdparty_*.txt')
foreach ($f in $netFiles) { Copy-Item $f.FullName (Join-Path $lists $f.Name) -Force }
# The local CAPE VM set-up scripts (tools\windows\cape-vm\README.md), run elevated by the app's
# Settings -> Remote analysis -> Local CAPE VM. Copied only when this tree has them; the app hides
# the row when <install>\cape-vm is missing. Their tests stay in the repository.
$capeVm = Join-Path $repo 'tools\windows\cape-vm'
if (Test-Path $capeVm) {
    $capeDest = Join-Path $install 'cape-vm'
    New-Item -ItemType Directory -Force $capeDest | Out-Null
    foreach ($f in Get-ChildItem $capeVm -File) {
        Copy-Item $f.FullName (Join-Path $capeDest $f.Name) -Force
    }
}
Write-Output "Programs copied to $install"

# 2. Optional: the test-signed minifilter (test-signing mode only; docs/INSTALL.md section 5).
if ($Driver) {
    $state = Join-Path $env:TEMP 'openav-driver-state.json'
    & (Join-Path $repo 'driver\vm\install.ps1') -Package $Driver -Snapshot $state -IAmInTheTestVm
    if ($LASTEXITCODE -ne 0) { throw 'Driver installation failed (see the output above).' }
}

# 3. The service.
$data = Join-Path $env:ProgramData 'OpenAV'
$installArgs = @('install', '--data-dir', $data)
foreach ($w in $Watch) { $installArgs += @('--watch', $w) }
foreach ($p in $Protect) { $installArgs += @('--protect', $p) }
if ($Passive) { $installArgs += '--passive' }
if ($Driver) {
    $installArgs += '--driver'
    if ($Enforce) { $installArgs += '--enforce' }
}
& (Join-Path $install 'av-service.exe') @installArgs
if ($LASTEXITCODE -ne 0) { throw "av-service install failed ($LASTEXITCODE)." }

$cli = Join-Path $install 'av-cli.exe'
$deadline = (Get-Date).AddSeconds(120)
do {
    Start-Sleep -Seconds 2
    $status = & $cli service status 2>&1 | Out-String
} while ($LASTEXITCODE -ne 0 -and (Get-Date) -lt $deadline)
Write-Output $status
if ($LASTEXITCODE -ne 0) { throw 'The service did not answer within two minutes (see the event log).' }
# 4. The network monitor (passive: connections and DNS per process, D-321). Indicator lists live in
#    the service's private data folder: the imported third-party lists, plus your own `*.txt` lists
#    (rules\net\README.md).
$svcLists = Join-Path $data 'net-lists'
New-Item -ItemType Directory -Force $svcLists | Out-Null
foreach ($f in $netFiles) { Copy-Item $f.FullName (Join-Path $svcLists $f.Name) -Force }
if (-not $NoNetworkMonitor) {
    & $cli service set-switch network on | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning 'Could not turn the network monitor on; use Settings in the app.' }
}
Write-Output 'OK: OpenAV is installed. Sign out and in again (or start av-desktop.exe) to see the app.'
Write-Output "Real-time protection: $($Watch -join ', ')"
Write-Output "Ransomware guard: $($Protect -join ', ')"
Write-Output "Network indicator lists: $svcLists (service) and $lists (capture analysis)"
