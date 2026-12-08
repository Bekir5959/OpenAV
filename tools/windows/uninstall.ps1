# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Removes OpenAV from this machine (elevated PowerShell): both services and the app's Run value
# (av-service uninstall), the AMSI provider registration, the disk filter and the early-launch
# driver (removed from the disk class UpperFilters first; packages recorded in disk-package and
# elam-package), the test-signed minifilter (the package install.ps1 recorded in
# %ProgramFiles%\OpenAV\driver-package, or -Driver <package dir>) and the programs. The data folder (%ProgramData%\OpenAV: event log, vault, findings, guard backups) is
# kept unless -RemoveData is given, because the vault may still hold files you want to restore.
# A log of the run is written to %TEMP%\openav-uninstall-<time>.log. Running it again is harmless.
# See docs/INSTALL.md.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\uninstall.ps1 [-RemoveData] [-Driver <package dir>]
param(
    [switch]$RemoveData,
    [string]$Driver = ''
)
Set-StrictMode -Version Latest
# Windows PowerShell started from PowerShell 7 (or from a program PowerShell 7 started, such as
# OpenAV-Setup.exe) inherits PowerShell 7's module path, loads its modules and fails on the first
# auto-loaded command (Get-AuthenticodeSignature on the installer runner, D-480): use the machine's
# own module path.
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
}
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated PowerShell (Run as administrator).'
}
$log = Join-Path $env:TEMP ('openav-uninstall-{0:yyyyMMdd-HHmmss}.log' -f (Get-Date))
Start-Transcript -Path $log | Out-Null
try {
    $repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    $install = Join-Path $env:ProgramFiles 'OpenAV'
    $cli = Join-Path $install 'av-cli.exe'
    $svc = Join-Path $install 'av-service.exe'
    $savedDriver = Join-Path $install 'driver-package'
    . (Join-Path $PSScriptRoot 'openav-drivers.ps1')

    if (Get-Service -Name 'OpenAV' -ErrorAction SilentlyContinue) {
        # The service refuses an unauthorised stop (self-protection): authorise it first.
        & $cli service authorise-stop --reason 'uninstall'
        if ($LASTEXITCODE -ne 0) { throw "authorise-stop failed ($LASTEXITCODE)." }
        Remove-OavServices $svc
        Write-Output 'Services removed (with the app''s Run value).'
    } else {
        Write-Output 'The OpenAV service is not installed.'
    }
    # Only OpenAV's own user programs (by path), not unrelated processes with the same name.
    Get-Process -Name 'av-desktop', 'av-tray', 'av-agent' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($install + '\', [StringComparison]::OrdinalIgnoreCase) } |
        Stop-Process -Force
    # Script scanning: the AMSI provider is registered from the install folder (install-full.ps1).
    if (Test-Path $cli) {
        & $cli amsi unregister
        if ($LASTEXITCODE -ne 0) { Write-Warning "av-cli amsi unregister failed ($LASTEXITCODE); see docs/END_USER_TESTS.md E2." }
    }
    # The driver: the package given, else the one install.ps1 recorded.
    # The boot-start drivers go first, while the minifilter's certificate (it signs the disk
    # filter) is still trusted; a failure stops here and keeps the recorded packages.
    Remove-OavDiskFilter (Join-Path $install 'disk-package')
    Remove-OavElam (Join-Path $install 'elam-package')
    $driverCopy = $false
    if (-not $Driver -and (Test-Path (Join-Path $savedDriver 'openav-test.thumbprint'))) {
        # A fresh folder with a random name: New-Item fails instead of reusing an existing one.
        $Driver = Join-Path $env:TEMP ('openav-driver-package-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory $Driver | Out-Null
        Copy-Item -Recurse (Join-Path $savedDriver '*') $Driver
        $driverCopy = $true
    }
    if ($Driver) {
        & (Join-Path $repo 'driver\vm\uninstall.ps1') -Package $Driver -IAmInTheTestVm
        # The install folder (with the recorded package) is removed only once the driver is
        # really gone; otherwise the driver would stay with no recorded package (T-475).
        if (Get-Service -Name 'OpenAVFilter' -ErrorAction SilentlyContinue) {
            throw "The OpenAV driver was not removed; $install and its recorded package are kept. See the output above."
        }
        if ($driverCopy) { Remove-Item -Recurse -Force $Driver }
    } elseif (Get-Service -Name 'OpenAVFilter' -ErrorAction SilentlyContinue) {
        Write-Warning 'An OpenAV driver is installed, but no package is recorded: remove it with tools\windows\uninstall.ps1 -Driver <the package it came from>.'
    }
    if (Test-Path $install) {
        Remove-Item -Recurse -Force $install
        Write-Output "Removed $install"
    }
    $data = Join-Path $env:ProgramData 'OpenAV'
    if ($RemoveData -and (Test-Path $data)) {
        Remove-Item -Recurse -Force $data
        Write-Output "Removed $data"
    } elseif (Test-Path $data) {
        Write-Output "Kept $data (event log, vault, findings); remove it with -RemoveData."
    }
    Write-Output 'OK: OpenAV is uninstalled. When you are done testing the driver: bcdedit /set testsigning off.'
} finally {
    Stop-Transcript | Out-Null
    Write-Output "Log of this run: $log"
}
