# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Removes OpenAV from this machine (elevated PowerShell). The data folder
# (%ProgramData%\OpenAV: event log, vault, findings, guard backups) is kept unless -RemoveData is
# given, because the vault may still hold files you want to restore. See docs/INSTALL.md.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\uninstall.ps1 [-RemoveData] [-Driver <package dir>]
param(
    [switch]$RemoveData,
    [string]$Driver = ''
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated PowerShell (Run as administrator).'
}
$install = Join-Path $env:ProgramFiles 'OpenAV'
$cli = Join-Path $install 'av-cli.exe'
$svc = Join-Path $install 'av-service.exe'

if (Get-Service -Name 'OpenAV' -ErrorAction SilentlyContinue) {
    # The service refuses an unauthorised stop (self-protection): authorise it first.
    & $cli service authorise-stop --reason 'uninstall'
    if ($LASTEXITCODE -ne 0) { throw "authorise-stop failed ($LASTEXITCODE)." }
    & $svc uninstall
    if ($LASTEXITCODE -ne 0) { throw "av-service uninstall failed ($LASTEXITCODE)." }
    Write-Output 'Services removed.'
}
Get-Process -Name 'av-desktop', 'av-tray', 'av-agent' -ErrorAction SilentlyContinue | Stop-Process -Force
if ($Driver) {
    $repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    & (Join-Path $repo 'driver\vm\uninstall.ps1') -Package $Driver -IAmInTheTestVm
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
Write-Output 'OK: OpenAV is uninstalled.'
