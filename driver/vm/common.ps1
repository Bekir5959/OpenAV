# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Shared helpers of the OpenAV driver VM scripts (docs/PHASE10_PLAN.md, D-208).
# TEST-SIGNING VM ONLY. Windows PowerShell 5.1 compatible. Dot-sourced by the other scripts.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ServiceName = 'OpenAV'
$script:Altitude = '328010'
$script:DriverFile = Join-Path $env:windir 'System32\drivers\openav.sys'
$script:ServiceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$script:ServiceName"

function Assert-TestVm([switch]$Confirmed) {
    if (-not $Confirmed) {
        throw 'Refusing to run: pass -IAmInTheTestVm to confirm this is the disposable test-signing VM (docs/VM_SETUP.md).'
    }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run from an elevated PowerShell (Administrator).'
    }
}

function Test-TestSigning {
    $out = & bcdedit.exe /enum '{current}' 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "bcdedit failed: $out" }
    return ($out -match '(?im)^\s*testsigning\s+Yes\s*$')
}

function Invoke-Checked([string]$File, [string[]]$Arguments) {
    $output = & $File @Arguments 2>&1 | Out-String
    $code = $LASTEXITCODE
    return [pscustomobject]@{ Code = $code; Output = $output.Trim() }
}

function Get-FilterLines {
    $r = Invoke-Checked 'fltmc.exe' @('filters')
    if ($r.Code -ne 0) { throw "fltmc filters failed ($($r.Code)): $($r.Output)" }
    return ($r.Output -split "`r?`n")
}

function Test-FilterLoaded {
    foreach ($line in Get-FilterLines) {
        if ($line -match "^\s*$script:ServiceName\s+\d+\s+$script:Altitude") { return $true }
    }
    return $false
}

# The state the install changes, as one object that serialises to stable JSON (D-208).
function Get-OpenAvState {
    $filters = @(Get-FilterLines | Where-Object { $_ -match '^\S+\s+\d+\s+\d' } |
        ForEach-Object { ($_ -split '\s+')[0] } | Sort-Object)
    $certs = @()
    foreach ($store in 'Root', 'TrustedPublisher') {
        $certs += @(Get-ChildItem "Cert:\LocalMachine\$store" | ForEach-Object { "$store/$($_.Thumbprint)" })
    }
    $drivers = Invoke-Checked 'pnputil.exe' @('/enum-drivers')
    $oem = @($drivers.Output -split "`r?`n" | Where-Object { $_ -match 'openav' })
    [ordered]@{
        service_key_present = (Test-Path $script:ServiceKey)
        driver_file_present = (Test-Path $script:DriverFile)
        filter_names        = $filters
        certificates        = @($certs | Sort-Object)
        driver_store_openav = $oem
    }
}
