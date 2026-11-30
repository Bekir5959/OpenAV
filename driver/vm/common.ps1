# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Shared helpers of the OpenAV driver VM scripts (docs/PHASE10_PLAN.md, D-208).
# TEST-SIGNING VM ONLY. Windows PowerShell 5.1 compatible. Dot-sourced by the other scripts.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ServiceName = 'OpenAV'
# The test altitude (not allocated by Microsoft; D-232). The same text is in openav.inf and in
# av-driver-logic (altitude.rs), whose test compares the three.
$script:Altitude = '324570.7'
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
        if ($line -match "^\s*$script:ServiceName\s+\d+\s+$([regex]::Escape($script:Altitude))(\s|$)") { return $true }
    }
    return $false
}

# Loaded filters other than ours that use our altitude (name and line), from `fltmc filters`.
# Two filters cannot share an altitude on a volume: the load would fail with
# ERROR_FLT_INSTANCE_ALTITUDE_COLLISION (0x801F0011).
function Get-AltitudeCollisions {
    $hits = @()
    foreach ($line in Get-FilterLines) {
        if ($line -match "^\s*(\S+)\s+\d+\s+$([regex]::Escape($script:Altitude))(\s|$)" -and $Matches[1] -ne $script:ServiceName) {
            $hits += $line.Trim()
        }
    }
    return $hits
}

# Runs a program with a time limit; a program that does not finish is killed and reported.
function Invoke-WithTimeout([string]$File, [string[]]$Arguments, [int]$Seconds, [string]$LogBase) {
    $p = Start-Process -FilePath $File -ArgumentList $Arguments -NoNewWindow -PassThru `
        -RedirectStandardOutput "$LogBase.out" -RedirectStandardError "$LogBase.err"
    if (-not $p.WaitForExit($Seconds * 1000)) {
        try { $p.Kill() } catch { }
        return [pscustomobject]@{ TimedOut = $true; Code = $null; Output = '' }
    }
    $p.WaitForExit()
    $text = ((Get-Content -Raw "$LogBase.out" -ErrorAction SilentlyContinue), (Get-Content -Raw "$LogBase.err" -ErrorAction SilentlyContinue)) -join ' '
    return [pscustomobject]@{ TimedOut = $false; Code = $p.ExitCode; Output = "$text".Trim() }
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
