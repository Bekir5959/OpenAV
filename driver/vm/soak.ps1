# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Phase 10 acceptance step 6 on a disposable runner (D-268): the loaded minifilter with the
# INSTALLED service in enforce mode under -Minutes of ordinary use — programs starting, DLLs
# loading, files written, listed and deleted — without a bug check, a denied program or a lost
# connection. TEST-SIGNING VM OR DISPOSABLE CI RUNNER ONLY. Driver Verifier needs a reboot and
# stays a VM step (docs/VM_SETUP.md). Expects the filter loaded (install.ps1); leaves the
# service removed and the filter unloaded.
param(
    [Parameter(Mandatory = $true)][string]$Bin,
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [int]$Minutes = 60,
    [switch]$IAmInTheTestVm
)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-TestVm -Confirmed:$IAmInTheTestVm
if (-not (Test-FilterLoaded)) { throw "Filter $ServiceName is not loaded; run install.ps1 first." }
$Bin = (Resolve-Path $Bin).Path
New-Item -ItemType Directory -Force $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
# The installer refuses a location that non-administrators can change (D-231): the programs
# go to a folder of their own under %ProgramFiles%, removed again at the end.
$install = Join-Path $env:ProgramFiles 'OpenAV-Soak'
if (Test-Path $install) { Remove-Item -Recurse -Force $install }
$data = Join-Path $WorkDir 'data'
$files = Join-Path $WorkDir 'files'
New-Item -ItemType Directory -Force $install, $files | Out-Null
foreach ($name in 'av-service', 'av-worker', 'av-cli', 'av-rar-worker', 'av-emu-worker') {
    $src = Join-Path $Bin "$name.exe"
    if (Test-Path $src) { Copy-Item $src (Join-Path $install "$name.exe") -Force }
}
$svc = Join-Path $install 'av-service.exe'
$cli = Join-Path $install 'av-cli.exe'
# Ordinary programs, each started with arguments that make it finish by itself (exit code 0).
$programs = @(
    @{ File = (Join-Path $env:windir 'System32\whoami.exe'); Args = '/user' },
    @{ File = (Join-Path $env:windir 'System32\cmd.exe'); Args = '/c echo openav' },
    @{ File = (Join-Path $env:windir 'System32\where.exe'); Args = 'cmd.exe' },
    @{ File = (Join-Path $env:windir 'System32\hostname.exe'); Args = '' },
    @{ File = (Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe');
        Args = '-NoProfile -Command "Get-ChildItem $env:windir\System32 -Filter *.dll | Select-Object -First 200 | Measure-Object | Out-Null"' }
)
function Invoke-Program($p) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $p.File
    $info.Arguments = $p.Args
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    try { $proc = [System.Diagnostics.Process]::Start($info) } catch {
        for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) {
            if ($e -is [System.ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 5) { return 'denied' }
        }
        throw
    }
    $null = $proc.StandardOutput.ReadToEnd()
    $proc.WaitForExit()
    return "exit:$($proc.ExitCode)"
}
$installed = $false
try {
    $r = Invoke-Checked $svc @('install', '--data-dir', $data, '--driver', '--enforce')
    if ($r.Code -ne 0) { throw "av-service install failed ($($r.Code)): $($r.Output)" }
    $installed = $true
    $deadline = (Get-Date).AddSeconds(180)
    $status = ''
    while ((Get-Date) -lt $deadline) {
        $status = (Invoke-Checked $cli @('service', 'status')).Output
        if ($status -match 'driver: connected, enforce') { break }
        Start-Sleep -Seconds 2
    }
    if ($status -notmatch 'driver: connected, enforce') { throw "The service did not connect: $status" }
    $end = (Get-Date).AddMinutes($Minutes)
    $iterations = 0
    while ((Get-Date) -lt $end) {
        foreach ($p in $programs) {
            $r = Invoke-Program $p
            if ($r -ne 'exit:0') { throw "Iteration ${iterations}: $($p.File) $($p.Args) -> $r" }
        }
        # File activity: write, copy, list, delete.
        $f = Join-Path $files "doc-$iterations.txt"
        Set-Content -Path $f -Value ("openav soak $iterations " * 200)
        Copy-Item $f "$f.copy"
        $null = Get-ChildItem $files
        Remove-Item $f, "$f.copy"
        $iterations++
        if ($iterations % 50 -eq 0) {
            $status = (Invoke-Checked $cli @('service', 'status')).Output
            if ($status -notmatch 'driver: connected, enforce') { throw "Iteration ${iterations}: the service lost the driver: $status" }
            Write-Output "iteration $iterations, $([int]($end - (Get-Date)).TotalMinutes) min left"
        }
    }
    $status = (Invoke-Checked $cli @('service', 'status')).Output
    Write-Output $status
    if ($status -notmatch 'driver: connected, enforce') { throw "The service lost the driver: $status" }
    Write-Output "OK: $iterations iterations in $Minutes min without a denied program or a lost connection."
} finally {
    if ($installed) {
        $null = Invoke-Checked $cli @('service', 'authorise-stop', '--reason', 'soak done')
        $r = Invoke-Checked $svc @('uninstall')
        Write-Output "uninstall: $($r.Code) $($r.Output)"
    }
    Remove-Item -Recurse -Force $install -ErrorAction SilentlyContinue
    $r = Invoke-WithTimeout 'fltmc.exe' @('unload', $ServiceName) 120 (Join-Path $WorkDir 'unload-soak')
    Write-Output "final unload: timed out $($r.TimedOut), code $($r.Code)"
}
if (Test-FilterLoaded) { throw 'The filter is still listed after the soak.' }
