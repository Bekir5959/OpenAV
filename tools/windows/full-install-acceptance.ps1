# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Acceptance of install.ps1 and uninstall.ps1 with every driver (the path install-full.ps1 takes)
# on a DISPOSABLE Windows machine in test-signing mode: CI job `driver-load`, after the
# protected-service acceptance. Checks:
#   1. install.ps1 -Driver <package> -Enforce -DiskFilter -DiskEnforce -Elam <package> installs the
#      minifilter (the service connects in enforce mode), the disk upper filter (boot start, in the
#      disk class UpperFilters, Mode 1) and the early-launch driver (boot start, Early-Launch
#      group), and the service runs as an anti-malware protected process light (0x31);
#   2. a second run with the same arguments upgrades in place (the protected service is stopped
#      through the authorised stop, the drivers are replaced) and ends in the same state;
#   3. uninstall.ps1 -RemoveData removes everything: services, drivers, both certificates, the disk
#      class UpperFilters entry (the value is as before), the program folder and the data folder.
# The boot-start drivers do not load here (no restart); their boot behaviour is a VM item
# (docs/VM_SETUP.md). The job's minifilter is removed first: install.ps1 installs its own.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\full-install-acceptance.ps1
#       -DriverPackage <openav-driver> -ElamPackage <elam package> -Bin <signed programs>
#       -IAmOnADisposableMachine
param(
    [Parameter(Mandatory = $true)][string]$DriverPackage,
    [Parameter(Mandatory = $true)][string]$ElamPackage,
    [Parameter(Mandatory = $true)][string]$Bin,
    [switch]$IAmOnADisposableMachine
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IAmOnADisposableMachine) { throw 'This script installs and removes OpenAV and boot-start drivers system-wide: pass -IAmOnADisposableMachine on a throw-away machine only.' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$DriverPackage = (Resolve-Path $DriverPackage).Path
$ElamPackage = (Resolve-Path $ElamPackage).Path
. (Join-Path $PSScriptRoot 'openav-drivers.ps1')

$install = Join-Path $env:ProgramFiles 'OpenAV'
$data = Join-Path $env:ProgramData 'OpenAV'
if ((Get-Service -Name 'OpenAV' -ErrorAction SilentlyContinue) -or (Test-Path $install) -or (Test-Path $data)) {
    throw 'OpenAV is already present on this machine; the acceptance needs a clean machine.'
}
if ((Test-OavDiskFilterInstalled) -or (Test-OavElamInstalled)) { throw 'A disk filter or early-launch driver of OpenAV is already installed.' }
$work = Join-Path $env:TEMP "openav-full-install-acceptance-$PID"
$dist = Join-Path $work 'dist'
New-Item -ItemType Directory -Force $dist | Out-Null
foreach ($name in 'av-service', 'av-worker', 'av-cli') { Copy-Item (Join-Path $Bin "$name.exe") (Join-Path $dist "$name.exe") }
$driverThumbprint = (Get-Content (Join-Path $DriverPackage 'openav-test.thumbprint') -Raw).Trim()
$elamThumbprint = (Get-Content (Join-Path $ElamPackage 'openavelam-test.thumbprint') -Raw).Trim()
$filtersBefore = @(Get-OavDiskUpperFilters)
Write-Output "Disk class UpperFilters before: $($filtersBefore -join ', ')"

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OavFullProtection {
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr p, int cls, ref byte info, int len, out int ret);
    // PS_PROTECTION of a process (ProcessProtectionInformation = 61); -1 when it cannot be read.
    public static int Of(int pid) {
        IntPtr h = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if (h == IntPtr.Zero) { return -1; }
        try {
            byte level = 0; int ret;
            return NtQueryInformationProcess(h, 61, ref level, 1, out ret) == 0 ? level : -1;
        } finally { CloseHandle(h); }
    }
}
'@

function Assert-FullInstall([string]$What) {
    $cli = Join-Path $install 'av-cli.exe'
    $deadline = (Get-Date).AddSeconds(180)
    $status = ''
    while ((Get-Date) -lt $deadline) {
        $status = & $cli service status 2>&1 | Out-String
        if ($LASTEXITCODE -eq 0 -and $status -match 'driver: connected, enforce') { break }
        Start-Sleep -Seconds 2
    }
    if ($status -notmatch 'driver: connected, enforce') { throw "${What}: the service did not connect to the minifilter in enforce mode: $status" }
    $servicePid = (Get-CimInstance Win32_Service -Filter "Name='OpenAV'").ProcessId
    $protection = [OavFullProtection]::Of([int]$servicePid)
    if ($protection -ne 0x31) { throw ('{0}: the service is not an anti-malware protected process light (protection 0x{1:X2}).' -f $What, $protection) }
    if ((Get-OavDiskUpperFilters) -notcontains $script:OavDiskService) { throw "${What}: OpenAVDisk is not in the disk class UpperFilters." }
    $disk = Get-ItemProperty $script:OavDiskServiceKey
    $mode = (Get-ItemProperty "$script:OavDiskServiceKey\Parameters").Mode
    if ($disk.Start -ne 0 -or $mode -ne 1) { throw "${What}: the disk filter is not a boot-start filter in enforce mode (Start $($disk.Start), Mode $mode)." }
    $elam = Get-ItemProperty $script:OavElamServiceKey
    if ($elam.Start -ne 0 -or $elam.Group -ne 'Early-Launch') { throw "${What}: openavelam is not a boot-start early-launch driver (Start $($elam.Start), Group '$($elam.Group)')." }
    foreach ($f in 'disk-package\openavdisk.inf', 'elam-package\openavelam.inf', 'driver-package\openav.inf') {
        if (-not (Test-Path (Join-Path $install $f))) { throw "${What}: $f is not recorded in $install." }
    }
    Write-Output "OK (${What}): minifilter connected in enforce mode, disk filter and early-launch driver installed, service protected (0x31)."
}

$failed = $false
try {
    # The job's minifilter (installed by driver\vm\install.ps1, not recorded by install.ps1).
    & (Join-Path $repo 'driver\vm\uninstall.ps1') -Package $DriverPackage -IAmInTheTestVm
    $installArgs = @{ From = $dist; Driver = $DriverPackage; Enforce = $true; DiskFilter = $true; DiskEnforce = $true; Elam = $ElamPackage; NoNetworkMonitor = $true }
    & (Join-Path $PSScriptRoot 'install.ps1') @installArgs
    Assert-FullInstall 'fresh install'
    # The upgrade runs as its own PowerShell with a time limit (D-468): twice it printed nothing
    # until the job's limit. Its transcript (install.ps1 writes one per run) shows how far it
    # got; on a timeout it is printed with the state of the services and drivers.
    $before = @(Get-ChildItem (Join-Path $env:TEMP 'openav-install-*.log') -ErrorAction SilentlyContinue | ForEach-Object FullName)
    $upgradeArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'install.ps1'),
        '-From', $dist, '-Driver', $DriverPackage, '-Enforce', '-DiskFilter', '-DiskEnforce', '-Elam', $ElamPackage, '-NoNetworkMonitor')
    Write-Output "$(Get-Date -Format o) upgrade: install.ps1 started (at most 600 s)"
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $upgradeArgs -NoNewWindow -PassThru
    $null = $p.Handle
    $ended = $p.WaitForExit(600 * 1000)
    $transcript = @(Get-ChildItem (Join-Path $env:TEMP 'openav-install-*.log') -ErrorAction SilentlyContinue |
        Where-Object { $before -notcontains $_.FullName } | Sort-Object LastWriteTime | Select-Object -Last 1)
    $out = if ($transcript) { Get-Content -Raw -LiteralPath $transcript[0].FullName } else { '' }
    if (-not $ended) {
        Write-Output "$(Get-Date -Format o) TIMEOUT: the upgrade did not end within 600 s. Its transcript so far:"
        Write-Output $out
        Write-OavState
        # The whole tree (the installer's rundll32, sc or av-service children), not only the shell.
        $killed = & taskkill.exe /T /F /PID $p.Id 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            Write-Output "taskkill /T /F of the upgrade (pid $($p.Id)) failed ($LASTEXITCODE): $($killed.Trim())"
            try { $p.Kill() } catch { Write-Output "could not stop the upgrade: $($_.Exception.Message)" }
        }
        throw 'The upgrade in place did not end within 600 s (transcript and state printed above).'
    }
    Write-Output "$(Get-Date -Format o) upgrade: install.ps1 ended with exit code $($p.ExitCode)"
    if ($p.ExitCode -ne 0) { Write-Output $out; throw "The upgrade in place failed (exit code $($p.ExitCode))." }
    if ($out -notmatch 'upgrading in place') { throw 'The second install.ps1 run did not upgrade in place.' }
    Assert-FullInstall 'upgrade in place'
} catch {
    $failed = $true
    Write-Output "FAILED: $($_.Exception.Message)"
} finally {
    try {
        & (Join-Path $PSScriptRoot 'uninstall.ps1') -RemoveData
    } catch {
        $failed = $true
        Write-Output "FAILED: uninstall.ps1: $($_.Exception.Message)"
    }
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
$left = @()
foreach ($name in 'OpenAV', 'OpenAVWatchdog', 'OpenAVFilter') {
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { $left += "service $name" }
}
if (Test-Path $script:OavDiskServiceKey) { $left += 'OpenAVDisk service key' }
if (Test-Path $script:OavElamServiceKey) { $left += 'OpenAVElam service key' }
foreach ($file in 'openav.sys', 'openavdisk.sys', 'openavelam.sys') {
    if (Test-Path (Join-Path $env:windir "System32\drivers\$file")) { $left += $file }
}
$filtersAfter = @(Get-OavDiskUpperFilters)
if (($filtersAfter -join ',') -ne ($filtersBefore -join ',')) { $left += "disk class UpperFilters '$($filtersAfter -join ', ')' (before: '$($filtersBefore -join ', ')')" }
foreach ($store in 'Root', 'TrustedPublisher') {
    foreach ($t in $driverThumbprint, $elamThumbprint) {
        if (Test-Path "Cert:\LocalMachine\$store\$t") { $left += "certificate $t in $store" }
    }
}
if (Test-Path $install) { $left += $install }
if (Test-Path $data) { $left += $data }
if ($left) { Write-Output "Left behind: $($left -join ', ')"; $failed = $true }
if ($failed) { exit 1 }
Write-Output 'FULL INSTALL ACCEPTANCE: PASS'
exit 0
