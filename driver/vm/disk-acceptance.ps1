# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Runtime acceptance of the OpenAV disk upper filter openavdisk.sys (Phase 13 WP 6, D-444).
# TEST-SIGNING VM OR DISPOSABLE CI RUNNER ONLY: refuses to run without -IAmInTheTestVm or without
# Administrator rights. Needs the package certificate trusted (run after install.ps1, before
# uninstall.ps1) and av-sim.exe.
#
# 1. Install openavdisk.inf: the service OpenAVDisk exists (boot start) and the disk class's
#    UpperFilters keep every earlier entry and end with OpenAVDisk.
# 2. Enforce (Parameters\Mode = 1): `av-sim raw-disk` attaches a scratch virtual disk (a new disk
#    stack, so the filter attaches to it) and its write of sector 0 through \\.\PhysicalDriveN is
#    refused, the read-back shows sector 0 unchanged, and the System log has event ID 2 of source
#    OpenAVDisk naming av-sim.exe.
# 3. Audit (Mode = 0, read when the driver loads again): the same write succeeds and event ID 1
#    names av-sim.exe.
# 4. Uninstall: the service, the driver file and the event source are gone and UpperFilters is
#    exactly what it was before step 1 (removed directly, class entry first, D-457); the inbox
#    filter FsDepends, loaded by Windows for the scratch disk, is unloaded if it was not loaded.
# Already running disks never get the filter in this test (no reboot), so nothing but the scratch
# disk is ever filtered. Logs go to -WorkDir.
param(
    [Parameter(Mandatory = $true)][string]$Package,
    [Parameter(Mandatory = $true)][string]$AvSim,
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [switch]$IAmInTheTestVm
)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-TestVm -Confirmed:$IAmInTheTestVm

$DiskService = 'OpenAVDisk'
$DiskServiceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$DiskService"
$DiskDriverFile = Join-Path $env:windir 'System32\drivers\openavdisk.sys'
$EventSourceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System\$DiskService"
$ClassKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}'

$Package = (Resolve-Path $Package).Path
$AvSim = (Resolve-Path $AvSim).Path
New-Item -ItemType Directory -Force $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
$inf = Join-Path $Package 'openavdisk.inf'
$simDir = Join-Path $WorkDir 'raw-disk'
New-Item -ItemType Directory -Force $simDir | Out-Null

function Get-UpperFilters {
    return @((Get-ItemProperty -Path $ClassKey -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters)
}

function Set-DiskMode([int]$Mode) {
    New-Item -Path "$DiskServiceKey\Parameters" -Force | Out-Null
    Set-ItemProperty -Path "$DiskServiceKey\Parameters" -Name Mode -Value $Mode -Type DWord
}

# The mode is read when the driver loads; it unloads when its last device (the scratch disk's) is
# removed. Waits until it is not running, so the next run loads it with the new mode.
function Wait-DiskDriverStopped {
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name $DiskService -ErrorAction SilentlyContinue
        if ($null -eq $svc -or $svc.Status -eq 'Stopped') { return }
        Start-Sleep -Milliseconds 500
    }
    throw "$DiskService did not unload within 60 s after the scratch disk was removed."
}

# Runs av-sim raw-disk and returns its exit code and output; logged to the work directory.
function Invoke-RawDisk([string]$Name) {
    $r = Invoke-Checked $AvSim @('raw-disk', '--i-am-in-a-vm', '--dir', $simDir)
    Set-Content -Path (Join-Path $WorkDir "$Name.log") -Value "exit $($r.Code)`r`n$($r.Output)"
    # Write-Host: anything written to the output stream would become part of the return value.
    Write-Host "av-sim raw-disk ($Name): exit $($r.Code): $($r.Output)"
    # Leaves nothing behind for the next run, whatever this one did.
    Invoke-Checked $AvSim @('raw-disk', '--i-am-in-a-vm', '--dir', $simDir, '--undo') | Out-Null
    return $r
}

# The newest OpenAVDisk event with this ID written since $Since whose texts name av-sim.exe.
function Find-DiskEvent([int]$Id, [datetime]$Since) {
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $DiskService; Id = $Id; StartTime = $Since } -ErrorAction SilentlyContinue)
    foreach ($e in $events) {
        $texts = @($e.Properties | ForEach-Object { "$($_.Value)" }) -join ' | '
        if ($texts -match '(?i)av-sim\.exe') { return $texts }
    }
    return $null
}

function Test-FsDependsLoaded {
    return [bool](Get-FilterLines | Where-Object { $_ -match '^\s*FsDepends\s' })
}

$fsDependsBefore = Test-FsDependsLoaded
$filtersBefore = Get-UpperFilters
Write-Output "Disk class UpperFilters before: $($filtersBefore -join ', ')"
if ($filtersBefore -contains $DiskService) { throw "$DiskService is already in UpperFilters; start from a clean machine." }

$failures = @()
$installed = $false
try {
    # 1. Install.
    $sig = Get-AuthenticodeSignature (Join-Path $Package 'openavdisk.sys')
    Write-Output "openavdisk.sys signature: $($sig.Status) ($($sig.SignerCertificate.Thumbprint))"
    if ($sig.Status -ne 'Valid') { throw "openavdisk.sys signature is not valid: $($sig.Status)" }
    $r = Invoke-Checked 'rundll32.exe' @('setupapi.dll,InstallHinfSection', 'DefaultInstall.NTamd64', '132', $inf)
    $installed = $true
    if (-not (Test-Path $DiskServiceKey) -or -not (Test-Path $DiskDriverFile)) {
        throw "INF install did not create the service or the driver file. $($r.Output)"
    }
    $start = (Get-ItemProperty -Path $DiskServiceKey -Name Start).Start
    if ($start -ne 0) { $failures += "service start type is $start, expected 0 (boot)" }
    $filtersAfter = Get-UpperFilters
    Write-Output "Disk class UpperFilters after install: $($filtersAfter -join ', ')"
    $expected = @($filtersBefore) + $DiskService
    if (Compare-Object -ReferenceObject $expected -DifferenceObject $filtersAfter -SyncWindow 0) {
        $failures += "UpperFilters after install is '$($filtersAfter -join ', ')', expected '$($expected -join ', ')'"
    }

    # 2. Enforce.
    Set-DiskMode 1
    $since = (Get-Date).AddSeconds(-1)
    $r = Invoke-RawDisk 'enforce'
    if ($r.Code -eq 0) { $failures += 'enforce: the write of sector 0 succeeded' }
    elseif ($r.Output -notmatch 'refused' -or $r.Output -notmatch 'sector 0 unchanged') {
        $failures += "enforce: expected a refused write with sector 0 unchanged, got: $($r.Output)"
    }
    Start-Sleep -Seconds 2
    $denied = Find-DiskEvent -Id 2 -Since $since
    if ($null -eq $denied) { $failures += 'enforce: no OpenAVDisk event 2 naming av-sim.exe' }
    else { Write-Output "Event 2: $denied" }
    Wait-DiskDriverStopped

    # 3. Audit.
    Set-DiskMode 0
    $since = (Get-Date).AddSeconds(-1)
    $r = Invoke-RawDisk 'audit'
    if ($r.Code -ne 0) { $failures += "audit: the write of sector 0 failed: $($r.Output)" }
    Start-Sleep -Seconds 2
    $audited = Find-DiskEvent -Id 1 -Since $since
    if ($null -eq $audited) { $failures += 'audit: no OpenAVDisk event 1 naming av-sim.exe' }
    else { Write-Output "Event 1: $audited" }
    Wait-DiskDriverStopped
} catch {
    $failures += "error: $($_.Exception.Message)"
} finally {
    # 4. Uninstall (also after a failure, so the machine is left clean), without the INF (D-457):
    # `InstallHinfSection DefaultUninstall` of this package removed nothing on the runner and put
    # the class entry back. The disk class's UpperFilters entry goes first and is checked: a class
    # filter named there whose driver file and service are gone stops every disk from starting,
    # the boot disk included (audit S-3). Only then the service, the event source and the file.
    if ($installed) {
        # The INF's DefaultInstall staged the package in the driver store (clean-check of full CI
        # run 47520640445, D-459). Deleting it runs the package's DefaultUninstall, which put the
        # class entry, the service, the event source and the file back (full CI run 47528078453),
        # so it goes first and the direct removal below takes away whatever it left.
        $staged = Remove-StagedDriver 'openavdisk.inf'
        if ($staged) { $failures += "uninstall: $staged" }
        $remaining = @(Get-UpperFilters | Where-Object { $_ -and $_ -ne $DiskService })
        if ($remaining.Count -gt 0) {
            Set-ItemProperty -Path $ClassKey -Name UpperFilters -Value ([string[]]$remaining) -Type MultiString
        } else {
            Remove-ItemProperty -Path $ClassKey -Name UpperFilters -ErrorAction SilentlyContinue
        }
        if (Get-UpperFilters | Where-Object { $_ -eq $DiskService }) {
            $failures += 'uninstall: OpenAVDisk is still in the disk class UpperFilters; the driver was left installed'
        } else {
            if (Test-Path $DiskServiceKey) {
                $r = Invoke-Checked 'sc.exe' @('delete', $DiskService)
                Write-Output "sc delete ${DiskService}: exit $($r.Code) $($r.Output)"
                $deadline = (Get-Date).AddSeconds(30)
                while ((Test-Path $DiskServiceKey) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
            }
            if (Test-Path $EventSourceKey) { Remove-Item -Recurse -Force $EventSourceKey }
            $left = Remove-DriverFile $DiskDriverFile
            if ($left) {
                $failures += "uninstall: $left"
                $r = Invoke-Checked 'sc.exe' @('query', $DiskService)
                Write-Output "sc query ${DiskService}: exit $($r.Code) $($r.Output)"
            }
        }
    }
    # Attaching the scratch disk made Windows load its inbox minifilter FsDepends; when it was not
    # loaded before, it is unloaded again so the machine ends as it started (clean-check.ps1).
    if (-not $fsDependsBefore -and (Test-FsDependsLoaded)) {
        $r = $null
        foreach ($attempt in 1..10) {
            $r = Invoke-Checked 'fltmc.exe' @('unload', 'FsDepends')
            if (-not (Test-FsDependsLoaded)) { break }
            Start-Sleep -Seconds 1
        }
        if (Test-FsDependsLoaded) { $failures += "FsDepends (loaded for the scratch disk) did not unload: exit $($r.Code) $($r.Output)" }
        else { Write-Output 'FsDepends (loaded for the scratch disk) unloaded again.' }
    }
}
foreach ($leftover in $DiskServiceKey, $DiskDriverFile, $EventSourceKey) {
    if (Test-Path $leftover) { $failures += "left behind after uninstall: $leftover" }
}
$filtersEnd = Get-UpperFilters
Write-Output "Disk class UpperFilters after uninstall: $($filtersEnd -join ', ')"
if (Compare-Object -ReferenceObject @($filtersBefore) -DifferenceObject $filtersEnd -SyncWindow 0) {
    $failures += "UpperFilters after uninstall is '$($filtersEnd -join ', ')', expected '$($filtersBefore -join ', ')'"
}

if ($failures.Count -gt 0) {
    Write-Output 'DISK FILTER ACCEPTANCE FAILED:'
    $failures | ForEach-Object { Write-Output "  $_" }
    exit 1
}
Write-Output 'DISK FILTER ACCEPTANCE PASSED: enforce refused the boot-area write, audit recorded it, uninstall restored UpperFilters.'
exit 0
