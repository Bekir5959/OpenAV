# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Tests of the local CAPE VM sizing rule (D-432, Get-CapeVmSizing), of the -Json result
# shape (Complete-CapeVmRun) and of the guest guard's rule lines (D-282). Pure: touches no VM, no Hyper-V, no network. Run by CI after the
# parse check:  pwsh -NoProfile -File tools\windows\cape-vm\tests\sizing.tests.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\CapeVm.psm1') -Force
# An unexpected error names the failing line and the call stack instead of a bare message.
trap {
    Write-Output "ERROR: $($_.Exception.GetType().FullName): $($_.Exception.Message)"
    Write-Output $_.InvocationInfo.PositionMessage
    Write-Output $_.ScriptStackTrace
    exit 1
}

$failures = 0
function Expect([string]$Name, $Actual, $Expected) {
    if ("$Actual" -ne "$Expected") {
        Write-Output "FAIL $Name : expected '$Expected', got '$Actual'"
        $script:failures++
    } else {
        Write-Output "ok   $Name"
    }
}
function Size([string]$P, [double]$Ram, [int]$Cpus) {
    $z = Get-CapeVmSizing -Profile $P -HostRamGB $Ram -HostCpus $Cpus
    "$($z.vm_ram_gb)/$($z.vm_cpus)/$($z.ok)"
}

# The maintainer's examples (memory): 8 GB -> 3 / 4, 12 GB -> 4 / 7, 32 GB -> 12 / 19.
Expect '8 GB balanced' (Size Balanced 8 4) '3/2/True'
Expect '8 GB max' (Size Max 8 4) '4/3/True'
Expect '12 GB balanced' (Size Balanced 12 6) '4/2/True'
Expect '12 GB max' (Size Max 12 6) '7/5/True'
Expect '32 GB balanced' (Size Balanced 32 16) '12/6/True'
Expect '32 GB max' (Size Max 32 16) '19/15/True'
# An "8 GB" PC that reports 7.8 GB counts as 8.
Expect '7.8 GB reported' (Size Balanced 7.8 4) '3/2/True'
# The host keeps 4 GB; below 3 GB for the VM it is refused (a host under about 7 GB).
$z = Get-CapeVmSizing -Profile Max -HostRamGB 6 -HostCpus 4
Expect '6 GB refused' $z.ok $false
Expect '6 GB says why' ($z.problem -match '3 GB') $true
# vCPUs: Max = logical - 1; Balanced at least 2 from 3 logical CPUs on, never above logical - 1.
Expect 'cpus 4 max' (Get-CapeVmSizing -Profile Max -HostRamGB 32 -HostCpus 4).vm_cpus 3
Expect 'cpus 6 max' (Get-CapeVmSizing -Profile Max -HostRamGB 32 -HostCpus 6).vm_cpus 5
Expect 'cpus 3 balanced' (Get-CapeVmSizing -Profile Balanced -HostRamGB 32 -HostCpus 3).vm_cpus 2
Expect 'cpus 2 balanced' (Get-CapeVmSizing -Profile Balanced -HostRamGB 32 -HostCpus 2).vm_cpus 1
Expect 'cpus 1 refused' (Get-CapeVmSizing -Profile Balanced -HostRamGB 32 -HostCpus 1).ok $false
# Below 8 GB of VM memory: a warning, never a refusal; the guest gets VM - 2 GB (at least 2).
$z = Get-CapeVmSizing -Profile Balanced -HostRamGB 12 -HostCpus 8
Expect 'small vm warns' (@($z.warnings).Count -ge 1 -and $z.warnings[0] -match 'Windows 10') $true
Expect 'small vm guest' $z.guest_ram_gb 2
$z = Get-CapeVmSizing -Profile Balanced -HostRamGB 32 -HostCpus 16
Expect 'large vm no warning' @($z.warnings).Count 0
Expect 'large vm guest' $z.guest_ram_gb 10
# Swap: max(4, ram / 2), at most 16.
Expect 'swap 3 GB vm' (Get-CapeVmSizing -Profile Balanced -HostRamGB 8 -HostCpus 4).swap_gb 4
Expect 'swap 12 GB vm' (Get-CapeVmSizing -Profile Balanced -HostRamGB 32 -HostCpus 16).swap_gb 6
Expect 'swap cap' (Get-CapeVmSizing -Profile Max -HostRamGB 64 -HostCpus 16).swap_gb 16
# Disk: 120 / 200 GB with 20 % of the drive free; steps down to what fits (>= 80 GB) with a
# warning; refused below 80 GB; an existing disk counts as allocated.
$z = Get-CapeVmSizing -Profile Balanced -HostRamGB 32 -HostCpus 16 -DriveTotalGB 500 -DriveFreeGB 300
Expect 'disk fits' "$($z.disk_gb)/$($z.ok)/$(@($z.warnings).Count)" '120/True/0'
$z = Get-CapeVmSizing -Profile Balanced -HostRamGB 32 -HostCpus 16 -DriveTotalGB 500 -DriveFreeGB 200
Expect 'disk steps down' "$($z.disk_gb)/$($z.ok)/$(@($z.warnings).Count)" '100/True/1'
$z = Get-CapeVmSizing -Profile Balanced -HostRamGB 32 -HostCpus 16 -DriveTotalGB 500 -DriveFreeGB 150
Expect 'disk too small' $z.ok $false
$z = Get-CapeVmSizing -Profile Max -HostRamGB 32 -HostCpus 16 -DriveTotalGB 500 -DriveFreeGB 150 -ExistingDiskGB 200
Expect 'existing disk' "$($z.disk_gb)/$($z.ok)" '200/True'

# The JSON contract of -Json runs, with the warnings.
Initialize-CapeVmRun -Script 'test' -Json
Set-CapeVmRunSizing (Get-CapeVmSizing -Profile Balanced -HostRamGB 12 -HostCpus 8)
Add-CapeVmRunWarning 'extra'
$json = Complete-CapeVmRun 'ok' 'done'
$text = @($json)[0]
$code = @($json)[-1]
$obj = $text | ConvertFrom-Json
Expect 'json v' $obj.v 1
Expect 'json script' $obj.script 'test'
Expect 'json state' $obj.state 'ok'
Expect 'json sizing' $obj.sizing.vm_ram_gb 4
Expect 'json warnings' @($obj.warnings).Count 2
Expect 'json last warning' @($obj.warnings)[-1] 'extra'
Expect 'json exit code' $code 0
Initialize-CapeVmRun -Script 'test' -Json
Expect 'json blocked code' @(Complete-CapeVmRun 'blocked' 'x')[-1] 2
Initialize-CapeVmRun -Script 'test' -Json
$o = @(Complete-CapeVmRun 'failed' 'x')[0] | ConvertFrom-Json
Expect 'json empty warnings' @($o.warnings).Count 0

# Step records and check rows in the JSON, as 00-preflight and Invoke-CapeVmStep build them. The
# dry run records the step and does nothing else; its state file lives in a throw-away folder.
$env:LOCALAPPDATA = Join-Path ([System.IO.Path]::GetTempPath()) "openav-sizing-test-$PID"
Initialize-CapeVmRun -Script 'test' -Json
Invoke-CapeVmStep -Step 'probe' -Description 'test step' -Action { } -DryRun 2>$null
Set-CapeVmRunChecks @([pscustomobject][ordered]@{ id = 'edition'; state = 'ok'; detail = 'Pro' })
$o = @(Complete-CapeVmRun 'dry-run' 'x')[0] | ConvertFrom-Json
Expect 'json step' "$(@($o.steps)[0].step)/$(@($o.steps)[0].state)" 'probe/dry-run'
Expect 'json check' "$(@($o.checks)[0].id)/$(@($o.checks)[0].state)" 'edition/ok'
Remove-Item -Recurse -Force -LiteralPath $env:LOCALAPPDATA -ErrorAction SilentlyContinue

# The guest guard (D-282): the rules as `iptables -S` prints them, the unit that holds them and
# the comparison the final check uses.
$rules = @(Get-CapeVmGuestGuardRules)
Expect 'guard internal net' (Get-CapeVmInternalNet) '192.168.250.0/24'
Expect 'guard rule count' $rules.Count 2
Expect 'guard rule host' $rules[0] '-s 192.168.122.0/24 -d 192.168.250.0/24 -j DROP'
Expect 'guard rule all' $rules[1] '-s 192.168.122.0/24 -j DROP'
$unit = Get-CapeVmGuestGuardUnit
$unitLines = @($unit -split "`n")
Expect 'guard unit no CR' $unit.Contains("`r") $false
Expect 'guard unit start lines' @($unitLines | Where-Object { $_ -like 'ExecStart=/usr/sbin/iptables -w 10 -t mangle -I FORWARD -s 192.168.122.0/24 *-j DROP' }).Count 2
Expect 'guard unit stop lines' @($unitLines | Where-Object { $_ -like 'ExecStop=/usr/sbin/iptables -w 10 -t mangle -D FORWARD -s 192.168.122.0/24 *-j DROP' }).Count 2
Expect 'guard unit stop host' ($unitLines -contains 'ExecStop=/usr/sbin/iptables -w 10 -t mangle -D FORWARD -s 192.168.122.0/24 -d 192.168.250.0/24 -j DROP') $true
Expect 'guard unit install' ($unitLines -contains 'WantedBy=multi-user.target') $true
Expect 'guard nothing present' @(Get-CapeVmGuestGuardMissing @('-P FORWARD ACCEPT')).Count 2
Expect 'guard empty output' @(Get-CapeVmGuestGuardMissing @()).Count 2
$only = @(Get-CapeVmGuestGuardMissing @('-P FORWARD ACCEPT', '-A FORWARD -s 192.168.122.0/24 -j DROP'))
Expect 'guard host rule missing' "$($only.Count)/$($only[0])" '1/-s 192.168.122.0/24 -d 192.168.250.0/24 -j DROP'
# A rule for another source, or an ACCEPT, does not count.
Expect 'guard wrong rules' @(Get-CapeVmGuestGuardMissing @('-A FORWARD -s 192.168.123.0/24 -j DROP', '-A FORWARD -s 192.168.122.0/24 -j ACCEPT')).Count 2
Expect 'guard complete' @(Get-CapeVmGuestGuardMissing @('-P FORWARD ACCEPT', '-A FORWARD -s 192.168.122.0/24 -j DROP ', '-A FORWARD -s 192.168.122.0/24 -d 192.168.250.0/24 -j DROP', 'enabled')).Count 0

if ($failures -gt 0) {
    Write-Output "$failures test(s) failed"
    exit 1
}
Write-Output 'all sizing tests passed'
