# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, guest check: is the Windows analysis guest ready for CAPE? (docs/WSB_PLAN.md
# WP3, D-428). Read-only: it changes nothing in the VM or the guest.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\07-guest-check.ps1 -GuestName win10 -GuestIp 192.168.122.105
#
# Checks over SSH inside the CAPE VM: the libvirt domain exists and is defined in CAPE's
# kvm.conf with that address, it has exactly one snapshot (CAPE restores it for every
# analysis), and the CAPE agent in the guest answers on port 8000. The guest itself is prepared
# by hand with your own Windows ISO and licence (README.md, "Windows guest").
param(
    [Parameter(Mandatory)] [string]$GuestName,
    [Parameter(Mandatory)] [string]$GuestIp
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
if ($GuestName -notmatch '^[A-Za-z0-9_.-]{1,64}$') { throw '-GuestName: letters, digits, _ . - only' }
$ip = $null
if (-not [System.Net.IPAddress]::TryParse($GuestIp, [ref]$ip)) { throw '-GuestIp is not an IP address' }

$failed = 0
function Test-Remote([string]$What, [string]$Command) {
    try {
        Invoke-CapeVmSsh -Log 'guest-check.log' -Command $Command | Out-Null
        Write-Output "ok        $What"
    } catch {
        Write-Output "PROBLEM   $What"
        $script:failed++
    }
}

Test-Remote "libvirt domain $GuestName exists" "sudo virsh dominfo $GuestName"
Test-Remote "exactly one snapshot of $GuestName" "test `$(sudo virsh snapshot-list $GuestName --name | grep -c .) -eq 1"
Test-Remote "kvm.conf defines a machine with ip $GuestIp" "grep -Eq '^ip *= *$([regex]::Escape($GuestIp))\s*$' /opt/CAPEv2/conf/kvm.conf"
Test-Remote "the CAPE agent answers on $($GuestIp):8000 (guest running)" "curl -fsS -m 5 http://$($GuestIp):8000/ >/dev/null"

if ($failed -gt 0) {
    Write-Output "$failed problem(s); see README.md, section Windows guest."
    exit 1
}
Write-Output 'The guest looks ready. Shut it down (CAPE starts it from the snapshot) and run 06-finish.ps1.'
exit 0
