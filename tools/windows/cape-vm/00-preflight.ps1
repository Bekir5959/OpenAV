# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 0: can this PC host it? (docs/WSB_PLAN.md WP3, D-428, D-430). Changes
# nothing.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\00-preflight.ps1
#       [-Profile Balanced|Max] [-VmPath D:\VMs] [-Final] [-Json]
#
# Checks: Windows edition (Pro or higher), version and CPU vendor (AMD nested virtualization
# needs Windows 11), virtualization in firmware and SLAT, AVX (MongoDB 8), the VM size the
# profile gives on this PC (memory, vCPUs, disk) and the SSH client. With -Final (after
# 06-finish.ps1) it checks the isolation instead: the switch is internal, the VM has no other
# adapter, no NAT covers the internal network, the CAPE API answers on the internal address,
# the VM forwards nothing from the analysis guest's network (`guest-forward`, read over SSH) and
# the host's firewall blocks inbound connections on the internal switch (`host-firewall`, D-282).
# Exit code 0: nothing blocking; 2: something blocks; 1: the check itself failed. With -Json
# one JSON object (state ok|blocked|failed, sizing, checks) is printed (contract: CapeVm.psm1).
param(
    [ValidateSet('Balanced', 'Max')] [string]$Profile = 'Balanced',
    [string]$VmPath = '',
    [switch]$Final,
    [switch]$Json
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
$s = Get-CapeVmSettings
Initialize-CapeVmRun -Script '00-preflight' -Json:$Json

$results = New-Object System.Collections.Generic.List[object]
function Add-Check([string]$Id, [string]$State, [string]$Detail) {
    $results.Add([pscustomobject][ordered]@{ id = $Id; state = $State; detail = $Detail })
}

try {
    if (-not $Final) {
        $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
        if ($edition -like 'Core*') {
            Add-Check 'edition' 'blocking' "Windows Home ($edition) has no Hyper-V; Pro, Enterprise or Education is needed"
        } else {
            Add-Check 'edition' 'ok' $edition
        }

        $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
        $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
        $vendor = $cpu.Manufacturer
        if ($vendor -match 'AMD' -and $build -lt 22000) {
            Add-Check 'nested' 'blocking' 'AMD processors support nested virtualization only on Windows 11 (VM configuration 9.3 or later)'
        } else {
            Add-Check 'nested' 'ok' "$vendor, Windows build $build"
        }

        $cs = Get-CimInstance Win32_ComputerSystem
        if ($cs.HypervisorPresent) {
            Add-Check 'virtualization' 'ok' 'a hypervisor is running (Hyper-V or VBS), so VT-x/AMD-V is enabled'
        } elseif (-not $cpu.VirtualizationFirmwareEnabled) {
            Add-Check 'virtualization' 'blocking' 'virtualization is disabled in the firmware: enable Intel VT-x / AMD-V (SVM) in the BIOS/UEFI'
        } elseif (-not $cpu.SecondLevelAddressTranslationExtensions) {
            Add-Check 'virtualization' 'blocking' 'the processor has no SLAT (EPT/RVI), which Hyper-V needs'
        } else {
            Add-Check 'virtualization' 'ok' 'enabled in firmware, SLAT present'
        }

        $avx = $null
        $avxType = 'System.Runtime.Intrinsics.X86.Avx' -as [type]
        if ($avxType) { $avx = [bool]$avxType::IsSupported }
        if ($null -eq $avx) {
            Add-Check 'avx' 'unknown' 'cannot be read from Windows PowerShell 5.1; MongoDB 8 (CAPE) needs AVX - check the CPU model, or run this script in PowerShell 7'
        } elseif ($avx) {
            Add-Check 'avx' 'ok' 'AVX supported'
        } else {
            Add-Check 'avx' 'blocking' 'the processor has no AVX; MongoDB 8, which CAPE uses, does not run without it'
        }

        $sizing = Get-CapeVmHostSizing -Profile $Profile -Path $VmPath
        Set-CapeVmRunSizing $sizing
        if ($sizing.ok -and @($sizing.warnings).Count -gt 0) {
            Add-Check 'sizing' 'attention' (Format-CapeVmSizing $sizing)
        } elseif ($sizing.ok) {
            Add-Check 'sizing' 'ok' (Format-CapeVmSizing $sizing)
        } else {
            Add-Check 'sizing' 'blocking' $sizing.problem
        }

        if (-not (Get-Command ssh.exe -ErrorAction SilentlyContinue)) {
            Add-Check 'ssh' 'blocking' 'the Windows OpenSSH Client is not installed (Settings > System > Optional features)'
        } else {
            Add-Check 'ssh' 'ok' 'OpenSSH Client present'
        }
    } else {
        $sw = Get-VMSwitch -Name $s.SwitchName -ErrorAction SilentlyContinue
        if (-not $sw) {
            Add-Check 'switch' 'blocking' "switch $($s.SwitchName) does not exist"
        } elseif ($sw.SwitchType -ne 'Internal') {
            Add-Check 'switch' 'blocking' "switch $($s.SwitchName) is $($sw.SwitchType), not Internal"
        } else {
            Add-Check 'switch' 'ok' 'internal (host and VM only)'
        }

        $adapters = @(Get-VMNetworkAdapter -VMName $s.VmName -ErrorAction SilentlyContinue)
        $other = @($adapters | Where-Object { $_.SwitchName -ne $s.SwitchName })
        if ($adapters.Count -eq 0) {
            Add-Check 'adapters' 'blocking' "VM $($s.VmName) not found or without a network adapter"
        } elseif ($other.Count -gt 0) {
            Add-Check 'adapters' 'blocking' "the VM still has an adapter on $(($other | ForEach-Object { $_.SwitchName }) -join ', '); run 06-finish.ps1"
        } else {
            Add-Check 'adapters' 'ok' 'only the internal adapter'
        }

        $net = Get-CapeVmInternalNet
        $nat = @(Get-NetNat -ErrorAction SilentlyContinue | Where-Object { $_.InternalIPInterfaceAddressPrefix -eq $net })
        if ($nat.Count -gt 0) {
            Add-Check 'nat' 'blocking' "a NAT ($($nat[0].Name)) routes $net to the outside; remove it with Remove-NetNat"
        } else {
            Add-Check 'nat' 'ok' "no NAT for $net"
        }

        if (Test-TcpPort $s.VmIp $s.ApiPort) {
            Add-Check 'api' 'ok' "CAPE answers on http://$($s.VmIp):$($s.ApiPort)"
        } else {
            Add-Check 'api' 'blocking' "nothing answers on $($s.VmIp):$($s.ApiPort); is the VM running and CAPE's web service up?"
        }

        # Guest -> host and guest -> internet (D-282): the VM's forwarding rules, the host's rule.
        $guard = Get-CapeVmGuestGuardState
        Add-Check 'guest-forward' $guard.state $guard.detail
        $hostFw = Get-CapeVmHostFirewallState
        Add-Check 'host-firewall' $hostFw.state $hostFw.detail
    }

    Set-CapeVmRunChecks @($results)
    if (-not $Json) { $results | Format-Table -AutoSize | Out-String -Width 200 | Write-Output }
    $blocking = @($results | Where-Object { $_.state -eq 'blocking' })
    if ($blocking.Count -gt 0) {
        exit (Complete-CapeVmRun 'blocked' "$($blocking.Count) blocking problem(s): fix them and run this check again.")
    }
    exit (Complete-CapeVmRun 'ok' 'Nothing blocking.')
} catch {
    exit (Complete-CapeVmRun 'failed' $_.Exception.Message)
}
