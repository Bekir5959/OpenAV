# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 0: can this PC host it? (docs/WSB_PLAN.md WP3, D-428). Changes nothing.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\00-preflight.ps1 [-VmDrive D:] [-Final]
#
# Checks: Windows edition (Pro or higher), version and CPU vendor (AMD nested virtualization
# needs Windows 11), virtualization in firmware and SLAT, AVX (MongoDB 8), memory and free
# disk. With -Final (after 06-finish.ps1) it checks the isolation instead: the switch is
# internal, the VM has no other adapter, no NAT covers the internal network, and the CAPE API
# answers on the internal address. Exit code 0: nothing blocking; 1: something blocks.
param(
    [string]$VmDrive = '',
    [switch]$Final
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
$s = Get-CapeVmSettings

$results = New-Object System.Collections.Generic.List[object]
function Add-Check([string]$Id, [string]$State, [string]$Detail) {
    $results.Add([pscustomobject]@{ Check = $Id; State = $State; Detail = $Detail })
}

if (-not $Final) {
    $edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    if ($edition -like 'Core*') {
        Add-Check 'edition' 'BLOCKING' "Windows Home ($edition) has no Hyper-V; Pro, Enterprise or Education is needed"
    } else {
        Add-Check 'edition' 'ok' $edition
    }

    $build = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $vendor = $cpu.Manufacturer
    if ($vendor -match 'AMD' -and $build -lt 22000) {
        Add-Check 'nested' 'BLOCKING' 'AMD processors support nested virtualization only on Windows 11 (VM configuration 9.3 or later)'
    } else {
        Add-Check 'nested' 'ok' "$vendor, Windows build $build"
    }

    $cs = Get-CimInstance Win32_ComputerSystem
    if ($cs.HypervisorPresent) {
        Add-Check 'virtualization' 'ok' 'a hypervisor is running (Hyper-V or VBS), so VT-x/AMD-V is enabled'
    } elseif (-not $cpu.VirtualizationFirmwareEnabled) {
        Add-Check 'virtualization' 'BLOCKING' 'virtualization is disabled in the firmware: enable Intel VT-x / AMD-V (SVM) in the BIOS/UEFI'
    } elseif (-not $cpu.SecondLevelAddressTranslationExtensions) {
        Add-Check 'virtualization' 'BLOCKING' 'the processor has no SLAT (EPT/RVI), which Hyper-V needs'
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
        Add-Check 'avx' 'BLOCKING' 'the processor has no AVX; MongoDB 8, which CAPE uses, does not run without it'
    }

    $ramGB = [math]::Floor($cs.TotalPhysicalMemory / 1GB)
    if ($ramGB -lt 12) {
        Add-Check 'memory' 'BLOCKING' "$ramGB GB installed; the VM alone needs $($s.MemoryGB) GB of static memory"
    } elseif ($ramGB -lt 16) {
        Add-Check 'memory' 'attention' "$ramGB GB installed; 16 GB or more is recommended"
    } else {
        Add-Check 'memory' 'ok' "$ramGB GB installed"
    }

    if (-not $VmDrive) { $VmDrive = $env:SystemDrive }
    $letter = $VmDrive.TrimEnd(':', '\')
    $vol = Get-Volume -DriveLetter $letter -ErrorAction SilentlyContinue
    if (-not $vol) {
        Add-Check 'disk' 'unknown' "drive $VmDrive not found"
    } else {
        $freeGB = [math]::Floor($vol.SizeRemaining / 1GB)
        $need = $s.DiskGB + 10
        if ($freeGB -lt $need) {
            Add-Check 'disk' 'BLOCKING' "$freeGB GB free on $($letter):, $need GB needed (VM disk $($s.DiskGB) GB plus ISOs)"
        } else {
            Add-Check 'disk' 'ok' "$freeGB GB free on $($letter):"
        }
    }

    if (-not (Get-Command ssh.exe -ErrorAction SilentlyContinue)) {
        Add-Check 'ssh' 'BLOCKING' 'the Windows OpenSSH Client is not installed (Settings > System > Optional features)'
    } else {
        Add-Check 'ssh' 'ok' 'OpenSSH Client present'
    }
} else {
    $sw = Get-VMSwitch -Name $s.SwitchName -ErrorAction SilentlyContinue
    if (-not $sw) {
        Add-Check 'switch' 'BLOCKING' "switch $($s.SwitchName) does not exist"
    } elseif ($sw.SwitchType -ne 'Internal') {
        Add-Check 'switch' 'BLOCKING' "switch $($s.SwitchName) is $($sw.SwitchType), not Internal"
    } else {
        Add-Check 'switch' 'ok' 'internal (host and VM only)'
    }

    $adapters = @(Get-VMNetworkAdapter -VMName $s.VmName -ErrorAction SilentlyContinue)
    $other = @($adapters | Where-Object { $_.SwitchName -ne $s.SwitchName })
    if ($adapters.Count -eq 0) {
        Add-Check 'adapters' 'BLOCKING' "VM $($s.VmName) not found or without a network adapter"
    } elseif ($other.Count -gt 0) {
        Add-Check 'adapters' 'BLOCKING' "the VM still has an adapter on $(($other | ForEach-Object { $_.SwitchName }) -join ', '); run 06-finish.ps1"
    } else {
        Add-Check 'adapters' 'ok' 'only the internal adapter'
    }

    $net = "$($s.HostIp.Substring(0, $s.HostIp.LastIndexOf('.'))).0/$($s.PrefixLength)"
    $nat = @(Get-NetNat -ErrorAction SilentlyContinue | Where-Object { $_.InternalIPInterfaceAddressPrefix -eq $net })
    if ($nat.Count -gt 0) {
        Add-Check 'nat' 'BLOCKING' "a NAT ($($nat[0].Name)) routes $net to the outside; remove it with Remove-NetNat"
    } else {
        Add-Check 'nat' 'ok' "no NAT for $net"
    }

    if (Test-TcpPort $s.VmIp $s.ApiPort) {
        Add-Check 'api' 'ok' "CAPE answers on http://$($s.VmIp):$($s.ApiPort)"
    } else {
        Add-Check 'api' 'BLOCKING' "nothing answers on $($s.VmIp):$($s.ApiPort); is the VM running and CAPE's web service up?"
    }
}

$results | Format-Table -AutoSize | Out-String -Width 200 | Write-Output
$blocking = @($results | Where-Object { $_.State -eq 'BLOCKING' })
if ($blocking.Count -gt 0) {
    Write-Output "$($blocking.Count) blocking problem(s): fix them and run this check again."
    exit 1
}
Write-Output 'Nothing blocking.'
exit 0
