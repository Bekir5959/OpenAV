# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 2: the internal switch and the Ubuntu VM (docs/WSB_PLAN.md WP3, D-428).
# Elevated PowerShell, after 01-enable-hyperv.ps1 and a restart.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\02-create-vm.ps1 [-VmPath D:\VMs] [-DryRun]
#
# - Internal switch OpenAV-CAPE-Internal with the host address 192.168.250.1/24 (no NAT, no
#   external adapter: host and VM only).
# - Generation 2 VM OpenAV-CAPE: 8 GB static memory, 4 vCPUs with nested virtualization exposed,
#   a 120 GB dynamic VHDX, Secure Boot with the Microsoft UEFI CA template (Ubuntu), the guest
#   file-copy integration service off, no automatic checkpoints.
# - Two adapters with fixed MAC addresses: the internal one, and a temporary setup adapter on
#   the Hyper-V "Default Switch" that gives the installers internet access. 06-finish.ps1
#   removes the setup adapter.
param(
    [string]$VmPath = '',
    [switch]$DryRun
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
if (-not $DryRun) { Assert-Administrator }
$s = Get-CapeVmSettings
if (-not $VmPath) { $VmPath = Join-Path $env:PUBLIC 'Documents\Hyper-V\OpenAV-CAPE' }

Invoke-CapeVmStep -Step 'switch' -Description "internal switch $($s.SwitchName) with host address $($s.HostIp)/$($s.PrefixLength)" -DryRun:$DryRun -Action {
    $sw = Get-VMSwitch -Name $s.SwitchName -ErrorAction SilentlyContinue
    if (-not $sw) {
        New-VMSwitch -Name $s.SwitchName -SwitchType Internal | Out-Null
    } elseif ($sw.SwitchType -ne 'Internal') {
        throw "a switch named $($s.SwitchName) exists but is $($sw.SwitchType); rename or remove it first"
    }
    $ifAlias = "vEthernet ($($s.SwitchName))"
    $have = Get-NetIPAddress -InterfaceAlias $ifAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -eq $s.HostIp }
    if (-not $have) {
        New-NetIPAddress -InterfaceAlias $ifAlias -IPAddress $s.HostIp -PrefixLength $s.PrefixLength | Out-Null
    }
}

Invoke-CapeVmStep -Step 'vm' -Description "VM $($s.VmName) ($($s.MemoryGB) GB static, $($s.ProcessorCount) vCPU nested, $($s.DiskGB) GB disk) in $VmPath" -DryRun:$DryRun -Action {
    if (-not (Get-VMSwitch -Name $s.SetupSwitch -ErrorAction SilentlyContinue)) {
        throw "the Hyper-V '$($s.SetupSwitch)' (NAT to the internet, needed only during setup) was not found"
    }
    $vm = Get-VM -Name $s.VmName -ErrorAction SilentlyContinue
    if (-not $vm) {
        New-Item -ItemType Directory -Path $VmPath -Force | Out-Null
        $vhd = Join-Path $VmPath "$($s.VmName).vhdx"
        $vm = New-VM -Name $s.VmName -Generation 2 -Path $VmPath `
            -MemoryStartupBytes ([int64]$s.MemoryGB * 1GB) `
            -NewVHDPath $vhd -NewVHDSizeBytes ([int64]$s.DiskGB * 1GB) `
            -SwitchName $s.SwitchName
    }
    if ($vm.State -ne 'Off') { throw "VM $($s.VmName) must be off for this step" }
    Set-VMMemory -VMName $s.VmName -DynamicMemoryEnabled $false -StartupBytes ([int64]$s.MemoryGB * 1GB)
    Set-VMProcessor -VMName $s.VmName -Count $s.ProcessorCount -ExposeVirtualizationExtensions $true
    Set-VMFirmware -VMName $s.VmName -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority
    Set-VM -VMName $s.VmName -CheckpointType Disabled -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
    Disable-VMIntegrationService -VMName $s.VmName -Name 'Guest Service Interface' -ErrorAction SilentlyContinue

    $internal = Get-VMNetworkAdapter -VMName $s.VmName | Where-Object { $_.SwitchName -eq $s.SwitchName } | Select-Object -First 1
    Rename-VMNetworkAdapter -VMNetworkAdapter $internal -NewName 'Internal'
    Set-VMNetworkAdapter -VMName $s.VmName -Name 'Internal' -StaticMacAddress $s.InternalMac
    if (-not (Get-VMNetworkAdapter -VMName $s.VmName -Name 'Setup' -ErrorAction SilentlyContinue)) {
        Add-VMNetworkAdapter -VMName $s.VmName -Name 'Setup' -SwitchName $s.SetupSwitch -StaticMacAddress $s.SetupMac
    }
}

if (-not $DryRun) {
    Write-Output "Next: download the Ubuntu $($s.UbuntuRelease) live-server ISO and run 03-ubuntu-autoinstall.ps1 -IsoPath <iso>."
}
