# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 2: the internal switch and the Ubuntu VM (docs/WSB_PLAN.md WP3, D-428,
# D-430). Elevated PowerShell, after 01-enable-hyperv.ps1 and a restart.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\02-create-vm.ps1
#       [-Profile Balanced|Max] [-VmPath D:\VMs] [-DryRun] [-Json]
#
# - Size from the host (D-432): memory Balanced = host x (1/3 + 0.05), Max = x 0.60, whole GB,
#   the host keeps 4 GB, at least 3 GB (below 8 GB with a warning); vCPUs Balanced ~ 38 % (at
#   least 2), Max = logical - 1; disk 120 GB (Balanced) or 200 GB (Max), stepping down to what
#   fits with 20 % of the drive left free (at least 80 GB, with a warning). The numbers and
#   warnings are printed first; -DryRun prints them and stops. Change them with 08-resize.ps1.
# - Internal switch OpenAV-CAPE-Internal with the host address 192.168.250.1/24 (no NAT, no
#   external adapter: host and VM only) and a Windows Firewall rule that blocks every inbound
#   connection on that switch's host interface: the host opens connections to the VM, never
#   the other way round (D-282).
# - Generation 2 VM OpenAV-CAPE: static memory, vCPUs with nested virtualization exposed, a
#   dynamic VHDX, Secure Boot with the Microsoft UEFI CA template (Ubuntu), the guest file-copy
#   integration service off, no automatic checkpoints.
# - Two adapters with fixed MAC addresses: the internal one, and a temporary setup adapter on
#   the Hyper-V "Default Switch" that gives the installers internet access. 06-finish.ps1
#   removes the setup adapter.
param(
    [ValidateSet('Balanced', 'Max')] [string]$Profile = 'Balanced',
    [string]$VmPath = '',
    [switch]$DryRun,
    [switch]$Json
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
$s = Get-CapeVmSettings
Initialize-CapeVmRun -Script '02-create-vm' -Json:$Json
try {
    if (-not $DryRun) { Assert-Administrator }
    if (-not $VmPath) { $VmPath = Join-Path $env:PUBLIC 'Documents\Hyper-V\OpenAV-CAPE' }

    $z = Get-CapeVmHostSizing -Profile $Profile -Path $VmPath
    Set-CapeVmRunSizing $z
    Write-CapeVmLog (Format-CapeVmSizing $z)
    if (-not $z.ok) { exit (Complete-CapeVmRun 'blocked' $z.problem) }
    if ($DryRun) {
        Invoke-CapeVmStep -Step 'switch' -Description "internal switch $($s.SwitchName)" -DryRun -Action {}
        Invoke-CapeVmStep -Step 'host-firewall' -Description "Windows Firewall rule '$($s.HostFirewall)'" -DryRun -Action {}
        Invoke-CapeVmStep -Step 'vm' -Description "VM $($s.VmName) in $VmPath" -DryRun -Action {}
        exit (Complete-CapeVmRun 'dry-run' 'Nothing was changed.')
    }

    Invoke-CapeVmStep -Step 'switch' -Description "internal switch $($s.SwitchName) with host address $($s.HostIp)/$($s.PrefixLength)" -Action {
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

    Invoke-CapeVmStep -Step 'host-firewall' -Description "Windows Firewall rule '$($s.HostFirewall)': block all inbound on the internal switch" -Action {
        Set-CapeVmHostFirewall
    }

    Invoke-CapeVmStep -Step 'vm' -Description "VM $($s.VmName) ($($z.vm_ram_gb) GB static, $($z.vm_cpus) vCPU nested, $($z.disk_gb) GB disk) in $VmPath" -Action {
        if (-not (Get-VMSwitch -Name $s.SetupSwitch -ErrorAction SilentlyContinue)) {
            throw "the Hyper-V '$($s.SetupSwitch)' (NAT to the internet, needed only during setup) was not found"
        }
        $vm = Get-VM -Name $s.VmName -ErrorAction SilentlyContinue
        if (-not $vm) {
            New-Item -ItemType Directory -Path $VmPath -Force | Out-Null
            $vhd = Join-Path $VmPath "$($s.VmName).vhdx"
            $vm = New-VM -Name $s.VmName -Generation 2 -Path $VmPath `
                -MemoryStartupBytes ([int64]$z.vm_ram_gb * 1GB) `
                -NewVHDPath $vhd -NewVHDSizeBytes ([int64]$z.disk_gb * 1GB) `
                -SwitchName $s.SwitchName
        }
        if ($vm.State -ne 'Off') { throw "VM $($s.VmName) must be off for this step" }
        Set-VMMemory -VMName $s.VmName -DynamicMemoryEnabled $false -StartupBytes ([int64]$z.vm_ram_gb * 1GB)
        Set-VMProcessor -VMName $s.VmName -Count $z.vm_cpus -ExposeVirtualizationExtensions $true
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
    exit (Complete-CapeVmRun 'ok' "Next: download the Ubuntu $($s.UbuntuRelease) live-server ISO and run 03-ubuntu-autoinstall.ps1 -IsoPath <iso> -Sha256SumsPath <SHA256SUMS>.")
} catch {
    exit (Complete-CapeVmRun 'failed' $_.Exception.Message)
}
