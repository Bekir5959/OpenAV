# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM: change its memory and vCPUs to a profile (docs/WSB_PLAN.md WP3, D-430).
# Elevated PowerShell. Runs every time it is called (not a one-time step).
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\08-resize.ps1
#       [-Profile Balanced|Max] [-DryRun] [-Json]
#
# Computes the size from the host as 02-create-vm.ps1 does and prints it (-DryRun stops there),
# shuts the VM down cleanly (guest shutdown, up to 5 minutes; never a hard power-off), sets
# static memory and the vCPU count, starts it, waits for SSH, checks the VM's own view (memory
# and CPUs) and resizes the swap file (max(4 GB, half the memory), at most 16 GB). The disk is not
# changed (Hyper-V can grow a VHDX, but the Ubuntu volume would need resizing too).
param(
    [ValidateSet('Balanced', 'Max')] [string]$Profile = 'Balanced',
    [switch]$DryRun,
    [switch]$Json
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
Initialize-CapeVmRun -Script '08-resize' -Json:$Json
try {
    $s = Get-CapeVmSettings
    if (-not $DryRun) { Assert-Administrator }
    $vm = Get-VM -Name $s.VmName -ErrorAction SilentlyContinue
    if (-not $vm) { throw "VM $($s.VmName) does not exist; run 02-create-vm.ps1 first" }
    $vhd = Get-VMHardDiskDrive -VMName $s.VmName | Select-Object -First 1
    $existing = 0
    if ($vhd) { $existing = (Get-VHD -Path $vhd.Path).Size / 1GB }
    $z = Get-CapeVmHostSizing -Profile $Profile -Path $vhd.Path -SkipDisk
    # Only memory and vCPUs change here; the disk keeps its size.
    $z.disk_gb = [int][math]::Round($existing)
    Set-CapeVmRunSizing $z
    Write-CapeVmLog (Format-CapeVmSizing $z)
    $currentRam = [int]($vm.MemoryStartup / 1GB)
    $currentCpu = (Get-VMProcessor -VMName $s.VmName).Count
    Write-CapeVmLog "Now: $currentRam GB / $currentCpu vCPUs."
    if (-not $z.ok) { exit (Complete-CapeVmRun 'blocked' $z.problem) }
    if ($DryRun) { exit (Complete-CapeVmRun 'dry-run' 'Nothing was changed.') }
    if ($currentRam -eq $z.vm_ram_gb -and $currentCpu -eq $z.vm_cpus) {
        exit (Complete-CapeVmRun 'ok' 'The VM already has this size.')
    }

    if ($vm.State -ne 'Off') {
        Write-CapeVmLog 'Shutting the VM down (guest shutdown)...'
        Stop-VM -Name $s.VmName
        $deadline = (Get-Date).AddMinutes(5)
        while ((Get-VM -Name $s.VmName).State -ne 'Off') {
            if ((Get-Date) -gt $deadline) { throw 'the VM did not shut down within 5 minutes; shut it down yourself and run this again' }
            Start-Sleep -Seconds 5
        }
    }
    Set-VMMemory -VMName $s.VmName -DynamicMemoryEnabled $false -StartupBytes ([int64]$z.vm_ram_gb * 1GB)
    Set-VMProcessor -VMName $s.VmName -Count $z.vm_cpus -ExposeVirtualizationExtensions $true
    Start-VM -Name $s.VmName
    Wait-CapeVmSsh -TimeoutMinutes 10
    $seen = Invoke-CapeVmSsh -Log 'resize.log' -Command 'echo $(nproc) $(awk ''/MemTotal/ {print int($2/1048576+0.5)}'' /proc/meminfo)' | Select-Object -Last 1
    $parts = "$seen".Trim() -split '\s+'
    if ($parts.Count -ne 2 -or [int]$parts[0] -ne $z.vm_cpus -or [math]::Abs([int]$parts[1] - $z.vm_ram_gb) -gt 1) {
        throw "the VM reports '$seen' (CPUs, GB) instead of $($z.vm_cpus) CPUs / $($z.vm_ram_gb) GB"
    }
    Set-CapeVmSwap | ForEach-Object { Write-CapeVmLog "$_" }
    exit (Complete-CapeVmRun 'ok' "The VM now has $($z.vm_ram_gb) GB and $($z.vm_cpus) vCPUs.")
} catch {
    exit (Complete-CapeVmRun 'failed' $_.Exception.Message)
}
