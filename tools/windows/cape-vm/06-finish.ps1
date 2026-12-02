# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 6: cut the VM off from the internet and verify the isolation
# (docs/WSB_PLAN.md WP3, D-428). Elevated PowerShell, after the Windows guest is prepared and
# snapshotted (README.md) - the guest preparation needs the setup adapter's internet access.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\06-finish.ps1 [-DryRun]
#
# Removes the temporary setup adapter (Default Switch), so the VM keeps only the internal,
# host-only adapter, then runs 00-preflight.ps1 -Final: internal switch, no other adapter, no
# NAT for the internal network, CAPE answering on the internal address. Samples analysed
# afterwards have no internet access.
param([switch]$DryRun)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
if (-not $DryRun) { Assert-Administrator }
$s = Get-CapeVmSettings

Invoke-CapeVmStep -Step 'remove-setup-adapter' -Description 'remove the temporary internet adapter of the VM' -DryRun:$DryRun -Action {
    $setup = Get-VMNetworkAdapter -VMName $s.VmName -Name 'Setup' -ErrorAction SilentlyContinue
    if ($setup) { Remove-VMNetworkAdapter -VMName $s.VmName -Name 'Setup' }
    $others = @(Get-VMNetworkAdapter -VMName $s.VmName | Where-Object { $_.SwitchName -ne $s.SwitchName })
    foreach ($a in $others) {
        Write-Output "Removing extra adapter $($a.Name) on $($a.SwitchName)"
        Remove-VMNetworkAdapter -VMNetworkAdapter $a
    }
}

if ($DryRun) {
    Write-Output '[dry-run] then: 00-preflight.ps1 -Final'
    exit 0
}
& (Join-Path $PSScriptRoot '00-preflight.ps1') -Final
exit $LASTEXITCODE
