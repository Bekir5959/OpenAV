# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 1: enable Hyper-V and its PowerShell module (docs/WSB_PLAN.md WP3, D-428).
# Elevated PowerShell. Changes a Windows feature; a restart is needed afterwards, which this
# script does NOT do on its own - it tells you.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\01-enable-hyperv.ps1 [-DryRun]
param([switch]$DryRun)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
if (-not $DryRun) { Assert-Administrator }

Invoke-CapeVmStep -Step 'hyperv' -Description 'enable Microsoft-Hyper-V-All (Hyper-V platform and management tools)' -DryRun:$DryRun -Action {
    $f = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
    if ($f.State -eq 'Enabled') {
        Write-Output 'Hyper-V is already enabled.'
        return
    }
    $r = Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart
    if ($r.RestartNeeded) {
        Write-Output 'Hyper-V was enabled. RESTART Windows now, then continue with 02-create-vm.ps1.'
    }
}
