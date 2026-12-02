# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 1: enable Hyper-V and its PowerShell module (docs/WSB_PLAN.md WP3, D-428).
# Elevated PowerShell. Changes a Windows feature; a restart is needed afterwards, which this
# script does NOT do on its own - it says so (with -Json: state reboot-required).
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\01-enable-hyperv.ps1 [-DryRun] [-Json]
param(
    [switch]$DryRun,
    [switch]$Json
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
Initialize-CapeVmRun -Script '01-enable-hyperv' -Json:$Json
try {
    if (-not $DryRun) { Assert-Administrator }
    $script:reboot = $false
    Invoke-CapeVmStep -Step 'hyperv' -Description 'enable Microsoft-Hyper-V-All (Hyper-V platform and management tools)' -DryRun:$DryRun -Action {
        $f = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
        if ($f.State -eq 'Enabled') {
            'Hyper-V is already enabled.'
            return
        }
        $r = Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart
        if ($r.RestartNeeded) { $script:reboot = $true }
    }
    if ($DryRun) { exit (Complete-CapeVmRun 'dry-run' 'Nothing was changed.') }
    if ($script:reboot) {
        exit (Complete-CapeVmRun 'reboot-required' 'Hyper-V was enabled. Restart Windows, then continue with 02-create-vm.ps1.')
    }
    exit (Complete-CapeVmRun 'ok' 'Hyper-V is enabled. Next: 02-create-vm.ps1.')
} catch {
    exit (Complete-CapeVmRun 'failed' $_.Exception.Message)
}
