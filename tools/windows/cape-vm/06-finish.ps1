# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 6: cut the VM off from the internet and verify the isolation
# (docs/WSB_PLAN.md WP3, D-428). Elevated PowerShell, after the Windows guest is prepared and
# snapshotted (09-guest-install.ps1 or README.md) - the guest preparation needs the setup
# adapter's internet access.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\06-finish.ps1 [-DryRun] [-Json]
#
# Removes the temporary setup adapter (Default Switch), so the VM keeps only the internal,
# host-only adapter, then runs the checks of 00-preflight.ps1 -Final: internal switch, no other
# adapter, no NAT for the internal network, CAPE answering on the internal address, no
# forwarding from the analysis guest's network, the host's firewall block. Samples analysed
# afterwards have no internet access and no path to the Windows host. The two isolation steps
# of 02 and 04 (host firewall rule, guest guard, D-282) are repeated here under the same step
# names, so a setup made before they existed gets them by running this script again.
param(
    [switch]$DryRun,
    [switch]$Json
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
Initialize-CapeVmRun -Script '06-finish' -Json:$Json
try {
    $s = Get-CapeVmSettings
    if (-not $DryRun) { Assert-Administrator }
    Invoke-CapeVmStep -Step 'remove-setup-adapter' -Description 'remove the temporary internet adapter of the VM' -DryRun:$DryRun -Action {
        $setup = Get-VMNetworkAdapter -VMName $s.VmName -Name 'Setup' -ErrorAction SilentlyContinue
        if ($setup) { Remove-VMNetworkAdapter -VMName $s.VmName -Name 'Setup' }
        $others = @(Get-VMNetworkAdapter -VMName $s.VmName | Where-Object { $_.SwitchName -ne $s.SwitchName })
        foreach ($a in $others) {
            "Removing extra adapter $($a.Name) on $($a.SwitchName)"
            Remove-VMNetworkAdapter -VMNetworkAdapter $a
        }
    }
    Invoke-CapeVmStep -Step 'host-firewall' -Description "Windows Firewall rule '$($s.HostFirewall)': block all inbound on the internal switch" -DryRun:$DryRun -Action {
        Set-CapeVmHostFirewall
    }
    Invoke-CapeVmStep -Step 'guest-guard' -Description "drop forwarding from the analysis guest network $($s.GuestNet) (no path to the Windows host or the internet)" -DryRun:$DryRun -Action {
        Install-CapeVmGuestGuard
    }
    if ($DryRun) { exit (Complete-CapeVmRun 'dry-run' 'Nothing was changed; then the isolation checks run.') }

    # The isolation checks, taken over as this run's checks.
    $text = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot '00-preflight.ps1') -Final -Json 2>$null
    $result = ($text | Select-Object -Last 1) | ConvertFrom-Json
    Set-CapeVmRunChecks @($result.checks)
    foreach ($c in $result.checks) { Write-CapeVmLog ("{0,-13} {1,-9} {2}" -f $c.id, $c.state, $c.detail) }
    if ($result.state -eq 'ok') {
        exit (Complete-CapeVmRun 'ok' 'The CAPE VM is isolated and ready. Check it from OpenAV: av-cli detonate --config <cape-local.toml> --preflight')
    }
    exit (Complete-CapeVmRun $result.state $result.message)
} catch {
    exit (Complete-CapeVmRun 'failed' $_.Exception.Message)
}
