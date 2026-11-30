# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Phase 10 acceptance "clean after uninstall" (D-208): compares the current state with the
# snapshot install.ps1 took before installing and fails on any difference. TEST-SIGNING VM ONLY.
# Read-only. Exit code 0 = clean, 1 = differences (listed).
param(
    [Parameter(Mandatory = $true)][string]$Before,
    [switch]$IAmInTheTestVm
)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-TestVm -Confirmed:$IAmInTheTestVm

$expected = Get-Content -Raw $Before | ConvertFrom-Json
$current = Get-OpenAvState | ConvertTo-Json -Depth 4 | ConvertFrom-Json
$differences = @()
foreach ($key in 'service_key_present', 'driver_file_present') {
    if ($expected.$key -ne $current.$key) { $differences += "${key}: before=$($expected.$key) now=$($current.$key)" }
}
foreach ($key in 'filter_names', 'certificates', 'driver_store_openav') {
    $diff = Compare-Object -ReferenceObject @($expected.$key) -DifferenceObject @($current.$key)
    foreach ($d in @($diff)) {
        if ($d) { $differences += "${key}: $($d.SideIndicator) $($d.InputObject)" }
    }
}
if (Test-FilterLoaded) { $differences += "filter $ServiceName is still loaded" }
if ($differences.Count -gt 0) {
    Write-Output 'NOT CLEAN:'
    $differences | ForEach-Object { Write-Output "  $_" }
    exit 1
}
Write-Output 'CLEAN: no difference from the pre-install snapshot.'
exit 0
