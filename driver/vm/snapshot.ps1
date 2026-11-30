# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Records the state an OpenAV driver install changes (service key, driver file, filter list,
# certificate stores, driver store), for clean-check.ps1. TEST-SIGNING VM ONLY. Read-only.
param(
    [Parameter(Mandatory = $true)][string]$Out,
    [switch]$IAmInTheTestVm
)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-TestVm -Confirmed:$IAmInTheTestVm
if (Test-Path $Out) { throw "$Out exists; refusing to overwrite an earlier snapshot." }
Get-OpenAvState | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 -Path $Out
Write-Output "State written to $Out"
