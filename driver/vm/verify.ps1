# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Checks that the OpenAV minifilter is loaded at its altitude and attached to the system volume.
# TEST-SIGNING VM ONLY. Read-only.
param([switch]$IAmInTheTestVm)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-TestVm -Confirmed:$IAmInTheTestVm

if (-not (Test-FilterLoaded)) { throw "Filter $ServiceName is not loaded at altitude $Altitude (fltmc filters)." }
$r = Invoke-Checked 'fltmc.exe' @('instances', '-f', $ServiceName)
if ($r.Code -ne 0) { throw "fltmc instances failed ($($r.Code)): $($r.Output)" }
Write-Output $r.Output
$systemDrive = $env:SystemDrive
if ($r.Output -notmatch [regex]::Escape($systemDrive)) { throw "No instance on the system volume $systemDrive." }
Write-Output "OK: $ServiceName loaded at $Altitude with an instance on $systemDrive."
