# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Unloads and removes the OpenAV minifilter and the package's test certificate (D-208).
# TEST-SIGNING VM ONLY. Every step reports what it did; a step that finds nothing to do says so.
param(
    [Parameter(Mandatory = $true)][string]$Package,
    [switch]$IAmInTheTestVm
)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-TestVm -Confirmed:$IAmInTheTestVm
$Package = (Resolve-Path $Package).Path
$thumbprint = (Get-Content (Join-Path $Package 'openav-test.thumbprint') -Raw).Trim()
if ($thumbprint -notmatch '^[0-9A-F]{40}$') { throw "Bad thumbprint file: '$thumbprint'" }

# 1. Unload (also detaches every instance).
if (Test-FilterLoaded) {
    # With a time limit: an unload that waits for a client port that is never closed would
    # otherwise block this script (and a CI job) for as long as it is allowed to run.
    $log = Join-Path ([IO.Path]::GetTempPath()) "openav-uninstall-unload-$PID"
    $r = Invoke-WithTimeout 'fltmc.exe' @('unload', $ServiceName) 300 $log
    Remove-Item -Force "$log.out", "$log.err" -ErrorAction SilentlyContinue
    if ($r.TimedOut) { throw 'fltmc unload did not finish within 300 s; the filter is still loaded (is a client still connected?). Nothing was removed.' }
    if ($r.Code -ne 0) { throw "fltmc unload failed ($($r.Code)): $($r.Output)" }
    Write-Output 'Filter unloaded.'
} else {
    Write-Output 'Filter was not loaded.'
}

# 2. INF uninstall: stops and deletes the service, deletes the driver file and the service key.
$r = Invoke-Checked 'rundll32.exe' @('setupapi.dll,InstallHinfSection', 'DefaultUninstall.NTamd64', '132', (Join-Path $Package 'openav.inf'))
Write-Output "INF uninstall finished. $($r.Output)"

# 3. Anything the INF uninstall left behind is removed explicitly and reported.
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    $r = Invoke-Checked 'sc.exe' @('delete', $ServiceName)
    Write-Output "Service still present after INF uninstall; sc delete: $($r.Output)"
}
if (Test-Path $ServiceKey) {
    Remove-Item -Recurse -Force $ServiceKey
    Write-Output 'Service key still present; removed.'
}
if (Test-Path $DriverFile) {
    $left = Remove-DriverFile $DriverFile
    if ($left) { throw $left }
    Write-Output 'Driver file still present; removed.'
}

# 4. Remove exactly the certificate this package added.
foreach ($store in 'Root', 'TrustedPublisher') {
    $path = "Cert:\LocalMachine\$store\$thumbprint"
    if (Test-Path $path) {
        Remove-Item -Path $path
        Write-Output "Removed test certificate from LocalMachine\$store."
    } else {
        Write-Output "Test certificate not in LocalMachine\$store."
    }
}
Write-Output 'Uninstalled. Now run clean-check.ps1 with the snapshot taken by install.ps1.'
