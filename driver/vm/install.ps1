# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Installs and loads the OpenAV minifilter from a CI `driver` job artifact (D-207, D-208).
# TEST-SIGNING VM ONLY: refuses to run without -IAmInTheTestVm, without Administrator rights or
# when test signing is off. It never changes boot settings; enable test signing yourself
# (docs/VM_SETUP.md section 5) and take a VM snapshot first.
param(
    [Parameter(Mandatory = $true)][string]$Package,
    [Parameter(Mandatory = $true)][string]$Snapshot,
    # The thumbprint the CI `driver` job printed for this build. When given, the package's own
    # certificate must match it, so a swapped artifact is not trusted as a root (VM procedure).
    [string]$ExpectedThumbprint = '',
    # Keep an existing snapshot instead of refusing: an upgrade reinstalls the driver, and the
    # snapshot taken before the first install is still the state clean-check.ps1 compares with.
    [switch]$KeepSnapshot,
    [switch]$IAmInTheTestVm
)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-TestVm -Confirmed:$IAmInTheTestVm
if (-not (Test-TestSigning)) {
    throw 'Test signing is off. In the VM only: bcdedit /set testsigning on, reboot, then rerun.'
}

$Package = (Resolve-Path $Package).Path
foreach ($name in 'openav.sys', 'openav.inf', 'openav.cat', 'openav-test.cer', 'openav-test.thumbprint') {
    if (-not (Test-Path (Join-Path $Package $name))) { throw "Package file missing: $name" }
}
$thumbprint = (Get-Content (Join-Path $Package 'openav-test.thumbprint') -Raw).Trim()
if ($thumbprint -notmatch '^[0-9A-F]{40}$') { throw "Bad thumbprint file: '$thumbprint'" }
$cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2((Join-Path $Package 'openav-test.cer'))
if ($cert.Thumbprint -ne $thumbprint) { throw "Certificate thumbprint $($cert.Thumbprint) does not match $thumbprint" }
if ($ExpectedThumbprint -and ($thumbprint -ne $ExpectedThumbprint.Trim().ToUpperInvariant())) {
    throw "Package certificate $thumbprint is not the expected build certificate $ExpectedThumbprint."
}
if ((Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) -or (Test-Path $DriverFile)) {
    throw 'An OpenAV driver is already installed; run uninstall.ps1 first.'
}

# 1. State before the install (clean-check.ps1 compares against it).
if ($KeepSnapshot -and (Test-Path $Snapshot)) {
    Write-Output "Keeping the earlier snapshot $Snapshot (clean-check compares against the state before the first install)."
} else {
    & (Join-Path $PSScriptRoot 'snapshot.ps1') -Out $Snapshot -IAmInTheTestVm
}
# Files only: the package also contains the vm\ folder, and Get-FileHash fails on a directory.
Get-ChildItem -File -Recurse $Package | Get-FileHash -Algorithm SHA256 | Format-Table -AutoSize | Out-String -Width 200 | Write-Output

# Steps 2-4 change the machine; a failure in any of them removes what was already done
# (certificate, service, driver file) before the error is reported.
try {
    # 2. Trust exactly this build's throw-away test certificate.
    foreach ($store in 'Root', 'TrustedPublisher') {
        Import-Certificate -FilePath (Join-Path $Package 'openav-test.cer') -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
    }
    $sig = Get-AuthenticodeSignature (Join-Path $Package 'openav.sys')
    Write-Output "openav.sys signature: $($sig.Status) ($($sig.SignerCertificate.Thumbprint))"
    if ($sig.SignerCertificate.Thumbprint -ne $thumbprint) { throw 'openav.sys is not signed by the package certificate.' }
    # A file changed after signing keeps its signer certificate; only a Valid status proves the content.
    if ($sig.Status -ne 'Valid') { throw "openav.sys signature is not valid: $($sig.Status)" }

    # 3. Install the service from the INF (copies openav.sys, creates the service and its Instances key).
    $r = Invoke-Checked 'rundll32.exe' @('setupapi.dll,InstallHinfSection', 'DefaultInstall.NTamd64', '128', (Join-Path $Package 'openav.inf'))
    if (-not (Test-Path $ServiceKey) -or -not (Test-Path $DriverFile)) {
        throw "INF install did not create the service or the driver file. $($r.Output)"
    }

    # 4. Load. The loaded filters are printed first (diagnostics), and a filter that already uses
    #    our altitude stops the load with a clear message instead of error 0x801F0011.
    Write-Output 'Loaded filters before the load (fltmc filters):'
    Get-FilterLines | Write-Output
    $collisions = @(Get-AltitudeCollisions)
    if ($collisions.Count -gt 0) {
        throw "Altitude $Altitude is already used by a loaded filter: $($collisions -join '; '). The OpenAV test altitude must be changed (driver/openav.inf, driver/vm/common.ps1, av-driver-logic altitude.rs)."
    }
    $r = Invoke-Checked 'fltmc.exe' @('load', $ServiceName)
    if ($r.Code -ne 0) {
        Write-Output 'Loaded filters after the failed load (fltmc filters):'
        Get-FilterLines | Write-Output
        throw "fltmc load failed ($($r.Code)): $($r.Output)"
    }
} catch {
    Write-Output "Install failed; removing what was installed: $($_.Exception.Message)"
    try { & (Join-Path $PSScriptRoot 'uninstall.ps1') -Package $Package -IAmInTheTestVm } catch { Write-Output "Cleanup failed too: $($_.Exception.Message)" }
    throw
}
& (Join-Path $PSScriptRoot 'verify.ps1') -IAmInTheTestVm
Write-Output "Installed. Keep '$Snapshot' for clean-check.ps1 after uninstall.ps1."
