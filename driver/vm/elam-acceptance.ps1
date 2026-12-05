# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Phase 13 WP 7 acceptance of the anti-malware protected service (D-446).
# TEST-SIGNING VM OR DISPOSABLE CI RUNNER ONLY: refuses to run without -IAmInTheTestVm or without
# Administrator rights. Leaves no service, driver file, program folder or certificate behind.
#
# -Package holds openavelam.sys built with OPENAV_ELAM_CERT_HASHES naming the certificate in
# openavelam-test.cer, its INF and catalog, both signed with that certificate (it carries the
# Early Launch EKU); -Bin holds av-service.exe page-hash signed with the same certificate, plus
# av-worker.exe and av-cli.exe.
#
# 1. openavelam.inf installs the boot-start early-launch driver (group Early-Launch).
# 2. `av-service install --launch-protected` registers the driver's certificate information
#    (InstallELAMCertificateInfo, no reboot) and starts the service as an anti-malware protected
#    process light: its protection byte is 0x31.
# 3. The protected service answers `av-cli service status`.
# 4. `taskkill /f` of the service process is refused (no minifilter is involved: the service is
#    installed without --driver).
# 5. `av-cli service authorise-stop` lifts the launch protection (the service changes its own
#    setting) and `av-service uninstall` stops and removes the service.
# 6. With -WithMinifilter (the minifilter openav.sys is installed; audit I-1, D-450): the service
#    is installed again with `--driver --enforce --launch-protected`, connects to the driver in
#    enforce mode and runs protected; an administrator's change of the service key is denied by
#    the registry callback, also of the LaunchProtected value; the authorised stop still lifts
#    the launch protection (the service control manager's write is let through) and the
#    uninstall stops and removes the service. Leaves the filter unloaded.
param(
    [Parameter(Mandatory = $true)][string]$Package,
    [Parameter(Mandatory = $true)][string]$Bin,
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [switch]$WithMinifilter,
    [switch]$IAmInTheTestVm
)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-TestVm -Confirmed:$IAmInTheTestVm
$Package = (Resolve-Path $Package).Path
$Bin = (Resolve-Path $Bin).Path
foreach ($name in 'openavelam.sys', 'openavelam.inf', 'openavelam.cat', 'openavelam-test.cer', 'openavelam-test.thumbprint') {
    if (-not (Test-Path (Join-Path $Package $name))) { throw "Package file missing: $name" }
}
$thumbprint = (Get-Content (Join-Path $Package 'openavelam-test.thumbprint') -Raw).Trim()
if ($thumbprint -notmatch '^[0-9A-F]{40}$') { throw "Bad thumbprint file: '$thumbprint'" }
New-Item -ItemType Directory -Force $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
$inf = Join-Path $Package 'openavelam.inf'
$driverFile = Join-Path $env:windir 'System32\drivers\openavelam.sys'
$elamKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\OpenAVElam'
# The installer refuses a location that non-administrators can change (D-231).
$install = Join-Path $env:ProgramFiles 'OpenAV-Elam-Acceptance'
if (Test-Path $install) { Remove-Item -Recurse -Force $install }
New-Item -ItemType Directory -Force $install | Out-Null
foreach ($name in 'av-service', 'av-worker', 'av-cli') {
    Copy-Item (Join-Path $Bin "$name.exe") (Join-Path $install "$name.exe") -Force
}
$svc = Join-Path $install 'av-service.exe'
$cli = Join-Path $install 'av-cli.exe'
$data = Join-Path $WorkDir 'data'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OavProtection {
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationProcess(IntPtr p, int cls, ref byte info, int len, out int ret);
    // PS_PROTECTION of a process (ProcessProtectionInformation = 61); -1 when it cannot be read.
    public static int Of(int pid) {
        IntPtr h = OpenProcess(0x1000, false, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if (h == IntPtr.Zero) { return -1; }
        try {
            byte level = 0; int ret;
            return NtQueryInformationProcess(h, 61, ref level, 1, out ret) == 0 ? level : -1;
        } finally { CloseHandle(h); }
    }
}
'@

function Get-ServicePid {
    $r = Invoke-Checked 'sc.exe' @('queryex', 'OpenAV')
    $line = @($r.Output -split "`r?`n" | Where-Object { $_ -match '^\s*PID\s*:' }) | Select-Object -First 1
    if (-not $line) { return 0 }
    return [int](($line -split ':')[1].Trim())
}

$imported = @()
$installed = $false
$failed = $false
try {
    # 1. The certificate and the early-launch driver.
    foreach ($store in 'Root', 'TrustedPublisher') {
        Import-Certificate -FilePath (Join-Path $Package 'openavelam-test.cer') -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
        $imported += "Cert:\LocalMachine\$store\$thumbprint"
    }
    foreach ($file in (Join-Path $Package 'openavelam.sys'), $svc) {
        $sig = Get-AuthenticodeSignature $file
        Write-Output "$(Split-Path -Leaf $file) signature: $($sig.Status) ($($sig.SignerCertificate.Thumbprint))"
        if ($sig.SignerCertificate.Thumbprint -ne $thumbprint) { throw "$file is not signed by the ELAM test certificate." }
    }
    $r = Invoke-Checked 'rundll32.exe' @('setupapi.dll,InstallHinfSection', 'DefaultInstall.NTamd64', '132', $inf)
    if ($r.Code -ne 0) { throw "openavelam.inf install failed ($($r.Code)): $($r.Output)" }
    $key = Get-ItemProperty $elamKey
    if (-not (Test-Path $driverFile) -or $key.Start -ne 0 -or $key.Group -ne 'Early-Launch') {
        throw "openavelam is not installed as a boot-start Early-Launch driver (Start $($key.Start), Group '$($key.Group)')."
    }
    Write-Output 'OK: openavelam.sys is installed as a boot-start early-launch driver.'

    # 2. The protected service.
    $r = Invoke-Checked $svc @('install', '--data-dir', $data, '--launch-protected')
    Write-Output "install: $($r.Code) $($r.Output)"
    if ($r.Code -ne 0) { throw "av-service install --launch-protected failed ($($r.Code))." }
    $installed = $true
    $servicePid = Get-ServicePid
    $protection = [OavProtection]::Of($servicePid)
    Write-Output ('service pid {0}: protection 0x{1:X2}' -f $servicePid, $protection)
    if ($protection -ne 0x31) { throw ('The service is not an anti-malware protected process light (protection 0x{0:X2}, expected 0x31).' -f $protection) }
    Write-Output 'OK: the service runs as an anti-malware protected process light (0x31).'

    # 3. It answers.
    $deadline = (Get-Date).AddSeconds(120)
    do {
        $r = Invoke-Checked $cli @('service', 'status')
        if ($r.Code -eq 0) { break }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
    if ($r.Code -ne 0) { throw "The protected service does not answer av-cli service status ($($r.Code)): $($r.Output)" }
    Write-Output 'OK: the protected service answers av-cli service status.'

    # 4. taskkill /f is refused.
    $r = Invoke-Checked 'taskkill.exe' @('/f', '/pid', "$servicePid")
    if ($r.Code -eq 0 -or (Get-ServicePid) -ne $servicePid) {
        throw "taskkill /f of the protected service succeeded ($($r.Code)): $($r.Output)"
    }
    Write-Output "OK: taskkill /f of the protected service was refused ($($r.Output))."

    # 5. Authorised stop and uninstall.
    $r = Invoke-Checked $cli @('service', 'authorise-stop', '--reason', 'elam acceptance')
    Write-Output "authorise-stop: $($r.Code) $($r.Output)"
    if ($r.Code -ne 0) { throw "authorise-stop failed ($($r.Code))." }
    if ($r.Output -notmatch 'launch protection lifted') { throw 'The service did not lift its launch protection for the authorised stop.' }
    $r = Invoke-Checked $svc @('uninstall')
    Write-Output "uninstall: $($r.Code) $($r.Output)"
    if ($r.Code -ne 0) { throw "av-service uninstall failed after the authorised stop ($($r.Code))." }
    $installed = $false
    if (Get-Service OpenAV -ErrorAction SilentlyContinue) { throw 'The service is still registered after the uninstall.' }
    Write-Output 'OK: after the authorised stop the protected service was stopped and removed.'

    # 6. Launch protection and the minifilter's registry protection together.
    if ($WithMinifilter) {
        $r = Invoke-Checked $svc @('install', '--data-dir', (Join-Path $WorkDir 'data-minifilter'), '--driver', '--enforce', '--launch-protected')
        Write-Output "install with the minifilter: $($r.Code) $($r.Output)"
        if ($r.Code -ne 0) { throw "av-service install --driver --enforce --launch-protected failed ($($r.Code))." }
        $installed = $true
        $deadline = (Get-Date).AddSeconds(180)
        $status = ''
        while ((Get-Date) -lt $deadline) {
            $status = (Invoke-Checked $cli @('service', 'status')).Output
            if ($status -match 'driver: connected, enforce') { break }
            Start-Sleep -Seconds 2
        }
        if ($status -notmatch 'driver: connected, enforce') { throw "The protected service did not connect to the driver in enforce mode: $status" }
        $servicePid = Get-ServicePid
        $protection = [OavProtection]::Of($servicePid)
        if ($protection -ne 0x31) { throw ('With the minifilter the service is not an anti-malware protected process light (protection 0x{0:X2}).' -f $protection) }
        Write-Output 'OK: the protected service is connected to the minifilter in enforce mode.'
        foreach ($value in 'OavAcceptance', 'LaunchProtected') {
            $r = Invoke-Checked 'reg.exe' @('add', 'HKLM\SYSTEM\CurrentControlSet\Services\OpenAV', '/v', $value, '/t', 'REG_DWORD', '/d', '0', '/f')
            if ($r.Code -eq 0) { throw "An administrator's change of the value $value in the service key was not denied." }
        }
        Write-Output 'OK: changes of the service key by an administrator are denied, also of LaunchProtected.'
        $r = Invoke-Checked $cli @('service', 'authorise-stop', '--reason', 'elam acceptance with the minifilter')
        Write-Output "authorise-stop: $($r.Code) $($r.Output)"
        if ($r.Code -ne 0) { throw "authorise-stop failed with the minifilter in enforce mode ($($r.Code))." }
        if ($r.Output -notmatch 'launch protection lifted') { throw 'The service did not lift its launch protection while the minifilter protects its key.' }
        # SERVICE_LAUNCH_PROTECTED_NONE removes the value (full CI run 47536151319): a missing
        # value and 0 both mean not launch-protected; under StrictMode a missing property throws.
        $launch = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\OpenAV').PSObject.Properties['LaunchProtected']
        if ($launch) { $launch = $launch.Value }
        if ($launch) { throw "LaunchProtected is still $launch after the authorised stop." }
        $r = Invoke-Checked $svc @('uninstall')
        Write-Output "uninstall: $($r.Code) $($r.Output)"
        if ($r.Code -ne 0) { throw "av-service uninstall failed after the authorised stop with the minifilter ($($r.Code))." }
        $installed = $false
        if (Get-Service OpenAV -ErrorAction SilentlyContinue) { throw 'The service is still registered after the uninstall with the minifilter.' }
        Write-Output 'OK: with the minifilter in enforce mode the authorised stop and the uninstall work.'
    }
} catch {
    $failed = $true
    Write-Output "FAILED: $($_.Exception.Message)"
} finally {
    if ($installed) {
        $null = Invoke-Checked $cli @('service', 'authorise-stop', '--reason', 'elam acceptance cleanup')
        $r = Invoke-Checked $svc @('uninstall')
        Write-Output "cleanup uninstall: $($r.Code) $($r.Output)"
    }
    if ($WithMinifilter -and (Test-FilterLoaded)) {
        $r = Invoke-WithTimeout 'fltmc.exe' @('unload', $ServiceName) 120 (Join-Path $WorkDir 'unload-elam')
        Write-Output "filter unload: timed out $($r.TimedOut), code $($r.Code)"
    }
    $r = Invoke-Checked 'rundll32.exe' @('setupapi.dll,InstallHinfSection', 'DefaultUninstall.NTamd64', '132', $inf)
    Write-Output "openavelam.inf uninstall: $($r.Code) $($r.Output)"
    # The INF uninstall left the service key and the event source on the runner (full CI run
    # 47520640445; the disk filter's showed the same, D-457): what it left is removed here, and
    # a package it staged in the driver store too (D-459). What stays fails the checks below.
    # The staged package goes first: deleting it runs its DefaultUninstall, which for the disk
    # filter's package put everything back (full CI run 47528078453, D-460).
    $staged = Remove-StagedDriver 'openavelam.inf'
    if ($staged) { Write-Output "FAILED: $staged"; $failed = $true }
    if (Test-Path $elamKey) {
        $r = Invoke-Checked 'sc.exe' @('delete', 'OpenAVElam')
        Write-Output "sc delete OpenAVElam: exit $($r.Code) $($r.Output)"
        $deadline = (Get-Date).AddSeconds(30)
        while ((Test-Path $elamKey) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    }
    $elamSource = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System\OpenAVElam'
    if (Test-Path $elamSource) { Remove-Item -Recurse -Force $elamSource }
    $fileLeft = Remove-DriverFile $driverFile
    if ($fileLeft) { Write-Output "FAILED: $fileLeft"; $failed = $true }
    foreach ($path in $imported) { Remove-Item -Path $path -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $install -ErrorAction SilentlyContinue
}
$left = @()
if (Test-Path $driverFile) { $left += $driverFile }
if (Test-Path $elamKey) { $left += $elamKey }
if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System\OpenAVElam') { $left += 'OpenAVElam event source' }
if (Get-Service OpenAV, OpenAVWatchdog -ErrorAction SilentlyContinue) { $left += 'OpenAV services' }
foreach ($store in 'Root', 'TrustedPublisher') {
    if (Test-Path "Cert:\LocalMachine\$store\$thumbprint") { $left += "certificate in $store" }
}
if ($left) { Write-Output "Left behind: $($left -join ', ')"; $failed = $true }
if ($failed) { exit 1 }
Write-Output 'ELAM ACCEPTANCE: PASS'
exit 0
