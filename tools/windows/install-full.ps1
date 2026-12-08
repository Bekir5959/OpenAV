# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Full test installation of OpenAV on a dedicated TEST computer: everything install.ps1 installs,
# plus every test-signed kernel driver (the minifilter and the disk upper filter in enforce mode,
# the early-launch driver with the service running protected), the AMSI provider and the harmless
# simulators. See docs/INSTALL.md section 8. Run in an elevated PowerShell (Administrator):
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\install-full.ps1 [-DriverPackage <dir>]
#       [-PrebuiltElam <dir>] [-ResumeAfterRestart] [-AuditOnly] [-Passive]
#
# OpenAV-Setup.exe (.github/workflows/package.yml, D-480) runs this script with everything
# prebuilt: dist\OpenAV (av-service.exe signed for the early-launch driver), dist\test-tools,
# -DriverPackage dist\openav-driver, -PrebuiltElam dist\openav-elam and -ResumeAfterRestart.
#
# The kernel driver is signed with a throw-away test certificate, so Windows loads it only in
# test-signing mode, which needs Secure Boot off. This lowers the machine's security: use a test
# computer only. The script:
#   1. checks Administrator rights, Secure Boot and test signing. If test signing is off and
#      Secure Boot is off, it turns test signing on (BitLocker is suspended for one restart) and
#      asks for a restart; run the script again afterwards. If Secure Boot is on, it stops and
#      says how to turn it off in the firmware;
#   2. builds the programs (build-release.ps1 -WithSimulators) when dist\OpenAV is missing;
#   3. takes the driver package (minifilter and disk filter) from -DriverPackage (for example the
#      `openav-driver` artifact of a green CI run), or builds it: needs the Windows Driver Kit and
#      LLVM (docs/INSTALL.md §8; build-drivers.ps1); the package is signed with a fresh test
#      certificate whose private key is deleted after signing. The early-launch driver comes from
#      -PrebuiltElam when av-service.exe carries that package's signature, or is built here (its
#      certificate resource must name the certificate that signs this machine's av-service.exe);
#      without either the service is installed unprotected, with a warning;
#   4. runs install.ps1 -Driver <package> -Enforce -DiskFilter -DiskEnforce -Elam <package> (audit
#      mode for both filters with -AuditOnly); an existing installation is upgraded in place, so
#      running this script again is safe. Restart Windows once afterwards: the disk filter and the
#      early-launch driver load at boot;
#   5. registers the AMSI provider (script scanning) and prints the status.
# Nothing is downloaded by this script.
param(
    [string]$DriverPackage = '',
    [string]$PrebuiltElam = '',
    [switch]$ResumeAfterRestart,
    [switch]$AuditOnly,
    [switch]$Passive
)
Set-StrictMode -Version Latest
# Windows PowerShell started from PowerShell 7 (or from a program PowerShell 7 started, such as
# OpenAV-Setup.exe) inherits PowerShell 7's module path, loads its modules and fails on the first
# auto-loaded command (Get-AuthenticodeSignature on the installer runner, D-480): use the machine's
# own module path.
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
}
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated PowerShell (Run as administrator).'
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
# Everything this run prints, errors included, also goes to a log (the setup runs this script in
# its own window, which closes at the end; D-480).
$transcript = Join-Path $env:TEMP ('openav-install-full-{0:yyyyMMdd-HHmmss}.log' -f (Get-Date))
Start-Transcript -Path $transcript | Out-Null
Write-Output "Log of this run: $transcript"

function Test-SecureBootOn {
    try { return [bool](Confirm-SecureBootUEFI) } catch { return $false }
}
# Test-TestSigning reads the running boot's options (language-independent, unlike bcdedit's text).
. (Join-Path $repo 'driver\vm\common.ps1')
function Test-TestSigningOn { return [bool](Test-TestSigning) }

# -ResumeAfterRestart (the installer, D-480): when test signing has to be turned on, a scheduled
# task runs this script again with the same arguments at the next sign-in of this user, elevated
# and in a visible window; the resumed run removes the task first.
$resumeTask = 'OpenAV setup (continue after restart)'
if ($ResumeAfterRestart) {
    Unregister-ScheduledTask -TaskName $resumeTask -Confirm:$false -ErrorAction SilentlyContinue
}

# 1. Boot settings for the test-signed driver.
if (-not (Test-TestSigningOn)) {
    if (Test-SecureBootOn) {
        Write-Output @'
Secure Boot is on, so Windows will not load a test-signed driver.
Turn Secure Boot off in the computer's firmware (UEFI/BIOS setup: Security or Boot -> Secure Boot ->
Disabled), start Windows again and run this script again. If the disk is encrypted with BitLocker,
keep the recovery key at hand.
'@
        exit 2
    }
    Write-Output 'Turning test-signing mode on (bcdedit /set testsigning on).'
    $bl = Get-Command Suspend-BitLocker -ErrorAction SilentlyContinue
    if ($bl) {
        $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
        if ($vol -and $vol.ProtectionStatus -eq 'On') {
            Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1 | Out-Null
            Write-Output 'BitLocker is suspended for one restart, so the boot change does not ask for the recovery key.'
        }
    }
    & bcdedit.exe /set testsigning on
    if ($LASTEXITCODE -ne 0) { throw "bcdedit failed ($LASTEXITCODE)." }
    if ($ResumeAfterRestart) {
        $again = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-NoExit', '-File', "`"$PSCommandPath`"", '-ResumeAfterRestart')
        if ($DriverPackage) { $again += @('-DriverPackage', "`"$((Resolve-Path $DriverPackage).Path)`"") }
        if ($PrebuiltElam) { $again += @('-PrebuiltElam', "`"$((Resolve-Path $PrebuiltElam).Path)`"") }
        if ($AuditOnly) { $again += '-AuditOnly' }
        if ($Passive) { $again += '-Passive' }
        $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ($again -join ' ')
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
        $runAs = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
        Register-ScheduledTask -TaskName $resumeTask -Action $action -Trigger $trigger -Principal $runAs -Force | Out-Null
        Write-Output 'Test signing is on after a restart. Restart Windows now: the installation continues by itself when you sign in again.'
    } else {
        Write-Output 'Test signing is on after a restart. Restart Windows now, then run this script again.'
    }
    exit 3
}
Write-Output 'Test signing: on.'

# 2. The programs.
$dist = Join-Path $repo 'dist\OpenAV'
if (-not (Test-Path (Join-Path $dist 'av-service.exe'))) {
    Write-Output 'Building the programs (build-release.ps1 -WithSimulators); the first build takes 20-40 minutes.'
    & (Join-Path $PSScriptRoot 'build-release.ps1') -WithSimulators
    if (-not (Test-Path (Join-Path $dist 'av-service.exe'))) { throw 'The build did not produce dist\OpenAV\av-service.exe.' }
}
# A dist\OpenAV built before build-release.ps1 included the AMSI provider: build just that DLL.
if (-not (Test-Path (Join-Path $dist 'av_amsi.dll'))) {
    Write-Output 'Building the AMSI provider (cargo build -p av-amsi --release).'
    Push-Location $repo
    try {
        & cargo build --release --locked -p av-amsi
        if ($LASTEXITCODE -ne 0) { throw "AMSI provider build failed ($LASTEXITCODE)." }
    } finally {
        Pop-Location
    }
    Copy-Item (Join-Path $repo 'target\release\av_amsi.dll') (Join-Path $dist 'av_amsi.dll') -Force
}

# 3. The driver packages: the minifilter with the disk upper filter (one test certificate), and
#    the early-launch driver (its own certificate, which also signs av-service.exe). Prebuilt
#    packages (-DriverPackage, -PrebuiltElam; the installer brings both, D-480) are used as they
#    are; missing ones are built by build-drivers.ps1, which needs the WDK and LLVM.
# No WDK: the key or its value is missing (a property of $null fails under strict mode).
$kitsKey = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction SilentlyContinue
$kits = if ($kitsKey -and $kitsKey.PSObject.Properties['KitsRoot10']) { $kitsKey.KitsRoot10 } else { $null }
$haveWdk = [bool]($kits -and (Get-ChildItem -Recurse -Filter fltMgr.lib (Join-Path $kits 'Lib') -ErrorAction SilentlyContinue))
if ($haveWdk -and -not $env:LIBCLANG_PATH -and -not (Test-Path (Join-Path $env:ProgramFiles 'LLVM\bin\libclang.dll'))) {
    $haveWdk = $false
}
if (-not $DriverPackage -and -not $haveWdk) {
    throw 'The Windows Driver Kit (WDK) and LLVM are needed to build the drivers: install them (docs/INSTALL.md section 8) or pass -DriverPackage <folder>.'
}
$buildDrivers = Join-Path $PSScriptRoot 'build-drivers.ps1'
if (-not $DriverPackage) {
    & $buildDrivers -Driver -Dist $dist -Out (Join-Path $repo 'dist')
    $DriverPackage = Join-Path $repo 'dist\openav-driver'
}
$DriverPackage = (Resolve-Path $DriverPackage).Path
$withDisk = Test-Path (Join-Path $DriverPackage 'openavdisk.inf')
if (-not $withDisk) { Write-Warning "$DriverPackage has no disk filter (openavdisk.inf): the disk filter is not installed." }

# The early-launch driver's certificate resource must name the certificate that signs this
# installation's av-service.exe (D-446): a prebuilt package is accepted only when av-service.exe
# carries the package's signature; otherwise it is built here when the WDK is present.
$elamPackage = ''
if ($PrebuiltElam) {
    $elamPackage = (Resolve-Path $PrebuiltElam).Path
    $expected = (Get-Content (Join-Path $elamPackage 'openavelam-test.thumbprint') -TotalCount 1).Trim()
    $signer = (Get-AuthenticodeSignature (Join-Path $dist 'av-service.exe')).SignerCertificate
    if (-not $signer -or $signer.Thumbprint -ne $expected) {
        throw "$dist\av-service.exe is not signed with the certificate of $elamPackage ($expected): use the av-service.exe that came with that package."
    }
} elseif ($haveWdk) {
    & $buildDrivers -Elam -Dist $dist -Out (Join-Path $repo 'dist')
    $elamPackage = Join-Path $repo 'dist\openav-elam'
} else {
    Write-Warning 'The Windows Driver Kit or LLVM is missing: the early-launch driver cannot be built, so the service is installed without launch protection.'
}

# 4. OpenAV with the drivers (an existing installation is upgraded in place and its drivers
#    replaced; install.ps1 writes its own log).
$installArgs = @{ From = $dist; Driver = $DriverPackage }
if (-not $AuditOnly) { $installArgs['Enforce'] = $true }
if ($withDisk) {
    $installArgs['DiskFilter'] = $true
    if (-not $AuditOnly) { $installArgs['DiskEnforce'] = $true }
}
if ($elamPackage) { $installArgs['Elam'] = $elamPackage }
if ($Passive) { $installArgs['Passive'] = $true }
& (Join-Path $PSScriptRoot 'install.ps1') @installArgs

# 5. Script scanning (AMSI provider) and the status.
# install.ps1 copied av_amsi.dll next to av-cli.exe in Program Files (an administrator-only folder).
$cli = Join-Path $env:ProgramFiles 'OpenAV\av-cli.exe'
if (Test-Path (Join-Path $env:ProgramFiles 'OpenAV\av_amsi.dll')) {
    & $cli amsi register
    if ($LASTEXITCODE -ne 0) { Write-Warning 'The AMSI provider could not be registered; see docs/END_USER_TESTS.md E2.' }
} else {
    Write-Warning 'av_amsi.dll is missing (rebuild with build-release.ps1); script scanning (AMSI) is not registered.'
}
& $cli service status
& $cli driver status
Write-Output ''
Write-Output "Done. Driver mode: $(if ($AuditOnly) { 'audit (detect only)' } else { 'enforce (blocks malicious programs before they start)' })."
Write-Output "Disk filter: $(if ($withDisk) { if ($AuditOnly) { 'audit' } else { 'enforce (refuses writes to the first MiB of every disk)' } } else { 'not installed' }). Protected service: $(if ($elamPackage) { 'on' } else { 'off' })."
Write-Output 'Restart Windows once so that the disk filter and the early-launch driver load at boot.'
Write-Output 'Simulators for docs/END_USER_TESTS.md: dist\test-tools\av-sim.exe.'
Write-Output 'Uninstall: tools\windows\uninstall.ps1 (removes the services, the AMSI registration and the drivers), then, when done testing, bcdedit /set testsigning off.'
# A clean end is exit code 0 even when a status command above returned non-zero (OpenAV-Setup.exe
# reads the code, D-480); every failure above throws (exit code 1).
exit 0
