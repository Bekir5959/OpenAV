# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Full test installation of OpenAV on a dedicated TEST computer: everything install.ps1 installs,
# plus the test-signed kernel minifilter (enforce mode), the AMSI provider and the harmless
# simulators. See docs/INSTALL.md section 8. Run in an elevated PowerShell (Administrator):
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\install-full.ps1 [-DriverPackage <dir>]
#       [-AuditOnly] [-Passive]
#
# The kernel driver is signed with a throw-away test certificate, so Windows loads it only in
# test-signing mode, which needs Secure Boot off. This lowers the machine's security: use a test
# computer only. The script:
#   1. checks Administrator rights, Secure Boot and test signing. If test signing is off and
#      Secure Boot is off, it turns test signing on (BitLocker is suspended for one restart) and
#      asks for a restart; run the script again afterwards. If Secure Boot is on, it stops and
#      says how to turn it off in the firmware;
#   2. builds the programs (build-release.ps1 -WithSimulators) when dist\OpenAV is missing;
#   3. takes the driver package from -DriverPackage (for example the `openav-driver` artifact of
#      a green CI run), or builds it: needs the Windows Driver Kit and LLVM (docs/INSTALL.md §8);
#      the package is signed with a fresh test certificate whose private key is deleted after
#      signing;
#   4. runs install.ps1 -Driver <package> -Enforce (or audit only with -AuditOnly); an existing
#      installation is upgraded in place, so running this script again is safe;
#   5. registers the AMSI provider (script scanning) and prints the status.
# Nothing is downloaded by this script.
param(
    [string]$DriverPackage = '',
    [switch]$AuditOnly,
    [switch]$Passive
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated PowerShell (Run as administrator).'
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path

function Test-SecureBootOn {
    try { return [bool](Confirm-SecureBootUEFI) } catch { return $false }
}
# Test-TestSigning reads the running boot's options (language-independent, unlike bcdedit's text).
. (Join-Path $repo 'driver\vm\common.ps1')
function Test-TestSigningOn { return [bool](Test-TestSigning) }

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
    Write-Output 'Test signing is on after a restart. Restart Windows now, then run this script again.'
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

# 3. The driver package.
function Find-KitTool([string]$root, [string]$name, [string]$arch) {
    $tool = Get-ChildItem -Recurse -Filter $name (Join-Path $root 'bin'), (Join-Path $root 'Tools') -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "\\$arch\\" } | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $tool) { throw "$name ($arch) not found in the Windows Driver Kit." }
    return $tool.FullName
}
if (-not $DriverPackage) {
    $kits = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction SilentlyContinue).KitsRoot10
    if (-not $kits -or -not (Get-ChildItem -Recurse -Filter fltMgr.lib (Join-Path $kits 'Lib') -ErrorAction SilentlyContinue)) {
        throw 'The Windows Driver Kit (WDK) is not installed: install it (docs/INSTALL.md section 8) or pass -DriverPackage <folder>.'
    }
    if (-not $env:LIBCLANG_PATH) {
        $llvm = Join-Path $env:ProgramFiles 'LLVM\bin'
        if (-not (Test-Path (Join-Path $llvm 'libclang.dll'))) {
            throw 'LLVM is not installed (libclang.dll not found): install it (docs/INSTALL.md section 8) or pass -DriverPackage <folder>.'
        }
        $env:LIBCLANG_PATH = $llvm
    }
    Write-Output 'Building the kernel driver (driver\: cargo build -p av-driver --release).'
    Push-Location (Join-Path $repo 'driver')
    try {
        & cargo build -p av-driver --release --locked
        if ($LASTEXITCODE -ne 0) { throw "Driver build failed ($LASTEXITCODE)." }
    } finally {
        Pop-Location
    }
    $signtool = Find-KitTool $kits 'signtool.exe' 'x64'
    $inf2cat = Find-KitTool $kits 'inf2cat.exe' 'x86'
    $DriverPackage = Join-Path $repo 'dist\openav-driver'
    if (Test-Path $DriverPackage) { Remove-Item -Recurse -Force $DriverPackage }
    New-Item -ItemType Directory -Force $DriverPackage | Out-Null
    Copy-Item (Join-Path $repo 'driver\target\release\av_driver.dll') (Join-Path $DriverPackage 'openav.sys')
    Copy-Item (Join-Path $repo 'driver\openav.inf') $DriverPackage
    & $inf2cat "/driver:$DriverPackage" '/os:10_X64'
    if ($LASTEXITCODE -ne 0) { throw "inf2cat failed ($LASTEXITCODE)." }
    # A fresh test certificate for this build (D-207): the private key cannot be exported and is
    # deleted right after signing; only the public certificate stays in the package.
    $cert = New-SelfSignedCertificate -Type CodeSigningCert `
        -Subject 'CN=OpenAV Test Signing (local throw-away certificate)' `
        -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable `
        -HashAlgorithm SHA256 -NotAfter (Get-Date).AddDays(30)
    try {
        Export-Certificate -Cert $cert -FilePath (Join-Path $DriverPackage 'openav-test.cer') | Out-Null
        foreach ($file in 'openav.sys', 'openav.cat') {
            & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint /s My (Join-Path $DriverPackage $file)
            if ($LASTEXITCODE -ne 0) { throw "signtool failed for $file ($LASTEXITCODE)." }
        }
        Set-Content -Path (Join-Path $DriverPackage 'openav-test.thumbprint') -Value $cert.Thumbprint
    } finally {
        Remove-Item -Path "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
    }
    Write-Output "Driver package: $DriverPackage"
}
$DriverPackage = (Resolve-Path $DriverPackage).Path

# 4. OpenAV with the driver (an existing installation is upgraded in place and its driver
#    replaced; install.ps1 writes its own log).
$installArgs = @{ From = $dist; Driver = $DriverPackage }
if (-not $AuditOnly) { $installArgs['Enforce'] = $true }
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
Write-Output 'Simulators for docs/END_USER_TESTS.md: dist\test-tools\av-sim.exe.'
Write-Output 'Uninstall: tools\windows\uninstall.ps1 (removes the services, the AMSI registration and the driver), then, when done testing, bcdedit /set testsigning off.'
