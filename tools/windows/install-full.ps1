# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Full test installation of OpenAV on a dedicated TEST computer: everything install.ps1 installs,
# plus every test-signed kernel driver (the minifilter and the disk upper filter in enforce mode,
# the early-launch driver with the service running protected), the AMSI provider and the harmless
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
#   3. takes the driver package (minifilter and disk filter) from -DriverPackage (for example the
#      `openav-driver` artifact of a green CI run), or builds it: needs the Windows Driver Kit and
#      LLVM (docs/INSTALL.md §8); the package is signed with a fresh test certificate whose
#      private key is deleted after signing. The early-launch driver is always built here (its
#      certificate resource must name the certificate that signs this machine's av-service.exe);
#      without the WDK the service is installed unprotected, with a warning;
#   4. runs install.ps1 -Driver <package> -Enforce -DiskFilter -DiskEnforce -Elam <package> (audit
#      mode for both filters with -AuditOnly); an existing installation is upgraded in place, so
#      running this script again is safe. Restart Windows once afterwards: the disk filter and the
#      early-launch driver load at boot;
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

# 3. The driver packages: the minifilter with the disk upper filter (one test certificate), and
#    the early-launch driver (its own certificate, which also signs av-service.exe).
function Find-KitTool([string]$root, [string]$name, [string]$arch) {
    $tool = Get-ChildItem -Recurse -Filter $name (Join-Path $root 'bin'), (Join-Path $root 'Tools') -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "\\$arch\\" } | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $tool) { throw "$name ($arch) not found in the Windows Driver Kit." }
    return $tool.FullName
}
$kits = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction SilentlyContinue).KitsRoot10
$haveWdk = [bool]($kits -and (Get-ChildItem -Recurse -Filter fltMgr.lib (Join-Path $kits 'Lib') -ErrorAction SilentlyContinue))
if ($haveWdk -and -not $env:LIBCLANG_PATH) {
    $llvm = Join-Path $env:ProgramFiles 'LLVM\bin'
    if (Test-Path (Join-Path $llvm 'libclang.dll')) { $env:LIBCLANG_PATH = $llvm } else { $haveWdk = $false }
}
if (-not $DriverPackage -and -not $haveWdk) {
    throw 'The Windows Driver Kit (WDK) and LLVM are needed to build the drivers: install them (docs/INSTALL.md section 8) or pass -DriverPackage <folder>.'
}
function Invoke-DriverBuild([string[]]$Packages) {
    Push-Location (Join-Path $repo 'driver')
    try {
        $buildArgs = @('build', '--release', '--locked')
        foreach ($p in $Packages) { $buildArgs += @('-p', $p) }
        & cargo @buildArgs
        if ($LASTEXITCODE -ne 0) { throw "Driver build failed ($LASTEXITCODE): $($Packages -join ', ')." }
    } finally {
        Pop-Location
    }
}
function Invoke-Sign([string]$Thumbprint, [string[]]$Files, [switch]$PageHashes) {
    foreach ($file in $Files) {
        $signArgs = @('sign', '/fd', 'SHA256')
        if ($PageHashes) { $signArgs += '/ph' }
        $signArgs += @('/sha1', $Thumbprint, '/s', 'My', $file)
        & $signtool @signArgs
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $file ($LASTEXITCODE)." }
    }
}
if ($haveWdk) {
    $signtool = Find-KitTool $kits 'signtool.exe' 'x64'
    $inf2cat = Find-KitTool $kits 'inf2cat.exe' 'x86'
}
if (-not $DriverPackage) {
    Write-Output 'Building the minifilter and the disk filter (driver\: cargo build -p av-driver -p av-disk --release).'
    Invoke-DriverBuild @('av-driver', 'av-disk')
    $DriverPackage = Join-Path $repo 'dist\openav-driver'
    if (Test-Path $DriverPackage) { Remove-Item -Recurse -Force $DriverPackage }
    New-Item -ItemType Directory -Force $DriverPackage | Out-Null
    Copy-Item (Join-Path $repo 'driver\target\release\av_driver.dll') (Join-Path $DriverPackage 'openav.sys')
    Copy-Item (Join-Path $repo 'driver\target\release\av_disk.dll') (Join-Path $DriverPackage 'openavdisk.sys')
    Copy-Item (Join-Path $repo 'driver\openav.inf'), (Join-Path $repo 'driver\openavdisk.inf') $DriverPackage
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
        Invoke-Sign $cert.Thumbprint @('openav.sys', 'openav.cat', 'openavdisk.sys', 'openavdisk.cat' | ForEach-Object { Join-Path $DriverPackage $_ })
        Set-Content -Path (Join-Path $DriverPackage 'openav-test.thumbprint') -Value $cert.Thumbprint
    } finally {
        Remove-Item -Path "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
    }
    Write-Output "Driver package: $DriverPackage"
}
$DriverPackage = (Resolve-Path $DriverPackage).Path
$withDisk = Test-Path (Join-Path $DriverPackage 'openavdisk.inf')
if (-not $withDisk) { Write-Warning "$DriverPackage has no disk filter (openavdisk.inf): the disk filter is not installed." }

# The early-launch driver is always built here: its certificate resource must name the
# certificate that signs this machine's av-service.exe (D-446). A throw-away certificate with the
# Early Launch EKU signs openavelam.sys and, with page hashes, dist\OpenAV\av-service.exe; its
# private key is deleted at the end.
$elamPackage = ''
if ($haveWdk) {
    Write-Output 'Building the early-launch driver (driver\: cargo build -p av-elam --release).'
    $elamPackage = Join-Path $repo 'dist\openav-elam'
    if (Test-Path $elamPackage) { Remove-Item -Recurse -Force $elamPackage }
    New-Item -ItemType Directory -Force $elamPackage | Out-Null
    $cert = New-SelfSignedCertificate -Type Custom -Subject 'CN=OpenAV ELAM Test Signing (local throw-away certificate)' `
        -KeyUsage DigitalSignature -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3,1.3.6.1.4.1.311.61.4.1') `
        -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(30)
    try {
        $raw = $cert.RawData
        # DER length at $at: (length, number of length bytes).
        function Get-DerLength([byte[]]$b, [int]$at) {
            if ($b[$at] -lt 0x80) { return @([int]$b[$at], 1) }
            $n = $b[$at] -band 0x7F; $len = 0
            for ($i = 1; $i -le $n; $i++) { $len = ($len -shl 8) -bor $b[$at + $i] }
            return @($len, (1 + $n))
        }
        # The resource lists the SHA-256 over the whole certificate and over its TBSCertificate
        # (the first element of the outer SEQUENCE); both forms are accepted.
        $tbsAt = 1 + (Get-DerLength $raw 1)[1]
        $inner = Get-DerLength $raw ($tbsAt + 1)
        $tbs = [byte[]]($raw[$tbsAt..($tbsAt + $inner[1] + $inner[0])])
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $hashes = @($sha.ComputeHash($raw), $sha.ComputeHash($tbs)) | ForEach-Object { ([BitConverter]::ToString($_)).Replace('-', '') }
        } finally {
            $sha.Dispose()
        }
        $env:OPENAV_ELAM_CERT_HASHES = $hashes -join ','
        try {
            Invoke-DriverBuild @('av-elam')
        } finally {
            Remove-Item Env:\OPENAV_ELAM_CERT_HASHES
        }
        Copy-Item (Join-Path $repo 'driver\target\release\av_elam.dll') (Join-Path $elamPackage 'openavelam.sys')
        Copy-Item (Join-Path $repo 'driver\openavelam.inf') $elamPackage
        & $inf2cat "/driver:$elamPackage" '/os:10_X64'
        if ($LASTEXITCODE -ne 0) { throw "inf2cat failed ($LASTEXITCODE)." }
        Invoke-Sign $cert.Thumbprint @((Join-Path $elamPackage 'openavelam.sys'), (Join-Path $elamPackage 'openavelam.cat'))
        # A protected process needs page hashes in its signature.
        Invoke-Sign $cert.Thumbprint @(Join-Path $dist 'av-service.exe') -PageHashes
        Export-Certificate -Cert $cert -FilePath (Join-Path $elamPackage 'openavelam-test.cer') | Out-Null
        Set-Content -Path (Join-Path $elamPackage 'openavelam-test.thumbprint') -Value $cert.Thumbprint
    } finally {
        Remove-Item -Path "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
    }
    Write-Output "Early-launch package: $elamPackage"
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
