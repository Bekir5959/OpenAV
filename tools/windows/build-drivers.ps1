# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Builds and test-signs the OpenAV kernel driver packages for a test-signing machine (D-480):
#   -Driver  the minifilter and the disk upper filter (one throw-away test certificate) into
#            <Out>\openav-driver;
#   -Elam    the early-launch driver into <Out>\openav-elam, with its own throw-away certificate
#            (Early Launch EKU) named in the driver's certificate resource; the same certificate
#            signs <Dist>\av-service.exe with page hashes, so the service can run protected
#            (D-446).
# The private keys cannot be exported and are deleted at the end; only the public certificates
# stay in the packages. Needs the Windows Driver Kit and LLVM (docs/INSTALL.md section 8). Used by
# install-full.ps1 and by the installer workflow (.github/workflows/package.yml).
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\build-drivers.ps1 [-Driver] [-Elam]
#       [-Dist dist\OpenAV] [-Out dist]
param(
    [string]$Dist = '',
    [string]$Out = '',
    [switch]$Driver,
    [switch]$Elam
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $Dist) { $Dist = Join-Path $repo 'dist\OpenAV' }
if (-not $Out) { $Out = Join-Path $repo 'dist' }
if (-not ($Driver -or $Elam)) { throw 'Nothing to build: pass -Driver, -Elam or both.' }
if ($Elam -and -not (Test-Path (Join-Path $Dist 'av-service.exe'))) {
    throw "$Dist\av-service.exe is missing: the early-launch certificate signs it (build-release.ps1 first)."
}
New-Item -ItemType Directory -Force $Out | Out-Null
# Absolute paths: the driver builds run in driver\ (Push-Location).
$Out = (Resolve-Path $Out).Path
if (Test-Path $Dist) { $Dist = (Resolve-Path $Dist).Path }

function Find-KitTool([string]$root, [string]$name, [string]$arch) {
    $tool = Get-ChildItem -Recurse -Filter $name (Join-Path $root 'bin'), (Join-Path $root 'Tools') -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "\\$arch\\" } | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $tool) { throw "$name ($arch) not found in the Windows Driver Kit." }
    return $tool.FullName
}
$kitsKey = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction SilentlyContinue
$kits = if ($kitsKey -and $kitsKey.PSObject.Properties['KitsRoot10']) { $kitsKey.KitsRoot10 } else { $null }
$haveWdk = [bool]($kits -and (Get-ChildItem -Recurse -Filter fltMgr.lib (Join-Path $kits 'Lib') -ErrorAction SilentlyContinue))
if ($haveWdk -and -not $env:LIBCLANG_PATH) {
    $llvm = Join-Path $env:ProgramFiles 'LLVM\bin'
    if (Test-Path (Join-Path $llvm 'libclang.dll')) { $env:LIBCLANG_PATH = $llvm } else { $haveWdk = $false }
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
if (-not $haveWdk) {
    throw 'The Windows Driver Kit (WDK) and LLVM are needed to build the drivers (docs/INSTALL.md section 8).'
}
$signtool = Find-KitTool $kits 'signtool.exe' 'x64'
$inf2cat = Find-KitTool $kits 'inf2cat.exe' 'x86'
if ($Driver) {
    Write-Output 'Building the minifilter and the disk filter (driver\: cargo build -p av-driver -p av-disk --release).'
    Invoke-DriverBuild @('av-driver', 'av-disk')
    $DriverPackage = Join-Path $Out 'openav-driver'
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
if ($Elam) {
    Write-Output 'Building the early-launch driver (driver\: cargo build -p av-elam --release).'
    $elamPackage = Join-Path $Out 'openav-elam'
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
        Invoke-Sign $cert.Thumbprint @(Join-Path $Dist 'av-service.exe') -PageHashes
        Export-Certificate -Cert $cert -FilePath (Join-Path $elamPackage 'openavelam-test.cer') | Out-Null
        Set-Content -Path (Join-Path $elamPackage 'openavelam-test.thumbprint') -Value $cert.Thumbprint
    } finally {
        Remove-Item -Path "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
    }
    Write-Output "Early-launch package: $elamPackage"
}
