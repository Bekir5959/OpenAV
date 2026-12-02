# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Builds every OpenAV program for a real Windows 10/11 x64 machine and collects them in one
# folder (default: dist\OpenAV under the repository). Run from any directory; needs the Rust
# toolchain (rustup installs the pinned 1.97.0 from rust-toolchain.toml) and the Visual Studio
# Build Tools with the C++ workload and a Windows SDK. See docs/INSTALL.md.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\build-release.ps1 [-Out <dir>] [-WithSimulators]
#
# -WithSimulators also builds av-sim (the harmless test simulators of docs/END_USER_TESTS.md);
# it is copied next to the programs but is never installed as part of the product.
param(
    [string]$Out = '',
    [switch]$WithSimulators
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $Out) { $Out = Join-Path $repo 'dist\OpenAV' }

function Invoke-Cargo([string[]]$CargoArgs, [string]$Where) {
    Write-Output "cargo $($CargoArgs -join ' ')  (in $Where)"
    Push-Location $Where
    try {
        & cargo @CargoArgs
        if ($LASTEXITCODE -ne 0) { throw "cargo $($CargoArgs -join ' ') failed ($LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
}

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'cargo was not found: install Rust from https://rustup.rs (docs/INSTALL.md, step 1).'
}

# 1. The engine, service, workers and command line (main workspace). The YARA, behaviour, AMSI,
#    capability and signer rules and both static ML models are compiled into the programs.
$main = @('av-service', 'av-worker', 'av-cli', 'av-agent', 'av-rar-worker', 'av-emu-worker', 'av-amsi')
$pkgs = @()
foreach ($p in $main) { $pkgs += @('-p', $p) }
if ($WithSimulators) { $pkgs += @('-p', 'av-sim') }
Invoke-Cargo (@('build', '--release', '--locked') + $pkgs) $repo

# 2. The desktop app (own workspace ui/, Tauri 2; needs the WebView2 runtime at run time, which
#    Windows 11 and current Windows 10 ship).
Invoke-Cargo @('build', '--release', '--locked', '-p', 'av-desktop') (Join-Path $repo 'ui')

# 3. Collect.
New-Item -ItemType Directory -Force $Out | Out-Null
$programs = @('av-service', 'av-worker', 'av-cli', 'av-agent', 'av-tray', 'av-rar-worker', 'av-emu-worker')
foreach ($name in $programs) {
    Copy-Item (Join-Path $repo "target\release\$name.exe") (Join-Path $Out "$name.exe") -Force
}
Copy-Item (Join-Path $repo 'ui\target\release\av-desktop.exe') (Join-Path $Out 'av-desktop.exe') -Force
# The AMSI provider (script scanning); registered with `av-cli amsi register` (install-full.ps1 does it).
Copy-Item (Join-Path $repo 'target\release\av_amsi.dll') (Join-Path $Out 'av_amsi.dll') -Force
if ($WithSimulators) {
    $tools = Join-Path (Split-Path $Out -Parent) 'test-tools'
    New-Item -ItemType Directory -Force $tools | Out-Null
    Copy-Item (Join-Path $repo 'target\release\av-sim.exe') (Join-Path $tools 'av-sim.exe') -Force
    Write-Output "Test simulators: $tools (never copy them into the installation folder)"
}
foreach ($doc in @('LICENSE', 'LICENSE-EXCEPTION', 'README.md')) {
    Copy-Item (Join-Path $repo $doc) (Join-Path $Out $doc) -Force
}
Copy-Item (Join-Path $repo 'docs\INSTALL.md') (Join-Path $Out 'INSTALL.md') -Force
Copy-Item (Join-Path $repo 'docs\END_USER_TESTS.md') (Join-Path $Out 'END_USER_TESTS.md') -Force

& (Join-Path $Out 'av-cli.exe') version
if ($LASTEXITCODE -ne 0) { throw 'av-cli version failed: the build is not usable.' }
Write-Output "OK: OpenAV built into $Out. Next (elevated): tools\windows\install.ps1 -From '$Out'"
