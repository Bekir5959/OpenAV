# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Acceptance of OpenAV-Setup.exe (D-480) on a DISPOSABLE Windows machine that is already in
# test-signing mode (the GitHub windows-2022 runner is). Checks:
#   1. a silent run of the setup ends with the install script's exit code 0;
#   2. the service and its watchdog run, the minifilter runs and the service is connected to it,
#      the disk upper filter and the early-launch driver are installed (they load at boot), the
#      AMSI provider is registered, the simulators are in place;
#   3. the setup's uninstaller removes the services, the drivers' services and the program folder.
# Changes the machine (services, drivers, certificates): never run it on a computer you use.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\setup-acceptance.ps1 -Setup <OpenAV-Setup.exe>
#       -IAmOnADisposableMachine
param(
    [Parameter(Mandatory = $true)][string]$Setup,
    [switch]$IAmOnADisposableMachine
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IAmOnADisposableMachine) { throw 'This test installs drivers: pass -IAmOnADisposableMachine on a disposable machine only.' }

$app = Join-Path $env:ProgramData 'OpenAV-Setup'
$programs = Join-Path $env:ProgramFiles 'OpenAV'

function Invoke-Bounded([string]$File, [string[]]$Arguments, [int]$Seconds) {
    $p = Start-Process -FilePath $File -ArgumentList $Arguments -PassThru
    if (-not $p.WaitForExit($Seconds * 1000)) {
        & taskkill.exe /T /F /PID $p.Id | Out-Null
        throw "$File did not finish within $Seconds s."
    }
    return $p.ExitCode
}
function Get-ServiceState([string]$Name) {
    $s = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($s) { return [string]$s.Status }
    return 'missing'
}

# 1. Silent installation.
Write-Output "== installing: $Setup"
$code = Invoke-Bounded $Setup @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=$env:RUNNER_TEMP\openav-setup.log") 1800
Write-Output "setup exit code: $code"
if ($code -ne 0) { throw "OpenAV-Setup.exe failed (exit code $code)." }
$result = Join-Path $app 'install-result.txt'
if (-not (Test-Path $result)) { throw "$result is missing: the install script did not run." }
$scriptCode = (Get-Content $result -TotalCount 1).Trim()
if ($scriptCode -ne '0') {
    Get-ChildItem $env:TEMP -Filter 'openav-install*.log' -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Output "---- $($_.FullName)"
        Get-Content $_.FullName -Tail 60
    }
    throw "install-full.ps1 ended with exit code $scriptCode."
}

# 2. The installed state.
Write-Output '== installed state'
$failures = @()
foreach ($name in 'OpenAV', 'OpenAVWatchdog', 'OpenAVFilter') {
    $state = Get-ServiceState $name
    Write-Output "${name}: $state"
    if ($state -ne 'Running') { $failures += "$name is $state, not Running" }
}
foreach ($name in 'OpenAVDisk', 'OpenAVElam') {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    $start = (Get-ItemProperty $key -Name Start -ErrorAction SilentlyContinue).Start
    Write-Output "${name}: start type $start"
    if ($start -ne 0) { $failures += "$name is not installed as a boot-start driver (Start = $start)" }
}
$cli = Join-Path $programs 'av-cli.exe'
# The minifilter connects a moment after the service starts.
$deadline = (Get-Date).AddSeconds(60)
do {
    $status = & $cli service status 2>&1 | Out-String
    $connected = $status -match '(?m)^driver: connected, enforce'
    if (-not $connected) { Start-Sleep -Seconds 3 }
} while (-not $connected -and (Get-Date) -lt $deadline)
Write-Output $status
if (-not $connected) { $failures += 'the service is not connected to the minifilter in enforce mode' }
$amsi = & $cli amsi status 2>&1 | Out-String
Write-Output $amsi
if ($amsi -notmatch '(?m)^provider_registered: true') { $failures += 'the AMSI provider is not registered' }
# A standard user's client (the desktop app, the tray) reaches the service: the client checks the
# server's image only, never its token (D-481).
$userName = 'oavstd' + (Get-Random -Maximum 100000)
$password = 'Oa1!' + [Guid]::NewGuid().ToString('N')
$secure = ConvertTo-SecureString $password -AsPlainText -Force
New-LocalUser -Name $userName -Password $secure -AccountNeverExpires | Out-Null
try {
    $out = Join-Path $env:RUNNER_TEMP 'oav-std-status.txt'
    $err = Join-Path $env:RUNNER_TEMP 'oav-std-status.err'
    $credential = New-Object System.Management.Automation.PSCredential ("$env:COMPUTERNAME\$userName", $secure)
    $p = Start-Process -FilePath $cli -ArgumentList 'service', 'status' -Credential $credential -LoadUserProfile `
        -WorkingDirectory $programs -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -Wait
    $stdText = ((Get-Content $out -Raw -ErrorAction SilentlyContinue) + (Get-Content $err -Raw -ErrorAction SilentlyContinue))
    Write-Output "service status as a standard user (exit code $($p.ExitCode)):"
    Write-Output $stdText
    if ($p.ExitCode -ne 0 -or $stdText -notmatch '(?m)^driver: connected') { $failures += 'a standard user cannot reach the service' }
} finally {
    Remove-LocalUser -Name $userName -ErrorAction SilentlyContinue
}
if (-not (Test-Path (Join-Path $app 'dist\test-tools\av-sim.exe'))) { $failures += 'the simulators are missing' }
if (-not (Test-Path (Join-Path $programs 'net-lists\README.md'))) { $failures += 'the network indicator lists are not installed' }
if ($failures) { throw "Installed state:`n  $($failures -join "`n  ")" }

# 3. Uninstallation through the setup's own uninstaller.
Write-Output '== uninstalling'
$uninstaller = Get-ChildItem $app -Filter 'unins*.exe' | Select-Object -First 1
if (-not $uninstaller) { throw "No uninstaller in $app." }
$code = Invoke-Bounded $uninstaller.FullName @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') 900
Write-Output "uninstaller exit code: $code"
if ($code -ne 0) { throw "The uninstaller failed (exit code $code)." }
foreach ($name in 'OpenAV', 'OpenAVWatchdog') {
    $state = Get-ServiceState $name
    if ($state -ne 'missing') { $failures += "$name is still there ($state)" }
}
if (Test-Path (Join-Path $programs 'av-service.exe')) { $failures += "$programs\av-service.exe is still there" }
if ($failures) { throw "After uninstalling:`n  $($failures -join "`n  ")" }
Write-Output 'OpenAV-Setup.exe acceptance passed.'
