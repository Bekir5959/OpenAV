# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Runtime acceptance of the loaded OpenAV minifilter with the user-mode client (docs/PHASE10_PLAN.md
# section 6, steps 2-4; D-223). TEST-SIGNING VM OR DISPOSABLE CI RUNNER ONLY: refuses to run
# without -IAmInTheTestVm, without Administrator rights or when the filter is not loaded.
#
# 1. Audit: a hash-listed copy of whoami.exe is reported malicious but still starts.
# 2. Enforce: the same copy fails to start with "Access is denied"; an unchanged copy starts.
# 3. Fail-open: with no client connected the listed copy starts again and the driver counts
#    "no client".
# Every session must end with exit code 0 (nothing lost). Logs go to -WorkDir.
param(
    [Parameter(Mandatory = $true)][string]$AvCli,
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [switch]$IAmInTheTestVm
)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-TestVm -Confirmed:$IAmInTheTestVm
if (-not (Test-FilterLoaded)) { throw "Filter $ServiceName is not loaded; run install.ps1 first." }
$AvCli = (Resolve-Path $AvCli).Path
New-Item -ItemType Directory -Force $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path

# Test programs: an unchanged copy of whoami.exe and a copy with 16 extra overlay bytes (a new
# SHA-256 that only our hash list knows; the program itself is unchanged and harmless).
$source = Join-Path $env:windir 'System32\whoami.exe'
$allowed = Join-Path $WorkDir 'oav-allowed.exe'
$blocked = Join-Path $WorkDir 'oav-blocked.exe'
Copy-Item $source $allowed -Force
$bytes = [IO.File]::ReadAllBytes($source) + [Text.Encoding]::ASCII.GetBytes('OPENAV-CI-BLOCK!')
[IO.File]::WriteAllBytes($blocked, $bytes)
$blockedHash = (Get-FileHash -Algorithm SHA256 $blocked).Hash.ToLowerInvariant()
$hashDb = Join-Path $WorkDir 'blocklist.txt'
Set-Content -Path $hashDb -Encoding Ascii -Value @('# OpenAV driver acceptance test list', "$blockedHash  oav-blocked.exe")

function Invoke-Program([string]$Path) {
    # Returns 'started:<exit code>' or 'denied' (Win32 error 5), throws on anything else.
    try {
        $p = Start-Process -FilePath $Path -ArgumentList '/user' -NoNewWindow -Wait -PassThru `
            -RedirectStandardOutput (Join-Path $WorkDir 'program.out')
        return "started:$($p.ExitCode)"
    } catch [System.ComponentModel.Win32Exception] {
        if ($_.Exception.NativeErrorCode -eq 5) { return 'denied' }
        throw
    } catch [System.InvalidOperationException] {
        $inner = $_.Exception.InnerException
        if ($inner -is [System.ComponentModel.Win32Exception] -and $inner.NativeErrorCode -eq 5) { return 'denied' }
        throw
    }
}

function Start-Listen([string]$Mode, [int]$Seconds, [string]$Name) {
    $out = Join-Path $WorkDir "$Name.jsonl"
    $err = Join-Path $WorkDir "$Name.err"
    $arguments = @('driver', 'listen', '--mode', $Mode, '--for-secs', "$Seconds", '--format', 'jsonl',
        '--hashdb', "`"$hashDb`"")
    $p = Start-Process -FilePath $AvCli -ArgumentList $arguments -NoNewWindow -PassThru `
        -RedirectStandardOutput $out -RedirectStandardError $err
    return [pscustomobject]@{ Process = $p; Out = $out; Err = $err }
}

function Get-Requests([string]$Path) {
    if (-not (Test-Path $Path)) { return @() }
    return @(Get-Content $Path | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json } |
        Where-Object { $_.type -eq 'driver_request' })
}

# The client is connected once the driver sends it requests: start the allowed copy until one of
# its requests shows up (engine start-up compiles the rules first).
function Wait-Connected($Session) {
    $deadline = (Get-Date).AddSeconds(90)
    while ((Get-Date) -lt $deadline) {
        if ($Session.Process.HasExited) {
            throw "av-cli driver listen exited early ($($Session.Process.ExitCode)): $(Get-Content -Raw $Session.Err)"
        }
        Invoke-Program $allowed | Out-Null
        if (@(Get-Requests $Session.Out | Where-Object { $_.path -like '*oav-allowed.exe' }).Count -gt 0) { return }
        Start-Sleep -Seconds 2
    }
    throw 'The driver sent no request for oav-allowed.exe within 90 s.'
}

function Stop-Listen($Session) {
    if (-not $Session.Process.WaitForExit(120000)) { throw 'av-cli driver listen did not finish.' }
    $Session.Process.WaitForExit()
    $code = $Session.Process.ExitCode
    Write-Output "listen exit code $code; $(Get-Content -Raw $Session.Err)"
    if ($code -ne 0) { throw "av-cli driver listen exited with $code (something was lost)." }
}

function Assert-Outcome($Session, [string]$Name, [string]$Outcome) {
    $hits = @(Get-Requests $Session.Out | Where-Object { $_.path -like "*$Name" -and $_.section -eq 'image' })
    if ($hits.Count -eq 0) { throw "No image request for $Name was recorded." }
    $wrong = @($hits | Where-Object { $_.outcome -ne $Outcome })
    if ($wrong.Count -gt 0) { throw "$Name was scanned as $($wrong[0].outcome), expected $Outcome." }
    Write-Output "OK: $Name scanned $Outcome ($($hits.Count) request(s))."
}

function Get-DriverStats {
    $r = Invoke-Checked $AvCli @('driver', 'status', '--format', 'jsonl')
    if ($r.Code -ne 0) { throw "av-cli driver status failed ($($r.Code)): $($r.Output)" }
    $line = @($r.Output -split "`r?`n" | Where-Object { $_ -match '"driver_stats"' }) | Select-Object -Last 1
    if (-not $line) { throw "No statistics in: $($r.Output)" }
    return ($line | ConvertFrom-Json)
}

# 1. Audit: requests are answered and counted, never applied.
$audit = Start-Listen 'audit' 75 'audit'
Wait-Connected $audit
$r = Invoke-Program $blocked
if ($r -ne 'started:0') { throw "Audit mode: oav-blocked.exe must start, got $r." }
Write-Output 'OK: audit mode lets the listed program start.'
Stop-Listen $audit
Assert-Outcome $audit 'oav-allowed.exe' 'clean'
Assert-Outcome $audit 'oav-blocked.exe' 'malicious'

# 2. Enforce: a block verdict fails the image mapping.
$enforce = Start-Listen 'enforce' 75 'enforce'
Wait-Connected $enforce
$r = Invoke-Program $blocked
if ($r -ne 'denied') { throw "Enforce mode: oav-blocked.exe must be denied, got $r." }
Write-Output 'OK: enforce mode denies the listed program (Access is denied).'
$r = Invoke-Program $allowed
if ($r -ne 'started:0') { throw "Enforce mode: oav-allowed.exe must start, got $r." }
Write-Output 'OK: enforce mode lets the unlisted copy start.'
Stop-Listen $enforce
Assert-Outcome $enforce 'oav-blocked.exe' 'malicious'

# 3. Fail-open: no client, the listed program starts; the driver counted it.
$before = Get-DriverStats
$r = Invoke-Program $blocked
if ($r -ne 'started:0') { throw "No client: oav-blocked.exe must start (fail open), got $r." }
$after = Get-DriverStats
Write-Output "driver stats after: $($after | ConvertTo-Json -Compress)"
if ($after.no_client -le $before.no_client) { throw "The driver did not count a 'no client' request ($($before.no_client) -> $($after.no_client))." }
if ($after.denied -lt 1) { throw 'The driver counted no denied mapping.' }
if ($after.mode -ne 'audit') { throw "The driver did not return to audit mode after the client left (mode $($after.mode))." }
Write-Output 'OK: fail-open without a client, counters recorded; acceptance steps 2-4 passed.'
