# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Phase 9.5 WP C acceptance of the minifilter with the INSTALLED service (D-265, amends D-223).
# TEST-SIGNING VM OR DISPOSABLE CI RUNNER ONLY: refuses to run without -IAmInTheTestVm or without
# Administrator rights; runs after acceptance.ps1 (the filter is unloaded then) and leaves the
# filter unloaded and the service removed.
#
# 1. The OpenAV service is installed with `--driver --enforce` (not `--block-suspicious`) and
#    connects to the driver (`av-cli service status` shows "driver: connected, enforce").
# 2. A copy of whoami.exe with the EICAR test string appended (suspicious: EICAR_EMBEDDED; its
#    catalog signature no longer matches, so nothing vouches for it) started from this elevated
#    session is denied by the elevated-unknown rule (Phase 13 WP 3, a `driver.detection` record
#    with `elevated_unknown`); an unchanged copy starts.
# 3. `taskkill /f` of the service process is refused (handle protection).
# 4. After an authorised stop the driver has no client: it is back in audit mode, the
#    suspicious copy starts (fail open, counted as "no client") and the service's PID is gone
#    from the protection table (PHASE10_PLAN section 6 step 5; at most the watchdog's entry is
#    left).
param(
    [Parameter(Mandatory = $true)][string]$Bin,
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [switch]$IAmInTheTestVm
)
. (Join-Path $PSScriptRoot 'common.ps1')
Assert-TestVm -Confirmed:$IAmInTheTestVm
$Bin = (Resolve-Path $Bin).Path
New-Item -ItemType Directory -Force $WorkDir | Out-Null
$WorkDir = (Resolve-Path $WorkDir).Path
# The installer refuses a location that non-administrators can change (D-231): the programs
# go to a folder of their own under %ProgramFiles%, removed again at the end.
$install = Join-Path $env:ProgramFiles 'OpenAV-Acceptance'
if (Test-Path $install) { Remove-Item -Recurse -Force $install }
$data = Join-Path $WorkDir 'data'
New-Item -ItemType Directory -Force $install | Out-Null
foreach ($name in 'av-service', 'av-worker', 'av-cli', 'av-rar-worker', 'av-emu-worker') {
    $src = Join-Path $Bin "$name.exe"
    if (Test-Path $src) { Copy-Item $src (Join-Path $install "$name.exe") -Force }
}
$svc = Join-Path $install 'av-service.exe'
$cli = Join-Path $install 'av-cli.exe'

# Test programs: an unchanged copy, and a copy with the EICAR test string in its overlay. The
# string is assembled here from two parts (never stored in one piece, CLAUDE.md section 5). A
# text prefix keeps the carved overlay from being the bare test file: that child alone would be
# Malicious and decide the copy before the elevated-unknown rule does.
$source = Join-Path $env:windir 'System32\whoami.exe'
$allowed = Join-Path $WorkDir 'oav-svc-allowed.exe'
$suspicious = Join-Path $WorkDir 'oav-svc-suspicious.exe'
Copy-Item $source $allowed -Force
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$' + 'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
$bytes = [IO.File]::ReadAllBytes($source) + [Text.Encoding]::ASCII.GetBytes('OpenAV acceptance overlay: ' + $eicar)
[IO.File]::WriteAllBytes($suspicious, $bytes)

function Invoke-Program([string]$Path) {
    # 'started:<exit code>' or 'denied' (Win32 error 5); throws on anything else (see
    # acceptance.ps1 for why .NET is used instead of Start-Process).
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Path
    $info.Arguments = '/user'
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    try {
        $p = [System.Diagnostics.Process]::Start($info)
    } catch {
        for ($e = $_.Exception; $null -ne $e; $e = $e.InnerException) {
            if ($e -is [System.ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 5) { return 'denied' }
        }
        throw
    }
    $null = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    return "started:$($p.ExitCode)"
}
function Get-ServicePid {
    $r = Invoke-Checked 'sc.exe' @('queryex', 'OpenAV')
    $line = @($r.Output -split "`r?`n" | Where-Object { $_ -match '^\s*PID\s*:' }) | Select-Object -First 1
    if (-not $line) { return 0 }
    return [int](($line -split ':')[1].Trim())
}
function Get-DriverStats {
    $r = Invoke-Checked $cli @('driver', 'status', '--format', 'jsonl')
    if ($r.Code -ne 0) { throw "av-cli driver status failed ($($r.Code)): $($r.Output)" }
    $line = @($r.Output -split "`r?`n" | Where-Object { $_ -match '"driver_stats"' }) | Select-Object -Last 1
    if (-not $line) { throw "No statistics in: $($r.Output)" }
    return ($line | ConvertFrom-Json)
}

# The filter is demand-start (D-206): after a restart nothing has loaded it. Start from that state,
# so the installed service has to load the filter itself before it can connect (Phase 13 WP 9).
if (Test-FilterLoaded) {
    $r = Invoke-WithTimeout 'fltmc.exe' @('unload', $ServiceName) 120 (Join-Path $WorkDir 'unload-before')
    if ($r.TimedOut -or $r.Code -ne 0) { throw "fltmc unload before the service acceptance failed: timed out $($r.TimedOut), code $($r.Code)" }
}
if (Test-FilterLoaded) { throw 'The filter is still loaded before the service acceptance.' }
$installed = $false
try {
    # 1. Install and connect.
    $r = Invoke-Checked $svc @('install', '--data-dir', $data, '--driver', '--enforce')
    if ($r.Code -ne 0) { throw "av-service install failed ($($r.Code)): $($r.Output)" }
    $installed = $true
    $deadline = (Get-Date).AddSeconds(180)
    $status = ''
    while ((Get-Date) -lt $deadline) {
        $s = Invoke-Checked $cli @('service', 'status')
        $status = $s.Output
        if ($status -match 'driver: connected, enforce') { break }
        Start-Sleep -Seconds 2
    }
    if ($status -notmatch 'driver: connected, enforce') {
        # Diagnostics for this failure: the service's state, its last log records and the
        # Service Control Manager's events about it.
        Write-Output "last status (exit code $($s.Code)): $status"
        Write-Output "sc queryex: $((Invoke-Checked 'sc.exe' @('queryex', 'OpenAV')).Output)"
        foreach ($f in @(Get-ChildItem -Recurse -File (Join-Path $data 'log') -ErrorAction SilentlyContinue)) {
            Write-Output "--- $($f.FullName) (last 40 lines)"
            Get-Content -Tail 40 $f.FullName | ForEach-Object { Write-Output $_ }
        }
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager' } -MaxEvents 30 -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match 'OpenAV' } |
            ForEach-Object { Write-Output "SCM $($_.TimeCreated.ToString('o')) $($_.Id): $($_.Message)" }
        throw "The service did not connect to the driver: $status"
    }
    Write-Output 'OK: the installed service connected to the driver in enforce mode.'

    # 2. Enforce: the suspicious copy is denied, the unchanged copy runs. The first start of a
    #    file can be answered before the exec pool is warm (fail open): try for a while.
    $denied = $false
    $deadline = (Get-Date).AddSeconds(120)
    while ((Get-Date) -lt $deadline) {
        if ((Invoke-Program $suspicious) -eq 'denied') { $denied = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $denied) { throw 'Enforce: oav-svc-suspicious.exe was never denied.' }
    # The denial came from the elevated-unknown rule: block_suspicious is off.
    $logText = (Get-ChildItem -Recurse -File (Join-Path $data 'log') | ForEach-Object { Get-Content -Raw $_.FullName }) -join "`n"
    $lines = @($logText -split "`r?`n" | Where-Object { $_ -match '"driver\.detection"' -and $_ -match 'oav-svc-suspicious' })
    if (-not ($lines | Where-Object { $_ -match '"elevated_unknown"\s*:\s*"true"' -and $_ -match '"blocked"\s*:\s*"true"' })) {
        throw "No driver.detection record with elevated_unknown and blocked for the suspicious copy: $($lines -join ' | ')"
    }
    $r = Invoke-Program $allowed
    if ($r -ne 'started:0') { throw "Enforce: oav-svc-allowed.exe must start, got $r." }
    Write-Output 'OK: the suspicious copy started elevated is denied (elevated-unknown rule), the unchanged copy runs.'

    # 3. Handle protection: the service cannot be killed.
    $servicePid = Get-ServicePid
    if ($servicePid -eq 0) { throw 'The service has no process id.' }
    $r = Invoke-Checked 'taskkill.exe' @('/f', '/pid', "$servicePid")
    Start-Sleep -Seconds 2
    if ($r.Code -eq 0 -or (Get-ServicePid) -ne $servicePid) {
        throw "taskkill /f of the protected service succeeded ($($r.Code)): $($r.Output)"
    }
    Write-Output "OK: taskkill /f of the service was refused ($($r.Output))."

    # 4. Authorised stop: no client, audit, fail open.
    $r = Invoke-Checked $cli @('service', 'authorise-stop', '--reason', 'driver acceptance')
    if ($r.Code -ne 0) { throw "authorise-stop failed ($($r.Code)): $($r.Output)" }
    $null = Invoke-Checked 'sc.exe' @('stop', 'OpenAV')
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Date) -lt $deadline -and (Get-ServicePid) -ne 0) { Start-Sleep -Seconds 1 }
    if ((Get-ServicePid) -ne 0) { throw 'The service did not stop after the authorised stop.' }
    $before = Get-DriverStats
    $r = Invoke-Program $suspicious
    if ($r -ne 'started:0') { throw "No client: oav-svc-suspicious.exe must start (fail open), got $r." }
    $after = Get-DriverStats
    Write-Output "driver stats after the stop: $($after | ConvertTo-Json -Compress)"
    if ($after.mode -ne 'audit') { throw "The driver did not return to audit mode (mode $($after.mode))." }
    if ($after.no_client -le $before.no_client) { throw "No 'no client' request was counted ($($before.no_client) -> $($after.no_client))." }
    if ($after.protected_pids -ge 2) { throw "The stopped service's PID is still protected ($($after.protected_pids) protected)." }
    Write-Output 'OK: after the authorised stop the driver has no client, audits and fails open.'
} finally {
    if ($installed) {
        $null = Invoke-Checked $cli @('service', 'authorise-stop', '--reason', 'driver acceptance cleanup')
        $r = Invoke-Checked $svc @('uninstall')
        Write-Output "uninstall: $($r.Code) $($r.Output)"
    }
    Remove-Item -Recurse -Force $install -ErrorAction SilentlyContinue
    $r = Invoke-WithTimeout 'fltmc.exe' @('unload', $ServiceName) 120 (Join-Path $WorkDir 'unload-service')
    Write-Output "final unload: timed out $($r.TimedOut), code $($r.Code)"
}
if (Test-FilterLoaded) { throw 'The filter is still listed after the service acceptance.' }
Write-Output 'OK: service acceptance passed; the service is removed and the filter unloaded.'
