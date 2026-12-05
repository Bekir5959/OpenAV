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
# 4. Process, registry and frozen-process callbacks (Phase 13 WP 5, D-441), in enforce mode: a
#    process frozen for the session cannot write a file or start a program; a change to the
#    filter's service key is denied; a change to the user's Run key is counted; new processes
#    are asked about at their creation. The driver's counters record each.
# 5. Unload while a client is connected (D-232): `fltmc unload` must finish (not hang on the
#    client's port), the client must end, the listed copy starts, and the filter loads again and
#    serves a new client. The script ends with the filter UNLOADED (uninstall.ps1 handles that).
# Sessions 1 and 2 must end with exit code 0 (nothing lost). Logs go to -WorkDir.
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
    #
    # Started through .NET, not with Start-Process: a start that Windows refuses is then a
    # Win32Exception with its native error code in the exception chain (PowerShell wraps the
    # exception of a .NET call), whichever PowerShell version runs this. Start-Process reports
    # the refusal as its own InvalidOperationException, which the typed catch clauses used here
    # before did not turn into 'denied' on Windows PowerShell 5.1 (CI run 62: the expected
    # denial of the enforce step ended the script).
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
    $text = $p.StandardOutput.ReadToEnd()
    $p.WaitForExit()
    [IO.File]::WriteAllText((Join-Path $WorkDir 'program.out'), $text)
    return "started:$($p.ExitCode)"
}

function Start-Listen([string]$Mode, [int]$Seconds, [string]$Name, [int[]]$Freeze = @()) {
    $out = Join-Path $WorkDir "$Name.jsonl"
    $err = Join-Path $WorkDir "$Name.err"
    $arguments = @('driver', 'listen', '--mode', $Mode, '--for-secs', "$Seconds", '--format', 'jsonl',
        '--hashdb', "`"$hashDb`"")
    foreach ($id in $Freeze) { $arguments += @('--freeze', "$id") }
    $p = Start-Process -FilePath $AvCli -ArgumentList $arguments -NoNewWindow -PassThru `
        -RedirectStandardOutput $out -RedirectStandardError $err
    # Windows PowerShell 5.1: a process object from Start-Process -PassThru only reports its
    # ExitCode when its handle was read while the process was still running; without this line
    # the exit code of a finished session is empty and every check of it fails.
    $null = $p.Handle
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

# 4. The WP 5 callbacks in one enforce session.
# The frozen process waits for a signal file (reading stays allowed), then tries to write a file
# and to start a program; its exit code says what worked (1: the write, 2: the start).
$frozenFile = Join-Path $WorkDir 'frozen-write.txt'
$goFile = Join-Path $WorkDir 'frozen-go.txt'
$whoami = Join-Path $env:windir 'System32\whoami.exe'
$victimScript = "`$d = (Get-Date).AddSeconds(240); while (-not (Test-Path '$goFile') -and (Get-Date) -lt `$d) { Start-Sleep -Milliseconds 200 }; " +
    "`$c = 0; try { [IO.File]::WriteAllText('$frozenFile', 'x'); `$c += 1 } catch { }; " +
    "try { `$p = Start-Process -FilePath '$whoami' -PassThru -WindowStyle Hidden; `$p.WaitForExit(); `$c += 2 } catch { }; exit `$c"
$victim = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $victimScript) `
    -WindowStyle Hidden -PassThru
$null = $victim.Handle
$serviceKey = "HKLM\SYSTEM\CurrentControlSet\Services\$ServiceName"
$runKey = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
$before = Get-DriverStats
$wp5 = Start-Listen 'enforce' 90 'wp5-callbacks' @($victim.Id)
try {
    Wait-Connected $wp5
    Set-Content -Path $goFile -Value 'go'
    if (-not $victim.WaitForExit(60000)) { throw 'The frozen process did not finish within 60 s.' }
    $victim.WaitForExit()
    if ($victim.ExitCode -ne 0) { throw "The frozen process could still act (exit code $($victim.ExitCode); 1: file write, 2: program start)." }
    if (Test-Path $frozenFile) { throw 'The frozen process wrote its file.' }
    Write-Output 'OK: a frozen process can neither write a file nor start a program.'
    $r = Invoke-Checked 'reg.exe' @('add', $serviceKey, '/v', 'OpenAvAcceptance', '/t', 'REG_SZ', '/d', 'x', '/f')
    if ($r.Code -eq 0) { throw "A change to the filter's service key was allowed: $($r.Output)" }
    $r = Invoke-Checked 'reg.exe' @('query', $serviceKey, '/v', 'OpenAvAcceptance')
    if ($r.Code -eq 0) { throw "The denied value exists in the filter's service key: $($r.Output)" }
    Write-Output "OK: a change to the filter's service key is denied."
    $r = Invoke-Checked 'reg.exe' @('add', $runKey, '/v', 'OpenAvAcceptance', '/t', 'REG_SZ', '/d', 'x', '/f')
    if ($r.Code -ne 0) { throw "Writing the Run key failed ($($r.Code)): $($r.Output)" }
    $r = Invoke-Checked 'reg.exe' @('delete', $runKey, '/v', 'OpenAvAcceptance', '/f')
    if ($r.Code -ne 0) { throw "Deleting the Run key value failed ($($r.Code)): $($r.Output)" }
    Write-Output 'OK: the Run key changes are allowed (audited).'
} finally {
    if (-not $victim.HasExited) { try { $victim.Kill() } catch { } }
}
Stop-Listen $wp5
$processRequests = @(Get-Requests $wp5.Out | Where-Object { $_.process -eq $true -and $_.path -like '*reg.exe' })
if ($processRequests.Count -eq 0) { throw 'No process-creation request for reg.exe was recorded.' }
Write-Output "OK: process creations are asked about ($($processRequests.Count) request(s) for reg.exe)."
$after = Get-DriverStats
Write-Output "driver stats after the WP 5 session: $($after | ConvertTo-Json -Compress)"
if ($after.frozen_denied -le $before.frozen_denied) { throw "The driver counted no denied operation of the frozen process ($($before.frozen_denied) -> $($after.frozen_denied))." }
if ($after.process_denied -le $before.process_denied) { throw "The driver counted no denied process creation ($($before.process_denied) -> $($after.process_denied))." }
if ($after.registry_denied -le $before.registry_denied) { throw "The driver counted no denied registry change ($($before.registry_denied) -> $($after.registry_denied))." }
if ($after.registry_audited -lt $before.registry_audited + 2) { throw "The driver did not count both Run key changes ($($before.registry_audited) -> $($after.registry_audited))." }
if ($after.frozen_pids -ne 0) { throw "Frozen processes remained after the client left ($($after.frozen_pids))." }
Write-Output 'OK: the WP 5 callbacks denied and counted as expected.'

# 5. Unload while `driver listen` is connected. A client port that the unload leaves open keeps
#    the filter from unregistering: the unload would hang or the next load would fail.
$held = Start-Listen 'audit' 300 'unload-while-connected'
# Whatever fails below, the client must not outlive this step: a client that keeps its port open
# would keep the later unload (uninstall.ps1) waiting.
try {
    Wait-Connected $held
    $r = Invoke-WithTimeout 'fltmc.exe' @('unload', $ServiceName) 120 (Join-Path $WorkDir 'unload')
    if ($r.TimedOut) { throw 'fltmc unload did not finish within 120 s while a client was connected (the unload hangs).' }
    if ($r.Code -ne 0) { throw "fltmc unload failed with a client connected ($($r.Code)): $($r.Output)" }
    if (Test-FilterLoaded) { throw 'The filter is still listed after the unload.' }
    Write-Output 'OK: the filter unloaded while a client was connected.'
    # The client lost its port: it must end by itself, long before its 300 s run time.
    if (-not $held.Process.WaitForExit(60000)) {
        try { $held.Process.Kill() } catch { }
        throw 'av-cli driver listen kept running for 60 s after the driver was unloaded.'
    }
    $held.Process.WaitForExit()
    Write-Output "listen after the unload: exit code $($held.Process.ExitCode); $(Get-Content -Raw $held.Err)"
} finally {
    if (-not $held.Process.HasExited) {
        try { $held.Process.Kill() } catch { }
        Write-Output 'The client of the unload step was still running and was ended.'
    }
}
$r = Invoke-Program $blocked
if ($r -ne 'started:0') { throw "Driver unloaded: oav-blocked.exe must start, got $r." }
# Nothing was left behind: the filter loads again and serves a new client.
$r = Invoke-Checked 'fltmc.exe' @('load', $ServiceName)
if ($r.Code -ne 0) { throw "fltmc load after the unload failed ($($r.Code)): $($r.Output)" }
if (-not (Test-FilterLoaded)) { throw 'The filter is not listed after loading it again.' }
$again = Start-Listen 'audit' 45 'after-reload'
Wait-Connected $again
Stop-Listen $again
Assert-Outcome $again 'oav-allowed.exe' 'clean'
$r = Invoke-WithTimeout 'fltmc.exe' @('unload', $ServiceName) 120 (Join-Path $WorkDir 'unload-final')
if ($r.TimedOut -or $r.Code -ne 0) { throw "Final fltmc unload failed (timed out: $($r.TimedOut), code $($r.Code)): $($r.Output)" }
if (Test-FilterLoaded) { throw 'The filter is still listed after the final unload.' }
Write-Output 'OK: unload with a connected client, reload and a new client; the filter is unloaded.'
