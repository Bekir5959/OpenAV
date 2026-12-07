# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Shared helpers of the OpenAV driver VM scripts (docs/PHASE10_PLAN.md, D-208).
# TEST-SIGNING VM ONLY. Windows PowerShell 5.1 compatible. Dot-sourced by the other scripts.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ServiceName = 'OpenAVFilter'
# The test altitude (not allocated by Microsoft; D-232). The same text is in openav.inf and in
# av-driver-logic (altitude.rs), whose test compares the three.
$script:Altitude = '324570.7'
$script:DriverFile = Join-Path $env:windir 'System32\drivers\openav.sys'
$script:ServiceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$script:ServiceName"

function Assert-TestVm([switch]$Confirmed) {
    if (-not $Confirmed) {
        throw 'Refusing to run: pass -IAmInTheTestVm to confirm this is the disposable test-signing VM (docs/VM_SETUP.md).'
    }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run from an elevated PowerShell (Administrator).'
    }
}

# Whether the running boot has test signing on. The kernel's own record of the boot options
# (SystemStartOptions, e.g. "... TESTSIGNING ...") is language-independent; bcdedit's "Yes" is
# localised, so it is only the fallback when the value cannot be read.
function Test-TestSigning {
    $options = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name SystemStartOptions -ErrorAction SilentlyContinue).SystemStartOptions
    if ($null -ne $options) {
        return (" $options " -match '(?i)\sTESTSIGNING\s')
    }
    $out = & bcdedit.exe /enum '{current}' 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "bcdedit failed: $out" }
    return ($out -match '(?im)^\s*testsigning\s+Yes\s*$')
}

# Runs a program and returns its exit code and its output (stdout and stderr) as text.
#
# Windows PowerShell 5.1 turns every stderr line of a native program whose stderr is redirected
# into an error record, and under $ErrorActionPreference = 'Stop' the first such record ends the
# script at this line: the caller never sees the exit code or the text (CI run 63: a failing
# `av-cli driver status` ended the acceptance script here, not at the caller's check), and a
# program that succeeds with a note on stderr would end the script as well. Inside this function
# stderr is data: the preference is 'Continue' for this scope only, and every record is turned
# into its text.
function Invoke-Checked([string]$File, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    $output = & $File @Arguments 2>&1 | ForEach-Object { "$_" } | Out-String
    $code = $LASTEXITCODE
    return [pscustomobject]@{ Code = $code; Output = $output.Trim() }
}

function Get-FilterLines {
    $r = Invoke-Checked 'fltmc.exe' @('filters')
    if ($r.Code -ne 0) { throw "fltmc filters failed ($($r.Code)): $($r.Output)" }
    return ($r.Output -split "`r?`n")
}

function Test-FilterLoaded {
    foreach ($line in Get-FilterLines) {
        if ($line -match "^\s*$script:ServiceName\s+\d+\s+$([regex]::Escape($script:Altitude))(\s|$)") { return $true }
    }
    return $false
}

# Loaded filters other than ours that use our altitude (name and line), from `fltmc filters`.
# Two filters cannot share an altitude on a volume: the load would fail with
# ERROR_FLT_INSTANCE_ALTITUDE_COLLISION (0x801F0011).
function Get-AltitudeCollisions {
    $hits = @()
    foreach ($line in Get-FilterLines) {
        if ($line -match "^\s*(\S+)\s+\d+\s+$([regex]::Escape($script:Altitude))(\s|$)" -and $Matches[1] -ne $script:ServiceName) {
            $hits += $line.Trim()
        }
    }
    return $hits
}

# Runs a program with a time limit; a program that does not finish is killed and reported.
# Its output is returned and also written to "$LogBase.out" / "$LogBase.err".
#
# The program is started through .NET, not with Start-Process -PassThru: on Windows PowerShell 5.1
# the process object of Start-Process has no process handle of its own, so a program that ends
# before anything read that handle reports an empty ExitCode (CI run 62: "fltmc unload failed
# (): "). A process object from Process.Start owns its handle from the start, so ExitCode is
# always the program's exit code. The output is read asynchronously, so a program that fills
# a pipe cannot block the wait.
function Invoke-WithTimeout([string]$File, [string[]]$Arguments, [int]$Seconds, [string]$LogBase) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $File
    $info.Arguments = ($Arguments -join ' ')
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($info)
    $stdout = $p.StandardOutput.ReadToEndAsync()
    $stderr = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($Seconds * 1000)) {
        try { $p.Kill() } catch { }
        return [pscustomobject]@{ TimedOut = $true; Code = $null; Output = '' }
    }
    $p.WaitForExit()
    $out = $stdout.GetAwaiter().GetResult()
    $err = $stderr.GetAwaiter().GetResult()
    [IO.File]::WriteAllText("$LogBase.out", $out)
    [IO.File]::WriteAllText("$LogBase.err", $err)
    return [pscustomobject]@{ TimedOut = $false; Code = $p.ExitCode; Output = "$out $err".Trim() }
}

# Deletes an installed driver file. The INFs set PnpLockdown = 1, so the copy in System32\drivers
# carries an access list that lets administrators read but not delete it (D-457): when the plain
# delete is refused, the Administrators group takes ownership of this one file of ours, grants
# itself full control and the delete is tried again. Returns $null on success or a description of
# why the file is still there (owner, access list, error), so the caller's failure shows the cause.
function Remove-DriverFile([string]$File) {
    if (-not (Test-Path -LiteralPath $File)) { return $null }
    try {
        Remove-Item -LiteralPath $File -Force -ErrorAction Stop
        return $null
    } catch {
        $first = $_.Exception.Message
    }
    $own = Invoke-Checked 'takeown.exe' @('/F', $File, '/A')
    $grant = Invoke-Checked 'icacls.exe' @($File, '/grant', '*S-1-5-32-544:F')
    try {
        Remove-Item -LiteralPath $File -Force -ErrorAction Stop
        Write-Host "Removed $File after taking ownership (first attempt: $first)"
        return $null
    } catch {
        $sddl = try { (Get-Acl -LiteralPath $File).Sddl } catch { "unreadable: $($_.Exception.Message)" }
        return "$File not deleted: $($_.Exception.Message) (first attempt: $first; takeown $($own.Code): $($own.Output); icacls $($grant.Code): $($grant.Output); sddl $sddl)"
    }
}

# Deletes every driver-store package whose original INF name is $OriginalName (the INF's
# DefaultInstall stages some packages, e.g. openavdisk.inf, D-459). Returns what failed, or $null.
function Remove-StagedDriver([string]$OriginalName) {
    $published = $null
    $failed = @()
    foreach ($line in ((Invoke-Checked 'pnputil.exe' @('/enum-drivers')).Output -split "`r?`n")) {
        if ($line -match '^\s*Published Name:\s*(\S+)') { $published = $Matches[1]; continue }
        if ($published -and $line -match '^\s*Original Name:\s*(\S+)' -and $Matches[1] -eq $OriginalName) {
            $r = Invoke-Checked 'pnputil.exe' @('/delete-driver', $published, '/force')
            Write-Host "pnputil /delete-driver $published ($OriginalName): exit $($r.Code)"
            if ($r.Code -ne 0) { $failed += "$published ($OriginalName): exit $($r.Code) $($r.Output)" }
            $published = $null
        }
    }
    if ($failed.Count -gt 0) { return "driver store packages not deleted: $($failed -join '; ')" }
    return $null
}

# The state the install changes, as one object that serialises to stable JSON (D-208).
function Get-OpenAvState {
    $filters = @(Get-FilterLines | Where-Object { $_ -match '^\S+\s+\d+\s+\d' } |
        ForEach-Object { ($_ -split '\s+')[0] } | Sort-Object)
    $certs = @()
    foreach ($store in 'Root', 'TrustedPublisher') {
        $certs += @(Get-ChildItem "Cert:\LocalMachine\$store" | ForEach-Object { "$store/$($_.Thumbprint)" })
    }
    $drivers = Invoke-Checked 'pnputil.exe' @('/enum-drivers')
    $oem = @($drivers.Output -split "`r?`n" | Where-Object { $_ -match 'openav' })
    [ordered]@{
        service_key_present = (Test-Path $script:ServiceKey)
        driver_file_present = (Test-Path $script:DriverFile)
        filter_names        = $filters
        certificates        = @($certs | Sort-Object)
        driver_store_openav = $oem
    }
}
