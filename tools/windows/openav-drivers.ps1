# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Install and remove the two boot-start drivers of a full test installation (dot-sourced by
# install.ps1 and uninstall.ps1; test-signing mode only, docs/INSTALL.md section 8):
#   - the disk upper filter openavdisk.sys (Phase 13 WP 6, D-444), from the minifilter's package
#     (signed with the same test certificate, which driver\vm\install.ps1 trusts);
#   - the early-launch driver openavelam.sys (Phase 13 WP 7, D-446), from its own package with
#     the certificate that also signs av-service.exe (the service then runs protected).
# The installed INF, certificate and thumbprint of each are recorded in a folder next to the
# programs, so a later upgrade or uninstall removes exactly what was installed. The disk filter is
# a boot-start class filter of every disk: it leaves the disk class's UpperFilters first, and the
# removal stops if it is still listed (a listed filter whose driver is gone stops the boot disk).

$script:OavDiskService = 'OpenAVDisk'
$script:OavDiskClassKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}'
$script:OavDiskServiceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\OpenAVDisk'
$script:OavElamServiceKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\OpenAVElam'

# Runs a program with a time limit and returns its output lines; the exit code is in
# $LASTEXITCODE. A program that does not end in time is stopped with its child processes, the
# state of the services and drivers is printed, and the step fails naming what it waited for
# (D-465: an upgrade waited without a word until the CI job's limit). Output goes through files, so a child that keeps an
# inherited pipe open cannot hold the caller either.
function Invoke-OavBounded([string]$What, [string]$Program, [string[]]$Arguments, [int]$Seconds, [switch]$NoDiagnostics) {
    $stdout = [IO.Path]::GetTempFileName()
    $stderr = [IO.Path]::GetTempFileName()
    try {
        $quoted = @($Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } })
        $start = @{ FilePath = $Program; NoNewWindow = $true; PassThru = $true; RedirectStandardOutput = $stdout; RedirectStandardError = $stderr }
        if ($quoted.Count -gt 0) { $start.ArgumentList = $quoted }
        $process = Start-Process @start
        $null = $process.Handle   # keeps the exit code readable after the exit
        $ended = $process.WaitForExit($Seconds * 1000)
        if (-not $ended) {
            # The whole tree: a child of the program would keep running, and keep what it holds.
            $killed = & taskkill.exe /T /F /PID $process.Id 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "taskkill /T /F of $What (pid $($process.Id)) failed ($LASTEXITCODE): $($killed.Trim())"
                try { $process.Kill() } catch { Write-Warning "$What could not be stopped: $($_.Exception.Message)" }
            }
            $null = $process.WaitForExit(5000)
        }
        $lines = @(Get-Content -LiteralPath $stdout -ErrorAction SilentlyContinue) + @(Get-Content -LiteralPath $stderr -ErrorAction SilentlyContinue)
        if (-not $ended) {
            Write-Host "TIMEOUT: $What did not end within $Seconds s ($Program $($quoted -join ' ')). Its output so far:"
            $lines | ForEach-Object { Write-Host "  $_" }
            if (-not $NoDiagnostics) { Write-OavState }
            throw "$What did not end within $Seconds s (stopped; the state of the services is printed above)."
        }
        $global:LASTEXITCODE = $process.ExitCode
        $lines
    } finally {
        Remove-Item -LiteralPath $stdout, $stderr -Force -ErrorAction SilentlyContinue
    }
}

# Prints what a step that does not end may be waiting for: the two services, the drivers and the
# service's own status. Every query has its own time limit and never throws.
function Write-OavState {
    $queries = @(
        @('sc.exe', @('queryex', 'OpenAV')),
        @('sc.exe', @('queryex', 'OpenAVWatchdog')),
        @('sc.exe', @('queryex', 'OpenAVFilter')),
        @('sc.exe', @('queryex', 'OpenAVDisk')),
        @('sc.exe', @('queryex', 'OpenAVElam')),
        @('fltmc.exe', @('filters'))
    )
    $cli = Join-Path (Join-Path $env:ProgramFiles 'OpenAV') 'av-cli.exe'
    if (Test-Path $cli) { $queries += , @($cli, @('service', 'status')) }
    foreach ($query in $queries) {
        Write-Host "--- $($query[0]) $($query[1] -join ' ')"
        try {
            Invoke-OavBounded "$($query[0]) $($query[1] -join ' ')" $query[0] $query[1] 20 -NoDiagnostics | ForEach-Object { Write-Host "  $_" }
        } catch {
            Write-Host "  (no answer: $($_.Exception.Message))"
        }
    }
    Get-Process -Name 'av-service', 'av-worker', 'av-cli', 'rundll32', 'pnputil' -ErrorAction SilentlyContinue |
        ForEach-Object { Write-Host "process $($_.Name) pid $($_.Id), started $($_.StartTime)" }
}

# Authorised stop and removal of the OpenAV service and its watchdog by the installed
# av-service.exe. Its own waits end after 60 s per service; the limit here covers both.
function Remove-OavServices([string]$ServiceProgram) {
    Write-Output 'Stopping and removing the OpenAV services (at most 240 s).'
    Invoke-OavBounded 'av-service uninstall' $ServiceProgram @('uninstall') 240
    if ($LASTEXITCODE -ne 0) {
        Write-OavState
        throw "av-service uninstall failed ($LASTEXITCODE)."
    }
}

# Reboot mode 0 (the 128 adds only the INF's folder as the source path): never ask. Mode 4 (132)
# asks when a file is replaced only at the next restart, and that dialog waits forever on a
# machine nobody sees (the upgrade step of full CI run 47545053940 hung until the job's limit,
# D-462); the scripts print their own restart notice.
function Invoke-OavInf([string]$Inf, [string]$Section) {
    # Run directly, not through Invoke-OavBounded: started with Start-Process and redirected
    # files, rundll32 did not end within 180 s on the CI runner although the same call returned
    # at once this way (full CI run 47840149801, D-466).
    $output = & rundll32.exe 'setupapi.dll,InstallHinfSection' "$Section.NTamd64" '128' $Inf 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "$Section of $Inf failed ($LASTEXITCODE): $output" }
}

function Get-OavDiskUpperFilters {
    return @((Get-ItemProperty -Path $script:OavDiskClassKey -Name UpperFilters -ErrorAction SilentlyContinue).UpperFilters | Where-Object { $_ })
}

function Test-OavDiskFilterInstalled {
    return ((Test-Path $script:OavDiskServiceKey) -or ((Get-OavDiskUpperFilters) -contains $script:OavDiskService))
}

function Test-OavElamInstalled {
    return (Test-Path $script:OavElamServiceKey)
}

# True while the service control manager has the service marked for deletion: the key stays
# until the next restart (a loaded boot driver) and no service of that name can be created.
function Test-OavDeletePending([string]$Key) {
    return ((Test-Path $Key) -and ($null -ne (Get-ItemProperty -Path $Key -Name DeleteFlag -ErrorAction SilentlyContinue)))
}

function Test-OavDriverLoaded([string]$Service) {
    return [bool](Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='$Service'" -ErrorAction SilentlyContinue | Where-Object { $_.Started })
}

# PnpLockdown = 1 in the INFs: administrators may read an installed driver file but not delete,
# rename or replace it until they own it with full control (D-457).
function Unlock-OavDriverFile([string]$File) {
    & takeown.exe /F $File /A 2>&1 | Out-Null
    & icacls.exe $File /grant '*S-1-5-32-544:F' 2>&1 | Out-Null
}

# Takes OpenAVDisk out of the disk class UpperFilters; throws if it stays.
function Remove-OavDiskClassEntry {
    if ((Get-OavDiskUpperFilters) -notcontains $script:OavDiskService) { return }
    $remaining = @(Get-OavDiskUpperFilters | Where-Object { $_ -ne $script:OavDiskService })
    if ($remaining.Count -gt 0) {
        Set-ItemProperty -Path $script:OavDiskClassKey -Name UpperFilters -Value ([string[]]$remaining) -Type MultiString
    } else {
        Remove-ItemProperty -Path $script:OavDiskClassKey -Name UpperFilters
    }
    if ((Get-OavDiskUpperFilters) -contains $script:OavDiskService) { throw 'OpenAVDisk is still in the disk class UpperFilters; the disk filter is left installed.' }
}

# What is missing for a complete installation of the package's disk filter, or nothing: the
# class entry is only safe with the driver file of this build and a service that survives the
# next restart (a listed class filter that cannot load stops the boot disk, D-475).
function Get-OavDiskFilterDefect([string]$PackageFile) {
    $installed = Join-Path $env:windir 'System32\drivers\openavdisk.sys'
    if (-not (Test-Path -LiteralPath $installed)) { return "$installed is missing" }
    if ((Get-FileHash -LiteralPath $installed -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $PackageFile -Algorithm SHA256).Hash) {
        return "$installed is not the package's openavdisk.sys (SHA256 differs)"
    }
    if (-not (Test-Path $script:OavDiskServiceKey)) { return 'the service OpenAVDisk was not created' }
    if (Test-OavDeletePending $script:OavDiskServiceKey) { return 'the service OpenAVDisk is marked for deletion' }
    if ((Get-OavDiskUpperFilters) -notcontains $script:OavDiskService) { return 'OpenAVDisk is not in the disk class UpperFilters' }
    return $null
}

# Removes a driver directly (what an INF uninstall left of it): the disk class entry (when Entry), then the
# service, its event source and the file. Only a class entry that stays throws: a loaded boot
# driver keeps its service key (marked for deletion) and its file until the next restart.
function Remove-OavLeftovers([hashtable]$What) {
    if ($What.Entry) { Remove-OavDiskClassEntry }
    $deleteCode = 0
    $inUse = $false
    if (Test-Path $What.Key) {
        $output = & sc.exe delete $What.Service 2>&1 | Out-String
        $deleteCode = $LASTEXITCODE
        if ($deleteCode -eq 0) {
            Write-Output "sc delete $($What.Service): $($output.Trim())"
        } else {
            Write-Warning "sc delete $($What.Service) failed ($deleteCode): $($output.Trim())"
        }
    }
    if (Test-Path $What.EventSource) { Remove-Item -Recurse -Force $What.EventSource }
    if (Test-Path $What.File) {
        # A refused delete is tried again as the file's owner with full control (D-457).
        try {
            Remove-Item -LiteralPath $What.File -Force -ErrorAction Stop
        } catch {
            Unlock-OavDriverFile $What.File
            try {
                Remove-Item -LiteralPath $What.File -Force -ErrorAction Stop
            } catch {
                $inUse = $true
                Write-Warning "$($What.File) is in use (the driver is loaded): $($_.Exception.Message)"
            }
        }
    }
    $left = @($What.Key, $What.EventSource, $What.File | Where-Object { Test-Path $_ })
    if ($left.Count -gt 0) {
        # Only a service marked for deletion (1072, or a delete that succeeded on a loaded
        # driver) and a loaded driver's file go away with the restart; anything else stays.
        $afterRestart = ($deleteCode -eq 1072) -or $inUse -or (Test-OavDeletePending $What.Key) -or (Test-OavDriverLoaded $What.Service)
        if ($afterRestart) {
            Write-Warning "Still present after the uninstall of $($What.Service), gone after a restart: $($left -join ', ')"
        } else {
            Write-Warning "Still present after the uninstall of $($What.Service) (sc delete exit code $deleteCode) and not waiting for a restart; remove by hand: $($left -join ', ')"
        }
    }
}

# Deletes every driver-store package whose original INF name is $OriginalName: the INF's
# DefaultInstall stages some packages (openavdisk.inf on the CI runner, D-459).
function Remove-OavStagedDriver([string]$OriginalName) {
    $published = $null
    foreach ($line in ((& pnputil.exe /enum-drivers 2>&1 | Out-String) -split "`r?`n")) {
        if ($line -match '^\s*Published Name:\s*(\S+)') { $published = $Matches[1]; continue }
        if ($published -and $line -match '^\s*Original Name:\s*(\S+)' -and $Matches[1] -eq $OriginalName) {
            $output = & pnputil.exe /delete-driver $published /force 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0) { Write-Warning "pnputil /delete-driver $published ($OriginalName) failed ($LASTEXITCODE): $output" }
            $published = $null
        }
    }
}

# Installs the disk filter from a package that holds openavdisk.sys/.inf/.cat; Mode 1 = enforce,
# 0 = audit. Active after the next restart.
function Install-OavDiskFilter([string]$Package, [bool]$Enforce, [string]$Record) {
    foreach ($name in 'openavdisk.sys', 'openavdisk.inf', 'openavdisk.cat') {
        if (-not (Test-Path (Join-Path $Package $name))) { throw "The driver package $Package has no $name (build it with install-full.ps1)." }
    }
    $inf = Join-Path $Package 'openavdisk.inf'
    $installed = Join-Path $env:windir 'System32\drivers\openavdisk.sys'
    $packageFile = Join-Path $Package 'openavdisk.sys'
    $aside = "$installed.previous"
    if (Test-OavDeletePending $script:OavDiskServiceKey) {
        # Removed without a restart: the INF cannot create the service again, and its class
        # entry would then name a service that is gone after the restart.
        throw 'The service OpenAVDisk is marked for deletion (the disk filter was removed without a restart): restart Windows before reinstalling the disk filter.'
    }
    if (-not (Get-OavDiskFilterDefect $packageFile)) {
        # Already installed from the same build (an upgrade of the other parts): the INF is not
        # run again. Over the installed file, which PnpLockdown keeps administrators from
        # replacing, setup can only queue the copy and the call did not return on the CI runner
        # (D-470); the mode is still set below.
        Write-Output 'Disk filter already installed from this build; only its mode is set.'
    } else {
        # A complete installation of another build may keep its class entry if this one fails.
        $hadFile = Test-Path -LiteralPath $installed
        $wasComplete = $hadFile -and (Test-Path $script:OavDiskServiceKey) -and ((Get-OavDiskUpperFilters) -contains $script:OavDiskService)
        if ($hadFile) {
            # A different build: setup cannot replace the installed file (PnpLockdown, D-457,
            # D-470), so it is moved aside, not deleted: while OpenAVDisk is a class filter of
            # the boot disk its file must never be missing, and a failed install puts it back.
            try {
                if (Test-Path -LiteralPath $aside) {
                    Unlock-OavDriverFile $aside
                    Remove-Item -LiteralPath $aside -Force -ErrorAction Stop
                }
                Unlock-OavDriverFile $installed
                Rename-Item -LiteralPath $installed -NewName (Split-Path -Leaf $aside) -ErrorAction Stop
            } catch {
                throw "The installed openavdisk.sys could not be moved aside for the new build (nothing was changed; restart Windows if an earlier upgrade is still loaded): $($_.Exception.Message)"
            }
        }
        $defect = $null
        try { Invoke-OavInf $inf 'DefaultInstall' } catch { $defect = $_.Exception.Message }
        # rundll32 does not report a failed InstallHinfSection, and the class entry alone proves
        # nothing (it may be the previous install's): the file, its content and the service are
        # checked, on a fresh install and on an upgrade.
        if (-not $defect) { $defect = Get-OavDiskFilterDefect $packageFile }
        if ($defect) {
            $restored = $false
            if ($hadFile) {
                try {
                    if (Test-Path -LiteralPath $installed) {
                        Unlock-OavDriverFile $installed
                        Remove-Item -LiteralPath $installed -Force -ErrorAction Stop
                    }
                    Rename-Item -LiteralPath $aside -NewName (Split-Path -Leaf $installed) -ErrorAction Stop
                    $restored = $true
                } catch {
                    Write-Warning "The previous openavdisk.sys could not be put back from ${aside}: $($_.Exception.Message)"
                }
            }
            if ($restored -and $wasComplete -and -not (Test-OavDeletePending $script:OavDiskServiceKey)) {
                throw "openavdisk.inf did not install the disk filter: $defect. The previous build's driver file was put back and stays installed."
            }
            try {
                Remove-OavDiskClassEntry
            } catch {
                throw "openavdisk.inf did not install the disk filter: $defect. DO NOT RESTART: $($_.Exception.Message)"
            }
            throw "openavdisk.inf did not install the disk filter: $defect. OpenAVDisk was taken out of the disk class UpperFilters, so no disk waits for a missing filter; fix the cause and install again."
        }
        if (Test-Path -LiteralPath $aside) {
            try {
                Remove-Item -LiteralPath $aside -Force -ErrorAction Stop
            } catch {
                Write-Warning "$aside (the previous build, still loaded) stays until the next install or uninstall after a restart."
            }
        }
    }
    # New-Item -Force would recreate an existing key and drop its values.
    if (-not (Test-Path "$script:OavDiskServiceKey\Parameters")) { New-Item -Path "$script:OavDiskServiceKey\Parameters" | Out-Null }
    Set-ItemProperty -Path "$script:OavDiskServiceKey\Parameters" -Name Mode -Value ([int]$Enforce) -Type DWord
    if (Test-Path $Record) { Remove-Item -Recurse -Force $Record }
    New-Item -ItemType Directory -Force $Record | Out-Null
    Copy-Item $inf (Join-Path $Record 'openavdisk.inf') -Force
    Write-Output "Disk filter installed ($(if ($Enforce) { 'enforce' } else { 'audit' }) mode; active after a restart)."
}

function Remove-OavDiskFilter([string]$Record) {
    if (-not (Test-OavDiskFilterInstalled)) { return }
    # The staged package goes first: deleting it runs its DefaultUninstall, which put the class
    # entry, the service, the event source and the file back on the CI runner (D-460); the
    # direct removal below takes away whatever it left.
    Remove-OavStagedDriver 'openavdisk.inf'
    $remaining = @(Get-OavDiskUpperFilters | Where-Object { $_ -ne $script:OavDiskService })
    if ($remaining.Count -gt 0) {
        Set-ItemProperty -Path $script:OavDiskClassKey -Name UpperFilters -Value ([string[]]$remaining) -Type MultiString
    } else {
        Remove-ItemProperty -Path $script:OavDiskClassKey -Name UpperFilters -ErrorAction SilentlyContinue
    }
    if ((Get-OavDiskUpperFilters) -contains $script:OavDiskService) {
        throw 'OpenAVDisk is still in the disk class UpperFilters; the disk filter is left installed.'
    }
    # Without the INF (D-457): `InstallHinfSection DefaultUninstall` of this package removed
    # nothing on the CI runner and put the class entry back. The entry is checked once more,
    # then the service, the event source and the file go.
    Remove-OavLeftovers @{ Entry = $true; Service = 'OpenAVDisk'; Key = $script:OavDiskServiceKey
        EventSource = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System\OpenAVDisk'
        File = (Join-Path $env:windir 'System32\drivers\openavdisk.sys') }
    # The previous build's file that an upgrade moved aside while it was loaded.
    $aside = Join-Path $env:windir 'System32\drivers\openavdisk.sys.previous'
    if (Test-Path -LiteralPath $aside) {
        Unlock-OavDriverFile $aside
        try {
            Remove-Item -LiteralPath $aside -Force -ErrorAction Stop
        } catch {
            Write-Warning "$aside is in use (the driver is loaded); delete it after a restart: $($_.Exception.Message)"
        }
    }
    if (Test-Path $Record) { Remove-Item -Recurse -Force $Record }
    Write-Output 'Disk filter removed (it stays loaded until the next restart).'
}

# Installs the early-launch driver from a package that holds openavelam.sys/.inf/.cat,
# openavelam-test.cer and openavelam-test.thumbprint; checks that $ServiceProgram is signed with
# the same certificate.
function Install-OavElam([string]$Package, [string]$ServiceProgram, [string]$Record) {
    foreach ($name in 'openavelam.sys', 'openavelam.inf', 'openavelam.cat', 'openavelam-test.cer', 'openavelam-test.thumbprint') {
        if (-not (Test-Path (Join-Path $Package $name))) { throw "The early-launch package $Package has no $name (build it with install-full.ps1)." }
    }
    $thumbprint = (Get-Content (Join-Path $Package 'openavelam-test.thumbprint') -Raw).Trim()
    if ($thumbprint -notmatch '^[0-9A-F]{40}$') { throw "Bad thumbprint file in ${Package}: '$thumbprint'" }
    $signer = (Get-AuthenticodeSignature $ServiceProgram).SignerCertificate
    if (-not $signer -or $signer.Thumbprint -ne $thumbprint) {
        throw "$ServiceProgram is not signed with the early-launch certificate $thumbprint (install-full.ps1 signs it)."
    }
    foreach ($store in 'Root', 'TrustedPublisher') {
        Import-Certificate -FilePath (Join-Path $Package 'openavelam-test.cer') -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
    }
    $inf = Join-Path $Package 'openavelam.inf'
    Invoke-OavInf $inf 'DefaultInstall'
    $key = Get-ItemProperty $script:OavElamServiceKey
    if ($key.Start -ne 0 -or $key.Group -ne 'Early-Launch') {
        throw "openavelam is not installed as a boot-start early-launch driver (Start $($key.Start), Group '$($key.Group)')."
    }
    if (Test-Path $Record) { Remove-Item -Recurse -Force $Record }
    New-Item -ItemType Directory -Force $Record | Out-Null
    foreach ($name in 'openavelam.inf', 'openavelam-test.cer', 'openavelam-test.thumbprint') {
        Copy-Item (Join-Path $Package $name) (Join-Path $Record $name) -Force
    }
    Write-Output 'Early-launch driver installed (the service runs protected).'
}

# Run only after the OpenAV service is removed: a protected service whose early-launch driver is
# gone cannot start.
function Remove-OavElam([string]$Record) {
    if (-not (Test-OavElamInstalled)) { return }
    # Without the INF (D-470, as the disk filter since D-457): its `DefaultUninstall` did not
    # return in the upgrade and the clean-up of the full-install acceptance (full CI run
    # 47879796726), and it left the service key behind elsewhere (D-459). The staged package
    # goes first (D-460), then the service, the event source and the file.
    Remove-OavStagedDriver 'openavelam.inf'
    Remove-OavLeftovers @{ Entry = $false; Service = 'OpenAVElam'; Key = $script:OavElamServiceKey
        EventSource = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System\OpenAVElam'
        File = (Join-Path $env:windir 'System32\drivers\openavelam.sys') }
    $thumbFile = Join-Path $Record 'openavelam-test.thumbprint'
    if (Test-Path $thumbFile) {
        $thumbprint = (Get-Content $thumbFile -Raw).Trim()
        foreach ($store in 'Root', 'TrustedPublisher') {
            $cert = "Cert:\LocalMachine\$store\$thumbprint"
            if (Test-Path $cert) { Remove-Item -Path $cert }
        }
    }
    if (Test-Path $Record) { Remove-Item -Recurse -Force $Record }
    Write-Output 'Early-launch driver removed.'
}
