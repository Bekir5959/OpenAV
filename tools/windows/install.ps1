# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Installs or upgrades OpenAV on this Windows 10/11 x64 machine from a folder built by
# build-release.ps1. Run in an elevated PowerShell (Administrator). See docs/INSTALL.md.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\install.ps1 [-From dist\OpenAV]
#       [-Watch C:\Users] [-Protect <dir>,...] [-Passive] [-Driver <package dir> [-Enforce]
#       [-DiskFilter [-DiskEnforce]]] [-Elam <package dir>] [-NoNetworkMonitor]
#
# What it does:
#   0. writes a log of the whole run to %TEMP%\openav-install-<time>.log and checks the
#      prerequisites (64-bit Windows 10/11, the built programs, folders that belong to the
#      administrators; a folder somebody else created in advance is refused);
#   1. when OpenAV is already installed, upgrades in place: the stop is authorised, both services
#      are removed and the apps closed; the data folder (event log, keys, vault, findings) is kept;
#   2. copies the programs into %ProgramFiles%\OpenAV (only administrators can change that
#      folder; the service refuses any other location, D-231);
#   3. optionally installs the test-signed minifilter (-Driver; test-signing mode only). The
#      package's certificate and INF are kept in %ProgramFiles%\OpenAV\driver-package, so an
#      upgrade or uninstall.ps1 can remove that driver later. An installed driver stays installed
#      on an upgrade without -Driver. The service loads the demand-start filter itself at start.
#      -DiskFilter also installs the disk upper filter from the same package (audit mode, enforce
#      with -DiskEnforce; active after a restart). -Elam installs the early-launch driver from its
#      package (install-full.ps1 builds it and signs av-service.exe with its certificate), and the
#      service is installed protected (--launch-protected). Both are recorded next to the
#      programs (disk-package, elam-package); an upgrade without -Elam removes the early-launch
#      driver, an upgrade with -Driver but without -DiskFilter removes the disk filter, and an
#      upgrade with -DiskFilter installs the new disk filter over the old one;
#   4. runs `av-service install`: the OpenAV service and its watchdog (automatic start, not
#      delayed), real-time protection on -Watch, the ransomware guard and behaviour engine on
#      -Protect, the desktop app started once in every user session (one Run value; the app keeps
#      a single instance and retries until the service answers);
#   5. waits for the service and prints its status.
# Running it again upgrades the installation. Nothing is downloaded and nothing leaves the machine.
param(
    [string]$From = '',
    [string[]]$Watch = @(),
    [string[]]$Protect = @(),
    [switch]$Passive,
    [string]$Driver = '',
    [switch]$Enforce,
    [switch]$DiskFilter,
    [switch]$DiskEnforce,
    [string]$Elam = '',
    [switch]$NoNetworkMonitor
)
Set-StrictMode -Version Latest
# Windows PowerShell started from PowerShell 7 (or from a program PowerShell 7 started, such as
# OpenAV-Setup.exe) inherits PowerShell 7's module path, loads its modules and fails on the first
# auto-loaded command (Get-AuthenticodeSignature on the installer runner, D-480): use the machine's
# own module path.
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
}
$ErrorActionPreference = 'Stop'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in an elevated PowerShell (Run as administrator).'
}
$log = Join-Path $env:TEMP ('openav-install-{0:yyyyMMdd-HHmmss}.log' -f (Get-Date))
Start-Transcript -Path $log | Out-Null
try {
    $repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    $install = Join-Path $env:ProgramFiles 'OpenAV'
    $data = Join-Path $env:ProgramData 'OpenAV'
    $savedDriver = Join-Path $install 'driver-package'
    $diskRecord = Join-Path $install 'disk-package'
    $elamRecord = Join-Path $install 'elam-package'
    $filterName = 'OpenAVFilter'
    . (Join-Path $PSScriptRoot 'openav-drivers.ps1')

    # 0. Prerequisites.
    if (-not [Environment]::Is64BitOperatingSystem -or [Environment]::OSVersion.Version.Major -ne 10) {
        throw "OpenAV needs 64-bit Windows 10 or 11 (this is $([Environment]::OSVersion.VersionString))."
    }
    if (-not $From) { $From = Join-Path $repo 'dist\OpenAV' }
    if (-not (Test-Path $From)) { throw "No program folder ${From}: run tools\windows\build-release.ps1 first." }
    $From = (Resolve-Path $From).Path
    foreach ($name in 'av-service.exe', 'av-worker.exe', 'av-cli.exe') {
        if (-not (Test-Path (Join-Path $From $name))) {
            throw "$name is missing in ${From}: run tools\windows\build-release.ps1 first."
        }
    }
    if ($Driver) { $Driver = (Resolve-Path $Driver).Path }
    if ($Elam) { $Elam = (Resolve-Path $Elam).Path }
    if (($DiskFilter -or $DiskEnforce) -and -not $Driver) { throw '-DiskFilter needs -Driver <package folder> (the disk filter is signed with the same test certificate).' }
    $upgrade = [bool](Get-Service -Name 'OpenAV' -ErrorAction SilentlyContinue)
    # A folder that exists before OpenAV is installed must belong to SYSTEM or the
    # Administrators group: anybody can create folders under %ProgramData%, and a folder
    # prepared by another account (its owner keeps the right to change its permissions) could
    # hand the service planted keys or settings (directory squatting, RESEARCH §9). The
    # owner is compared by SID, so the check does not depend on the Windows language.
    $trustedOwners = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    foreach ($dir in $install, $data) {
        if (Test-Path $dir) {
            $item = Get-Item -Force $dir
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$dir is a link or junction; remove it and run this script again." }
            $owner = (Get-Acl $dir).GetOwner([Security.Principal.SecurityIdentifier]).Value
            if ($trustedOwners -notcontains $owner) {
                throw "$dir exists and is owned by $owner, not by SYSTEM or the Administrators group. If you did not create it for OpenAV, it may have been prepared by another program: remove it (or take ownership as an administrator) and run this script again."
            }
        }
    }
    $filterInstalled = [bool](Get-Service -Name $filterName -ErrorAction SilentlyContinue)
    if ($Enforce -and -not $Driver -and -not $filterInstalled) { throw '-Enforce needs -Driver <package folder> (or an installed driver).' }
    if ($filterInstalled -and $Driver -and -not (Test-Path (Join-Path $savedDriver 'openav-test.thumbprint'))) {
        throw "An OpenAV driver is installed, but its package is not recorded in $savedDriver. Remove it with driver\vm\uninstall.ps1 -Package <the package it came from> -IAmInTheTestVm, then run this script again."
    }

    # 1. Upgrade in place: stop and remove the services, keep the data folder.
    if ($upgrade) {
        Write-Output 'OpenAV is already installed: upgrading in place (the data folder is kept).'
        $oldCli = Join-Path $install 'av-cli.exe'
        $oldSvc = Join-Path $install 'av-service.exe'
        if (-not (Test-Path $oldSvc)) { throw "The OpenAV service is registered, but $oldSvc is missing: run tools\windows\uninstall.ps1 first." }
        # The service refuses an unauthorised stop (self-protection).
        & $oldCli service authorise-stop --reason 'upgrade'
        if ($LASTEXITCODE -ne 0) { throw "authorise-stop failed ($LASTEXITCODE); is the service running?" }
        Remove-OavServices $oldSvc
    }
    # Only OpenAV's own user programs (by path), not unrelated processes with the same name.
    Get-Process -Name 'av-desktop', 'av-tray', 'av-agent' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.StartsWith($install + '\', [StringComparison]::OrdinalIgnoreCase) } |
        Stop-Process -Force
    # The disk filter is removed only when it is no longer asked for: a loaded boot driver's
    # service cannot be deleted and created again before a restart, so an upgrade installs the
    # new package over it (the new file takes effect at the next restart). The early-launch
    # driver is always replaced: the new av-service.exe is signed with the new package's
    # certificate (early-launch drivers are unloaded after boot).
    if ($Driver -and -not $DiskFilter -and (Test-OavDiskFilterInstalled)) { Remove-OavDiskFilter $diskRecord }
    if (Test-OavElamInstalled) { Remove-OavElam $elamRecord }
    if ($Driver -and $filterInstalled) {
        Write-Output 'Replacing the installed driver.'
        # A fresh folder with a random name: New-Item fails instead of reusing an existing one.
        $old = Join-Path $env:TEMP ('openav-old-driver-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory $old | Out-Null
        Copy-Item -Recurse (Join-Path $savedDriver '*') $old
        & (Join-Path $repo 'driver\vm\uninstall.ps1') -Package $old -IAmInTheTestVm
        # The recorded package is replaced only once the old driver is really gone (T-475).
        if (Get-Service -Name $filterName -ErrorAction SilentlyContinue) {
            throw "The installed driver was not removed; its package stays recorded in $savedDriver (copy: $old)."
        }
        Remove-Item -Recurse -Force $old
        $filterInstalled = $false
    }

    # Defaults: real-time protection on every user profile; the ransomware guard on the current
    # user's documents, pictures and desktop.
    if ($Watch.Count -eq 0) { $Watch = @("$env:SystemDrive\Users") }
    if ($Protect.Count -eq 0) {
        $Protect = @(
            [Environment]::GetFolderPath('MyDocuments'),
            [Environment]::GetFolderPath('MyPictures'),
            [Environment]::GetFolderPath('Desktop')
        ) | Where-Object { $_ -and (Test-Path $_) }
    }

    # 2. Programs. Files of an earlier version that this build no longer has are removed, except
    #    the recorded driver package.
    New-Item -ItemType Directory -Force $install | Out-Null
    $new = @(Get-ChildItem $From -File | ForEach-Object { $_.Name })
    foreach ($f in Get-ChildItem $install -File) {
        if ($new -notcontains $f.Name) { Remove-Item -Force $f.FullName }
    }
    foreach ($f in Get-ChildItem $From -File) {
        Copy-Item $f.FullName (Join-Path $install $f.Name) -Force
    }
    # Network indicator lists for the app's "Analyse a capture" and `av-cli net` (D-318): one
    # folder next to the programs, readable by users, changeable by administrators only. The
    # imported third-party lists (rules\net\thirdparty_*.txt, D-284) are installed; add your own
    # `*.txt` lists here (format: rules\net\README.md).
    $lists = Join-Path $install 'net-lists'
    New-Item -ItemType Directory -Force $lists | Out-Null
    $netFiles = @(Get-Item (Join-Path $repo 'rules\net\README.md')) + @(Get-ChildItem (Join-Path $repo 'rules\net') -Filter 'thirdparty_*.txt')
    # Imported lists this tree no longer has are removed; lists you added keep their names.
    $netNames = @($netFiles | ForEach-Object { $_.Name })
    foreach ($f in Get-ChildItem $lists -File -Filter 'thirdparty_*.txt') {
        if ($netNames -notcontains $f.Name) { Remove-Item -Force $f.FullName }
    }
    foreach ($f in $netFiles) { Copy-Item $f.FullName (Join-Path $lists $f.Name) -Force }
    # The local CAPE VM set-up scripts (tools\windows\cape-vm\README.md), run elevated by the
    # app's Settings -> Remote analysis -> Local CAPE VM. Copied only when this tree has them; the
    # app hides the row when <install>\cape-vm is missing. Their tests stay in the repository.
    $capeVm = Join-Path $repo 'tools\windows\cape-vm'
    if (Test-Path $capeVm) {
        $capeDest = Join-Path $install 'cape-vm'
        New-Item -ItemType Directory -Force $capeDest | Out-Null
        # The folder holds only these generated copies: scripts dropped upstream are removed.
        $capeNames = @(Get-ChildItem $capeVm -File | ForEach-Object { $_.Name })
        foreach ($f in Get-ChildItem $capeDest -File) {
            if ($capeNames -notcontains $f.Name) { Remove-Item -Force $f.FullName }
        }
        foreach ($f in Get-ChildItem $capeVm -File) {
            Copy-Item $f.FullName (Join-Path $capeDest $f.Name) -Force
        }
    }
    Write-Output "Programs copied to $install"

    # 3. Optional: the test-signed minifilter (test-signing mode only; docs/INSTALL.md section 5).
    if ($Driver) {
        $state = Join-Path $env:TEMP 'openav-driver-state.json'
        # An upgrade keeps the snapshot of the first install (D-471).
        & (Join-Path $repo 'driver\vm\install.ps1') -Package $Driver -Snapshot $state -KeepSnapshot:$upgrade -IAmInTheTestVm
        if ($LASTEXITCODE -ne 0) { throw 'Driver installation failed (see the output above).' }
        # What a later upgrade or uninstall.ps1 needs to remove exactly this driver.
        if (Test-Path $savedDriver) { Remove-Item -Recurse -Force $savedDriver }
        New-Item -ItemType Directory -Force $savedDriver | Out-Null
        foreach ($name in 'openav.inf', 'openav-test.cer', 'openav-test.thumbprint') {
            Copy-Item (Join-Path $Driver $name) (Join-Path $savedDriver $name) -Force
        }
        $filterInstalled = $true
        if ($DiskFilter) { Install-OavDiskFilter $Driver ([bool]$DiskEnforce) $diskRecord }
    } elseif ($filterInstalled) {
        Write-Output 'The installed driver is kept (pass -Driver <package> to replace it).'
    }
    # Optional: the early-launch driver; the service then runs as an anti-malware protected
    # process (av-service install --launch-protected, D-446).
    if ($Elam) { Install-OavElam $Elam (Join-Path $install 'av-service.exe') $elamRecord }

    # 4. The service.
    $installArgs = @('install', '--data-dir', $data)
    foreach ($w in $Watch) { $installArgs += @('--watch', $w) }
    foreach ($p in $Protect) { $installArgs += @('--protect', $p) }
    if ($Passive) { $installArgs += '--passive' }
    if ($filterInstalled) {
        $installArgs += '--driver'
        if ($Enforce) { $installArgs += '--enforce' }
    }
    if ($Elam) { $installArgs += '--launch-protected' }
    & (Join-Path $install 'av-service.exe') @installArgs
    if ($LASTEXITCODE -ne 0) { throw "av-service install failed ($LASTEXITCODE)." }

    # 5. Status.
    $cli = Join-Path $install 'av-cli.exe'
    $deadline = (Get-Date).AddSeconds(180)
    do {
        Start-Sleep -Seconds 2
        $status = & $cli service status 2>&1 | Out-String
    } while ($LASTEXITCODE -ne 0 -and (Get-Date) -lt $deadline)
    Write-Output $status
    if ($LASTEXITCODE -ne 0) { throw 'The service did not answer within three minutes (see the event log).' }
    # The network monitor (passive: connections and DNS per process, D-321). Indicator lists live
    # in the service's private data folder: the imported third-party lists, plus your own `*.txt`
    # lists (rules\net\README.md).
    $svcLists = Join-Path $data 'net-lists'
    New-Item -ItemType Directory -Force $svcLists | Out-Null
    foreach ($f in $netFiles) { Copy-Item $f.FullName (Join-Path $svcLists $f.Name) -Force }
    if (-not $NoNetworkMonitor) {
        & $cli service set-switch network on | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Could not turn the network monitor on; use Settings in the app.' }
    }
    # The desktop app is not started from this elevated window (it must run with the user's own
    # rights): it starts at the next sign-in from the Run value.
    Write-Output "OK: OpenAV is $(if ($upgrade) { 'upgraded' } else { 'installed' }). Sign out and in again (or start av-desktop.exe) to see the app."
    Write-Output "Real-time protection: $($Watch -join ', ')"
    Write-Output "Ransomware guard: $($Protect -join ', ')"
    Write-Output "Driver: $(if ($filterInstalled) { if ($Enforce) { 'enforce' } else { 'audit' } } else { 'not installed' })"
    Write-Output "Disk filter: $(if (Test-OavDiskFilterInstalled) { if ((Get-ItemProperty "$script:OavDiskServiceKey\Parameters" -ErrorAction SilentlyContinue).Mode -eq 1) { 'enforce' } else { 'audit' } } else { 'not installed' })"
    Write-Output "Protected service (early-launch driver): $(if ($Elam) { 'on' } else { 'off' })"
    if ($DiskFilter -or $Elam) { Write-Output 'Restart Windows once: the disk filter and the early-launch driver load at boot.' }
    Write-Output "Network indicator lists: $svcLists (service) and $lists (capture analysis)"
} finally {
    Stop-Transcript | Out-Null
    Write-Output "Log of this run: $log"
}
