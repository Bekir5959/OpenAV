# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Shared helpers of the local CAPE VM setup (docs/WSB_PLAN.md WP3, D-428): settings, the
# resumable state file, dry-run support and SSH to the VM. Windows PowerShell 5.1 and
# PowerShell 7 compatible. Nothing here runs a sample, on the host or anywhere else.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Fixed settings. The internal switch is host-only: the host and the VM reach each other, nothing
# else does. The setup adapter (Hyper-V "Default Switch", NAT to the internet) exists only while
# Ubuntu and CAPE are installed and is removed by 06-finish.ps1.
$script:Settings = [ordered]@{
    VmName         = 'OpenAV-CAPE'
    SwitchName     = 'OpenAV-CAPE-Internal'
    SetupSwitch    = 'Default Switch'
    HostIp         = '192.168.250.1'
    VmIp           = '192.168.250.2'
    PrefixLength   = 24
    # libvirt's default NAT network inside the VM: the analysis guest lives here (D-282).
    GuestNet       = '192.168.122.0/24'
    HostFirewall   = 'OpenAV-CAPE block inbound from the VM'
    InternalMac    = '00155DCA0E01'
    SetupMac       = '00155DCA0E02'
    # Sizing comes from the host (Get-CapeVmSizing, D-432); these are its limits.
    MinVmRamGB     = 3
    ComfortVmRamGB = 8
    HostKeepRamGB  = 4
    MinDiskGB      = 80
    # Not 'cape': CAPE's installer creates its own service user of that name.
    VmUser         = 'openav'
    ApiPort        = 8000
    UbuntuRelease  = '24.04'
}

function Get-CapeVmSettings { [pscustomobject]$script:Settings }

# ---------------------------------------------------------------------------------------------
# One run of a script: human lines on stdout, or with -Json human lines on stderr and exactly
# one JSON object on stdout at the end (the app's contract, D-430, warnings D-432):
#   { "v": 1, "script": "...", "state": "ok|dry-run|blocked|failed|reboot-required",
#     "message": "...", "warnings": [ "..." ],
#     "steps": [ { "step": "...", "state": "done|skipped|dry-run" } ], "sizing": { ... } | null, "checks": [ { "id", "state": "ok|attention|blocking|unknown",
#     "detail" } ] | null }
# Exit codes: 0 ok, dry-run, reboot-required; 1 failed; 2 blocked.

$script:Run = $null

function Initialize-CapeVmRun([string]$Script, [switch]$Json) {
    $script:Run = @{
        script = $Script
        json   = [bool]$Json
        steps  = New-Object System.Collections.Generic.List[object]
        sizing   = $null
        checks   = $null
        warnings = New-Object System.Collections.Generic.List[string]
    }
}

function Add-CapeVmRunWarning([string]$Text) {
    if ($null -ne $script:Run) {
        [void]$script:Run['warnings'].Add($Text)
    }
}

function Write-CapeVmLog([string]$Text) {
    if ($script:Run -and $script:Run.json) {
        [Console]::Error.WriteLine($Text)
    } else {
        Write-Output $Text
    }
}

function Set-CapeVmRunSizing($Sizing) {
    if ($script:Run) {
        $script:Run['sizing'] = $Sizing
        foreach ($w in @($Sizing.warnings)) {
            [void]$script:Run['warnings'].Add([string]$w)
        }
    }
}
function Set-CapeVmRunChecks($Checks) { if ($script:Run) { $script:Run.checks = $Checks } }

# Ends the run: prints the JSON object (with -Json) or the message, and returns the exit code.
function Complete-CapeVmRun([string]$State, [string]$Message = '') {
    $r = $script:Run
    if ($r -and $r.json) {
        # Built key by key: the ordered-hashtable literal with list values failed to bind in
        # PowerShell 7 ("Argument types do not match").
        $obj = New-Object System.Collections.Specialized.OrderedDictionary
        $obj['v'] = 1
        $obj['script'] = [string]$r['script']
        $obj['state'] = $State
        $obj['message'] = $Message
        $obj['warnings'] = [object[]]$r['warnings'].ToArray()
        $obj['steps'] = [object[]]$r['steps'].ToArray()
        $obj['sizing'] = $r['sizing']
        if ($null -eq $r['checks']) { $obj['checks'] = $null } else { $obj['checks'] = [object[]]@($r['checks']) }
        Write-Output ($obj | ConvertTo-Json -Depth 6 -Compress)
    } elseif ($Message) {
        Write-Output $Message
    }
    switch ($State) {
        'failed' { return 1 }
        'blocked' { return 2 }
        default { return 0 }
    }
}

# ---------------------------------------------------------------------------------------------
# Sizing (D-432, replacing the floors and refusals of D-430): the profile formula, then clamps.
# Memory: Balanced = host x (1/3 + 0.05), Max = host x 0.60, rounded down to whole GB; the host
# keeps at least 4 GB; the VM gets at least 3 GB (refused only below that, a host under about
# 7 GB). Below 8 GB the run goes on with a warning. vCPUs: Max = logical - 1; Balanced =
# round(logical x (1/3 + 0.05)), at least 2 (when the host has 3 or more), never more than
# logical - 1. Disk: Balanced 120 GB, Max 200 GB; if the drive would keep less than 20 % free,
# the disk steps down to what fits (at least 80 GB, refused below) with a warning. Host memory
# is taken as whole GB (rounded), so an "8 GB" PC that reports 7.8 GB counts as 8. Pure: the
# caller passes the host's numbers, so the rule is the same in preflight, create and resize.
function Get-CapeVmSizing {
    param(
        [ValidateSet('Balanced', 'Max')] [string]$Profile = 'Balanced',
        [Parameter(Mandatory)] [double]$HostRamGB,
        [Parameter(Mandatory)] [int]$HostCpus,
        [double]$DriveTotalGB = -1,
        [double]$DriveFreeGB = -1,
        [double]$ExistingDiskGB = 0
    )
    $s = Get-CapeVmSettings
    $away = [MidpointRounding]::AwayFromZero
    $hostGB = [int][math]::Round($HostRamGB, $away)
    $factor = 1.0 / 3.0 + 0.05
    $disk = 120
    if ($Profile -eq 'Max') { $factor = 0.60; $disk = 200 }
    $warnings = New-Object System.Collections.Generic.List[string]
    $problem = ''

    $ram = [int][math]::Floor($hostGB * $factor)
    $ram = [math]::Min($ram, $hostGB - $s.HostKeepRamGB)
    if ($ram -lt $s.MinVmRamGB) {
        $problem = "this PC has $hostGB GB of memory; the CAPE VM needs at least $($s.MinVmRamGB) GB while Windows keeps $($s.HostKeepRamGB) GB"
    } elseif ($ram -lt $s.ComfortVmRamGB) {
        [void]$warnings.Add("the VM gets only $ram GB of memory: analysis will be slower; prefer a Windows 10 analysis guest (Windows 11 alone needs 4 GB); the guest gets $([math]::Max(2, $ram - 2)) GB")
    }

    $maxCpu = $HostCpus - 1
    if ($Profile -eq 'Max') {
        $cpu = $maxCpu
    } else {
        $cpu = [int][math]::Round($HostCpus * $factor, $away)
        if ($HostCpus -ge 3 -and $cpu -lt 2) { $cpu = 2 }
        if ($cpu -gt $maxCpu) { $cpu = $maxCpu }
    }
    if ($cpu -lt 1 -and -not $problem) {
        $problem = "this PC has $HostCpus logical CPU(s); the CAPE VM needs at least one while Windows keeps one"
    } elseif ($cpu -lt 2) {
        [void]$warnings.Add("the VM gets only $cpu vCPU: analysis will be slow")
    }

    if (-not $problem -and $DriveTotalGB -gt 0 -and $DriveFreeGB -ge 0) {
        $keep = [math]::Ceiling($DriveTotalGB * 0.20)
        # A disk that already exists has taken its space already.
        $fits = [int][math]::Floor($DriveFreeGB - $keep + $ExistingDiskGB)
        if ($fits -lt $disk) {
            if ($fits -lt $s.MinDiskGB) {
                $problem = "the drive has $([math]::Floor($DriveFreeGB)) GB free of $([math]::Floor($DriveTotalGB)) GB; keeping 20 % ($keep GB) free leaves room for $fits GB, less than the $($s.MinDiskGB) GB the VM needs"
            } else {
                [void]$warnings.Add("the drive is too small for a $disk GB disk with 20 % kept free: the VM disk is $fits GB instead")
                $disk = $fits
            }
        }
    }
    [pscustomobject][ordered]@{
        profile        = $Profile
        host_ram_gb    = $hostGB
        host_cpus      = $HostCpus
        vm_ram_gb      = [int]$ram
        vm_cpus        = [int]$cpu
        guest_ram_gb   = [int][math]::Max(2, $ram - 2)
        swap_gb        = [int][math]::Min(16, [math]::Max(4, [math]::Floor($ram / 2)))
        disk_gb        = [int]$disk
        drive_total_gb = [int][math]::Floor([math]::Max(0, $DriveTotalGB))
        drive_free_gb  = [int][math]::Floor([math]::Max(0, $DriveFreeGB))
        ok             = ($problem -eq '')
        problem        = $problem
        warnings       = @($warnings)
    }
}

# The host's numbers for Get-CapeVmSizing (drive of $Path, default the system drive).
# -SkipDisk: memory and CPUs only (a resize keeps the disk).
function Get-CapeVmHostSizing([string]$Profile = 'Balanced', [string]$Path = '', [double]$ExistingDiskGB = 0, [switch]$SkipDisk) {
    $cs = Get-CimInstance Win32_ComputerSystem
    $ramGB = $cs.TotalPhysicalMemory / 1GB
    $cpus = [int]$cs.NumberOfLogicalProcessors
    if (-not $Path) { $Path = $env:SystemDrive + '\' }
    $letter = ([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($Path))).TrimEnd(':', '\')
    $vol = Get-Volume -DriveLetter $letter -ErrorAction SilentlyContinue
    $total = -1; $free = -1
    if ($vol) { $total = $vol.Size / 1GB; $free = $vol.SizeRemaining / 1GB }
    if ($SkipDisk) { $total = -1; $free = -1 }
    Get-CapeVmSizing -Profile $Profile -HostRamGB $ramGB -HostCpus $cpus -DriveTotalGB $total -DriveFreeGB $free -ExistingDiskGB $ExistingDiskGB
}

function Format-CapeVmSizing($z) {
    $line = "Profile $($z.profile): host $($z.host_ram_gb) GB / $($z.host_cpus) logical CPUs -> VM $($z.vm_ram_gb) GB static / $($z.vm_cpus) vCPUs, swap $($z.swap_gb) GB, disk $($z.disk_gb) GB (drive: $($z.drive_free_gb) of $($z.drive_total_gb) GB free)"
    foreach ($w in $z.warnings) { $line += "`nWARNING: $w" }
    $line
}

# State lives under %LOCALAPPDATA%\OpenAV\cape-vm (the SSH key, known hosts, logs, the token).
function Get-CapeVmStateDir {
    $dir = Join-Path $env:LOCALAPPDATA 'OpenAV\cape-vm'
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $dir
}

function Get-StateFile { Join-Path (Get-CapeVmStateDir) 'state.json' }

function Get-CapeVmState {
    $f = Get-StateFile
    if (-not (Test-Path -LiteralPath $f)) { return @{} }
    $obj = Get-Content -LiteralPath $f -Raw | ConvertFrom-Json
    $h = @{}
    foreach ($p in $obj.PSObject.Properties) { $h[$p.Name] = $p.Value }
    $h
}

function Set-CapeVmStepDone([string]$Step, [string]$Note = '') {
    $s = Get-CapeVmState
    $s[$Step] = @{ done = (Get-Date).ToUniversalTime().ToString('o'); note = $Note }
    ($s | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Get-StateFile) -Encoding UTF8
}

function Test-CapeVmStepDone([string]$Step) { (Get-CapeVmState).ContainsKey($Step) }

# Runs $Action once per setup: skipped when the state file records it, recorded when it returns.
# With -DryRun only the description is printed and nothing is recorded.
function Invoke-CapeVmStep {
    param(
        [Parameter(Mandatory)] [string]$Step,
        [Parameter(Mandatory)] [string]$Description,
        [Parameter(Mandatory)] [scriptblock]$Action,
        [switch]$DryRun,
        [switch]$Force
    )
    $record = {
        param($st)
        if ($null -ne $script:Run) {
            [void]$script:Run['steps'].Add([ordered]@{ step = $Step; state = $st })
        }
    }
    if ((Test-CapeVmStepDone $Step) -and -not $Force) {
        Write-CapeVmLog "[skip] $Step - already done ($Description)"
        & $record 'skipped'
        return
    }
    if ($DryRun) {
        Write-CapeVmLog "[dry-run] $Step - $Description"
        & $record 'dry-run'
        return
    }
    Write-CapeVmLog "[run ] $Step - $Description"
    & $Action | ForEach-Object { Write-CapeVmLog "$_" }
    Set-CapeVmStepDone $Step $Description
    & $record 'done'
    Write-CapeVmLog "[done] $Step"
}

function Assert-Administrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this script in an elevated PowerShell (Run as administrator).'
    }
}

function Get-SshKeyPath { Join-Path (Get-CapeVmStateDir) 'id_ed25519' }

function Get-SshExe {
    $ssh = Get-Command ssh.exe -ErrorAction SilentlyContinue
    if (-not $ssh) {
        throw 'ssh.exe was not found: install the Windows "OpenSSH Client" optional feature (Settings > System > Optional features).'
    }
    $ssh.Source
}

# Runs one command line on the VM as the setup user over the internal switch; throws when the
# remote command fails. Output is shown and appended to the step log.
function Invoke-CapeVmSsh {
    param(
        [Parameter(Mandatory)] [string]$Command,
        [string]$InputText = $null,
        [string]$Log = 'ssh.log',
        [int]$ConnectTimeout = 15
    )
    $s = Get-CapeVmSettings
    $known = Join-Path (Get-CapeVmStateDir) 'known_hosts'
    $logPath = Join-Path (Get-CapeVmStateDir) $Log
    $sshArgs = @(
        '-i', (Get-SshKeyPath),
        '-o', 'BatchMode=yes',
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', "UserKnownHostsFile=$known",
        '-o', "ConnectTimeout=$ConnectTimeout",
        '-o', 'ServerAliveInterval=30',
        "$($s.VmUser)@$($s.VmIp)",
        $Command
    )
    Add-Content -LiteralPath $logPath -Value "`n### $(Get-Date -Format o) $Command"
    $ssh = Get-SshExe
    # Windows PowerShell 5.1 turns a native program's stderr into error records; with 'Stop'
    # they would abort the call, so only the exit code decides here.
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        if ($null -ne $InputText -and $InputText -ne '') {
            # Line ends may arrive as CRLF: remote commands that read stdin strip CR themselves.
            $InputText | & $ssh @sshArgs 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $logPath -Append
        } else {
            & $ssh @sshArgs 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $logPath -Append
        }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $saved
    }
    if ($code -ne 0) { throw "remote command failed ($code): $Command (log: $logPath)" }
}

# Waits until the VM answers SSH (after an install or a reboot). -ResetHostKey forgets the
# recorded host key before every attempt: during the installation the live installer system
# answers on the same address with its own key, which must not be pinned.
function Wait-CapeVmSsh([int]$TimeoutMinutes = 30, [switch]$ResetHostKey) {
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $known = Join-Path (Get-CapeVmStateDir) 'known_hosts'
    while ((Get-Date) -lt $deadline) {
        if ($ResetHostKey -and (Test-Path -LiteralPath $known)) { Remove-Item -LiteralPath $known }
        try {
            Invoke-CapeVmSsh -Command 'true' -Log 'wait.log' -ConnectTimeout 5 | Out-Null
            return
        } catch {
            Start-Sleep -Seconds 15
        }
    }
    throw "the VM did not answer SSH within $TimeoutMinutes minutes; open it with vmconnect to see why, then re-run this script"
}

# Reboots the VM and waits until it answers SSH again.
function Restart-CapeVm([int]$TimeoutMinutes = 20) {
    Invoke-CapeVmSsh -Command 'sudo systemd-run --on-active=5 /usr/bin/systemctl reboot' -Log 'reboot.log'
    Start-Sleep -Seconds 30
    Wait-CapeVmSsh -TimeoutMinutes $TimeoutMinutes
}

# Copies a host file into the setup user's home in the VM (scp over the internal switch).
function Copy-CapeVmFile([string]$LocalPath, [string]$RemoteName) {
    $s = Get-CapeVmSettings
    $scp = Get-Command scp.exe -ErrorAction SilentlyContinue
    if (-not $scp) { throw 'scp.exe was not found (Windows OpenSSH Client)' }
    if ($RemoteName -notmatch '^[A-Za-z0-9_.-]+$') { throw "bad remote file name $RemoteName" }
    $known = Join-Path (Get-CapeVmStateDir) 'known_hosts'
    $scpArgs = @(
        '-q', '-i', (Get-SshKeyPath),
        '-o', 'BatchMode=yes',
        '-o', "UserKnownHostsFile=$known",
        $LocalPath,
        "$($s.VmUser)@$($s.VmIp):$RemoteName"
    )
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $scp.Source @scpArgs 2>&1 | ForEach-Object { "$_" }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $saved
    }
    if ($code -ne 0) { throw "copying $LocalPath into the VM failed ($code)" }
}

# Runs a bash script on the VM as root, sent over stdin (no quoting through ssh.exe).
function Invoke-CapeVmBash([string]$Script, [string]$Log = 'ssh.log') {
    Invoke-CapeVmSsh -Log $Log -InputText $Script -Command "tr -d '\r' | sudo bash -s"
}

# Swap inside the VM (D-432): /swapfile of max(4 GB, half the VM's memory), at most 16 GB,
# swappiness 10.
# Idempotent: a swapfile of another size (after a resize) is replaced.
function Set-CapeVmSwap {
    $bash = @'
set -eu
gb=$(awk '/MemTotal/ {g=int($2/1048576+0.5); s=int(g/2); if (s<4) s=4; if (s>16) s=16; print s}' /proc/meminfo)
cur=0
if [ -f /swapfile ]; then cur=$(( $(stat -c %s /swapfile) / 1073741824 )); fi
if [ "$cur" -ne "$gb" ]; then
  if swapon --show=NAME --noheadings | grep -qx /swapfile; then swapoff /swapfile; fi
  rm -f /swapfile
  fallocate -l "${gb}G" /swapfile
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
fi
swapon --show=NAME --noheadings | grep -qx /swapfile || swapon /swapfile
grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
echo 'vm.swappiness=10' > /etc/sysctl.d/90-openav-swap.conf
sysctl -q vm.swappiness=10
echo "swap ${gb}G, swappiness $(cat /proc/sys/vm/swappiness)"
'@
    Invoke-CapeVmBash -Script $bash -Log 'swap.log'
}

# ---------------------------------------------------------------------------------------------
# Guest isolation (D-282, audit S-1). The analysis guest sits on libvirt's NAT network inside
# the Ubuntu VM, which would forward and masquerade its connections to the Windows host's
# internal address. Two blocks close that path: forwarding from the guest network is dropped
# inside the VM, and the Windows host refuses every inbound connection on the internal switch.

# The internal network in CIDR form, e.g. 192.168.250.0/24.
function Get-CapeVmInternalNet {
    $s = Get-CapeVmSettings
    "$($s.HostIp.Substring(0, $s.HostIp.LastIndexOf('.'))).0/$($s.PrefixLength)"
}

# The rule specifications of the guest guard, written the way `iptables -S` prints them: no
# forwarding from the guest network to the internal network, and none to anything else. The
# second contains the first; the first stays as its own line so that the host path is named in
# the rule set and in the check. CAPE's result server and agent traffic is guest <-> VM on the
# bridge (INPUT/OUTPUT), which these do not touch. Pure.
function Get-CapeVmGuestGuardRules {
    $g = (Get-CapeVmSettings).GuestNet
    @("-s $g -d $(Get-CapeVmInternalNet) -j DROP", "-s $g -j DROP")
}

# The systemd unit that holds those rules. They go into the FORWARD chain of the *mangle*
# table, not of the filter table: libvirt inserts the jumps to its own LIBVIRT_FWO/LIBVIRT_FWI
# chains (which accept the guest network's outbound traffic) at the top of filter FORWARD
# whenever it starts or reloads, so a rule placed there could end up behind them, depending on
# the start order. The mangle FORWARD hook runs before the filter one and libvirt puts nothing
# there, and a drop at either hook is final, so the order of the two services does not matter
# (the same holds when libvirt uses its nftables backend). Pure.
function Get-CapeVmGuestGuardUnit {
    $lines = New-Object System.Collections.Generic.List[string]
    [void]$lines.Add('[Unit]')
    [void]$lines.Add('Description=OpenAV: no forwarding from the analysis guest network (Windows host, internet)')
    [void]$lines.Add('After=network-online.target')
    [void]$lines.Add('Wants=network-online.target')
    [void]$lines.Add('')
    [void]$lines.Add('[Service]')
    [void]$lines.Add('Type=oneshot')
    [void]$lines.Add('RemainAfterExit=yes')
    foreach ($r in @(Get-CapeVmGuestGuardRules)) { [void]$lines.Add("ExecStart=/usr/sbin/iptables -w 10 -t mangle -I FORWARD $r") }
    foreach ($r in @(Get-CapeVmGuestGuardRules)) { [void]$lines.Add("ExecStop=/usr/sbin/iptables -w 10 -t mangle -D FORWARD $r") }
    [void]$lines.Add('')
    [void]$lines.Add('[Install]')
    [void]$lines.Add('WantedBy=multi-user.target')
    ($lines.ToArray() -join "`n") + "`n"
}

# Which guard rules are missing from the output lines of `iptables -t mangle -S FORWARD`. Pure.
function Get-CapeVmGuestGuardMissing([string[]]$Lines) {
    $have = @($Lines | Where-Object { $null -ne $_ } | ForEach-Object { "$_".Trim() })
    @(Get-CapeVmGuestGuardRules | Where-Object { $have -notcontains "-A FORWARD $_" })
}

# Installs and starts the guard unit in the VM and reads the rules back. Idempotent: a restart
# runs the unit's ExecStop lines first, so the rules are never doubled.
function Install-CapeVmGuestGuard {
    Invoke-CapeVmSsh -Log 'guard.log' -InputText (Get-CapeVmGuestGuardUnit) -Command "tr -d '\r' | sudo tee /etc/systemd/system/openav-guest-guard.service >/dev/null"
    Invoke-CapeVmSsh -Log 'guard.log' -Command 'sudo systemctl daemon-reload && sudo systemctl enable openav-guest-guard.service && sudo systemctl restart openav-guest-guard.service' | Out-Null
    $out = @(Invoke-CapeVmSsh -Log 'guard.log' -Command 'sudo iptables -w 10 -t mangle -S FORWARD')
    $missing = @(Get-CapeVmGuestGuardMissing $out)
    if ($missing.Count -gt 0) { throw "the guest guard rules are not in place after starting the unit: $($missing -join '; ')" }
    $out
}

# The check row `guest-forward` of 00-preflight.ps1 -Final: state and detail.
function Get-CapeVmGuestGuardState {
    $state = 'unknown'
    $detail = ''
    try {
        $out = @(Invoke-CapeVmSsh -Log 'guard.log' -Command 'sudo iptables -w 10 -t mangle -S FORWARD && { systemctl is-enabled openav-guest-guard.service || true; }')
        $missing = @(Get-CapeVmGuestGuardMissing $out)
        $enabled = @($out | Where-Object { "$_".Trim() -eq 'enabled' }).Count -gt 0
        if ($missing.Count -gt 0) {
            $state = 'blocking'
            $detail = "the VM forwards the analysis guest's traffic (missing: $($missing -join '; ')); run 06-finish.ps1 again"
        } elseif (-not $enabled) {
            $state = 'blocking'
            $detail = 'the rules are present but openav-guest-guard.service is not enabled, so they would be gone after a restart of the VM; run 06-finish.ps1 again'
        } else {
            $state = 'ok'
            $detail = "the VM drops forwarding from the guest network $((Get-CapeVmSettings).GuestNet) (to the host's network and to everything else)"
        }
    } catch {
        $detail = "the VM's forwarding rules could not be read over SSH: $($_.Exception.Message)"
    }
    [pscustomobject]@{ state = $state; detail = $detail }
}

# The Windows Firewall rule of the host: every inbound connection on the internal switch's
# interface is blocked, whatever its source address or protocol (so also IPv6 link-local and an
# address the VM gives itself). The host only ever opens connections to the VM (API, SSH); the
# replies to those pass the stateful firewall. A block rule wins over any allow rule.
# Idempotent: an existing rule of that name is replaced.
function Set-CapeVmHostFirewall {
    $s = Get-CapeVmSettings
    $ifAlias = "vEthernet ($($s.SwitchName))"
    Get-NetFirewallRule -DisplayName $s.HostFirewall -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName $s.HostFirewall -Group 'OpenAV-CAPE' `
        -Description 'OpenAV local CAPE VM: nothing on the internal switch may open a connection to this PC.' `
        -Direction Inbound -Action Block -Profile Any -InterfaceAlias $ifAlias -Enabled True | Out-Null
}

# The check row `host-firewall` of 00-preflight.ps1 -Final: state and detail. Blocking when the
# rule is missing, changed or disabled, or when Windows Firewall is off for the network profile
# of the internal switch (the rule would then do nothing).
function Get-CapeVmHostFirewallState {
    $s = Get-CapeVmSettings
    $ifAlias = "vEthernet ($($s.SwitchName))"
    $state = 'unknown'
    $detail = ''
    try {
        $good = $false
        foreach ($r in @(Get-NetFirewallRule -DisplayName $s.HostFirewall -ErrorAction SilentlyContinue)) {
            if ("$($r.Enabled)" -ne 'True' -or "$($r.Direction)" -ne 'Inbound' -or "$($r.Action)" -ne 'Block') { continue }
            $nic = $r | Get-NetFirewallInterfaceFilter
            $addr = $r | Get-NetFirewallAddressFilter
            $port = $r | Get-NetFirewallPortFilter
            if (@($nic.InterfaceAlias) -contains $ifAlias -and "$($addr.RemoteAddress)" -eq 'Any' -and "$($port.Protocol)" -eq 'Any') { $good = $true }
        }
        if (-not $good) {
            $state = 'blocking'
            $detail = "the Windows Firewall rule '$($s.HostFirewall)' (block all inbound on $ifAlias) is missing, disabled or changed; run 06-finish.ps1 again"
        } else {
            $category = "$((Get-NetConnectionProfile -InterfaceAlias $ifAlias -ErrorAction Stop | Select-Object -First 1).NetworkCategory)"
            $name = $category
            if ($category -eq 'DomainAuthenticated') { $name = 'Domain' }
            $fw = Get-NetFirewallProfile -PolicyStore ActiveStore -Name $name -ErrorAction Stop
            if ("$($fw.Enabled)" -ne 'True') {
                $state = 'blocking'
                $detail = "Windows Firewall is off for the $name profile, which $ifAlias uses, so the block rule has no effect; turn the firewall on"
            } else {
                $state = 'ok'
                $detail = "inbound from the VM is blocked on $ifAlias ($name profile, firewall on)"
            }
        }
    } catch {
        $detail = "the host firewall could not be read: $($_.Exception.Message)"
    }
    [pscustomobject]@{ state = $state; detail = $detail }
}

# Whether a TCP port answers within the timeout.
function Test-TcpPort([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync($HostName, $Port)
        return ($t.Wait($TimeoutMs) -and $c.Connected)
    } catch {
        return $false
    } finally {
        $c.Dispose()
    }
}

Export-ModuleMember -Function Get-CapeVmSettings, Get-CapeVmStateDir, Get-CapeVmState,
    Set-CapeVmStepDone, Test-CapeVmStepDone, Invoke-CapeVmStep, Assert-Administrator,
    Get-SshKeyPath, Get-SshExe, Invoke-CapeVmSsh, Invoke-CapeVmBash, Wait-CapeVmSsh,
    Restart-CapeVm, Test-TcpPort, Initialize-CapeVmRun, Write-CapeVmLog, Set-CapeVmRunSizing,
    Set-CapeVmRunChecks, Add-CapeVmRunWarning, Complete-CapeVmRun, Get-CapeVmSizing, Get-CapeVmHostSizing,
    Format-CapeVmSizing, Set-CapeVmSwap, Copy-CapeVmFile, Get-CapeVmInternalNet,
    Get-CapeVmGuestGuardRules, Get-CapeVmGuestGuardUnit, Get-CapeVmGuestGuardMissing,
    Install-CapeVmGuestGuard, Get-CapeVmGuestGuardState, Set-CapeVmHostFirewall,
    Get-CapeVmHostFirewallState
