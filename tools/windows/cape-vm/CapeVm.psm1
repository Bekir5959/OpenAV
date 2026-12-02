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
    InternalMac    = '00155DCA0E01'
    SetupMac       = '00155DCA0E02'
    MemoryGB       = 8
    ProcessorCount = 4
    DiskGB         = 120
    # Not 'cape': CAPE's installer creates its own service user of that name.
    VmUser         = 'openav'
    ApiPort        = 8000
    UbuntuRelease  = '24.04'
}

function Get-CapeVmSettings { [pscustomobject]$script:Settings }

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
    if ((Test-CapeVmStepDone $Step) -and -not $Force) {
        Write-Output "[skip] $Step - already done ($Description)"
        return
    }
    if ($DryRun) {
        Write-Output "[dry-run] $Step - $Description"
        return
    }
    Write-Output "[run ] $Step - $Description"
    & $Action
    Set-CapeVmStepDone $Step $Description
    Write-Output "[done] $Step"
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
    Get-SshKeyPath, Get-SshExe, Invoke-CapeVmSsh, Wait-CapeVmSsh, Restart-CapeVm, Test-TcpPort
