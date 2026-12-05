# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 5: an API token for OpenAV and OpenAV's configuration (docs/WSB_PLAN.md
# WP3, D-428).
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\05-api-token.ps1 [-ConfigPath <toml>] [-DryRun] [-Json]
#
# Creates the CAPE web user "openav" (no password: it can only use its token), its REST token
# (Django REST framework's drf_create_token), stores the token in a file only you can read, and
# writes an OpenAV analysis configuration whose [cape] section points at the internal address:
#   endpoint = "http://192.168.250.2:8000/apiv2", allow_insecure_http = true
# Plain HTTP is acceptable only because the internal switch is host-only and the VM accepts the
# API port only from the host (D-181 (e), D-428); `av-cli detonate --preflight` flags it.
# An existing configuration file is never overwritten: the section is printed instead.
param(
    [string]$ConfigPath = '',
    [switch]$DryRun,
    [switch]$Json
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
Initialize-CapeVmRun -Script '05-api-token' -Json:$Json
try {
    $s = Get-CapeVmSettings
    $state = Get-CapeVmStateDir
    if (-not $ConfigPath) { $ConfigPath = Join-Path $env:LOCALAPPDATA 'OpenAV\cape-local.toml' }
    $tokenFile = Join-Path $state 'cape.token'
    # Django management commands as CAPE's service user, through a login shell so that its `uv`
    # is on PATH (CAPE runs its web application with uv).
    function Get-ManageCommand([string]$Arguments) {
        "sudo -u cape -H bash -lc 'cd /opt/CAPEv2/web && uv run python manage.py $Arguments'"
    }

    Invoke-CapeVmStep -Step 'api-user' -Description 'create the CAPE web user openav (token only, no password)' -DryRun:$DryRun -Action {
        $code = @'
from django.contrib.auth import get_user_model
U = get_user_model()
if not U.objects.filter(username='openav').exists():
    U.objects.create_user('openav')
print('openav user ok')
'@
        # Remote commands avoid double quotes (Windows PowerShell 5.1 passes them to ssh.exe badly);
        # the code goes over stdin into a file that Django's shell then reads.
        Invoke-CapeVmSsh -Log 'token.log' -InputText $code -Command "tr -d '\r' > /tmp/openav-user.py"
        try {
            $out = Invoke-CapeVmSsh -Log 'token.log' -Command (Get-ManageCommand 'shell < /tmp/openav-user.py')
        } finally {
            Invoke-CapeVmSsh -Log 'token.log' -Command 'rm -f /tmp/openav-user.py' | Out-Null
        }
        if (-not (($out -join "`n") -match 'openav user ok')) { throw 'the CAPE web user could not be created (see token.log)' }
    }

    Invoke-CapeVmStep -Step 'api-token' -Description "create the REST token and store it in $tokenFile" -DryRun:$DryRun -Action {
        $out = Invoke-CapeVmSsh -Log 'token-secret.log' -Command (Get-ManageCommand 'drf_create_token openav')
        $m = [regex]::Match(($out -join "`n"), '\b[0-9a-f]{40}\b')
        if (-not $m.Success) { throw 'no token in the output of drf_create_token (see token-secret.log)' }
        [IO.File]::WriteAllText($tokenFile, $m.Value, (New-Object System.Text.UTF8Encoding($false)))
        & icacls.exe $tokenFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
        # The log holds the token too: keep it private as well.
        & icacls.exe (Join-Path $state 'token-secret.log') /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
    }

    $section = @"
[log]
path = 'analysis.jsonl'

[detonation]
backend = 'cape'

[cape]
endpoint = 'http://$($s.VmIp):$($s.ApiPort)/apiv2'
# Host-only internal Hyper-V switch; the VM accepts the API port only from $($s.HostIp) (D-428).
allow_insecure_http = true
token_file = '$tokenFile'
"@

    Invoke-CapeVmStep -Step 'openav-config' -Description "write the OpenAV configuration $ConfigPath" -DryRun:$DryRun -Action {
        if (Test-Path -LiteralPath $ConfigPath) {
            Write-CapeVmLog "$ConfigPath exists and is not changed. Use these sections in it:"
            Write-CapeVmLog $section
            return
        }
        New-Item -ItemType Directory -Path (Split-Path -Parent $ConfigPath) -Force | Out-Null
        [IO.File]::WriteAllText($ConfigPath, ($section -replace "`r`n", "`n"), (New-Object System.Text.UTF8Encoding($false)))
        Write-CapeVmLog "Wrote $ConfigPath. Check it with: av-cli detonate --config `"$ConfigPath`" --preflight"
    }
    if ($DryRun) { exit (Complete-CapeVmRun 'dry-run' 'Nothing was changed.') }
    exit (Complete-CapeVmRun 'ok' 'The API token and the OpenAV configuration are ready.')
} catch {
    exit (Complete-CapeVmRun 'failed' $_.Exception.Message)
}
