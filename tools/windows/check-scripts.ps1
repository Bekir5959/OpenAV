# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Parses every PowerShell script and module under tools\windows and fails on any syntax error
# (CI, Windows). Changes nothing; runs nothing of the scripts.
#
#   pwsh -NoProfile -File tools\windows\check-scripts.ps1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$bad = 0
$files = Get-ChildItem -Path $PSScriptRoot -Recurse -File -Include *.ps1, *.psm1
foreach ($f in $files) {
    $tokens = $null
    $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors) | Out-Null
    foreach ($e in $errors) {
        Write-Output "$($f.FullName):$($e.Extent.StartLineNumber): $($e.Message)"
        $bad++
    }
}
Write-Output "$($files.Count) PowerShell files parsed, $bad syntax error(s)."
if ($bad -gt 0) { exit 1 }
