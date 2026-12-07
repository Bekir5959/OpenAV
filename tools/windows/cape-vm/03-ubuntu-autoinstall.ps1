# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 3: install Ubuntu Server unattended (docs/WSB_PLAN.md WP3, D-428).
# Elevated PowerShell, after 02-create-vm.ps1.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\03-ubuntu-autoinstall.ps1 `
#       -IsoPath <ubuntu-24.04.x-live-server-amd64.iso> -Sha256SumsPath <SHA256SUMS> [-DryRun] [-Json]
#
# You download the ISO and the official checksum list yourself; this script never downloads or
# bundles an image. It checks the ISO against SHA256SUMS, creates an SSH key for the setup user
# (no password login), writes a cloud-init NoCloud seed disk (label CIDATA) with the autoinstall
# configuration (static 192.168.250.2/24 on the internal adapter, DHCP on the temporary setup
# adapter), boots the installer and waits until the new system answers SSH. Ubuntu asks once on
# the VM console "Continue with autoinstall?": open the VM with vmconnect and type yes.
param(
    [string]$IsoPath = '',
    [string]$Sha256SumsPath = '',
    [switch]$DryRun,
    [switch]$Json
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
Initialize-CapeVmRun -Script '03-ubuntu-autoinstall' -Json:$Json
try {
    if (-not $DryRun) { Assert-Administrator }
    $s = Get-CapeVmSettings
    $state = Get-CapeVmStateDir

    Write-CapeVmLog "Ubuntu $($s.UbuntuRelease) server images: https://releases.ubuntu.com/$($s.UbuntuRelease)/"
    Write-CapeVmLog "Official checksums:          https://releases.ubuntu.com/$($s.UbuntuRelease)/SHA256SUMS (signature: SHA256SUMS.gpg)"
    if (-not $DryRun -and (-not $IsoPath -or -not $Sha256SumsPath)) {
        throw 'give -IsoPath (the live-server ISO you downloaded) and -Sha256SumsPath (the official SHA256SUMS file)'
    }

    Invoke-CapeVmStep -Step 'iso' -Description 'check the ISO against the official SHA256SUMS' -DryRun:$DryRun -Action {
        $name = Split-Path -Leaf $IsoPath
        $line = Get-Content -LiteralPath $Sha256SumsPath | Where-Object { $_ -match "^([0-9a-fA-F]{64}) \*?$([regex]::Escape($name))$" } | Select-Object -First 1
        if (-not $line) { throw "$name is not listed in $Sha256SumsPath (use the ISO's original file name)" }
        $expected = ($line -split ' ')[0].ToLowerInvariant()
        $actual = (Get-FileHash -LiteralPath $IsoPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw "SHA-256 mismatch for $name : expected $expected, got $actual - download it again" }
        Write-CapeVmLog "ISO verified: $actual"
    }

    Invoke-CapeVmStep -Step 'ssh-key' -Description 'create the setup SSH key (ed25519, kept in the state folder)' -DryRun:$DryRun -Action {
        $key = Get-SshKeyPath
        if (-not (Test-Path -LiteralPath $key)) {
            $keygen = (Get-Command ssh-keygen.exe -ErrorAction Stop).Source
            # One argument string, so the empty passphrase survives Windows PowerShell 5.1 and 7.
            $p = Start-Process -FilePath $keygen -ArgumentList "-q -t ed25519 -N `"`" -C openav-cape-setup -f `"$key`"" -Wait -NoNewWindow -PassThru
            if ($p.ExitCode -ne 0) { throw "ssh-keygen failed ($($p.ExitCode))" }
        }
        # The private key is readable by the current user only.
        & icacls.exe $key /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
    }

    function Format-Mac([string]$m) { (($m.ToLowerInvariant() -split '(..)' | Where-Object { $_ }) -join ':') }

    Invoke-CapeVmStep -Step 'seed' -Description 'write the cloud-init seed disk (CIDATA) with the autoinstall configuration' -DryRun:$DryRun -Action {
        $pub = (Get-Content -LiteralPath ((Get-SshKeyPath) + '.pub') -Raw).Trim()
        $userData = @"
#cloud-config
autoinstall:
  version: 1
  locale: en_US.UTF-8
  keyboard:
    layout: us
  network:
    version: 2
    ethernets:
      internal0:
        match:
          macaddress: "$(Format-Mac $s.InternalMac)"
        set-name: internal0
        dhcp4: false
        addresses: [$($s.VmIp)/$($s.PrefixLength)]
      setup0:
        match:
          macaddress: "$(Format-Mac $s.SetupMac)"
        set-name: setup0
        dhcp4: true
  storage:
    layout:
      name: lvm
      sizing-policy: all
    # No installer swap image: 04-install-cape.ps1 creates /swapfile sized to the VM (D-430).
    swap:
      size: 0
  ssh:
    install-server: true
    allow-pw: false
  user-data:
    users:
      - name: $($s.VmUser)
        groups: [sudo]
        shell: /bin/bash
        lock_passwd: true
        sudo: "ALL=(ALL) NOPASSWD:ALL"
        ssh_authorized_keys:
          - "$pub"
"@
        $metaData = "instance-id: openav-cape-1`nlocal-hostname: openav-cape`n"
        $seed = Join-Path $state 'seed.vhdx'
        if (Test-Path -LiteralPath $seed) { Remove-Item -LiteralPath $seed }
        New-VHD -Path $seed -SizeBytes 64MB -Fixed | Out-Null
        $disk = Mount-VHD -Path $seed -Passthru | Get-Disk
        try {
            Initialize-Disk -Number $disk.Number -PartitionStyle MBR
            $part = New-Partition -DiskNumber $disk.Number -UseMaximumSize -AssignDriveLetter
            Format-Volume -Partition $part -FileSystem FAT32 -NewFileSystemLabel CIDATA -Confirm:$false | Out-Null
            $root = "$($part.DriveLetter):\"
            # LF line ends, no BOM: cloud-init reads YAML.
            $utf8 = New-Object System.Text.UTF8Encoding($false)
            [IO.File]::WriteAllText((Join-Path $root 'user-data'), ($userData -replace "`r`n", "`n"), $utf8)
            [IO.File]::WriteAllText((Join-Path $root 'meta-data'), $metaData, $utf8)
        } finally {
            Dismount-VHD -Path $seed
        }
    }

    Invoke-CapeVmStep -Step 'install' -Description 'boot the installer and wait until Ubuntu answers SSH (up to 90 minutes)' -DryRun:$DryRun -Action {
        $vm = Get-VM -Name $s.VmName
        if ($vm.State -eq 'Off') {
            if (-not (Get-VMDvdDrive -VMName $s.VmName)) { Add-VMDvdDrive -VMName $s.VmName -Path $IsoPath }
            else { Get-VMDvdDrive -VMName $s.VmName | Set-VMDvdDrive -Path $IsoPath }
            $seed = Join-Path $state 'seed.vhdx'
            if (-not (Get-VMHardDiskDrive -VMName $s.VmName | Where-Object { $_.Path -eq $seed })) {
                Add-VMHardDiskDrive -VMName $s.VmName -Path $seed
            }
            # The system disk first: empty, it falls through to the installer; installed, it boots
            # Ubuntu after the installer's reboot instead of the installer again.
            $os = Get-VMHardDiskDrive -VMName $s.VmName | Where-Object { $_.Path -ne $seed } | Select-Object -First 1
            Set-VMFirmware -VMName $s.VmName -BootOrder $os, (Get-VMDvdDrive -VMName $s.VmName)
            Start-VM -Name $s.VmName
        }
        Write-CapeVmLog "Open the VM console now:  vmconnect.exe localhost $($s.VmName)"
        Write-CapeVmLog 'When Ubuntu asks "Continue with autoinstall? (yes|no)", type yes. The install takes 10-30 minutes.'
        Wait-CapeVmSsh -TimeoutMinutes 90 -ResetHostKey
        Get-VMDvdDrive -VMName $s.VmName | Set-VMDvdDrive -Path $null
        $seedDrive = Get-VMHardDiskDrive -VMName $s.VmName | Where-Object { $_.Path -eq (Join-Path $state 'seed.vhdx') }
        if ($seedDrive) { Remove-VMHardDiskDrive -VMHardDiskDrive $seedDrive }
        Write-CapeVmLog 'Ubuntu is installed and reachable. Next: 04-install-cape.ps1.'
    }
    if ($DryRun) { exit (Complete-CapeVmRun 'dry-run' 'Nothing was changed.') }
    exit (Complete-CapeVmRun 'ok' 'Ubuntu is installed and reachable. Next: 04-install-cape.ps1.')
} catch {
    exit (Complete-CapeVmRun 'failed' $_.Exception.Message)
}
