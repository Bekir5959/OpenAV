# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, step 4: install KVM and CAPEv2 inside the Ubuntu VM over SSH, with CAPE's own
# installers (docs/WSB_PLAN.md WP3, D-428; docs/RESEARCH.md section 8). Takes an hour or more.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\04-install-cape.ps1 [-HardwareTag ABCD] [-DryRun] [-Json]
#
# CAPE is GPL-3.0 and is installed from its upstream repository inside the VM only; nothing of
# it enters OpenAV. CAPE is a rolling release: the installed commit is recorded in the state
# file. -HardwareTag replaces the <WOOT> placeholder of kvm-qemu.sh (a short vendor-like string
# that QEMU reports instead of its own; default: four random capital letters).
# At the end, a small systemd unit allows the CAPE API (port 8000) and SSH only from the Windows
# host's internal address, and a second one drops all forwarding from the analysis guest's
# network, so a sample reaches neither the Windows host nor the internet (D-282). Before the installers, a swap file of max(4 GB, half the VM's
# memory), at most 16 GB, swappiness 10, is created (D-432).
param(
    [string]$HardwareTag = '',
    [switch]$DryRun,
    [switch]$Json
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
Initialize-CapeVmRun -Script '04-install-cape' -Json:$Json
try {
    $s = Get-CapeVmSettings
    if (-not $HardwareTag) {
        $HardwareTag = -join ((1..4) | ForEach-Object { [char](Get-Random -Minimum 65 -Maximum 91) })
    }
    if ($HardwareTag -notmatch '^[A-Za-z0-9]{2,8}$') { throw '-HardwareTag must be 2-8 letters or digits' }
    $src = '~/CAPEv2-installer'

    Invoke-CapeVmStep -Step 'upgrade' -Description 'update Ubuntu and install git, then reboot' -DryRun:$DryRun -Action {
        Invoke-CapeVmSsh -Log 'upgrade.log' -Command 'sudo apt-get update && sudo DEBIAN_FRONTEND=noninteractive apt-get -y full-upgrade && sudo DEBIAN_FRONTEND=noninteractive apt-get -y install git curl iptables'
        Restart-CapeVm
    }

    Invoke-CapeVmStep -Step 'swap' -Description 'swap file of max(4 GB, half the VM memory), at most 16 GB, swappiness 10' -DryRun:$DryRun -Action {
        Set-CapeVmSwap
    }

    Invoke-CapeVmStep -Step 'cape-source' -Description 'fetch the CAPEv2 installers from https://github.com/kevoreilly/CAPEv2' -DryRun:$DryRun -Action {
        Invoke-CapeVmSsh -Log 'source.log' -Command "if [ -d $src/.git ]; then git -C $src pull --ff-only; else git clone --depth 1 https://github.com/kevoreilly/CAPEv2.git $src; fi"
        $rev = Invoke-CapeVmSsh -Log 'source.log' -Command "git -C $src rev-parse HEAD" | Select-Object -Last 1
        Write-CapeVmLog "CAPEv2 installer commit: $rev"
        Set-CapeVmStepDone 'cape-commit' "$rev"
    }

    Invoke-CapeVmStep -Step 'kvm' -Description "install KVM/QEMU with kvm-qemu.sh (hardware tag $HardwareTag), then reboot" -DryRun:$DryRun -Action {
        Invoke-CapeVmSsh -Log 'kvm.log' -Command "grep -q '<WOOT>' $src/installer/kvm-qemu.sh && sed -i 's/<WOOT>/$HardwareTag/g' $src/installer/kvm-qemu.sh; true"
        Invoke-CapeVmSsh -Log 'kvm.log' -Command "cd $src/installer && chmod +x kvm-qemu.sh && sudo ./kvm-qemu.sh all $($s.VmUser)"
        Restart-CapeVm -TimeoutMinutes 30
        Invoke-CapeVmSsh -Log 'kvm.log' -Command 'test -e /dev/kvm || { echo no /dev/kvm - nested virtualization is not exposed, see 02-create-vm.ps1; exit 1; }'
    }

    Invoke-CapeVmStep -Step 'cape' -Description 'install CAPEv2 with cape2.sh base cape, then reboot' -DryRun:$DryRun -Action {
        Invoke-CapeVmSsh -Log 'cape.log' -Command "cd $src/installer && chmod +x cape2.sh && sudo ./cape2.sh base cape"
        Restart-CapeVm -TimeoutMinutes 30
    }

    Invoke-CapeVmStep -Step 'services' -Description 'check that the CAPE services run' -DryRun:$DryRun -Action {
        Invoke-CapeVmSsh -Log 'services.log' -Command 'for u in cape cape-processor cape-web; do systemctl is-active --quiet $u || { echo $u is not running - see journalctl -u $u; exit 1; }; done; echo all running'
    }

    Invoke-CapeVmStep -Step 'api-guard' -Description "allow the CAPE API and SSH only from $($s.HostIp)" -DryRun:$DryRun -Action {
        $unit = @"
[Unit]
Description=OpenAV: CAPE API and SSH only from the Windows host
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/iptables -I INPUT -p tcp --dport $($s.ApiPort) ! -s $($s.HostIp) -j DROP
ExecStart=/usr/sbin/iptables -I INPUT -p tcp --dport 22 ! -s $($s.HostIp) -j DROP
ExecStop=/usr/sbin/iptables -D INPUT -p tcp --dport $($s.ApiPort) ! -s $($s.HostIp) -j DROP
ExecStop=/usr/sbin/iptables -D INPUT -p tcp --dport 22 ! -s $($s.HostIp) -j DROP

[Install]
WantedBy=multi-user.target
"@
        Invoke-CapeVmSsh -Log 'guard.log' -InputText $unit -Command "tr -d '\r' | sudo tee /etc/systemd/system/openav-api-guard.service >/dev/null"
        Invoke-CapeVmSsh -Log 'guard.log' -Command 'sudo systemctl daemon-reload && sudo systemctl enable --now openav-api-guard.service && sudo iptables -S INPUT | grep -c DROP'
    }

    Invoke-CapeVmStep -Step 'guest-guard' -Description "drop forwarding from the analysis guest network $($s.GuestNet) (no path to the Windows host or the internet)" -DryRun:$DryRun -Action {
        Install-CapeVmGuestGuard
    }

    if (-not $DryRun) {
        Write-CapeVmLog 'CAPE is installed. Next: 05-api-token.ps1, then prepare the Windows guest (README.md), then 06-finish.ps1.'
    }
    if ($DryRun) { exit (Complete-CapeVmRun 'dry-run' 'Nothing was changed.') }
    exit (Complete-CapeVmRun 'ok' 'CAPE is installed. Next: 05-api-token.ps1, then the Windows guest (09-guest-install.ps1 or README.md), then 06-finish.ps1.')
} catch {
    exit (Complete-CapeVmRun 'failed' $_.Exception.Message)
}
