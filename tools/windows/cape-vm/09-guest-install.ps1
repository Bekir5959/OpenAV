# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
#
# Local CAPE VM, guest (best effort, docs/WSB_PLAN.md WP5, D-431): install the Windows analysis
# guest unattended inside the CAPE VM from YOUR Windows ISO, prepare it for CAPE and take the one
# snapshot. Run after 05-api-token.ps1 and before 06-finish.ps1 (it needs the setup adapter's
# internet access for packages and the Python / 7-Zip installers). Elevated PowerShell.
#
#   powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\09-guest-install.ps1
#       -WindowsIso <your Windows 10/11 ISO> [-ProductKey XXXXX-XXXXX-XXXXX-XXXXX-XXXXX]
#       [-ImageIndex 1] [-GuestName win10] [-GuestIp 192.168.122.105] [-DryRun] [-Json]
#
# Licence: you supply the ISO and, for retail media, your product key - or Microsoft's
# published generic installation key for the edition (installs without activating), or use
# Microsoft's evaluation ISO (no key). Nothing of Windows is downloaded or bundled by OpenAV.
# -ImageIndex picks the edition inside the ISO (`dism /Get-WimInfo /WimFile:<sources\install.wim>`;
# 1 is often Home on consumer media, the evaluation ISO has one).
#
# What it does (inside the CAPE VM, over SSH): installs virt-install, genisoimage, swtpm and
# OVMF; copies the ISO in (hash checked on both sides); downloads the Python (32-bit, as CAPE's
# guest documentation recommends) and 7-Zip installers from their official sites and records
# their SHA-256; builds a small configuration CD (autounattend.xml, openav-setup.ps1, CAPE's
# agent.py); creates the guest (UEFI, emulated TPM 2.0, SATA disk, e1000e NIC on libvirt's
# default network, CPU host-passthrough with the hypervisor flag hidden; memory: the VM's minus
# 2 GB, at least 2 GB, D-432); waits until the agent
# answers; ejects the CDs; takes the snapshot "clean" while it runs; registers the guest in
# CAPE's kvm.conf (a backup is kept) and restarts CAPE.
# Inside the guest, openav-setup.ps1 installs Python and 7-Zip, starts agent.pyw at logon, sets
# the static address, and turns off Windows Update, real-time protection (where Tamper Protection
# allows), the firewall and UAC prompts - it is a disposable, offline analysis machine.
# What stays manual: the ISO and licence; checking the guest looks right (vmconnect/VNC through
# the VM if needed); further anti-detection tuning from CAPE's documentation.
param(
    [string]$WindowsIso = '',
    [string]$ProductKey = '',
    [int]$ImageIndex = 1,
    [string]$GuestName = 'win10',
    [string]$GuestIp = '192.168.122.105',
    [string]$PythonUrl = 'https://www.python.org/ftp/python/3.12.8/python-3.12.8.exe',
    [string]$SevenZipUrl = 'https://www.7-zip.org/a/7z2409-x64.exe',
    [switch]$DryRun,
    [switch]$Json
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CapeVm.psm1') -Force
Initialize-CapeVmRun -Script '09-guest-install' -Json:$Json
try {
    $s = Get-CapeVmSettings
    $state = Get-CapeVmStateDir
    if ($GuestName -notmatch '^[A-Za-z0-9_-]{1,32}$') { throw '-GuestName: 1-32 letters, digits, _ or -' }
    if ($GuestIp -notmatch '^192\.168\.122\.(\d{1,3})$' -or [int]$Matches[1] -lt 2 -or [int]$Matches[1] -gt 254) {
        throw '-GuestIp must be an address in libvirt''s default network 192.168.122.2-254'
    }
    if ($ProductKey -and $ProductKey -notmatch '^[A-Z0-9]{5}(-[A-Z0-9]{5}){4}$') { throw '-ProductKey must look like XXXXX-XXXXX-XXXXX-XXXXX-XXXXX' }
    if ($ImageIndex -lt 1 -or $ImageIndex -gt 64) { throw '-ImageIndex must be 1-64' }
    foreach ($u in @($PythonUrl, $SevenZipUrl)) {
        if ($u -notmatch '^https://(www\.python\.org|www\.7-zip\.org)/[A-Za-z0-9/._-]+\.exe$') { throw "only official python.org / 7-zip.org https download URLs are accepted: $u" }
    }
    if (-not $DryRun) {
        Assert-Administrator
        if (-not $WindowsIso -or -not (Test-Path -LiteralPath $WindowsIso)) { throw 'give -WindowsIso: your own Windows 10/11 ISO' }
        if (-not (Get-VMNetworkAdapter -VMName $s.VmName -Name 'Setup' -ErrorAction SilentlyContinue)) {
            throw 'the VM has no setup (internet) adapter any more; the guest must be installed before 06-finish.ps1'
        }
    }
    $img = '/var/lib/libvirt/images'
    if (-not $DryRun) {
        $vmRam = [int]((Get-VM -Name $s.VmName).MemoryStartup / 1GB)
        if ($vmRam -lt 6) {
            $w = "the guest gets only $([math]::Max(2, $vmRam - 2)) GB of memory: prefer a Windows 10 ISO (Windows 11 alone needs 4 GB); analysis will be slower"
            Add-CapeVmRunWarning $w
            Write-CapeVmLog "WARNING: $w"
        }
    }

    Invoke-CapeVmStep -Step 'guest-tools' -Description 'install virt-install, genisoimage, swtpm and OVMF in the VM' -DryRun:$DryRun -Action {
        Invoke-CapeVmBash -Log 'guest.log' -Script @'
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get -y install virtinst genisoimage swtpm swtpm-tools ovmf curl python3
virsh net-start default >/dev/null 2>&1 || true
virsh net-autostart default >/dev/null
'@
    }

    Invoke-CapeVmStep -Step 'guest-iso' -Description 'copy your Windows ISO into the VM (hash checked)' -DryRun:$DryRun -Action {
        $hash = (Get-FileHash -LiteralPath $WindowsIso -Algorithm SHA256).Hash.ToLowerInvariant()
        "Windows ISO SHA-256: $hash"
        Copy-CapeVmFile -LocalPath $WindowsIso -RemoteName 'openav-windows.iso'
        Invoke-CapeVmBash -Log 'guest.log' -Script @"
set -eu
f=/home/$($s.VmUser)/openav-windows.iso
test "`$(sha256sum "`$f" | cut -d' ' -f1)" = '$hash' || { echo 'the copied ISO differs from the original'; exit 1; }
mv "`$f" $img/openav-windows.iso
"@
        Set-CapeVmStepDone 'guest-iso-sha256' $hash
    }

    Invoke-CapeVmStep -Step 'guest-media' -Description 'build the configuration CD (autounattend.xml, setup script, agent, installers)' -DryRun:$DryRun -Action {
        $pwFile = Join-Path $state 'guest-password.txt'
        if (-not (Test-Path -LiteralPath $pwFile)) {
            $pw = -join ((1..20) | ForEach-Object { [char](Get-Random -InputObject ((48..57) + (65..90) + (97..122))) })
            [IO.File]::WriteAllText($pwFile, $pw)
            & icacls.exe $pwFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
        }
        $pw = (Get-Content -LiteralPath $pwFile -Raw).Trim()
        $keyXml = ''
        if ($ProductKey) { $keyXml = "<ProductKey><Key>$ProductKey</Key><WillShowUI>OnError</WillShowUI></ProductKey>" }
        $shell = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'
        $unattend = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" $shell>
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Setup" $shell>
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>260</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>2</PartitionID></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>3</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall><OSImage>
        <InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>$ImageIndex</Value></MetaData></InstallFrom>
        <InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo>
      </OSImage></ImageInstall>
      <UserData><AcceptEula>true</AcceptEula>$keyXml</UserData>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" $shell>
      <InputLocale>en-US</InputLocale><SystemLocale>en-US</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-US</UserLocale>
    </component>
    <component name="Microsoft-Windows-Shell-Setup" $shell>
      <OOBE>
        <HideEULAPage>true</HideEULAPage><HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts><LocalAccounts><LocalAccount wcm:action="add">
        <Name>user</Name><Group>Administrators</Group>
        <Password><Value>$pw</Value><PlainText>true</PlainText></Password>
      </LocalAccount></LocalAccounts></UserAccounts>
      <AutoLogon><Enabled>true</Enabled><Username>user</Username><LogonCount>9999</LogonCount>
        <Password><Value>$pw</Value><PlainText>true</PlainText></Password></AutoLogon>
      <FirstLogonCommands><SynchronousCommand wcm:action="add"><Order>1</Order>
        <CommandLine>cmd /c for %i in (D E F G H I) do @if exist %i:\openav-setup.ps1 powershell -NoProfile -ExecutionPolicy Bypass -File %i:\openav-setup.ps1</CommandLine>
        <Description>OpenAV guest setup for CAPE</Description>
      </SynchronousCommand></FirstLogonCommands>
    </component>
  </settings>
</unattend>
"@
        $setup = @'
# OpenAV: prepares this disposable, offline Windows guest for CAPE (written by 09-guest-install.ps1).
$ErrorActionPreference = 'Continue'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
Start-Transcript -Path C:\openav-setup.log
Start-Process -FilePath (Join-Path $src 'python-installer.exe') -ArgumentList '/quiet InstallAllUsers=1 PrependPath=1 Include_test=0' -Wait
Start-Process -FilePath (Join-Path $src '7zip-installer.exe') -ArgumentList '/S' -Wait
New-Item -ItemType Directory -Path C:\agent -Force | Out-Null
Copy-Item -Path (Join-Path $src 'agent.py') -Destination C:\agent\agent.pyw -Force
$py = Get-ChildItem -Path 'C:\Program Files*\Python3*\pythonw.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($py) {
    schtasks.exe /Create /TN CapeAgent /TR ('"' + $py.FullName + '" C:\agent\agent.pyw') /SC ONLOGON /RL HIGHEST /F
} else {
    Write-Output 'pythonw.exe not found: the agent will not start'
}
try { Set-MpPreference -DisableRealtimeMonitoring $true } catch { Write-Output "Defender: $_" }
reg.exe add 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender' /v DisableAntiSpyware /t REG_DWORD /d 1 /f
Set-NetFirewallProfile -Profile Domain, Public, Private -Enabled False
reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' /v EnableLUA /t REG_DWORD /d 0 /f
Stop-Service -Name wuauserv -Force -ErrorAction SilentlyContinue
Set-Service -Name wuauserv -StartupType Disabled
powercfg.exe /change standby-timeout-ac 0
powercfg.exe -h off
$nic = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
if ($nic) {
    Remove-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress '__GUEST_IP__' -PrefixLength 24 -DefaultGateway 192.168.122.1 | Out-Null
    Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses 192.168.122.1
}
Stop-Transcript
Restart-Computer -Force
'@
        $setup = $setup.Replace('__GUEST_IP__', $GuestIp)
        $dir = "/home/$($s.VmUser)/openav-guest-cd"
        Invoke-CapeVmBash -Log 'guest.log' -Script "set -eu; rm -rf $dir; mkdir -p $dir; chown $($s.VmUser) $dir"
        Invoke-CapeVmSsh -Log 'guest.log' -InputText $unattend -Command "cat > $dir/autounattend.xml"
        Invoke-CapeVmSsh -Log 'guest.log' -InputText $setup -Command "cat > $dir/openav-setup.ps1"
        $out = Invoke-CapeVmBash -Log 'guest.log' -Script @"
set -eu
d=$dir
curl -fsSL --proto '=https' -o "`$d/python-installer.exe" '$PythonUrl'
curl -fsSL --proto '=https' -o "`$d/7zip-installer.exe" '$SevenZipUrl'
cp /opt/CAPEv2/agent/agent.py "`$d/agent.py"
sha256sum "`$d/python-installer.exe" "`$d/7zip-installer.exe" "`$d/agent.py"
genisoimage -quiet -J -r -V OPENAV -o $img/openav-config.iso "`$d"
"@
        $out | ForEach-Object { "$_" }
        Set-CapeVmStepDone 'guest-media-hashes' (($out | Where-Object { $_ -match '^[0-9a-f]{64} ' }) -join '; ')
    }

    Invoke-CapeVmStep -Step 'guest-create' -Description "create and start the guest $GuestName (unattended Windows setup, 30-90 minutes)" -DryRun:$DryRun -Action {
        Invoke-CapeVmBash -Log 'guest.log' -Script @"
set -eu
name=$GuestName
img=$img
if virsh dominfo "`$name" >/dev/null 2>&1; then echo "guest `$name exists"; exit 0; fi
# D-432: the guest gets the VM's memory minus 2 GB (at least 2 GB) and its vCPUs minus one
# (at least one); Ubuntu and CAPE keep the rest.
gb=`$(awk '/MemTotal/ {print int(`$2/1048576+0.5)}' /proc/meminfo)
ram=`$(( (gb - 2) * 1024 )); [ `$ram -lt 2048 ] && ram=2048
cpus=`$(( `$(nproc) - 1 )); [ `$cpus -lt 1 ] && cpus=1
virt-install --name "`$name" --memory "`$ram" --vcpus "`$cpus" \
  --cpu host-passthrough,disable=hypervisor --machine q35 --boot uefi \
  --tpm backend.type=emulator,backend.version=2.0,model=tpm-crb \
  --disk path=`$img/`$name.qcow2,size=80,format=qcow2,bus=sata \
  --cdrom `$img/openav-windows.iso \
  --disk path=`$img/openav-config.iso,device=cdrom,bus=sata \
  --network network=default,model=e1000e \
  --graphics vnc,listen=127.0.0.1 --video qxl \
  --osinfo detect=on,require=off --noautoconsole --wait 0
# The Windows ISO asks "Press any key to boot from CD": answer it for the first minute.
for i in `$(seq 1 60); do virsh send-key "`$name" KEY_ENTER >/dev/null 2>&1 || true; sleep 1; done
echo "guest `$name started with `$ram MB and `$cpus vCPUs"
"@
    }

    Invoke-CapeVmStep -Step 'guest-agent' -Description "wait until the CAPE agent answers on $($GuestIp):8000 (up to 150 minutes)" -DryRun:$DryRun -Action {
        $deadline = (Get-Date).AddMinutes(150)
        while ($true) {
            try {
                Invoke-CapeVmSsh -Log 'guest-wait.log' -Command "curl -fsS -m 5 http://$($GuestIp):8000/ >/dev/null"
                break
            } catch {
                if ((Get-Date) -gt $deadline) {
                    throw "the agent did not answer within 150 minutes; look at the guest (VNC on 127.0.0.1 inside the VM: ssh -L 5900:127.0.0.1:5900 ...) and C:\openav-setup.log"
                }
                Start-Sleep -Seconds 30
            }
        }
        'agent answers; letting the guest settle for 2 minutes'
        Start-Sleep -Seconds 120
    }

    Invoke-CapeVmStep -Step 'guest-snapshot' -Description "eject the CDs and take the running snapshot 'clean'" -DryRun:$DryRun -Action {
        Invoke-CapeVmBash -Log 'guest.log' -Script @"
set -eu
name=$GuestName
for t in `$(virsh domblklist "`$name" --details | awk '`$2=="cdrom" {print `$3}'); do
  virsh change-media "`$name" "`$t" --eject --live --config >/dev/null 2>&1 || true
done
n=`$(virsh snapshot-list "`$name" --name | grep -c . || true)
if [ "`$n" -eq 0 ]; then virsh snapshot-create-as "`$name" clean --description 'OpenAV: running, agent up'; fi
virsh snapshot-list "`$name"
"@
    }

    Invoke-CapeVmStep -Step 'guest-kvm-conf' -Description "register $GuestName in CAPE's kvm.conf and restart CAPE" -DryRun:$DryRun -Action {
        $py = @"
import configparser, shutil
p = '/opt/CAPEv2/conf/kvm.conf'
shutil.copy2(p, p + '.openav-backup')
c = configparser.ConfigParser(interpolation=None)
c.read(p)
c['kvm']['machines'] = '$GuestName'
c['$GuestName'] = {'label': '$GuestName', 'platform': 'windows', 'ip': '$GuestIp', 'snapshot': 'clean', 'arch': 'x64'}
with open(p, 'w') as f:
    c.write(f)
print('kvm.conf: machines = $GuestName')
"@
        Invoke-CapeVmSsh -Log 'guest.log' -InputText $py -Command "tr -d '\r' | sudo python3 -"
        Invoke-CapeVmSsh -Log 'guest.log' -Command 'sudo systemctl restart cape && systemctl is-active cape'
    }

    exit (Complete-CapeVmRun ($(if ($DryRun) { 'dry-run' } else { 'ok' })) "Guest $GuestName is ready. Check it with 07-guest-check.ps1, then run 06-finish.ps1.")
} catch {
    exit (Complete-CapeVmRun 'failed' $_.Exception.Message)
}
