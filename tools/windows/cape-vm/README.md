# Local CAPE VM on a Windows PC

CAPE (CAPEv2) runs only on Linux. These scripts set it up isolated on your own Windows 10/11 Pro,
Enterprise or Education PC as a Hyper-V virtual machine, so that OpenAV's "Submit to sandbox"
with the `cape` backend needs no second machine (`docs/WSB_PLAN.md` WP3, decision D-428,
research `docs/RESEARCH.md` §8). For a quicker, lighter option use the `windows-sandbox` backend
instead (`av-cli detonate --sandbox windows`).

```text
Windows host ── internal switch "OpenAV-CAPE-Internal" (192.168.250.0/24, host-only, no NAT)
   │ 192.168.250.1                       │ 192.168.250.2
   └── av-cli / OpenAV app ──HTTP:8000──► Ubuntu 24.04 VM "OpenAV-CAPE" (Hyper-V Gen2, nested KVM)
                                             └── CAPEv2 ── KVM ── Windows analysis guest (your ISO)
```

- **Isolation:** the VM's only adapter after setup is on an internal switch (host and VM only).
  Inside the VM, the CAPE API (port 8000) and SSH accept connections only from the host's
  internal address. The analysis guest sits on libvirt's NAT network inside the VM
  (`192.168.122.0/24`); the VM drops all forwarding from that network
  (`openav-guest-guard.service`), so an analysed sample reaches neither the Windows host nor
  the internet — only the VM's own CAPE services on the bridge. On the Windows host, the
  firewall rule `OpenAV-CAPE block inbound from the VM` blocks every inbound connection on the
  internal switch: the host opens connections to the VM (API, SSH), never the other way round.
  Nothing is shared between the host and the VM (no shared folders, the file-copy integration
  service is off).
- **Nothing runs on the host:** the scripts never start a sample on Windows.
- **Your images, your licence:** the scripts never download or bundle an operating-system
  image. You download Ubuntu yourself (checked against the official SHA256SUMS) and supply your
  own Windows ISO and licence for the analysis guest.
- **CAPE's licence:** CAPE is GPL-3.0 and is installed by its own installers inside the VM. No
  CAPE code is part of OpenAV.
- **Time:** about 1.5–3 hours, most of it unattended.

## Requirements

Windows 10/11 Pro, Enterprise or Education; virtualization enabled in the firmware; Intel VT-x
with EPT (Windows 10 or 11) or AMD-V (Windows 11 only) for nested virtualization; a CPU with AVX
(MongoDB 8); at least about 7 GB of memory and 2 logical CPUs (16 GB or more makes analysis
comfortable); at least 80 GB of disk with 20 % of the drive left free (120 GB Balanced, 200 GB
Max when it fits); the Windows OpenSSH Client. `00-preflight.ps1` checks all of these.

### Size of the VM (D-432)

| Profile | Memory (whole GB, rounded down) | vCPUs | Disk |
|---|---|---|---|
| `Balanced` (default) | PC memory × (1/3 + 0.05) | logical CPUs × (1/3 + 0.05), rounded, at least 2 | 120 GB |
| `Max` | PC memory × 0.60 | logical CPUs − 1 | 200 GB |

Windows always keeps 4 GB of memory and one logical CPU. The VM gets at least 3 GB; only a PC
under about 7 GB is refused. Examples: 8 GB → 3 GB (Balanced) / 4 GB (Max); 12 GB → 4 / 7 GB;
32 GB with 16 logical CPUs → 12 GB / 6 vCPUs or 19 GB / 15 vCPUs. Below 8 GB of VM memory the
scripts warn and continue: analysis is slower, and a **Windows 10** guest is the better choice
(Windows 11 alone needs 4 GB); the guest gets the VM's memory minus 2 GB. If the drive is too
small for the disk with 20 % kept free, the disk steps down (at least 80 GB) with a warning.
Inside the VM a swap file of max(4 GB, half the VM's memory), at most 16 GB, swappiness 10,
follows the size. The scripts print the numbers and warnings before they change anything;
`-DryRun` only prints them. Change the size later with `08-resize.ps1 -Profile Max` (or
`Balanced`).

## Steps

Run each script from an elevated PowerShell in the repository (or `dist\OpenAV\tools`):
`powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\<script>`. Every step records
itself in `%LOCALAPPDATA%\OpenAV\cape-vm\state.json`: re-running a script skips finished steps
and continues where it stopped. `-DryRun` prints what a script would do without changing
anything. Logs are in the same folder.

| Step | Script | What it does |
|---|---|---|
| 0 | `00-preflight.ps1 [-Profile Balanced\|Max]` | Checks edition, nested virtualization support, firmware virtualization/SLAT, AVX, the VM size for the profile, SSH client. Changes nothing. |
| 1 | `01-enable-hyperv.ps1` | Enables Hyper-V. **Restart Windows afterwards.** |
| 2 | `02-create-vm.ps1 [-Profile Balanced\|Max]` | Creates the internal switch (host address 192.168.250.1/24), the Windows Firewall rule that blocks inbound connections on it, and the VM (sized from the PC, static memory, nested virtualization, Secure Boot for Ubuntu) with a temporary setup adapter on the "Default Switch" for internet access during setup. |
| 3 | `03-ubuntu-autoinstall.ps1 -IsoPath <iso> -Sha256SumsPath <SHA256SUMS>` | Checks the Ubuntu 24.04 live-server ISO, creates the setup SSH key, writes the autoinstall seed and installs Ubuntu. Type `yes` once in the VM console (`vmconnect localhost OpenAV-CAPE`) when asked "Continue with autoinstall?". |
| 4 | `04-install-cape.ps1` | Updates Ubuntu, creates the swap file, runs CAPE's `kvm-qemu.sh all` and `cape2.sh base cape` (rebooting in between), checks the services, limits the API port and SSH to the host, and drops forwarding from the analysis guest's network. |
| 5 | `05-api-token.ps1` | Creates the CAPE web user `openav` and its REST token (stored in `%LOCALAPPDATA%\OpenAV\cape-vm\cape.token`, readable only by you) and writes `%LOCALAPPDATA%\OpenAV\cape-local.toml` for OpenAV. |
| G | `09-guest-install.ps1 -WindowsIso <iso> [-ProductKey …] [-ImageIndex n]` | Installs and prepares the Windows analysis guest unattended from **your** ISO and takes its snapshot (best effort, below); check it with `07-guest-check.ps1`. Or prepare it by hand (below). |
| 6 | `06-finish.ps1` | Removes the setup adapter and verifies the isolation (`00-preflight.ps1 -Final`: switch, adapters, NAT, API, `guest-forward`, `host-firewall`). It also adds the firewall rule and the forwarding block if they are missing — run it again on a VM that was set up before these existed. |
| — | `08-resize.ps1 -Profile Balanced\|Max` | Shuts the VM down cleanly, sets the new memory and vCPUs, starts it, verifies, resizes the swap. Any time after step 2. |

Every script also takes `-Json`: it then prints one JSON object (`state` ok, dry-run, blocked,
failed or reboot-required; `warnings`; `steps`; `sizing`; `checks`) on standard output and its progress on
standard error — this is what the OpenAV app reads (contract in `CapeVm.psm1`, D-430).

Then:

```powershell
av-cli consent --config $env:LOCALAPPDATA\OpenAV\cape-local.toml grant cape-upload --accept
av-cli detonate --config $env:LOCALAPPDATA\OpenAV\cape-local.toml --preflight
av-cli detonate --config $env:LOCALAPPDATA\OpenAV\cape-local.toml C:\wsbtest\hello.bat
```

The preflight shows `transport: attention` for plain HTTP; that is expected here (host-only
network) and is why the configuration says `allow_insecure_http = true`.

## Windows guest

### Automatic (best effort, `09-guest-install.ps1`, D-431)

You need a Windows 10 or 11 ISO and its licence: your own retail or volume ISO with your product
key (`-ProductKey`), or with Microsoft's published generic installation key for that edition
(it installs without activating), or Microsoft's evaluation ISO (no key). Pick the edition with
`-ImageIndex` (`dism /Get-WimInfo /WimFile:<ISO>\sources\install.wim`; consumer ISOs often have
Home as 1). The script copies the ISO into the VM, downloads the Python (32-bit) and 7-Zip
installers from their official sites, installs Windows unattended in KVM (UEFI, TPM 2.0
emulator, hypervisor flag hidden), installs Python, 7-Zip and CAPE's agent in the guest, turns
off Windows Update, Defender real-time protection, the firewall and UAC prompts (the guest is a
disposable, offline machine), takes the snapshot `clean` and registers the guest in CAPE's
`kvm.conf`. It takes one to three hours. Still by hand: the ISO and licence, and looking at the
guest if it hangs (VNC inside the VM: `ssh -L 5900:127.0.0.1:5900 -i …\id_ed25519
openav@192.168.250.2`, then a VNC viewer on `localhost:5900`).

### By hand

Inside the CAPE VM (SSH: `ssh -i %LOCALAPPDATA%\OpenAV\cape-vm\id_ed25519 openav@192.168.250.2`),
following CAPE's guest documentation
(https://capev2.readthedocs.io/en/latest/installation/guest/requirements.html):

1. Copy **your** Windows 10/11 ISO into the VM (for example with `scp`) and create the guest
   with `virt-install` or `virt-manager` on the libvirt network CAPE uses (default
   `192.168.122.0/24`); give it a static address, e.g. `192.168.122.105`.
2. In the guest: install Python 3 (3.10–3.14, 32- or 64-bit as CAPE's docs say for your
   version), 7-Zip; turn off Windows Update, Defender real-time protection, the firewall and UAC
   prompts (the guest is disposable and offline); copy CAPE's `agent/agent.py` into the guest
   and start it at logon (as `agent.pyw` from the Startup folder, or a scheduled task).
3. Anti-detection: CAPE's `kvm-qemu.sh` already built QEMU with the hardware tag; in the
   domain XML use `<cpu mode='host-passthrough'>` and hide the hypervisor flag
   (`<feature policy='disable' name='hypervisor'/>`), as CAPE's docs describe.
4. With the guest **running** and the agent started, take exactly one snapshot:
   `sudo virsh snapshot-create-as <guest> clean`.
5. Add the guest to `/opt/CAPEv2/conf/kvm.conf` (`machines = <guest>`, a `[<guest>]` section
   with `label = <guest>`, `platform = windows`, `ip = 192.168.122.105`, `snapshot = clean`) and
   restart CAPE: `sudo systemctl restart cape`.
6. From the host: `07-guest-check.ps1 -GuestName <guest> -GuestIp 192.168.122.105` (the guest
   must be running for the agent check), then shut the guest down and run `06-finish.ps1`.

## Troubleshooting

- **No `/dev/kvm` in the VM:** nested virtualization is not exposed. Shut the VM down and run
  `Set-VMProcessor -VMName OpenAV-CAPE -ExposeVirtualizationExtensions $true` (02 does this).
- **MongoDB does not start:** the CPU lacks AVX.
- **`uv` not found in 05-api-token.ps1:** your CAPE version runs its web application
  differently; look at `systemctl cat cape-web` in the VM and run `manage.py drf_create_token
  openav` the same way, then put the token into `%LOCALAPPDATA%\OpenAV\cape-vm\cape.token`.
- **CAPE changed:** CAPE is a rolling release; the installer commit used is in `state.json`
  (`cape-commit`). If an installer step fails after an upstream change, check CAPE's
  documentation and issues for that date, fix it inside the VM, and re-run the script.
- **Start over:** remove the VM and its disk in Hyper-V Manager, the switch
  (`Remove-VMSwitch OpenAV-CAPE-Internal`), the firewall rule
  (`Remove-NetFirewallRule -DisplayName 'OpenAV-CAPE block inbound from the VM'`) and
  `%LOCALAPPDATA%\OpenAV\cape-vm`.
