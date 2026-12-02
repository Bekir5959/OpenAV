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
  internal address. Analysed samples have no internet access. Nothing is shared between the host
  and the VM (no shared folders, the file-copy integration service is off).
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
(MongoDB 8); 16 GB of memory (the VM takes 8 GB); about 130 GB free disk; the Windows OpenSSH
Client. `00-preflight.ps1` checks all of these.

## Steps

Run each script from an elevated PowerShell in the repository (or `dist\OpenAV\tools`):
`powershell -ExecutionPolicy Bypass -File tools\windows\cape-vm\<script>`. Every step records
itself in `%LOCALAPPDATA%\OpenAV\cape-vm\state.json`: re-running a script skips finished steps
and continues where it stopped. `-DryRun` prints what a script would do without changing
anything. Logs are in the same folder.

| Step | Script | What it does |
|---|---|---|
| 0 | `00-preflight.ps1` | Checks edition, nested virtualization support, firmware virtualization/SLAT, AVX, memory, disk, SSH client. Changes nothing. |
| 1 | `01-enable-hyperv.ps1` | Enables Hyper-V. **Restart Windows afterwards.** |
| 2 | `02-create-vm.ps1` | Creates the internal switch (host address 192.168.250.1/24) and the VM (8 GB static, 4 vCPU with nested virtualization, 120 GB disk, Secure Boot for Ubuntu) with a temporary setup adapter on the "Default Switch" for internet access during setup. |
| 3 | `03-ubuntu-autoinstall.ps1 -IsoPath <iso> -Sha256SumsPath <SHA256SUMS>` | Checks the Ubuntu 24.04 live-server ISO, creates the setup SSH key, writes the autoinstall seed and installs Ubuntu. Type `yes` once in the VM console (`vmconnect localhost OpenAV-CAPE`) when asked "Continue with autoinstall?". |
| 4 | `04-install-cape.ps1` | Updates Ubuntu, runs CAPE's `kvm-qemu.sh all` and `cape2.sh base cape` (rebooting in between), checks the services, and limits the API port and SSH to the host. |
| 5 | `05-api-token.ps1` | Creates the CAPE web user `openav` and its REST token (stored in `%LOCALAPPDATA%\OpenAV\cape-vm\cape.token`, readable only by you) and writes `%LOCALAPPDATA%\OpenAV\cape-local.toml` for OpenAV. |
| G | (by hand, below) | Prepare the Windows analysis guest; check it with `07-guest-check.ps1`. |
| 6 | `06-finish.ps1` | Removes the setup adapter and verifies the isolation (`00-preflight.ps1 -Final`). |

Then:

```powershell
av-cli consent --config $env:LOCALAPPDATA\OpenAV\cape-local.toml grant cape-upload --accept
av-cli detonate --config $env:LOCALAPPDATA\OpenAV\cape-local.toml --preflight
av-cli detonate --config $env:LOCALAPPDATA\OpenAV\cape-local.toml C:\wsbtest\hello.bat
```

The preflight shows `transport: attention` for plain HTTP; that is expected here (host-only
network) and is why the configuration says `allow_insecure_http = true`.

## Windows guest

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
  (`Remove-VMSwitch OpenAV-CAPE-Internal`) and `%LOCALAPPDATA%\OpenAV\cape-vm`.
