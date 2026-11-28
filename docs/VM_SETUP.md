# Test VM Setup (Windows 10 host, older x86-64 CPU without SSSE3/SSE4.1/AVX)

> These steps are carried out manually on the Windows host machine.
> Real malware is run only in this VM, after a snapshot has been taken and with the network disconnected.

## 1. Pre-checks

1. **SVM / AMD-V** must be enabled in the BIOS (Task Manager → Performance → CPU → "Virtualization: Enabled").
2. In Windows features, **Hyper-V, Windows Hypervisor Platform, Virtual Machine Platform and Memory Integrity (core isolation)** must be off; if they are on, VirtualBox runs slowly and unstably.
3. If the host is Windows 10 22H2, enroll in **ESU (Extended Security Updates)**: Settings → Windows Update. Consumer ESU was extended to 12 October 2027.

## 2. Software

- **VirtualBox 7.x** (official site: virtualbox.org). VMware Workstation 17+ does not support older pre-2011-class AMD CPUs ("AMD-V implementation is incompatible"), so VirtualBox is used on such hosts.
- **Windows 10 22H2 ISO**: microsoft.com/software-download/windows10ISO (official page). Archive the ISO; do not use third-party/repack ISOs. The test VM also works without activation.

## 3. VM settings

| Setting | Value |
|---|---|
| RAM | 4096 MB (leave enough RAM for the host; do not run heavy builds while the VM is up) |
| CPU | 2–3 vCPUs, Nested Paging enabled |
| Disk | 60 GB dynamic VDI |
| Firmware | EFI enabled (for Secure Boot tests); Secure Boot is turned off in the test-signing driver phase (P10) |
| Network | NAT by default; **Not attached** or Host-only for malware tests |
| Shared folder / clipboard / drag and drop | **Disabled** (for malware tests) |

## 4. After installation

1. Install Windows updates → **snapshot: "clean-install"**.
2. Do not install developer tools; the VM only runs test binaries (builds happen in CI/the cloud).
3. During testing use Defender with an exclusion folder (`C:\avtest`); no conflict is expected in passive mode.
4. Snapshot: "test-ready". Revert to this snapshot after every malware/simulator test.
5. Windows 11 tests are not possible on such CPUs (24H2 requires SSE4.2); for Windows 11 use GitHub `windows-latest` (Server 2025) and, later, different hardware.
