# Test VM Setup (Windows host)

> These steps are carried out manually on the Windows host machine.
> Real malware is run only in this VM, after a snapshot has been taken and with the network disconnected.

## 1. Pre-checks

1. Hardware virtualisation (**Intel VT-x** or **AMD-V/SVM**) must be enabled in the firmware (Task Manager → Performance → CPU → "Virtualization: Enabled").
2. In Windows features, **Hyper-V, Windows Hypervisor Platform, Virtual Machine Platform and Memory Integrity (core isolation)** must be off; if they are on, VirtualBox runs slowly and unstably.
3. If the host is Windows 10 22H2, enroll in **ESU (Extended Security Updates)**: Settings → Windows Update. Consumer ESU was extended to 12 October 2027.

## 2. Software

- **VirtualBox 7.x** (official site: virtualbox.org) or another hypervisor that supports the host CPU (some current VMware Workstation versions reject older CPUs; VirtualBox still runs on them).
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
5. On older CPUs without SSE4.2, Windows 11 24H2 does not install; use GitHub `windows-latest` (Server 2025) or newer hardware for Windows 11 tests.

## 5. Phase 10 minifilter driver (test-signing VM only; D-206..D-208)

The driver is built, packaged and signed with a throw-away test certificate by the `driver` job
of the manual CI workflow (`.github/workflows/ci.yml`); download its artifact
`openav-driver-test-signed` (contains `openav.sys`, `openav.pdb`, `openav.inf`, `openav.cat`,
`openav-test.cer`, `openav-test.thumbprint` and `vm\*.ps1`). Nothing here is ever done on the
host or on a real machine.

1. **Snapshot** the VM ("before-driver"). Secure Boot off (VM settings → EFI), then in the VM
   from an elevated prompt: `bcdedit /set testsigning on` and reboot ("Test Mode" appears on the
   desktop). Optional, recommended for the acceptance run:
   `verifier /standard /driver openav.sys` and reboot (Driver Verifier).
2. Copy the artifact into the VM (e.g. `C:\avtest\openav-driver`), then in an elevated
   PowerShell: `Set-ExecutionPolicy -Scope Process Bypass` and
   `.\vm\install.ps1 -Package . -Snapshot C:\avtest\state-before.json -ExpectedThumbprint <T> -IAmInTheTestVm`,
   where `<T>` is the "Test certificate thumbprint of this build" line of the CI `driver` job
   (so a swapped artifact is not trusted as a root).
   The script refuses to run without the switch, without Administrator rights or with test
   signing off (read from the boot options, language-independent); it requires a `Valid`
   signature on `openav.sys`, removes what it installed when any later step fails, records the
   pre-install state, trusts only this build's certificate
   (`LocalMachine\Root` and `TrustedPublisher`), installs from the INF and runs `fltmc load`.
   Before the load it prints `fltmc filters` and stops when a loaded filter already uses the
   test altitude `324570.7` (not allocated by Microsoft, D-232; two filters cannot share an
   altitude — the first test altitude was Microsoft Defender's and did not load next to it).
3. `.\vm\verify.ps1 -IAmInTheTestVm`: `fltmc filters` lists `OpenAVFilter` at 324570.7 (D-232) and there is an
   instance on the system volume.
4. Acceptance steps of `docs/PHASE10_PLAN.md` §6: steps 2–4 (audit, enforce, fail-open with
   the user-mode client) and the unload with a connected client (D-232: the unload must not
   hang, the filter loads again; the script ends with the filter **unloaded**) run with
   `.\vm\acceptance.ps1 -AvCli <path>\av-cli.exe -WorkDir C:\avtest\acceptance -IAmInTheTestVm`
   (the CI job `driver-load` runs the same script on a disposable runner, D-223); then handle
   protection and one hour of use. For handle protection also check (D-256): stopping and
   restarting the protected service through the SCM, logging off and shutting down work with
   Driver Verifier on (system processes such as csrss, lsass, services.exe and WER are not
   exempted from the rights stripping yet; anything that breaks is a finding), and
   `av-cli driver status` shows the `failures` and `not_sent` counters after the run (requests
   whose name or identity could not be read are allowed and counted, D-202).
5. `.\vm\uninstall.ps1 -Package . -IAmInTheTestVm` (unload, INF uninstall, explicit removal of
   anything left, removal of the test certificate), then
   `.\vm\clean-check.ps1 -Before C:\avtest\state-before.json -IAmInTheTestVm` must print `CLEAN`
   (exit code 0); any difference is listed and is a Phase 10 failure.
6. Disk upper filter (Phase 13 WP 6, D-444; the package also holds `openavdisk.sys`,
   `openavdisk.inf` and `openavdisk.cat`): **snapshot first** ("before-disk-filter") — it is a
   boot-start filter of the disk class, and a fault in it stops Windows from booting. With the
   certificate still trusted (after step 2, before step 5):
   `.\vm\disk-acceptance.ps1 -Package . -AvSim <path>\av-sim.exe -WorkDir C:\avtest\disk -IAmInTheTestVm`
   (the same script runs in the CI job `driver-load`) installs it, checks that enforce mode refuses
   `av-sim raw-disk` with sector 0 of the scratch disk unchanged and that audit mode records it
   (System log, source `OpenAVDisk`, events 2 and 1), and uninstalls it. Maintainer items: install
   it with `rundll32 setupapi.dll,InstallHinfSection DefaultInstall.NTamd64 132 .\openavdisk.inf`,
   set `HKLM\SYSTEM\CurrentControlSet\Services\OpenAVDisk\Parameters\Mode` to 1, restart the VM
   20 times (boot unaffected, `diskmgmt.msc` still works), with Driver Verifier on
   (`verifier /standard /driver openavdisk.sys`); uninstall: first remove `OpenAVDisk` from the
   disk class's `UpperFilters` and check that it is gone (a class filter named there without its
   driver stops every disk, the boot disk included; `disk-acceptance.ps1` does the same), then
   `sc delete OpenAVDisk`, delete the key `Services\EventLog\System\OpenAVDisk`, reboot and delete
   `System32\drivers\openavdisk.sys` (take ownership first; not the INF's `DefaultUninstall`,
   D-457).
7. Early-launch driver and protected service (Phase 13 WP 7, D-446): **snapshot first**
   ("before-elam") — `openavelam.sys` is a boot-start driver. The package's `openavelam.sys` has
   no certificate resource: it only writes one System log record per boot driver (source
   `OpenAVElam`, events 3 and 4). For the protected service, create a VM test certificate with
   the code-signing and Early Launch (1.3.6.1.4.1.311.61.4.1) EKUs, build
   `cd driver && cargo build -p av-elam --release` with `OPENAV_ELAM_CERT_HASHES` set to its
   SHA-256 hashes (the CI step "Protected service package" in `.github/workflows/ci.yml` shows how
   both forms are computed), run `inf2cat`, sign `openavelam.sys` and `openavelam.cat` with it and
   `av-service.exe` with `signtool sign /fd SHA256 /ph`, and put the files, the `.cer` and an
   `openavelam-test.thumbprint` file into one folder; then
   `.\vm\elam-acceptance.ps1 -Package <folder> -Bin <folder with av-service, av-worker, av-cli> -WorkDir C:\avtest\elam -IAmInTheTestVm`
   (the same script runs in the CI job `driver-load`) checks the protection byte 0x31, the refused
   `taskkill /f` and the authorised stop and uninstall. Maintainer items (no reboot on the CI
   runner): install the driver with `DefaultInstall.NTamd64`, reboot, check the System log records
   of the boot drivers, install the service with `--launch-protected`, reboot and check that it
   starts protected; uninstall (authorise the stop first) and reboot.
8. `bcdedit /set testsigning off` (and `verifier /reset` if used), reboot; revert to the
   "before-driver" snapshot when in doubt. A bug check during any step: keep the memory dump
   (`C:\Windows\MEMORY.DMP`, bug-check code `0x4F415650` "OAVP" = a Rust panic in the driver),
   revert the snapshot and report it.
