# Harmless Test Simulators

Every simulator:

1. refuses to run without the `--i-am-in-a-vm` flag,
2. touches only files in the specified test directory, and only files it **created itself, marked with a signature header**,
3. can undo every change it makes (`--undo`),
4. is not included in the distribution package.

## `av-sim` (Phase 4, behaviour rules)

`simulators/av-sim` is a workspace binary crate with `publish = false`. It is a **test tool that is
never shipped** in any distribution package. Usage:

```text
av-sim <subcommand> --i-am-in-a-vm --dir <TEST-DIR> [--undo]
```

| Subcommand | Harmless action | Expected rule |
|---|---|---|
| `office-child` | copies itself to `<dir>\WINWORD.EXE` (plus a marked sidecar); that copy runs `cmd.exe /c echo av-sim` | B-0001 |
| `shadow-list` | `vssadmin list shadows` (read-only) | none (negative case for B-0002) |
| `shadow-delete-dryrun` | `vssadmin delete shadows /for=Z: /quiet`, refused if `Z:` exists, so it fails harmlessly | B-0002 |
| `run-key` | `HKCU\…\CurrentVersion\Run` value `AvSimTest` = `cmd.exe /c echo av-sim` (`--undo` deletes it) | B-0003 |
| `encoded-ps` | `powershell -NoProfile -EncodedCommand` of `Write-Output av-sim` | B-0004 |
| `rename-burst` | 25 marked files in `<dir>` renamed to `*.avsimlocked` and written once more (`--undo` removes them) | B-0005 |
| `certutil-dryrun` | `certutil -urlcache -f http://127.0.0.1:9/av-sim <dir>\x`, refused if the port is open | B-0006 |

Process-spawning subcommands run on Windows only; `rename-burst` also runs elsewhere. The Phase 4
acceptance test (`simulators/av-sim/tests/acceptance.rs`, `#[ignore]`d, run by a blocking step of
the Windows CI job with `-- --ignored`) starts the ETW sensor and engine in-process, runs every
subcommand, requires the exact rule id for each positive case and no B-0002 alert for
`shadow-list`, then runs every `--undo`.

## `av-sim mem-decrypt` (Phase 6, memory scanner)

`av-sim mem-decrypt --i-am-in-a-vm --dir <TEST-DIR>` holds the EICAR test string only
XOR-encrypted (in the source and the executable), prints `pid=<pid> stage=encrypted`, waits for a
stdin line, decrypts the string directly into a private read/write page and a second private page
that is then switched to read/execute, prints both address ranges (`stage=decrypted rw=… rx=…`),
waits again, then overwrites both pages with zeros and frees them. The pages are **never
executed**; every wait ends after 120 s or when stdin closes. Windows (`VirtualAlloc`/
`VirtualProtect`) and Linux (`mmap`/`mprotect`). The acceptance test
(`simulators/av-sim/tests/memscan_acceptance.rs`) drives it: no YARA hit before decryption,
`EICAR_EMBEDDED` in both regions and `MEM-PRIVATE-EXEC` on the RX page afterwards — a normal test on
Linux (dev backend), a blocking step of the Windows CI job with `-- --ignored`.

## Rule pack 2 simulators (Phase 8 WP 0, B-0007 … B-0012)

These six subcommands change system state for a few seconds, so they run **only on the CI runner
or in a disposable VM** (D-71, P-VK-12). Everything they create lives in the test directory and is
removed at the end of the run; `--undo` repeats the clean-up after an interrupted run.

| Subcommand | Harmless action | Expected rule |
|---|---|---|
| `raw-disk` | creates `<dir>\avsim-scratch.vhd` (16 MiB), attaches it without a drive letter, writes one sector of **that** disk through the physical path the virtual-disk API returns for its own handle, detaches (closing the handle) and deletes it | B-0007 |
| `driver-service` | `Type` = 1 and `ImagePath` = `\??\<dir>\avsim-not-a-driver.sys` (no such file; `Start` never set) under `HKLM\SYSTEM\CurrentControlSet\Services\AvSimDriverTest` with a marker value; the key stays until `--undo` (the sensor reads service values back because Kernel-Registry records carry no data), which deletes it only with the marker | B-0008 |
| `usb-autorun` | `diskpart` selects the scratch disk **by its file** only: creates and attaches `<dir>\avsim-usb.vhd`, formats it FAT, mounts it at `<dir>\avsim-mnt` (no drive letter), writes `autorun.inf` at its root; the clean-up dismounts the volume through its mount folder, removes the mount point, detaches the disk and deletes it once every other handle is released (bounded wait) | B-0009 |
| `smb-fanout` | TCP connects to `127.0.0.1` … `127.0.0.12` port 135 (local RPC endpoint mapper) and closes each at once | B-0010 |
| `remote-service-dryrun` | `sc.exe \\avsim.invalid create …` (the `.invalid` name never resolves, so nothing is created) | B-0011 |
| `hidden-share-write` | shares `<dir>\avsim-share` as `AVSIMTEST$`, writes a marked text file named `avsim-tool.exe` through `\\127.0.0.1\AVSIMTEST$`, deletes it, closes the loopback connection and session, removes the share and (once the server released it, bounded wait) its folder | B-0012 |

The acceptance test `simulators/av-sim/tests/pack2_acceptance.rs` (`#[ignore]`d, blocking Windows
CI step) runs the live ETW sensor and requires each rule for the expected image, then runs every
`--undo` and checks that the test directory is empty.

## Ransomware and remediation simulators (Phase 8 acceptance, D-149)

Both need `--i-am-in-a-vm` and an existing test directory, never follow links and touch only files
they generated (marked or listed in their manifest).

| Subcommand | Harmless action | Expected detection |
|---|---|---|
| `ransom-sim --prepare [--files N] [--appdata]` | generates N typed test files (PDF, DOCX-like ZIP, PNG, JPEG, text, CSV; deterministic content) and a marked manifest with their SHA-256 values | — |
| `ransom-sim [--pace-ms MS] [--slow-secs S] [--base64] [--random-ext] [--children N] [--limit N] [--wait-stdin]` | encrypts the listed files **in place** with AES-256-GCM under a random key that is never stored (only a backup can bring them back), appends a marker trailer, renames them to `.avsimlocked` (or a random extension) and drops `README-AVSIM-RESTORE.txt` | `RANSOM-CONTENT`, `-EXTENSION`, `-NOTE` (+ `-FILE-BURST`, B-0005) → `Malicious`, response, rollback |
| `ransom-sim --verify` / `--undo` | checks that every listed file is back byte-identically and no encrypted file or note is left / removes generated, encrypted and note files | — |
| `remediation-sim --prepare` / run / `--undo` | adds an autorun entry, a task, a hosts line (files under `<dir>/points`), creates three and modifies three marked files under `<dir>/files`; `--system` (Windows CI runner / VM only) uses the real HKCU Run value `AvSimRemediation`, a scheduled task, a never-started service and the hosts file instead; every target is `<dir>\never-run.exe`, which never exists | persistence diff + journal rollback (`remediation_acceptance.rs`) |

The acceptance tests `simulators/av-sim/tests/ransom_acceptance.rs` and `remediation_acceptance.rs`
run on Linux with the polling development sensor; their Windows variants (live ETW, two child
processes, `--system`) are `#[ignore]`d and run by the blocking CI step "Ransomware guard
acceptance (ETW)". The ransomware test runs a **copy** of `av-sim` from a separate folder so that
its image can be quarantined.

Planned: fake infostealer (reading a fake browser DB).
