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

Planned: fake ransomware (reversible XOR), fake persistence (harmless Run key), fake USB spreading, fake infostealer (reading a fake browser DB).
