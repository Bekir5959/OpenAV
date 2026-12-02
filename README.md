# OpenAV

A layered antivirus / EDR for Windows 10/11 (x64), written in **Rust**. A hobby project with a serious engineering standard.

> [!WARNING]
> **Under active development — not ready for use.** Do not install or run this on a real system,
> and do not rely on it for protection. Phases 1–6 (static scanner, quarantine, user-mode
> real-time watch, behaviour engine, AMSI provider, memory scanner) and Phase 1.5 (static depth:
> overlay carving, hash DB v2, signer lists, TLSH and icon similarity) are implemented; their tests
> and acceptance checks run on Linux and on a GitHub-hosted Windows runner, but the product has
> not been tested on real end-user machines. There are no releases, no installer and no support. It runs
> in passive mode (detect and report; it never deletes files on its own) and is meant to sit next
> to Windows Defender, not replace it.
>
> The repository never contains real malware: tests use the EICAR test string, assembled at run
> time. Please do not submit malware samples (see `SECURITY.md`).

## Usage

```sh
cargo build --release -p av-cli -p av-rar-worker        # av-cli reads RAR only through av-rar-worker next to it
target/release/av-cli scan <path>...                    # human-readable: non-clean files + summary
target/release/av-cli scan --format jsonl <path>...     # one JSON object per file (object tree, report schema 2) + summary
target/release/av-cli scan --hashdb hashes.db --rules my-rules/ <path>   # text list or AVHASHDB v2; extra YARA dir (repeatable)
target/release/av-cli scan --signers signers.toml --clean-hashdb clean.db <path>  # extra signer list; known-clean hashes (reputation and early exit only)
target/release/av-cli scan --fuzzy-families families.toml --icon-references icons.toml <path>  # extra TLSH family list / icon reference set
target/release/av-cli scan --no-builtin-rules --threads 4 --max-depth 8 --max-file-size-mb 512 --verbose <path>
target/release/av-cli rules check rules/                # validate YARA (*.yar) and behaviour (*.toml) rules
target/release/av-cli hashdb synth --count 1000 --out list.txt                     # synthetic test digests
target/release/av-cli hashdb build --kind malicious --out hashes.db list.txt...  # text lists -> AVHASHDB v2 (--kind clean for --clean-hashdb)
target/release/av-cli hashdb verify | info <file>       # validate / describe a database (either format)
target/release/av-cli hashdb bench hashes.db            # lookup benchmark (median <= 2 us, peak RSS < 64 MB)
target/release/av-cli icon-hash <file.exe>...           # pHash of each PE's main icon (for building reference sets)
target/release/av-cli quarantine add <file>             # scan, then move into the encrypted quarantine
target/release/av-cli quarantine list | restore <id> [--to <path>] | purge <id> | audit
target/release/av-cli watch <dir>...                    # real-time: scan files as they are written
target/release/av-cli watch --initial-scan --for-secs 60 --workers 2 --format jsonl <dir>
target/release/av-cli watch --devices <dir>             # Windows: also scan newly mounted volumes (USB, ISO/VHD)
target/release/av-cli behave --for-secs 60              # Windows, elevated: live behaviour alerts (ETW)
target/release/av-cli behave --format jsonl --events    # also every normalized event as JSON Lines
target/release/av-cli amsi register | status | unregister  # Windows, elevated: AMSI provider (passive)
target/release/av-cli memscan --pid 1234               # Windows: scan one process's memory (YARA + heuristics, passive)
target/release/av-cli memscan --all --format jsonl     # Windows: every readable process; protected ones are skipped
target/release/av-cli version                           # version, rule and limit information
```

`watch` takes the same `--rules`, `--no-builtin-rules`, `--hashdb`, `--clean-hashdb`,
`--signers`, `--fuzzy-families` and `--icon-references` options as `scan`; list formats are in
[docs/RULES.md](docs/RULES.md). RAR archives are read by the separate `av-rar-worker` program
(MIT OR Apache-2.0, the only binary that contains UnRAR; D-80), which must sit next to `av-cli`;
it is never searched on `PATH`. Without it every RAR container is reported as not scanned (an
error: exit code 3 unless something else was found), never as clean.

Exit codes: `0` clean, `1` suspicious found, `2` malicious found, `3` errors only. Symlinks and
junctions are never followed; on Windows every NTFS alternate data stream is scanned too.

**Desktop app (Windows).** `av-desktop` (built in its own workspace: `cd ui && cargo build -p
av-desktop --release`) shows the service's findings with the engine's reasons and score, scans
on demand, the vault, the event log and the settings, a tray popup and an alert for every
Malicious file. When `av-desktop.exe` sits next to `av-service.exe`, `av-service install` starts
it in every user session (`--background`); it holds no privilege, and anything that weakens
protection asks for an administrator (UAC).

**Tray (Windows).** Without the desktop app, when `av-tray.exe` sits next to `av-service.exe`,
`av-service install` registers it to start in every user session instead: a notification-area icon shows the service's health
(shield, warning, error), warnings and alarms appear as notifications (at most three a minute,
the rest summarised), and its menu offers recent alerts, pausing notifications for an hour, the
settings window (on/off switches, applied through `av-cli service set-config -` after a UAC
prompt) and the licence and source link. `av-agent` relays the same alarms as text lines.


## Documents

| Document | Content |
|---|---|
| [CLAUDE.md](CLAUDE.md) | Operational rules for Claude Code |
| [docs/PROJECT_BRIEF.md](docs/PROJECT_BRIEF.md) | Original project brief and roadmap |
| [docs/DECISIONS.md](docs/DECISIONS.md) | Decision log (takes precedence over conflicting items in the project brief) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Architecture (including the language map) |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Threat model |
| [docs/COVERAGE.md](docs/COVERAGE.md) | MITRE ATT&CK coverage map |
| [docs/RESEARCH.md](docs/RESEARCH.md) | Technology research |
| [docs/RULES.md](docs/RULES.md) · [docs/TESTING.md](docs/TESTING.md) | Rule and list formats, testing guide |
| [docs/PHASE1_5_PLAN.md](docs/PHASE1_5_PLAN.md) · [docs/RAR_WORKER_PLAN.md](docs/RAR_WORKER_PLAN.md) | Current phase plan, RAR worker separation |
| [fuzz/README.md](fuzz/README.md) | Fuzz targets |
| [docs/audits/](docs/audits/) | Audit reports |
| [docs/VM_SETUP.md](docs/VM_SETUP.md) | Test VM setup |
| [docs/INSTALL.md](docs/INSTALL.md) · [docs/END_USER_TESTS.md](docs/END_USER_TESTS.md) | Build, install and uninstall on a Windows PC (`tools/windows/*.ps1`); end-user test checklist |

## Build

```sh
cargo build --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The toolchain is pinned by `rust-toolchain.toml` (1.97.0); MSRV 1.95.
The Windows target is `x86_64-pc-windows-msvc` and the CRT is linked statically. Building on Windows requires the Visual Studio Build Tools;
**every contributor accepts the Microsoft license terms themselves** (see docs/DECISIONS.md D-15).

## Standards

Designed in alignment with EICAR, AMTSO testability, ISO/IEC 27002, NIST SP 800-83/800-218 and
NIST-approved algorithms, ISO/IEC 29147/30111 and other standards — **not certified or independently
evaluated**. See [docs/STANDARDS.md](docs/STANDARDS.md), [docs/CRYPTO_POLICY.md](docs/CRYPTO_POLICY.md)
and [docs/PRIVACY.md](docs/PRIVACY.md).

## Security

Real malware never enters this repository and is never run on the host machine. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): outside contributions use the Developer Certificate of
Origin (`git commit -s`), there is no CLA, and new first-party files carry an SPDX licence header.

## Third-party components

Third-party components (Rust crates, the vendored UnRAR C++ code and its licence, imported
tooling, data and references) are listed in [THIRD_PARTY.md](THIRD_PARTY.md); licence texts are
in [LICENSES/](LICENSES/).

## Lisans

[![AGPL v3](https://www.gnu.org/graphics/agplv3-with-text-162x68.png)](https://www.gnu.org/licenses/agpl-3.0.html)

Bu proje [GNU AGPL-3.0-or-later](LICENSE) lisansı ile sunulmaktadır; ek izinler için [LICENSE-EXCEPTION](LICENSE-EXCEPTION) dosyasına bakın.
`License: relicense to AGPL-3.0-or-later` commit'inden önceki sürümler MIT OR Apache-2.0 lisanslıdır.
Üçüncü taraf bileşenler (UnRAR, Unicorn vb.) kendi lisanslarına tabidir.
