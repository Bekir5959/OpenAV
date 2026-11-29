# AV Project (name not yet decided)

A layered antivirus / EDR for Windows 10/11 (x64), written in **Rust**. A hobby project with a serious engineering standard.

> [!WARNING]
> **Under active development — not ready for use.** Do not install or run this on a real system,
> and do not rely on it for protection. Phases 1–6 (static scanner, quarantine, user-mode
> real-time watch, behaviour engine, AMSI provider, memory scanner) are implemented; their tests
> and acceptance checks run on Linux and on a GitHub-hosted Windows runner, but the product has
> not been tested on real end-user machines. There are no releases, no installer and no support. It runs
> in passive mode (detect and report; it never deletes files on its own) and is meant to sit next
> to Windows Defender, not replace it.
>
> The repository never contains real malware: tests use the EICAR test string, assembled at run
> time. Please do not submit malware samples (see `SECURITY.md`).

## Usage (Phase 1)

```sh
cargo build --release -p av-cli
target/release/av-cli scan <path>...                    # human-readable: non-clean files + summary
target/release/av-cli scan --format jsonl <path>...     # one JSON object per file + summary
target/release/av-cli scan --hashdb hashes.txt --rules my-rules/ <path>
target/release/av-cli scan --signers signers.toml --clean-hashdb clean.txt <path>  # extra signer list; known-clean hashes (reputation only)
target/release/av-cli rules check rules/yara            # validate a rule directory
target/release/av-cli quarantine add <file>             # scan, then move into the encrypted quarantine
target/release/av-cli quarantine list | restore <id> | purge <id> | audit
target/release/av-cli watch <dir>...                    # real-time: scan files as they are written
target/release/av-cli watch --initial-scan --for-secs 60 --format jsonl <dir>
target/release/av-cli behave --for-secs 60              # Windows, elevated: live behaviour alerts (ETW)
target/release/av-cli behave --format jsonl --events    # also every normalized event as JSON Lines
target/release/av-cli amsi register | status | unregister  # Windows, elevated: AMSI provider (passive)
target/release/av-cli memscan --pid 1234               # Windows: scan one process's memory (YARA + heuristics, passive)
target/release/av-cli memscan --all --format jsonl     # Windows: every readable process; protected ones are skipped
```

Exit codes: `0` clean, `1` suspicious found, `2` malicious found, `3` errors only. Symlinks and
junctions are never followed; on Windows every NTFS alternate data stream is scanned too.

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
| [docs/RULES.md](docs/RULES.md) · [docs/TESTING.md](docs/TESTING.md) | Rule and testing guides |
| [docs/VM_SETUP.md](docs/VM_SETUP.md) | Test VM setup |

## Build

```sh
cargo build --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The toolchain is pinned by `rust-toolchain.toml` (1.97.0); MSRV 1.90.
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
