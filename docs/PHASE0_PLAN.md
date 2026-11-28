# Phase 0 Plan — APPROVED (2026-11-28), implemented

> The answers to the questions were recorded in `docs/DECISIONS.md` (D-01…D-18). §3 below is a historical record.

> Acceptance criterion (`docs/PROJECT_BRIEF.md` §8): empty crates compile, CI is green.

## 1. Development environment status (2026-11-28, cloud container)

| Component | Status |
|---|---|
| Rust | ✅ 1.97.0 stable, `x86_64-unknown-linux-gnu` only |
| clang / lld-link | ✅ available (the tools needed for cargo-xwin are ready) |
| `x86_64-pc-windows-msvc` target, cargo-xwin | ❌ not installed — the installation attempt was not carried out because it was not permitted |
| MSVC / Windows SDK | ❌ Linux container; xwin downloads these (the Microsoft license terms must be accepted) |
| cargo-deny / audit / fuzz | ❌ not installed |
| Windows machine / VM | ❌ none → Windows tests on GitHub Actions `windows-latest` + a local VM |
| WDK | — not needed until Phase 10 |

## 2. To do

1. **Workspace skeleton**
   - Root `Cargo.toml`: `resolver = "3"`, `edition = "2024"`, `rust-version = "1.90"` (proposed MSRV), shared `[workspace.dependencies]` (pinned versions).
   - `[workspace.lints]`: `unsafe_op_in_unsafe_fn = deny`, clippy `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` (in parser crates) = `deny`; allowed in tests.
   - Crates (empty `lib.rs`/`main.rs` + a crate-level doc comment): `av-core, -scan, -sig, -ml, -train, -behavior, -memscan, -amsi, -ransom, -quarantine, -device, -update, -worker, -sandbox, -fs, -ipc, -service, -cli, -llm`.
   - Windows-specific crates also compile on Linux (content behind `#[cfg(windows)]`), so that `cargo check --workspace` works on both platforms.
   - Directories: `rules/`, `simulators/`, `fuzz/`, `driver/` (README only; outside the workspace), `docs/`.
   - `crates/av-train` instead of `training/` (the "entirely Rust" decision).
2. **Tool configuration**: `rustfmt.toml`, `clippy.toml`, `deny.toml` (license allowlist: MIT, Apache-2.0, BSD-2/3, ISC, Zlib, Unicode-3.0, 0BSD; GPL/AGPL forbidden; MPL-2.0 pending a decision), `rust-toolchain.toml` (pinned stable version).
3. **CI (GitHub Actions)** — `.github/workflows/ci.yml`:
   - `ubuntu-latest`: fmt, clippy `-D warnings`, test, cargo-deny, cargo-audit.
   - `windows-latest`: clippy + test (Windows-specific code path).
   - `cargo xwin check --target x86_64-pc-windows-msvc` on Linux (optional job, if approved).
   - Fuzz: added in Phase 1 together with the first targets (the `fuzz/` skeleton exists already).
4. **Documents**: `docs/COVERAGE.md` skeleton (ATT&CK Windows matrix tactic headings + table template, links to the T-xx entries in THREAT_MODEL), `docs/RULES.md` and `docs/TESTING.md` skeletons, root `README.md`, `SECURITY.md`.
5. **Verification**: `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` will pass locally (Linux); commit + push to the `ccr-eaaf516b-0lwfyz` branch.

There is no step that changes a system setting, installs a service, or deletes a driver or files. Only the tool installation (rustup target, cargo-xwin, cargo-deny, cargo-audit) needs permission inside the container.

## 3. Open questions at the time (resolved in `docs/DECISIONS.md`)

1. **Scope of "entirely Rust":** is a **one-off** reference output from thrember (Python) acceptable to verify EMBER feature parity, or should there be no Python at all and an own model be trained without parity? (Suggested: one-off verification that never enters the repository; or no parity.)
2. **C/C++ dependency policy:** `yara-x` is pure Rust but brings in wasmtime (no problem). For RAR support, is the C++ `unrar` acceptable inside the worker, or should RAR remain "unscanned → suspicious"?
3. **License:** is MPL-2.0 (`onenote_parser`) acceptable? What should the project's own license be (suggested: MIT/Apache-2.0 dual license)?
4. **ML training hardware:** full PE training needs ~48 GB of RAM in f64. Is a machine with 64–128 GB of RAM available, or should training start with a subset (≈600k–1M rows)? Where will EMBER2024 (~48 GB download) be downloaded?
5. **Windows test environment:** is a local Windows 11 VM (Hyper-V/VMware/VirtualBox) available for the integration tests?
6. **cargo-xwin in CI:** downloading the Microsoft CRT/SDK with xwin means accepting the Microsoft license terms. Should it be used in CI, or should the Windows check happen only on the `windows-latest` runner?
7. **MSRV:** is `rust-version = "1.90"` fine, or should only the current stable be targeted?
8. Are the **additional crates** (`av-train`, `av-sandbox`, `av-fs`, `av-ipc`) and the directory layout approved?
9. **Session agent:** BadUSB keystroke timing and clipboard monitoring cannot be done in session 0; is a separate `av-agent` process running in every user session (independent of the Tauri tray) acceptable?
10. Start with the **project name** "Kalkan" and crate names of the form `av-*`, with a bulk rename if it changes later?
