# RAR worker separation — plan (D-63)

> Status: **implemented** (D-80..D-83, 2026-11-29); the Windows CI run of the separated build is
> still to do. UnRAR is linked only into `av-rar-worker`; `av-scan` talks to it over
> `av-rar-proto`. The protocol and client semantics as built are recorded in D-81 and D-82
> (deviations from the sketch below: every `Entry` ends with `EntryEnd::Skipped` or
> `EntryEnd::Delivered { declared_size, hit, error }`, `Next` also has `Halt`, events are
> `Unscanned`/`Incomplete`/`Limit`/`Encrypted`/`Malformed`/`Unsupported`, reasons are not repeated
> in `Done`). The sections "Today" and below describe the state before the implementation and the
> plan it followed. Decisions: `docs/DECISIONS.md` D-63, D-70, D-80..D-83.

## Goal and legal condition

UnRAR (UnRAR licence, not OSI-approved) moves into a **separate program** whose binary contains
only UnRAR plus permissively licensed glue — **no AGPL crate is linked into it** — and which talks
to the AGPL scanner over a **simple, generic protocol** (archive in, entries out) defined in a
permissively licensed protocol crate. The worker knows nothing about verdicts, signals or rules.

## Before the implementation (where UnRAR was linked)

- `unrar_sys` 0.5.8 (vendors the UnRAR 7.1 C++ source, compiled by its `build.rs` with `cc`) is a
  normal dependency of **`av-scan`** only (`crates/av-scan/Cargo.toml`).
- The wrapper is `crates/av-scan/src/archive/rar.rs` (D-19, D-35: spool to a private file,
  64 MiB dictionary cap, no passwords, no next volume, one process-wide mutex, `catch_unwind` in
  the callback, budget-driven abort); `archive::walk` dispatches `FileType::Rar4 | Rar5` to it.
  `archive/tests.rs` uses `unrar_sys` constants in one unit test (`rar_position_after_an_entry`).
- Everything that links `av-scan` therefore contains UnRAR: the shipped **`av-cli`** binary, the
  `av-sim` test targets (dev-dependency) and the `fuzz/` binaries (`archive_walk` and every other
  target of the `av-fuzz` package, which depends on `av-scan`). `av-worker` is a 5-line stub and
  `av-sandbox` is empty, so no separate process exists yet.

## Crates

| Crate | Kind | Licence | Depends on |
|---|---|---|---|
| `av-rar-proto` | lib | `MIT OR Apache-2.0` | `std` only (no `unsafe`, no other crate) |
| `av-rar-worker` | lib + bin | `MIT OR Apache-2.0` | `av-rar-proto`, `unrar_sys`, `tempfile` (and other permissive crates only) |

<!-- REUSE-IgnoreStart -->

Both set `license = "MIT OR Apache-2.0"` in their own `Cargo.toml` (not `license.workspace`),
carry `SPDX-License-Identifier: MIT OR Apache-2.0` headers, and get a `REUSE.toml` override for
`crates/av-rar-*/**`. The workspace lints still apply (lints are configuration, not linked code).

<!-- REUSE-IgnoreEnd -->

The existing wrapper code in `archive/rar.rs` is first-party; it is moved into `av-rar-worker`
and relicensed `MIT OR Apache-2.0` by the copyright holder at that point. It may not use
`av_core::{Budget, BoundedRead, LimitHit}` any more: the worker gets its own small budget type
(same semantics: total bytes, per-entry bytes, entries, ratio above a floor, absolute deadline).

## Dependency rules (enforced)

1. `av-rar-worker` and `av-rar-proto` never depend — normally, as build dependency **or as
   dev-dependency** — on `av-core`, `av-scan` or any other AGPL workspace crate.
2. Their resolved dependency graph contains no package that is usable only under a GPL/AGPL/LGPL
   licence (a permissive `OR` choice is fine, see below) and no native code other
   than `unrar_sys` (plus the Rust standard library and `windows-sys`/`libc`-style bindings).
3. AGPL crates may depend on `av-rar-proto` (that direction is fine); only `av-scan` (client),
   `fuzz/` and tests use it.

Enforcement: an integration test `crates/av-rar-worker/tests/licence_boundary.rs` runs
`cargo metadata --format-version 1` (via `env!("CARGO")`), walks the resolved graph of both crates
for all targets and fails if any package is a workspace member other than the two, or if its
declared licence leaves no permissive choice. The licence field is evaluated as an **SPDX
expression**, not searched for the text `GPL`: `OR` offers a choice (the expression passes when at
least one alternative passes), `AND` requires every part to pass, and `WITH` exceptions are judged
together with their licence. A package passes when some choice consists only of permissive
licences (the root `deny.toml` allow list), e.g. `r-efi` (`MIT OR Apache-2.0 OR
LGPL-2.1-or-later`) passes through its MIT or Apache-2.0 option; a package whose every choice
needs a GPL/AGPL/LGPL licence, or an unknown or unparsable expression, fails (D-70). A blocking CI
step repeats the check on the output of
`cargo tree -p av-rar-worker -e normal,build --target all --prefix none --format '{p} {l}'`
with the same SPDX evaluation (for example through the test's evaluator or `cargo deny` with a
config scoped to the two crates).

## Protocol sketch (`av-rar-proto`)

Anonymous pipes (stdin/stdout, inherited handles); stderr is ignored. Frames are
`magic "AVR1" | u8 type | u32 LE length | payload`, length capped at
`MAX_FRAME` (1 MiB); larger entry data is sent as several `Data` frames. Every field has an
explicit length; names are raw bytes plus a lossy UTF-8 copy, both capped (4 KiB).

| Direction | Frame | Content |
|---|---|---|
| scanner → worker | `Hello` | protocol version |
| worker → scanner | `HelloAck` | protocol version, worker version |
| scanner → worker | `Open` | limits: `max_total`, `max_entry`, `max_entries`, `max_ratio`, `ratio_floor`, `deadline_ms`, `max_dict_kb` (≤ 64 MiB, D-19); container length |
| scanner → worker | `Data`… `End` | the compressed container in chunks |
| worker → scanner | `Entry` | index, name, declared/compressed size, flags (dir, encrypted, split, unknown size), data length |
| worker → scanner | `Data`… `EntryEnd` | entry content (bounded), and which limit cut it short, if any |
| scanner → worker | `Next` | `Continue` or `Stop` (lets `Flow::Stop` and decisive detections end the walk) |
| worker → scanner | `Event` | generic fact: `Encrypted`, `Malformed`, `UnsupportedMethod`, `DictionaryTooLarge`, `VolumeRefused`, `PositionLost`, `LimitHit(kind)`; entry index; detail text ≤ 256 bytes |
| worker → scanner | `Done` | `Complete` / `Partial` / `Unscanned`, reasons (≤ 16), counters (reopens, lock wait) |

The scanner maps facts to signals and statuses exactly as `rar.rs` does today (D-21: encryption
and malformed data are signals; limits are statuses). It treats every frame as hostile: unknown
type, over-long frame, wrong order, data beyond the announced length, more entries or bytes than
the limits it sent → walk ends with `Partial` and `ARCHIVE-MALFORMED` ("RAR worker protocol
violation").

## Budgets, spooling and the sandbox

- **Double enforcement.** The scanner sends the *remaining* budget of the top-level file in
  `Open`; the worker enforces it (UnRAR callback returns `-1`, D-19) and the scanner charges every
  received byte and entry to its own `av_core::Budget` again — it never trusts the worker's
  accounting. The scanner kills the worker when the deadline plus a grace period passes.
- **Spooling (D-19, D-35, D-89; as implemented).** The worker, not the scanner, writes the
  *compressed* container to a private, randomly named file (`av-spool-<16 random>.bin`, `0600`
  on Unix) that has no sibling volumes. The file lives in a directory the **scanner** creates for
  this one worker before starting it: `av-rar-<16 random>` in the temporary directory, `0700` on
  Unix and a protected owner-only DACL (current user, `SYSTEM`, Administrators) on Windows
  (`av_fs::make_new_dir_private`), passed to the program as `av-rar-worker --spool-dir DIR`
  (`RarWorkerLauncher::launch(spool_dir)` for launchers; without the argument the program uses
  the temporary directory, for tests and fuzzing). When the conversation ends the scanner closes
  both pipes and gives the worker 500 ms (`EXIT_GRACE`) to end by itself — it removes its spool
  file then — before it kills and reaps it; afterwards it removes the directory on **every**
  path (done, stopped by the scanner, deadline, protocol violation, lost worker, unwinding), so
  a spool file left by a killed worker never outlives the walk (audit finding M-1). A directory
  that cannot be removed is a `Partial` reason. Delete-on-close is not used: UnRAR re-opens the
  path without `FILE_SHARE_DELETE`, which a delete-on-close handle would refuse. Extracted
  content is never written to disk; it only travels over the pipe. No spool file → `Unscanned`.
  Under the Phase 9 sandbox the launcher must grant the AppContainer access to the spool
  directory; a sweep of directories left by a killed *scanner* belongs to the service.
- **Sandbox.** In the service (Phase 9) the worker is launched by `av-sandbox` with an
  AppContainer profile, mitigation policies (no child processes, CIG, ACG where UnRAR allows), an
  explicit handle list (the two pipe ends) and a job object (memory cap ≥ dictionary cap plus
  headroom, CPU time, one active process, kill on close). `av-sandbox` is AGPL but only *launches*
  the program; nothing is linked across the boundary. `av-cli` launches it as a plain child
  process (Linux development: no sandbox, as today).
- One archive per worker process at a time (UnRAR's global `ErrHandler`, D-19 mutex stays inside
  the worker). First version: one process per RAR container; a pool is a later optimisation.
- Nested archives: entries come back to `av-scan`, which recurses as for every other format; a
  RAR inside a RAR is a new worker request with the then-remaining budget.

## Fallback when the worker is unavailable (never silent)

| Situation | Result for the RAR container |
|---|---|
| Worker binary missing, not executable, spawn or sandbox setup fails, handshake fails | `Unscanned`, reason "RAR worker unavailable: …"; no score (operational, D-21) |
| Worker crashes, is killed (job limit, deadline) or breaks the protocol after entries were delivered | `Partial` with the entries already scanned, reason with the exit status; a crash after the archive was sent also gives the existing "the archive parser failed unexpectedly" `ARCHIVE-MALFORMED` signal, as an in-process panic does today |

The binary is located next to the scanner executable (never via `PATH`); `av-scan` takes the path
in its configuration (`EngineConfig`), so no environment variable can redirect it. A missing
worker is never reported as Clean-complete; the CLI summary counts the unscanned containers.

## Tests and fuzzing

- `av-rar-proto`: unit tests for every frame (round trip, truncated, over-long, wrong order) and a
  fuzz target `rar_proto_decode` (both directions).
- `av-rar-worker`: the existing `rar.rs` unit tests move with the code (moving is not weakening;
  the commit names them); fuzz target `rar_worker_walk` (in-memory archive → worker library
  function), replacing the RAR path of `archive_walk`.
- `av-scan`: all existing RAR tests in `archive/tests.rs` keep their assertions and run against
  the worker library through an in-process pipe backend (dev-dependency on `av-rar-worker`; test
  binaries are not distributed); new tests for every fallback row above (missing binary, crash,
  protocol violation, hang past the deadline) assert the exact status and reason.
- `av-cli`: an end-to-end test runs the real `av-rar-worker` binary (built by CI before the
  tests; a missing binary fails the test, it is not skipped) on a RAR5 with EICAR and on a
  worker-less installation (`Unscanned`, exit code not 0).
- `licence_boundary.rs` (above) and the `cargo tree` CI step.
- Side effect: `av-scan` no longer builds C++, so the Windows type-check can drop
  `--exclude av-scan --exclude av-cli --exclude av-sim` in favour of `--exclude av-rar-worker`
  (update `CLAUDE.md` §4 and CI then).

## Documents to update at implementation time

`docs/ARCHITECTURE.md` (crates, process model, language map), `CLAUDE.md` §2–§4,
`docs/THREAT_MODEL.md` (worker spoofing/replacement, hostile worker output, worker hang/crash),
`THIRD_PARTY.md`, `deny.toml` comments, `REUSE.toml`, and an audit report.
