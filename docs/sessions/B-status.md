# Session B status — Phase 12 (UI)

Branch: `phase12` (from `dev`). Plan: `docs/PHASE12_PLAN.md`. Decisions D-300…, threats T-400….

## WP F (2026-12-02, after HAZIR; branch `phase12` = `integration` + WP F)

- WP F2 (D-318..D-322, T-419..T-426): identify ransomware and analyse a capture (av-cli as
  the user); `scan_memory`; shadow-copy restore and undelete (elevated av-cli, typed
  arguments, `recover undelete list --out`); the service-hosted network monitor (component
  `network`, switch, `<data>/net-lists/`); remote analysis set-up, consent and submission.

- F1–F4 implemented (D-313..D-317, T-414..T-418): service verbs `posture`, `verify_log`,
  `boot_status`, `boot_baseline`, `shadow_copies`; `av-cli service boot-baseline`; the app's
  Protection page, "Verify log", Overview rows; screenshot step `19-app-protection`.
- Shared files touched: `crates/av-ipc/src/policy.rs` (the new verbs in the table and its
  test), `crates/av-service/src/core.rs` (dispatch, `check_log`), `crates/av-service/Cargo.toml`
  (av-boot, av-net, av-amsi), `crates/av-cli/src/{main,service}.rs`.
- CI requested: see the tip sent to the coordinator.

## Acceptance

- Full `ci.yml` run 46780726648 (public repository) on `phase12` tip 2ffd469: every job green
  (desktop app, Linux, Windows with all acceptance steps, driver, driver-load, MSRV, deny, audit,
  SBOM, fuzz; soak skipped by design). Screenshots: run 46751698385 (every screen captured).

HAZIR

## Done

- WP A: plan, D-300/D-301 (native Win32 tray, no Tauri/WebView, no new dependency),
  `av-agent::ui` model with Linux tests, `av-agent::fetch_status` (+ relay test against the
  real service), `ipc_client_render` fuzz target drives the model.
- WP B: `av-tray` (Windows GUI binary in `av-agent`), `av-agent::tray` (icon, balloons, menu,
  recent alerts, about, single instance, TaskbarCreated), installer `Run` value, D-302,
  T-400…T-405. Local: Linux fmt/clippy/tests green, Windows-target clippy green.

- WP C: `av-agent::settings` + `settings_win`, `av-tray --settings` (elevated from the tray
  menu), `av-cli service set-config -` (stdin), D-303.
- WP D: README, ARCHITECTURE, CLAUDE.md crate row, plan handoff.

- WP E (desktop app, D-305..D-310, T-406..T-413):
  - E1 decision breakdown;
  - E2/E3 service verbs (findings, vault, trust, activity, switches, scan jobs with
    impersonation);
  - E4/E5 the `ui/` workspace (`av-desktop-model`, `av-desktop` Tauri 2 shell, all screens,
    tray popup, alert);
  - CI and screenshot steps;
  - `web-ui-safety` skill, docs.

## In progress

- Waiting for the full CI run of the tip (public repository, coordinator) and the screenshot
  run.

## CI

- Focused Windows run 46690149371 (48e4378, `av-agent` tests incl. the tray and settings
  windows): success.
- Full `ci.yml` run 46694601948 on f0dc806: in progress. Quick CI 46694606134: in progress.

## Shared-file changes

- `docs/DECISIONS.md`: new section "(p12-a)" at the top (D-300…D-302).
- `docs/THREAT_MODEL.md`: new §3.41 (T-400…T-405). `docs/ARCHITECTURE.md`: process diagram and
  the `av-agent` row.
- `crates/av-service/src/core.rs`: `av-tray` in `PROGRAMS` and the default client images (agent
  role); `integrity.rs`: one comment.
- `crates/av-service/src/platform/win.rs` + `Cargo.toml` (`Win32_System_Registry`): the
  installer writes/removes the HKLM `Run` value for `av-tray`; one Windows test.
- `Cargo.lock`, `fuzz/Cargo.lock`: `windows-sys` for `av-agent` (already in the lock).
- `fuzz/fuzz_targets/ipc_client_render.rs`: also drives `av-agent::ui`.
- `crates/av-cli/src/service.rs`, `main.rs`: `set-config -` reads standard input (+ test).
- `README.md` (tray paragraph), `CLAUDE.md` (the `av-service` / `av-agent` crate row).
- New workflow `.github/workflows/ui-screens.yml` (manual screenshots, D-304; now also the
  desktop app's screens).
- WP E shared changes:
  - `av-core`: `explain`, `Breakdown`, `Explanation`/`SignalNote`.
  - `av-worker`: `WorkerReport.explanation`.
  - `av-ipc`: `app` module, 14 new verbs, `Response::check`; it now depends on `av-core`.
  - `av-service`: `app.rs`, `findings.rs`, `scan.rs`; `scan_file_as`/`judge_finding`;
    `av-desktop` admitted and protected; the installer's Run value prefers `av-desktop`;
    `av-device` dependency.
  - `av-cli`: `service vault-restore|vault-delete|trust|set-switch`.
  - `ci.yml`: `desktop` job and `ui` steps in the linux/deny/audit jobs.
  - `.gitignore`, `REUSE.toml`, `THIRD_PARTY.md` (desktop workspace crates), `CLAUDE.md`
    (language map, crates, commands), the audit skill and its script, the new `web-ui-safety`
    skill.

## CI requested

- Newest tip of `phase12`: dev 11155c7 (D-276, rollback re-run after a late emptying open)
  merged into 48d827b (whose run 46765437338 failed only at the service guard acceptance, fixed
  by D-276); this status commit is the tip. Full `ci.yml` requested on it as the Phase 12
  acceptance run.

- Newest tip of `phase12`: dev 9768b4e (D-275, held-file rollback) merged into 4884e43 (the
  DECISIONS.md conflict resolved by keeping both sections); this status commit is the tip. Full
  `ci.yml` requested on it as the Phase 12 acceptance run.

- Newest tip of `phase12`: dev 5cb77c3 (D-274, watchdog alarm dedup) merged into b252fd4
  (ui-screens run 46751698385 on b252fd4 captured every screen); this status commit is the tip.
  Full `ci.yml` requested on it.

- Newest tip of `phase12`: D-312 (the tray popup no longer closes on the focus change of its own
  start; `--popup` keeps it open) after ui-screens run 46741774993 on 7ae08b1 missed
  `18-app-tray`; this commit is the tip. Full `ci.yml` and `ui-screens.yml` requested on it.

- Newest tip of `phase12`: the D-311 fixes after the first screenshot run (one dark theme, DOS
  paths in the app, overview and tray-popup captures); this commit is the tip. Full `ci.yml` and
  `ui-screens.yml` requested on it.

- Newest tip of `phase12`: dev f52396a (D-273, guard acceptance workload) merged into 0db73f0
  (WP E + the ui-screens fix); this status commit is the tip. Full `ci.yml` and `ui-screens.yml`
  requested on it.

- Full `ci.yml` on the tip of `phase12` (WP E merged with dev 3783af6; this status commit is
  the tip). New: the `desktop` job builds and tests the Tauri app on Windows for the first time.
- Then `ui-screens.yml` (public repository) for the desktop app's screens (10-18).
- Published by the coordinator as `golden/phase12` (46f21ee) in the public repository: full CI
  run 46728310776 (desktop, Linux, MSRV, driver, deny, audit, SBOM green; Windows, fuzz and
  driver-load still running when last reported), screenshots run 46728369162 failed before the
  first capture (a C# helper used System.Drawing.Bitmap, which PowerShell 7 does not reference;
  fixed in ui-screens.yml: the bitmap work is done in PowerShell). Only the workflow changed
  since 46f21ee.

## Screenshots

- 46751698385 on b252fd4: every screen captured (1–5, 10–18), dark theme, DOS paths.

- Run 46699398240 (ba3d556, artifact `ui-screens`, 5 PNGs): protected tray, after the EICAR
  alarm, tray menu ("OpenAV: 1 new alarm"), recent-alerts box (the escaped detection record),
  settings window. Limits of this viewing aid: the runner's console window stays in the
  background, and the runner's Windows Server desktop showed no balloon pop-up and keeps the
  icon in the overflow area, so `2-alarm-notification.png` shows no toast. The alarm did reach
  the tray: the menu and the recent-alerts box show it.

Note: the full CI run above tested f0dc806; later commits add the screenshot workflow and
documentation, so a final full `ci.yml` run is dispatched on the last tree before HAZIR.
