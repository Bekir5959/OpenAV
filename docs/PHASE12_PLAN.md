# Phase 12 — User interface plan

Status: **done** — WP A–E implemented; acceptance run 46780726648 (full `ci.yml`, public repository, D-271) green on 2ffd469 (refreshed against the code on 2026-12-01, immediately before the phase
started). Decisions: D-300 onwards (this phase numbers its decisions from D-300 because it runs
in parallel with Phase 9.5, whose decisions continue from D-266; see D-300).

## 0. Scope

The brief's Phase 12 is "UI (Tauri tray application), notifications, settings"; it gives no
acceptance criterion. This plan sets one (§2). The UI is a **client** of the service: it holds no
privilege, decides nothing and only shows what the service reports or asks the service (through
the existing ACL'd IPC) to change. Everything it renders comes from the service's log and status,
which contain attacker-controlled strings (file names, process command lines, rule details).

Out of scope: new detections, a scan launcher (the CLI covers it), a quarantine browser (later,
needs new read verbs), the network sub-phase, localisation.

## 1. Work packages (in order)

| WP | Content | Acceptance (how it is tested) |
|---|---|---|
| A | **Technology decision and UI model.** D-301 (native Win32 tray instead of Tauri). `av-agent::ui`: the platform-independent model the tray draws: health from status polls and relay events (protected, degraded with reason, alarm, unreachable, untrusted server), notifications built from records (escaped, truncated to the shell's UTF-16 limits at character boundaries), a notification rate limit with a summary of what was held back, pausing, the recent-alerts list, the tooltip. `av-agent::fetch_status` (status poll with server verification). | Linux unit tests: every health transition and its priority; escaping of control/bidi characters in titles, bodies, tooltips and the recent list; truncation never splits a surrogate pair and stays within the limits; a flood of 1,000 alarms yields at most the limit plus one summary per window; pause holds notifications and resume summarises them; an untrusted server always surfaces. |
| B | **Windows tray and notifications.** New binary `av-tray` (Windows GUI subsystem, in the `av-agent` crate, admitted by the service with the agent role): a hidden window with a notification-area icon (stock shield/warning/error icons), tooltip, context menu (status line, recent alerts, pause/resume notifications, settings (WP C), about with the licence and source link, exit), balloon notifications (shown as Windows 10/11 toasts), re-adding the icon when Explorer restarts, one instance per session; the relay and the status poll run on background threads and post to the window. The installer registers `av-tray` to start in every session (HKLM `Run` value) and removes it on uninstall. Outside Windows `av-tray` reports that it needs Windows. | Windows unit tests (CI): the UTF-16 copies into the fixed shell buffers; the hidden window is created, receives a posted event and applies it to the model; the Run value is written and removed under a test key. Linux: `av-tray` builds and exits with the documented code. Full `ci.yml` green. |
| C | **Settings window** (Phase 9.5 WP D's `set_config` is in `dev`). A small Win32 window of check boxes for the configuration's on/off switches (`av-agent::settings` model, `settings_win`), started elevated from the tray menu (UAC prompt) and applying through `av-cli service set-config -` (standard input); the tray stays unprivileged (D-303). | Linux: the settings model (defaults, kept keys, greyed switches, hostile text) and every one of the 4,096 switch combinations accepted by the service's own `Config::parse` with exactly the chosen values; `set-config -` bounded reads. Windows CI: the window is created, a click greys out dependent switches and the text it would apply is checked. |
| D | **Phase close.** Threat model (four questions for the UI), `COVERAGE.md` (no detection change), `ARCHITECTURE.md`, `README.md`, handoff. | Full `ci.yml` green on the branch; `B-status.md` says HAZIR. |

### WP E — OpenAV desktop app (added after WP D; decisions D-305…, threats T-406…)

The approved app design replaces the WP B tray drawing: one desktop program, `av-desktop`
(Tauri 2, D-305), with the main window (Overview, Findings, a finding's record page, Scan,
Vault, Event log, Settings with About), the Malicious-detection alert and the tray popup, in
English. It holds no privilege and talks to the service only over the existing ACL'd IPC; what
the service cannot report yet is added to the service first (real data only, never invented).

| Sub-WP | Content | Acceptance (how it is tested) |
|---|---|---|
| E1 | **Decision breakdown.** `av_core::decide` also returns how the score was built: per signal its source, id, score and whether it counted; per source the raw sum, the cap and the capped sum; the benign reduction; the decisive path. `decide` computes it in the same pass (no second implementation). The worker's `SignalSummary` keeps the ATT&CK tags, the reason text and the confidence. | av-core: the breakdown's total equals `Decision::score` for every existing decision test and a property test over random signal sets; the worker protocol round-trips the new fields and the `worker_proto` fuzz target still runs. |
| E2 | **Findings store and verbs.** The service records every non-clean file result as a finding (bounded store in the data directory: id, time, how found, path, SHA-256, size, Mark-of-the-Web zone, verdict, score, breakdown, signals with ATT&CK tags and reasons, response planned/taken, reviewed, trusted) next to the existing `detection.file` log record. Verbs: `findings` (paged summaries), `finding` (one record), `review_finding`, `quarantine_finding` (moves the recorded file only if its SHA-256 still matches; the never-touch list applies), `vault` (list), `vault_restore`/`vault_delete` and `trust_finding` (administrator CLI, from the app through a UAC prompt), daily counters and the scan history in `status`. | av-service tests: a detection creates one finding with the engine's breakdown; paging, bounds and eviction; `quarantine_finding` refuses a changed file and a never-touch path; the agent role cannot restore, delete or trust; every verb has an authorization-table test and a `ipc_*` fuzz/round-trip test. |
| E3 | **Scan jobs.** `scan_start` (quick: the client user's Downloads, Desktop and temp folder; full: fixed drives; folder: an absolute path), `scan_status`, `scan_control` (pause, resume, stop). One job at a time; files are opened while impersonating the requesting user (Windows), so a scan never reveals what the user cannot read; pre-count, then scan with live counters, the current inner path and the attention list (suspicious, malicious, not scanned; never clean files). | Linux (development transport, no impersonation): a folder with EICAR, an unreadable file and an encrypted zip gives the right counters and attention list; pause/stop; a second start is refused. Windows CI: a folder the client cannot read is refused/skipped under impersonation. |
| E4 | **The desktop app.** Separate Cargo workspace `ui/` (own lock file, `deny.toml`, audit configuration, CI job; Windows target only for Tauri), crates `av-desktop-model` (platform-independent view models: number, date and duration formats, the decision line geometry, protection rows, copy) and `av-desktop` (Tauri shell, commands that call the IPC, tray, alert window). Front end: hand-written HTML/CSS/JS, no npm, no framework, strict CSP, DOM built with `textContent` only. | `av-desktop-model` tests on Linux and Windows; a source check that the web files never use `innerHTML`/`eval`-like sinks; Windows CI builds the app; a WebView smoke test drives each screen against a scripted service. |
| E5 | **Screens and states.** All drawn screens plus the derived ones (Findings list, Event log, first run, service unreachable); the alert opens for each new Malicious finding; the tray popup; settings apply through the elevated CLI (D-303 path); About shows the licence and the source link. | Screenshot steps in `ui-screens.yml` for every screen (public repository only); Windows tests for the alert trigger and the settings path. |
| E6 | **Close.** Threat model rows, COVERAGE (no change), ARCHITECTURE, README, CLAUDE.md, handoff, "CI requested". | Full CI green (run by the coordinator). |

### WP F — command-line features in the desktop app (added after the phase closed; D-313…, T-414…)

Gap analysis of `av-cli` against the app (D-317): the protection rows already showed real-time,
guard and behaviour, memory scanning and pre-execution checks. Missing for a home user and
brought in through new service verbs (the service runs as SYSTEM and reads what the app cannot):

| Sub-WP | Content | Acceptance (how it is tested) | State |
|---|---|---|---|
| F1 | `posture` (D-313): network exposure, the script scanning provider, Secure Boot; Overview rows (script scanning running / not registered, exposed network services); Protection page sections. | av-ipc round trip and authorization; av-service `machine` unit tests (exposure mapping, script and Secure Boot states) and `tests/machine.rs` (every group answered, nothing unknown reads as fine); model tests (`machine::sections`, `view::protection` with posture). | done |
| F2 | `verify_log` (D-314) and "Verify log" in the Event log. | `tests/machine.rs`: intact log verifies; a removed record is found, sealed and alarmed; watchdog refused; model `log_verdict`. | done |
| F3 | `boot_status` / `boot_baseline` (D-315), `av-cli service boot-baseline`; Boot records block with "Take baseline" (UAC). | `machine` unit test on a GPT image: no baseline, baseline round trip, changed boot code is critical, replaced baseline, tampered baseline critical; unreadable disk; authorization (administrator CLI only); model `boot`. | done |
| F4 | `shadow_copies` (D-316); Recovery block (read-only; restore through Previous Versions or `av-cli recover`). | CIM time conversion and ordering unit tests; `tests/machine.rs` (list or the reason); model `shadows`. | done |
| F5 | Screenshot step `19-app-protection` in `ui-screens.yml`; docs. | Screenshot run (public repository). | waiting for the run |

### WP F2 — the rest of the command line in the app (D-318…D-322, T-419…T-426)

| Sub-WP | Content | Acceptance (how it is tested) | State |
|---|---|---|---|
| F2a | Identify ransomware (folder) and analyse a capture (file) through `av-cli` run as the user (D-318). | Model tests (`tools::identify`, `tools::capture`); `picked_paths_never_read_as_options`. | done |
| F2b | Memory scan of one process: verb `scan_memory` into the service's memscan feed; process picker (D-319). | Linux end-to-end `an_app_request_scans_one_process_memory`; refusal test; authorization rows. | done |
| F2c | Restore from a shadow copy, deleted files list and extract through the elevated `av-cli` with typed, checked arguments; `recover undelete list --out` (D-320). | `every_argument_kind_is_checked`; `tests/recover.rs` (`--out`); `tools::deleted`; service unit test for the shadow device. | done |
| F2d | The service hosts the network monitor (component `network`, switch "Watch network connections", lists in `<data>/net-lists/`, `net.finding` records) (D-321). | `netmon` unit test; `the_network_monitor_is_a_switch_and_a_component`; model protection test. | done |
| F2e | Remote analysis: the user's endpoints and keys, consent with its notice, "Submit to sandbox" / "Ask AI analyst" on a finding (D-322). | `remote::config_text` and `consent_rows` tests; `keys_and_scopes_are_checked`. | done |

Still on the command line (D-321, D-322): TLS fingerprints from the packet capture (`net watch
--tls`) and containment of one process by hand (`net contain`).

## 2. Phase acceptance

1. An alarm written to the service's log appears as a notification in the user's session within
   one poll interval, with every attacker-controlled character escaped (WP A tests + WP B window
   test).
2. A flood of alarms cannot hide the icon's alarm state or flood the user (rate limit + summary).
3. A pipe squatter or a stopped service is shown, not silently ignored.
4. Settings change only through the service's `set_config` with administrator approval.
5. Full `ci.yml` green.

## 3. Threat-model questions

Answered in `docs/THREAT_MODEL.md` (T-400…; this phase numbers its threats from T-400, D-300) when WP B lands.

## Handoff

**2026-12-02, phase closed.**

- Done: WP A–E; full `ci.yml` run 46780726648 on 2ffd469 green (every job; soak skipped by
  design); screenshot run 46751698385 captured every screen. `docs/sessions/B-status.md` says
  HAZIR.
- Next: integration into `dev`/`main` and the final audit (D-95) by the coordinator, from tree
  2ffd469 (this commit changes only documentation).
- Open problems: the click-opened tray popup's dismissal on focus loss (D-312 (1)) needs one
  manual check on a Windows desktop; the WebView screens are checked by the screenshot workflow,
  not by automated tests.
- Last audited commit: unchanged (Phase 12 not audited).

**2026-12-01, after the screenshot fixes (D-311, D-312).**

- Done: after the first screenshot run, one dark theme regardless of the system colour scheme,
  DOS-form paths in every view model (`view::display_path`; actions keep ids), complete captures
  in `ui-screens.yml` (windows found by width among the app's visible windows, a missing screen
  fails the step), `av-desktop --popup` (D-311); the tray popup no longer closes on the focus
  change of its own start (D-312; the cause was traced in the tauri-runtime-wry/wry sources by
  the escalation `.claude/escalations/2026-12-01-tray-popup-capture.md`). Screenshot run
  46751698385 on b252fd4 captured every screen. Full CI 46741769381 on 7ae08b1 was green; the
  run on b252fd4 failed only in a service watchdog test fixed on `dev` (D-274), now merged.
- Next: merge `dev` once more when the coordinator says (service guard fix), then the single
  full CI run on that tip; on green, HAZIR in `docs/sessions/B-status.md`.
- Open problems: the click-opened popup's dismissal on focus loss (D-312 (1)) is checked only by
  reading the dependency sources; it needs one manual check on a Windows desktop.
- Last audited commit: unchanged (Phase 12 not audited).

**2026-12-01, after WP E (E1–E5; E6 documentation done).**

- Done: E1 `av_core::explain` and explained worker reports (D-307); E2/E3 findings store,
  vault, trust, activity, switches and scan jobs with impersonation in the service, the matching
  `av-ipc` verbs and `av-cli service vault-restore|vault-delete|trust|set-switch` (D-307..D-309,
  T-406..T-413); E4/E5 the `ui/` workspace: `av-desktop-model` (formats, view models, decision
  line, AV mark and icons, web-source guard) and `av-desktop` (Tauri 2 shell, tray popup, alert,
  every screen, `--route`, `--background`), installer start and service admission (D-305,
  D-306, D-310); CI job `desktop`, `ui` steps in the Linux/deny/audit jobs, screenshot steps in
  `ui-screens.yml`; the `web-ui-safety` skill and the audit script's `ui` section.
- Verified locally: main workspace fmt, clippy (Linux and the Windows target), tests of the
  touched crates, `cargo deny`/`cargo audit`/MSRV; `ui`: model tests and source guard on Linux,
  Windows-target clippy of the Tauri shell, `cargo deny`/`cargo audit`, `node --check`.
- Next: the full CI run in the public repository (the `desktop` job builds and tests the Tauri
  shell on Windows for the first time) and the screenshot run; then HAZIR.
- Open problems: the Tauri shell's Windows tests cover argument checks, routes and the
  unreachable state; the WebView screens themselves are checked only through the screenshot
  workflow (a viewing aid, not a test), because a CI desktop gives no reliable WebView
  automation. The app's windows were never run on a real desktop yet.
- Last audited commit: unchanged (Phase 12 not audited).


**2026-12-01, after WP C (phase-close pending the full CI run).**

- Done: WP A (`av-agent::ui`, `fetch_status`, D-300, D-301), WP B (`av-tray`, `av-agent::tray`,
  installer `Run` value, D-302, T-400…T-405), WP C (`av-agent::settings`, `settings_win`,
  `av-tray --settings`, `av-cli service set-config -`, D-303), WP D documentation (README,
  ARCHITECTURE, CLAUDE.md crate row, THREAT_MODEL §3.41; COVERAGE unchanged: no detection
  change).
- Verified locally: Linux fmt, workspace clippy, `av-agent`/`av-cli` tests, Windows-target
  clippy and rustdoc for `av-agent`, `av-service`, `av-cli`; the fuzz target type-checks.
  The Windows-only tests (tray window and channel, settings window, `Run` value) run on CI.
- Next: the full `ci.yml` run on `phase12`; on green, `docs/sessions/B-status.md` says HAZIR.
  The coordinator merges and runs the D-95 audit (this phase is not audited yet).
- Open problems: none known. Not covered by automated tests: the shell calls themselves
  (`Shell_NotifyIconW` add/modify/balloon, `TrackPopupMenu`, `ShellExecuteExW` "runas"), because
  a CI desktop does not guarantee a notification area or a UAC prompt; they are thin wrappers
  around the tested model and are type-checked by the Windows build.
- Last audited commit: unchanged (see CLAUDE.md §5; Phase 12 not audited).
