# Phase 9.5 — Service integration plan (draft)

Status: **draft**, revised after an independent design review against the code. Re-read and
refresh it against the code and decisions immediately before it starts (CLAUDE.md §5).
Prerequisite: the fixes of the audit after Phases 8–11 (including one interpreter list and one
response policy).

## 0. Why this phase exists

The audit of the integrated tree (D-95, base 585f9aa) found that `av-service` runs only file
real-time scanning. The ransomware guard and behaviour engine (`av-ransom::guard::Guard`, which
drives the `av-behavior` engine), the memory-scanner feed and the minifilter dispatcher
(`av-driver-client`) exist only as foreground `av-cli` commands (`guard run`, `behave`,
`memscan`, `driver listen`). An installed service therefore protects files only, and Phase 10 §6
step 5 (handle protection with the service) cannot be tested. This phase moves the existing,
tested components under the service's supervision, logging, response policy and
self-protection. No new detection logic.

The libraries were built for foreground runs, so the phase starts with a package of library
changes (WP 0) before anything is wired in.

## 1. Work packages (in order)

| WP | Content | Acceptance |
|---|---|---|
| 0 | **Library changes.** (a) `av-behavior`: an idle/tick callback from the ETW pump at least once a second (also fixes an existing bug: on Windows `guard run` never calls `Guard::tick`, so deferred rollbacks only move when the next event arrives); the session name from the configuration (a service-only name; the CLI never stops it). (b) `av-ransom`: the `Guard` built and owned on one thread (it is not `Send` on Windows: `NetworkBlock` holds raw handles) with a compile-time check in the Windows type-check; retention for weeks of running (`activities`, `files`, `by_path` caps with eviction; journal compaction while running); canary list persisted and reconciled at start; a behaviour-only mode (no protected folders); `Guard::external(subject, signals, memory_finding)` for results from other components; the quarantine store injected (one store with the service's); the judge with a short deadline and a SHA-256 cache prefetched when a subject becomes Suspicious (timeout = untrusted, Warning). (c) `av-worker`: a `Match { id, label, data }` request (YARA only, per-request deadline) with the `worker_proto` fuzz target extended. (d) `ServiceCore::scan_bytes`: a judge path without side effects (no `respond`, no real-time counters). | Linux tests for each item: ticks ≥ 1/s; 2 M synthetic activities stay within caps and a recent conviction still rolls back; leaked canaries cleaned at the next start; `external` memory signals cancel softening; a hung `Match` is killed at its own deadline; `scan_bytes` writes no detection record. Windows CI: existing behave/guard/ransom acceptance stays green. |
| M | **Audit MINOR findings (D-256).** The MINOR findings of both audits listed in D-256 as "fixed in WP M", each with a test where testable; done first, in small commits, before WP 0. | Each item closed or moved to a recorded deferral; Linux checks green; Windows CI with the phase. |
| 1 | **Component registry in `ServiceCore`.** Per component: state (starting, running, degraded with reason, disabled), its own progress counter and stall limit; the heartbeat advances only when every enabled component made progress (generalises the monitor stall check); panics and errors restart the component with doubling, capped back-off (`component.restarted` record). | A stalled component stops heartbeat progress and shows degraded; a panicking one restarts with back-off; `av-cli service status` lists the components. |
| A | **Guard in the service.** The ETW thread feeds a bounded channel (full channel = counted `Lost`); one protection-hub thread owns the `Guard` and takes events, ticks, memscan results, external detections and control messages. A session stopped from outside is a `tamper.etw` alarm and the sensor restarts without restarting the `Guard`. The baseline runs on the component thread after the sensor started and counts as progress (SCM start timeout, watchdog). `GuardRecord`s map to log records within the `av-tlog` field budget: one summary record plus capped per-action records, full detail in the guard journal linked by an incident id; kinds `guard.started`, `behavior.alert`, `guard.indicator`, `guard.response`, `guard.rollback`, `guard.warning`; the per-kind rate limit never suppresses a response or rollback. `av-cli guard run` refuses while the service guard runs. | Linux, scripted sensor + real child processes writing into a protected tempdir: passive config → chain-verified indicator/response records, processes alive; opt-in config → processes stopped, files restored byte for byte; a sensor error restarts with the guard state kept; shutdown removes canaries. Windows CI, installed service with `[guard]`: the `av-sim` ransomware simulator stopped and rolled back by the service; `guard run` refuses; `logman stop <session> -ets` → `tamper.etw` and the sensor restarts. |
| B | **Memory-scanner feed.** Triggered on **Suspicious** (so the result can still affect the response), PID and creation time verified before reading; regions read by the service, matched by a dedicated, budgeted worker through `Match`; results go to the guard through `external` and to the log (`memscan.finding` without memory contents). Region heuristics and the main-image check parse hostile bytes in the SYSTEM process: an accepted, recorded exception (both are fuzzed and deny indexing). | Linux: an `av-sim mem-decrypt` child + a scripted Suspicious alert → memscan finding Alarm and `memory_finding` in the guard facts; budget exhaustion → `memscan.skipped` with a count; worker crash → partial + Warning (never clean); wrong start time → skip. Windows CI: the same under the installed service. |
| C | **Driver dispatcher in the service.** A dedicated pre-warmed pool that never cold-starts on a dispatcher thread; a shared verdict cache (volume serial + file ID + change stamp + definitions fingerprint) so real-time results answer most execute requests; an exec fast profile (hash, signer, YARA, ML; no emulation or archives) with the deep scan continuing as a late result into `respond` and the guard; the service's own worker PIDs answered Allow at once; the opened file's `FileIdInformation` compared with the request (mismatch → Allow + Warning, T-263); reconnect with back-off and PID registration after every reconnect; latency percentiles in `status`; enforce and `block_suspicious` off by default. PID protection covers the service, the watchdog and the agents only (the driver table has 16 slots); a stalled service terminates itself instead of being killed by the watchdog (the watchdog loses `PROCESS_TERMINATE` once the service is protected). | Linux, `MockPort`: EICAR blocked in enforce, allowed in audit, with a record; file-ID mismatch → Allow + Warning; own worker PID → immediate Allow; 100 requests against a cold pool all answered before the deadline; reconnect re-registers PIDs. Windows CI `driver-load` (after `acceptance.ps1`, the port admits one client): the installed service connects in enforce, the listed copy is denied and the unchanged copy runs, `taskkill /f` of the service is denied, an authorised stop → `no_client` and audit, the self-termination path is exercised. Amends D-223. |
| D | **Control.** One `set_config` verb: the service validates, writes, re-baselines the protected config item to the new digest, writes `config.changed` and restarts the affected component (the config file is otherwise immutable while the service runs and watched by the integrity monitor). `Request`/`ServiceStatus` are closed schemas, so `av-ipc`, the authorization table, `av-cli` and `av-agent` change together. Phase 12 settings use this verb. | Non-admin call denied with an alarm; an admin change leaves no `tamper.config` while a manual edit still raises it; component restarted with the new values. |
| E | **Phase acceptance.** WP A, B and C Windows checks in one full `ci.yml` run. | Green. |

Out of scope: new rules or detections, kernel changes, the UI (Phase 12), the network sub-phase.

## 2. Decisions to record when the phase starts

1. ETW session name, CLI behaviour while the service runs, external-stop handling, sensor restart
   without restarting the guard.
2. Hub/inbox threading model, how the `Guard` is confined to its thread, channel size and what
   counts as lost.
3. Mapping of the service's `Policy` mode to the guard opt-ins (passive first): proposal —
   `Policy` allows suspend and rollback (reversible); terminate, image quarantine and the WFP
   block stay explicit opt-ins; rate limits on automatic responses.
4. One quarantine store.
5. Record kinds, severities, field budget and incident IDs for guard records.
6. Guard retention for a long-running service; where baseline and backups live and their quota —
   they copy users' documents into the SYSTEM data directory (privacy statement); which profiles
   are protected and what happens with new profiles.
7. The memscan parsing exception, the new worker request and the budgets.
8. Driver: separate pool, fast profile with a late deep scan, shared verdict cache, own-worker
   exemption, file-ID check, enforce off by default.
9. PID protection scope and the stalled-service self-termination.
10. Run-time configuration changes versus the integrity monitor.
11. Worker pool caps and priorities (driver > judge > memscan > real-time), memory per worker.
12. Behaviour rules compiled in versus delivered with the definitions, and what an update does to
    the guard.
13. Start-up and shutdown ordering (dispatcher first so the driver fails open, then
    `Guard::finish` within the SCM wait hints and preshutdown).
14. CI: D-223 amended; job order around the single port connection.

## 3. Threat-model questions (to fill in `docs/THREAT_MODEL.md`)

- Bypass: events lost while the sensor restarts; another administrator process taking the driver
  port before the service (T-264); guard disabled through configuration (integrity monitor,
  `set_config` only).
- Weaponize: crafted events or files that make the service stop or roll back innocent processes
  (the guard's protections, response rate limits); a flood of execute requests to force
  fail-open (counted, D-202).
- Failure: ETW session limits, worker pool exhaustion, dispatcher deadline misses, baseline
  copying exhausting disk (quota).
- Blind spot: an administrator stopping the service (narrowed by Phase 10 handle protection);
  memory never mapped as an image; processes started while the service restarts.

## 4. Roadmap order after this phase

Phase 9.5 → Phase 10 VM acceptance (maintainer, can run in parallel once WP C is in) → Phase 12
(UI: native tray in `av-agent` — `tray-icon` + `muda`, WinRT toasts, a small Win32 settings
dialog; not Tauri, because the UI renders attacker-controlled strings and WebView2 adds an
HTML/JS injection class and a large supply chain; needs a decision since the brief names Tauri)
→ the D-95 audit (three phases) → the network sub-phase (new detection logic that benefits from
both the service host and the UI).

## Handoff (2026-12-01, before Phase 9.5 starts)

- **Work done:** Phases 8, 9 and 11 are done on the integrated tree; Phases 6.5–11 are audited
  (`docs/audits/2026-11-30-phase8-11.md`, `docs/audits/2026-12-01-phase6_5-7.md`); all CRITICAL and
  IMPORTANT findings are fixed (D-224..D-254). Windows CI run 68 is green on all 9 jobs, including
  the driver load and acceptance job (D-223) and the UPX emulation acceptance with the ML models.
  The working rules ("KESİN KURALLAR" in `CLAUDE.md`) and the agent permissions in
  `.claude/settings.json` were tightened.
- **Next work:** Phase 9.5 as planned above, starting with WP 0, once the maintainer gives the
  go-ahead; refresh this plan against the code first (CLAUDE.md §5).
- **Open problems:** M-2 of the Phase 6.5/7 audit (whether the infector finder requires an
  executable last section) awaits a maintainer decision; Phase 10 §6 steps 5–6 (handle protection
  with the service, Driver Verifier, one-hour run) remain; the MINOR lists of both audit reports
  await the maintainer.
- **Last audited commit:** 183b58f (Phases 6.5 and 7); 41eaaae (Phases 8–11).

### Progress (WP M)

- WP M done on Linux (D-258; commits b1e9f3c, b7cb7fd, 60221d2 and the fuzz lock); full
  `ci.yml` run 70 on OpenAV `golden/driver-load` is the Windows check. Deferred items of D-258
  are assigned to WP 1 (M-06, M-42), WP A (M-15), WP C (M-26) and WP D (alarms across rotation).

### Progress (WP 0)

- (a) `run_etw_sensor_ticking` calls a tick at least once a second; `guard run` on Windows
  ticks the guard (312ee4f). The session name was already configurable
  (`EtwConfig::session_name`); the service sets its own in WP A.
- (d) `ServiceCore::scan_bytes`, the judge path without side effects (10a6b66).
- (c) worker `Match` request: YARA alone over a chunk, own deadline, `MatchReport`,
  `WorkerPool::match_bytes`, fuzz target extended (b76c5e0).
- CI run 70 (WP M tree): Linux failed `killed_and_frozen_services_are_restarted_with_an_alarm`;
  fixed by recording a resent watchdog alarm once (D-259, 963f83c).
- (b) the guard for the service: thread confinement check, retention caps and running journal
  compaction, persisted canaries, behaviour-only mode, `Guard::external`, injected quarantine
  store, judge deadline and cache (D-260, T-308, T-309).
- WP 0 tree: local checks all green; full `ci.yml` run 71 dispatched (bbf81c0 on OpenAV
  `golden/driver-load`).

### Progress (WP 1)

- Component registry, `ServiceCore::supervise` with back-off, monitor component, heartbeat
  gating, `service status` listing; M-42 (sensors armed before `realtime.started`, through
  `av_rt::Readiness`) and M-06 (data-directory owner) closed (D-261, T-310).

### Progress (WP A)

- The guard and behaviour engine in the service (`av-service::guard`), M-15 fixed, `[guard]`
  configuration and installer `--protect`, `guard run` refusal, Linux acceptance
  (`tests/guard.rs`: passive, policy with byte-for-byte restore, sensor restart, canaries) and
  the Windows acceptance test `windows_guard` with its CI step (D-262, T-311, T-312).

### Progress (WP B)

- The memory-scanner feed (`av-service::memscan`), `ServiceCore::match_bytes` with a
  dedicated pool, `guard.response` with `memory_finding`, Linux tests `tests/memscan.rs`
  (finding to the guard, budget, failing worker, wrong creation time), `av-sim ransom-sim
  --memory-payload` and the memory checks in the Windows guard acceptance (D-263, T-313).
- CI run 72 (WP 1 + A + B tree) dispatched.

### Progress (WP C)

- Exec profile (`av-worker serve --profile exec`), warm pools with known pids
  (`WorkerPool::warm`, `scan_idle`, `owns`), the dispatcher in the service
  (`av-service::driver`), `[driver]` configuration and installer flags, driver line in
  `service status`, Linux tests `tests/driver.rs`, `driver/vm/service-acceptance.ps1` in the
  `driver-load` CI job (D-265, T-314). M-26 stays deferred (kernel change).
- Full CI of the WP C tree: run on `dev` in the development repository (with the CI changes of
  D-266).

### Progress (WP D)

- `set_config` (IPC verb, `av-cli service set-config`), configuration snapshot and counter,
  integrity re-baseline under one lock, all configurable components supervised and restarted
  on a change (real-time included), `Alarms.gap` with agent and CLI reporting (D-267).
- Parallel work: Phase 12 (session B, branch `phase12`) and the network sub-phase (session C,
  branch `net`) run in their own sessions from `dev`; status in `docs/sessions/`.
- Next: WP E (phase acceptance: one green full CI of the WP A–D tree), then the rest of
  Phase 10 (§6 steps 5–6).


### Progress (WP E) — phase acceptance

- Windows CI found, and the phase fixed, four service-level issues before acceptance:
  - the service guard acceptance's workload was shorter than the sensor's delivery delay
    (D-273);
  - a watchdog alarm resent after a restart was recorded twice (D-274);
  - a file held open by a suspended convicted process was never rolled back (D-275);
  - an operation a suspended process completed after the stop was missed (D-276).
- **Accepted:** full `ci.yml` run 46780383452 (public repository, tree of `dev` 11155c7, with
  the one-hour soak) is green in every job.

## Handoff (2026-12-02, Phase 9.5 done)

- **Done:** WP M, 0, 1, A, B, C, D, E. The service hosts the ransomware guard with the
  behaviour engine, the memory-scan feed and the minifilter dispatcher. Components are
  supervised and restart with back-off. The configuration changes over IPC (`set_config`). The
  driver's acceptance with the installed service runs in CI (D-259..D-276, T-308..T-315).
- **Next:** integration of `dev` with the Phase 12 branch and the network sub-phase, then one
  independent final audit over Phases 9.5, 10, 12 and the network sub-phase (D-95), then the
  merge to `main`.
- **Open problems:**
  - M-26 stays deferred (kernel change, D-268).
  - The `fable-solver` limit of this phase (two calls) was used for D-273 and D-275.
- **Last audited commit:** unchanged; Phase 9.5 is not audited yet (see CLAUDE.md §5).
