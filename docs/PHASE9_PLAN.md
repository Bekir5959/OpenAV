# Phase 9 Plan — Service, watchdog, self-protection, signed updates, tamper-evident log

> Acceptance (`docs/PROJECT_BRIEF.md` §8): **tamper tests raise alarms.** Every protected item —
> definitions and models, the update manifest and update state, the event log, the service
> binaries and configuration, the service itself (stop, kill) and the IPC channel (client
> impersonation, pipe squatting) — is tampered with by an automated test, and each time an alarm
> record must appear in the tamper-evident log. Linux-runnable wherever the mechanism exists there;
> the Windows service/SCM parts run as a blocking step on the Windows CI runner.
>
> Inputs: brief §3 (process model), §6 (attacks on the AV: termination, settings abuse, parser
> bugs, update takeover, fake IPC client, log deletion, bad content updates), §8; `docs/ARCHITECTURE.md`
> §2 (service, per-session agent, low-privilege worker in AppContainer + job object, ACL'd named
> pipe with client verification), §7 (storage layout); `docs/CRYPTO_POLICY.md` (binding: Ed25519
> `verify_strict`, SHA-256, OS CSPRNG); `docs/PRIVACY.md` (nothing leaves the device);
> `docs/PLAN_ADDENDUM_PROTECTION.md` P-6 and `docs/PLAN_ADDENDUM_VIRUSKOV.md` V-1 (b) (P-VK-1:
> trust softens the response, never the detection); decisions D-41 (d) (the volume-wide sensor
> belongs to the service), D-71, D-100, D-101 (passive mode stays the default until the P-VK-1
> policy is in place), D-124 / D-72 (signature slots in model and hash-database files), D-130..D-132
> (models and thresholds compiled in; the update channel delivers them together).

## 0. Refresh (2026-11-30, against the code after Phase 7 WP D)

- **What exists.** `av-service`, `av-agent`, `av-ipc`, `av-update`, `av-worker` and `av-sandbox`
  are empty skeletons. `av-quarantine` has an *unkeyed* hash-chained JSON Lines audit log with no
  anchor (its own documentation leaves anchoring to this phase). `av-fs` provides no-follow opens,
  private directories (`SafeDir::make_private`) and handle-based deletes. `av-rt` is an
  engine-independent pipeline; `av-cli watch` wires it to inotify (Linux) or
  `ReadDirectoryChangesW` + device arrival (Windows) and scans in-process with the full engine.
  `av-scan` already starts its helper programs (`av-rar-worker`, `av-emu-worker`) through launcher
  seams reserved for this phase. No Ed25519 implementation is in the dependency tree.
- **Parallel work.** Phase 8 (other worktree) adds `av_core::plan_response` for process responses
  and `av-cli guard`; Phase 11 adds `av-llm`. This phase therefore keeps its response policy inside
  `av-service` (WP H) and its `av-cli` changes in one new module, so the merge stays mechanical.
- **Honest limits up front.** Without the Phase 10 driver there is no handle protection
  (`ObRegisterCallbacks`), no PPL and no pre-operation blocking: a local administrator (or SYSTEM
  code) can stop, kill, patch or unregister everything this phase builds. User-mode
  self-protection here means **detect and raise alarms, make tampering evident, recover what can be
  recovered (restart, last-known-good definitions)** — never "cannot be tampered with".

## 1. Work packages

| WP | What | Crate(s) |
|---|---|---|
| A | **Tamper-evident log**: JSON Lines records with a sequence number, a SHA-256 hash chain and an HMAC-SHA256 per record under a per-installation key; a separately written, MAC'd **anchor** (head sequence + hash) so tail truncation, gaps, rewrites and reordering are detected; segments: a damaged log is sealed and a new segment starts with the alarm; **never-silent write failures** (error returned, counted, reported in the next record and through a fallback channel — Windows Application event log, stderr elsewhere); strict bounded verifier; fuzz target | new `av-tlog` |
| B | **Signed update channel**: own bounded binary manifest (channel, release counter, issue/expiry time, optional next keyset, per-artefact kind/name/length/SHA-256), Ed25519 `verify_strict` signatures over a domain-separated body, compiled-in root keyset (threshold), **key rotation** by a cross-signed next keyset, **anti-rollback** (release counter and keyset version only increase; state MAC'd and cross-checked against the log), **validity window** (expiry, maximum lifetime, not-before with clock skew; an expired installed set raises a "stale definitions" alarm — freeze attack), artefact validation before use (rule compile, hash-DB/model loaders), **verify everything, then atomic switch** with the old set intact on failure and kept as last-known-good; `UpdateSource` trait with a local-directory source only (no network code, PRIVACY.md); release tool (`openav-release`: key generation, manifest building and signing — private keys never in the repository); fuzz target | `av-update` |
| C | **ACL'd IPC**: length-prefixed frames with a bounded JSON message schema (version, request/response enums), pure authorization policy (verb × client class), Windows named-pipe server/client (protected SDDL, remote clients rejected, first-instance flag against squatting, client verification by process image path + image hash + token: user SID, elevation/Administrators, session) and a Unix-socket development transport (peer credentials, `/proc/<pid>/exe`); the client verifies the server the same way; fuzz target | `av-ipc` |
| D | **Low-privilege parsing worker**: `av-worker` program speaking a bounded frame protocol (definitions identity at start, file bytes in, verdict summary out — never a path), building the engine from the active definition set; `av-sandbox` starts it in an **AppContainer** (no capabilities) with a **job object** (kill on close, memory and process limits, UI restrictions), an **explicit handle list** and process **mitigation policies**; the engine's own helper programs inherit the sandbox; Linux development backend = plain child process (not a security boundary, documented); fuzz target | `av-worker`, `av-sandbox` |
| E | **Service host + SCM**: platform-neutral `ServiceCore` (data layout, configuration, event log, alarms, IPC dispatch, definitions, status); Windows SCM integration with raw `windows-sys` (dispatcher, control handler, status reporting), install/uninstall (own service SID, failure actions = restart, hardened service DACL, private data directory), console mode on Linux for development and tests | `av-service` |
| F | **Watchdog and restart**: `av-service watchdog` (a second service on Windows) pings the service over IPC and requires *progress*, not just liveness (EDR-Freeze, T-01); dead or frozen → alarm + restart (SCM start on Windows, respawn of the supervised child in the development mode); the service checks the watchdog in turn; SCM failure actions as a second restart path; the watchdog's alarms are reported to the service log once it is reachable again | `av-service` |
| G | **User-mode self-protection**: integrity monitor over every protected item (binaries, configuration, active definition set re-verified against its signed manifest, update state, log chain and anchor, key file; on Windows also the SCM configuration and DACL of both services), periodic and on demand; unauthorised stop requests are refused and raise an alarm (a stop must be authorised over IPC by an administrator first); pipe squatting and rejected IPC clients raise alarms; written limits before the Phase 10 driver | `av-service`, `av-ipc` |
| H | **Default response policy (P-VK-1)**: pure `plan(verdict, facts)` in the service: Suspicious → alert; Malicious with decisive evidence → quarantine (reversible) unless trust softens it to *alert and ask*; trust never softens for interpreters/LOLBins, memory findings, listed signers or hash mismatches; process targets plan terminate/suspend for the Phase 8 executor; `response_planned` / `response_taken` / reason recorded for every detection; `passive` remains a configuration choice | `av-service` |
| I | **Real-time in the service**: the `av-rt` pipeline runs in the service with the platform sensors of `av-cli watch` (now public), scans through the worker pool (WP D), applies the response (WP H) and logs every detection; the engine identity follows the active definition set (cache invalidation on update) | `av-service`, `av-cli` (visibility only) |
| J | **Clients**: `av-cli service status | alarms | check | authorise-stop | update-apply`, `av-cli tlog verify`; `av-agent` (per-session) connects with server verification and relays alarms to its session (notifications UI stays Phase 12; HID timing stays deferred, §5) | `av-cli`, `av-agent` |
| K | **Acceptance**: tamper tests (below) on Linux in `cargo test`; Windows service/SCM tamper tests as an `#[ignore]`d integration test run by a new blocking CI step | `av-service`, CI |

### Order and dependencies

A, B, C, D are independent foundations → E (needs A, C) → F, G, H (need E; G also B) → I (needs D,
E, H) → J (needs C, E) → K (all). One commit per work package, each with its tests, fuzz targets
and documentation.

## 2. Tests and acceptance ("tamper tests raise alarms")

| Protected item | Tamper action (test) | Expected alarm (kind) | Where |
|---|---|---|---|
| Definitions | modify / delete / add a file in the active set | `tamper.definitions` | Linux + Windows |
| ML model in a set | flip a byte of a delivered model | `tamper.definitions` | Linux |
| Update manifest | edit, unsigned, wrong key, replay of an older counter, expired, cross-sign missing on rotation | `update.rejected` (+ `tamper.update_state` for a replay) | Linux |
| Update state | roll back / edit the state file | `tamper.update_state` | Linux |
| Event log | edit, delete, reorder, truncate a record; replace the anchor | `tamper.log` (new segment) | Linux |
| Configuration | edit the service configuration | `tamper.config` | Linux + Windows |
| Binaries | modify a binary in the install directory | `tamper.binary` | Linux + Windows |
| Key file | replace the log key | `tamper.key` | Linux |
| IPC | client from an unexpected image; privileged verb from an unprivileged client | `tamper.ipc_client` | Linux (+ Windows) |
| Pipe squatting | a pipe with the service's name exists before the service starts | `tamper.pipe_squat` | Windows |
| Service stop | unauthorised SCM stop | `tamper.stop_attempt` (service keeps running) | Windows |
| Service kill / freeze | kill the service process | `service.restarted` (watchdog) | Linux (supervised child) + Windows |
| Watchdog | stop the watchdog | `tamper.watchdog` (service restarts it) | Windows |
| SCM configuration | change the service's start type / image path | `tamper.service_config` | Windows |

Plus unit tests per module (format round trips, rejection of every malformed field, rotation and
rollback rules, authorization table, P-VK-1 table rows from the addendum), fuzz targets for every
new parser (`tlog_verify`, `update_manifest`, `ipc_frame`, `worker_proto`), and the real-time path:
EICAR written into a watched directory is scanned in the worker, logged and quarantined by the
default policy (Linux; Windows in the CI step).

## 3. Threat-model questions (written into THREAT_MODEL.md, T-206..T-230)

- **Evasion:** kill/suspend/freeze the service and the watchdog together; stop updates (freeze
  attack); deny the worker its resources so everything is "unscanned"; tamper while the monitor
  sleeps between checks and restore before the next check.
- **Weaponization:** privileged IPC verbs as a confused deputy (update apply from an attacker
  directory, authorised stop); a malicious update signed by a stolen key; a hostile manifest or
  worker response against the parsers; a planted binary next to the service; the log as a
  disk-filling vector.
- **Failure:** a bad but validly signed content update (validated before the switch, last-known-good
  kept); clock jumps (validity window, skew); log or state write failures (never silent); worker
  crash loops; restart storms.
- **Blind spots:** a local administrator or SYSTEM can do anything without the Phase 10 driver
  (stop the SCM services with a changed DACL, rewrite log + anchor + key consistently, unregister);
  Linux backends are development tools, not a security boundary; the watchdog and the service share
  one failure domain on the same machine.

## 4. Needs the maintainer's go-ahead

- **Installing services** happens only on the Windows CI runner (blocking step) or in the test VM,
  never on a development machine (CLAUDE.md §5); the installer is a command (`av-service install`),
  not something any test runs outside that step.
- **The release signing key.** The compiled-in root keyset ships **empty**: until the maintainer
  generates the release key offline with `openav-release keygen` and commits only its public key,
  every update is refused ("no trusted update key"), and the service runs on the compiled-in
  definitions. Tests generate their own keys at run time.
- Making the P-VK-1 policy the service default (automatic, reversible quarantine on decisive
  evidence) ends passive mode for the service (D-101); `av-cli` stays passive.

## 5. Deferred (with reasons)

- HID keystroke-timing (BadUSB) and clipboard monitoring in `av-agent` (P-4): independent sensors
  with their own false-positive research; the agent's IPC and session plumbing land here, the
  sensors after Phase 9.
- Network transport for updates: no network code without a privacy decision (PRIVACY.md); the
  `UpdateSource` trait is the seam.
- Executing process responses (suspend/terminate) from the service: Phase 8's executor; the service
  plans and records them.
- Kernel-side protection (handle stripping, PPL, ELAM): Phase 10 (P-1).

## 6. Status

Work in progress; see the per-WP sections appended below as each work package lands.

- **WP A** (tamper-evident log `av-tlog`, D-161, D-162), **WP B** (signed update channel in
  `av-update`, D-163..D-167) and **WP C** (ACL'd IPC in `av-ipc`, D-168): done, each with its fuzz
  target (`tlog_verify`, `update_manifest`, `ipc_frame`).
- **WP D** (low-privilege parsing worker, D-169, D-170): done. `av-worker serve` builds the engine
  from the active definition set (the set's artefacts by kind; ML models replace the bundled ones
  only together with their thresholds) before it reads input and answers `Scan` frames with a
  bounded `WorkerReport`; `av_worker::client::WorkerPool` enforces one deadline per scan, replaces
  crashed, timed-out or lying workers and refuses workers with other definitions. `av-sandbox`
  starts it in an AppContainer + job object with a handle list and mitigations on Windows, as a
  plain child in its own process group elsewhere. Tests: protocol and report bounds, the real
  worker through the pool (compiled-in definitions, a delivered rule, a set that does not load),
  a hanging and a lying fake worker, helpers killed with their worker; on Windows an AppContainer
  child that can write only to its grant. Fuzz target `worker_proto`.
- **WP E** (service host + SCM, D-171): done. `ServiceCore` (data layout, configuration, event
  log, definition store with fallback, worker pool, IPC verbs, heartbeat) with `av-service run`
  (console) and, on Windows, `av-service service|install|uninstall` (SCM dispatcher and control
  handler, LocalSystem with service SID, restart failure actions, protected service DACL,
  Application event log fallback). Tests: start/restart with an intact continuing log, IPC
  status/ping/alarms with heartbeat progress, a signed update applied through the worker,
  unsigned and broken updates rejected, fallback to the last known good set.
- **WP F** (watchdog and restart, D-172): done. `av-service watchdog --supervise` (development)
  and the Windows `OpenAVWatchdog` service probe the service with a short deadline, require
  heartbeat progress, restart a killed, frozen or deadlocked service (SCM restart with a frozen
  instance terminated first on Windows) and deliver the queued `service.restarted` alarm into
  the service log; a stop on request (stop marker) is respected; the service restarts a stopped
  watchdog with `tamper.watchdog`. Tests: the decision table (progress, freeze, death, requested
  stop, bounded queue) and, on Linux, the real programs: SIGKILL and SIGSTOP of the supervised
  service each lead to a new service process and a `service.restarted` alarm in one intact log.
- **WP H** (default response policy P-VK-1, D-173): done. Pure `plan_file`/`plan_process` with
  the addendum's rows as unit tests; `ServiceCore::respond` quarantines on decisive evidence
  (refused when the file changed since the scan), softens to alert-and-ask for trusted files
  (never for interpreters, listed signers, hash mismatches), alerts otherwise or in `passive`
  mode, and records `detection.file` with `response_planned`/`response_taken`/`softened`.
  Integration tests cover each row with a real quarantine store.
- **WP I** (real-time in the service, D-174): done. The service runs the `av-rt` pipeline with
  the `av-cli watch` sensors (made public), reads each file through a no-follow handle, scans the
  bytes in the worker pool, responds by the policy and logs; the cache follows the definitions
  fingerprint; unscanned files, notices and volume findings are logged; the service's own
  directories are skipped. Tests (Linux): EICAR in a watched root (which contains the service's
  data directory) is quarantined and logged, a clean file is scanned without a record, and a
  rule delivered by a signed update reaches the real-time path.
- **WP G** (user-mode self-protection, D-176, D-177): done. `av-service::integrity` holds the
  protected items with their baselines (`ServiceCore::protect` is the registration API): every
  program of the installation and the worker (`tamper.binary`), the install directory against
  planted modules (`tamper.binary`, `appeared`), the configuration (`tamper.config`), the
  installation key compared with the in-memory key (`tamper.key`), the data directory's privacy
  (`tamper.data_dir`) and on Windows the SCM registration (configuration, failure actions, DACL)
  of the service and the watchdog (`tamper.service_config`); together with the existing log,
  definition-set and update-state checks it runs every `monitor_interval_secs` (new monitor
  loop) and on `check_integrity`. A damaged log also gets a `tamper.log` alarm. Stops need a
  one-shot administrator authorisation within 60 s (`tamper.stop_attempt` otherwise, the service
  keeps running); pipe squatting and rejected IPC clients were already alarms (WP E). Tests
  (`crates/av-service/tests/tamper.rs`, named after the tamper table): `tamper_definitions_modify_delete_add`,
  `tamper_ml_model_byte_flip`, `tamper_update_manifest_rejections`,
  `tamper_update_state_rollback_and_edit`, `tamper_event_log_edit_delete_reorder_truncate_anchor`,
  `tamper_configuration`, `tamper_binary_modified_and_planted`, `tamper_key_file_replaced`,
  `tamper_data_directory_exposed`, `tamper_ipc_client_unexpected_image`,
  `tamper_ipc_client_privileged_verb_from_agent`, `tamper_service_stop_unauthorised`,
  `the_monitor_loop_finds_tampering_without_a_request`; on Windows the SCM snapshot of a system
  service (`integrity::scm_win` unit test). For WP K's Windows step:
  `av_service::integrity::service_configuration(name)` returns the canonical snapshot, and the
  SCM stop/configuration rows go through `request_stop` and the `Service` check. Written limits:
  THREAT_MODEL T-221..T-225.
- **WP K** (acceptance, D-175): the tamper table is covered by named tests — Linux rows in
  `crates/av-service/tests/tamper.rs` (WP G), service kill/freeze in `tests/watchdog.rs`, and the
  Windows rows in `tests/windows_scm.rs`, run by the new blocking CI step "Service
  self-protection acceptance (SCM tamper tests)" (installs `OpenAV` + `OpenAVWatchdog` from a
  private directory, plays pipe squatting, IPC impersonation, unauthorised stop, watchdog stop,
  SCM configuration change, configuration edit, planted module and service kill, checks EICAR
  quarantined by the AppContainer worker, then authorises the stop and uninstalls). The phase is
  done when that step is green on the Windows runner (TESTING §24, §26).
- **WP J** (clients, D-178, D-179): done. `av-cli service status | alarms | check |
  authorise-stop | update-apply` (`av-cli::service`: endpoint and server resolution, the server
  image verified before any request, exit codes 0/1/3, JSON Lines `service_*` objects, pure
  escaped rendering) and `av-cli tlog verify` (offline: current segment against its anchor via
  `av_tlog::verify_log_dir`, rotated segments, sealed segments listed). `av-agent` relays new
  warning and alarm records to its session as lines (agent role, server verified before every
  poll, untrusted server and unreachable service reported once per interruption); notification
  UI and per-session start are Phase 12, HID/clipboard sensors stay deferred (§5). Tests
  (`crates/av-service/tests/clients.rs`, the real programs against an in-process service):
  `cli_service_status_alarms_check_stop_and_update`, `cli_refuses_an_unexpected_server`,
  `cli_privileged_verbs_need_the_cli_role`, `tlog_verify_reports_intact_tampered_and_sealed_segments`,
  `agent_relays_new_alarms_to_its_session`, `agent_reports_an_untrusted_server_and_sends_nothing`;
  unit tests in `av-cli::service`, `av-agent` and `av-tlog`; fuzz target `ipc_client_render`.
  Threat model T-226..T-230.

