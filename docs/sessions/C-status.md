# Session C status — network telemetry sub-phase

Plan: `docs/NETWORK_PLAN.md`. Branch: `net` (from `dev`). Decisions: D-400 onwards (D-400 explains
the numbering).

## Work done

- WP A — `av-net` crate: TLS ClientHello parser, JA3 / JA4 (client), DNS message parser; fuzz
  targets `net_tls_client_hello`, `net_dns_message` (D-402).

- WP B — `SignalSource::Network` (cap 60, not decisive), indicator lists (`av-net::intel`,
  `rules/net/`), network monitor (`av-net::monitor`); fuzz target `net_lists_parse`
  (D-401, D-403).

- WP C — `av-net::{packet, flow, pcap, analyze}`, `av-cli net pcap` and `net lists check`,
  `av-testkit::net` (generated ClientHellos, DNS, frames, pcap/pcapng); integration test
  `crates/av-cli/tests/net.rs`; fuzz targets `net_pcap_read`, `net_packet_decode` (D-404).

- WP D — `av-net::capture` (NDIS capture ETW session, fragment assembler), `av-cli net watch`
  with deferred 5-tuple attribution; Linux tests with scripted sensors, Windows acceptance test
  `crates/av-cli/tests/net_windows.rs` (CI step "Network telemetry acceptance"); fuzz target
  `net_ndis_fragments` (D-405). Windows acceptance not yet confirmed on CI.

- WP E — containment: `av-cli net contain --pid`, `net watch --contain` (WFP dynamic session
  of `av-ransom::netblock`, PID + creation-time checks, refusals); Linux tests, Windows
  acceptance tests in `net_windows.rs` (D-406).
- WP F — `av-net::exposure` and `av-cli net exposure` (SMBv1 server/client, RDP without NLA,
  SMB signing); Windows acceptance test in `net_windows.rs` (D-407).

- WP G — THREAT_MODEL §3.41 (T-450..T-457), COVERAGE, PRIVACY, ARCHITECTURE, THIRD_PARTY;
  handoff in `docs/NETWORK_PLAN.md`.

## In progress

- Nothing. The sub-phase is done.

## CI

- Focused Windows run 46692120286 (WP D tree): the live acceptance logic passed — DNS query,
  connection and JA4 findings attributed to the test process — but the test then deadlocked on
  its own records lock after the checks (test bug, fixed in the next commit); run cancelled.
- Full CI 46695580861: cancelled (tree superseded by the rebase onto `dev` with the runner disk
  fix, D-270).

- Full CI 46704071885 on `50eb2ea` (dispatched before the Actions-minutes notice; left running,
  not cancelled): audit, deny, MSRV, SBOM, driver build green at the time of writing; Linux,
  fuzz, Windows and driver-load jobs still running.

- Run 46704071885 (private, superseded) reached the network step: 4 of 5 acceptance tests
  passed on Windows (live watch with JA4 attribution, exposure, svchost refusal, probe helper);
  `contain_blocks_and_releases_a_process` failed — the block used the app id of an 8.3 short
  path and never matched (fixed at the source in `av-ransom::netblock`, D-408; first fix
  attempt).

- Public full CI 46732318778 on `07f8c44`: "Network telemetry acceptance" passed (containment
  fix D-408 confirmed on Windows); all other jobs green except the old service guard
  acceptance (coordinator's test, fixed by D-273).
- Public full CI 46750797512 on `40acd6f`: "Network telemetry acceptance" passed again; every
  finished job and step green (cancelled by the next dispatch).
- Public full CI 46766026543 on `f8f8ae9`: superseded by the next dispatch.
- **Acceptance: public full CI 46780978257 on `845161b` — green.** Every job passed, including
  "Network telemetry acceptance (ETW, NDIS capture, WFP containment, exposure)"; the driver soak
  is skipped by design.

## CI requested

- The tip of `net` with the D-408 fix and the merge of `dev` 11155c7 (the commit that adds this
  line; it supersedes the requests for `dd7503c`, `e12970d`, `07f8c44`/`2d6f3b8`, `40acd6f` and
  `f8f8ae9`) — full
  `ci.yml`, to be run by the coordinator in the public repository (D-271). The new step
  "Network telemetry acceptance (ETW, NDIS capture, WFP containment, exposure)" in the Windows
  job is this sub-phase's acceptance. Local checks: fmt, clippy (Linux and the Windows target)
  and `cargo test --workspace` passed on the 7a764ab merge; the 3783af6 merge only changes the
  test `crates/av-service/tests/windows_guard.rs` (fmt and clippy on both targets pass).
- Run 46704071885 in the private repository (sha 50eb2ea, before the merges) was left running,
  as asked; it is not the acceptance run for the final tree. Its driver-load job failed on the
  service-name collision fixed by D-272 (coordinator's Phase 10 work, not network code).

## Shared-file changes

- `Cargo.lock` — new workspace member `av-net` (no new third-party crate).
- `fuzz/Cargo.toml`, `fuzz/Cargo.lock` — `av-net` dependency and the `net_*` fuzz targets.
- `crates/av-core` — `SignalSource::Network` and its cap line in `Policy::default` plus one test
  (D-403).
- `crates/av-ransom/src/netblock.rs` — the WFP block expands 8.3 short paths before taking the
  app id (D-408; also fixes the guard's opt-in block).
- `crates/av-testkit` — new module `net` (test data builders; additive).
- `crates/av-cli` — new module `net.rs`, `Net` subcommand in `main.rs`, `av-net` dependency,
  test `tests/net.rs`.
- `.github/workflows/ci.yml` — one new step in the Windows job ("Network telemetry
  acceptance").
- `docs/THREAT_MODEL.md` (§3.41, T-450..T-457), `docs/COVERAGE.md` (TA0011 rows, T1210 row,
  summary line), `docs/PRIVACY.md` (network section), `docs/ARCHITECTURE.md` (`av-net` row),
  `THIRD_PARTY.md` (two specification rows), `rules/README.md` (one line).
- Not changed, for the coordinator: `CLAUDE.md` §3 crate table needs an `av-net` row and §1 a
  status sentence for the network sub-phase.
- `docs/DECISIONS.md` — new section "Network telemetry sub-phase" (D-400..).

## Notes for the integration

- The threat-model entries T-400..T-407 of this sub-phase are renumbered T-450..T-457 on the
  integration branch (D-278), because Phase 12 had already used T-400..T-413.
- The `av-net` rows in `CLAUDE.md` are added by the coordinator.

HAZIR
