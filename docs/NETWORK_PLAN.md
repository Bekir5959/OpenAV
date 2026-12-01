# Network telemetry sub-phase — plan

Scope: `docs/PLAN_ADDENDUM_PROTECTION.md` P-5 ("network telemetry sub-phase": JA3 / JA4-client,
DNS, CIDR lists; containment of a process through the Windows Filtering Platform as an opt-in
response; exposure checks such as SMBv1, reported passively), approved as an optional sub-phase by
D-50 (detect and report only; TLS interception rejected, P-HD-5), research H-25 in
`docs/PLAN_ADDENDUM_HYDRADRAGON.md` (JA3 and JA4 client only; the JA4+ family is under the FoxIO
licence and is not used, P-HD-10), the existing dynamic-session WFP block (`av-ransom::netblock`,
D-146) and `docs/PHASE9_5_PLAN.md` §4 (the network sub-phase follows the service integration).

Decisions of this sub-phase are numbered from **D-400** so that they cannot collide with the
decisions the parallel Phase 9.5 / 10 / 12 work appends (D-400 records this).

## 0. Ground rules

- **Passive first.** Network evidence produces `Signal`s with a new source `Network` that is
  capped at 60 and never decisive: network evidence alone reaches `Suspicious` at most, never
  `Malicious` (D-50 "detect and report only"). Nothing is blocked unless the operator asks for it
  (`net contain`, `net watch --contain`).
- **No content leaves the machine and no content is stored.** Packets are parsed in memory; only
  the derived facts (fingerprint, SNI, queried names, answer addresses, the 5-tuple) are reported.
  No payload bytes are logged, no capture file is written by OpenAV.
- **No TLS interception** (P-HD-5). JA3/JA4 come from the cleartext ClientHello only.
- **Every parser of untrusted bytes** (TLS records, DNS messages, pcap/pcapng files, link/IP/TCP/UDP
  headers, the indicator lists, the NDIS capture events) is bounded and has a fuzz target in
  `fuzz/`; crates that parse untrusted input deny `clippy::indexing_slicing`.
- **No new third-party dependencies**: MD5 (`md-5` 0.11) and SHA-256 (`sha2` 0.11) are already in
  the lock file; `windows-sys` is already used. No `tls-parser`, `ipnet` or `psl` (own small,
  fuzzed code instead; the public-suffix list is not needed for exact/suffix list matching).
- **Shared files** are changed only where unavoidable and listed in `docs/sessions/C-status.md`.

## 1. Work packages

### WP A — `av-net` crate: TLS ClientHello, JA3, JA4, DNS messages

- New crate `crates/av-net` (lib, AGPL). Modules:
  - `tls`: TLS record → handshake → ClientHello parser (legacy version, cipher suites, extensions
    with the values JA3/JA4 need: server name, supported groups, EC point formats, ALPN,
    supported versions, signature algorithms). Bounded: at most one ClientHello of at most
    16 KiB of handshake data across records; at most 512 ciphers, 128 extensions.
  - `fingerprint`: `ja3()` (string and MD5, GREASE ignored, legacy version) and `ja4()` (client
    `ja4` only, protocol `t`; spec `FoxIO-LLC/ja4` `technical_details/JA4.md`, BSD-3-Clause).
  - `dns`: DNS message parser (header, questions, answer A/AAAA/CNAME records) with compression
    pointers that may only point backwards, a hop limit and a 255-byte name limit.
- **Acceptance:** (1) the JA3 example from the JA3 specification
  (`769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0` →
  `ada70206e40642a3e4461f35503241d5`) and (2) the JA4 example of the JA4 specification (the
  Chrome ClientHello whose original-order raw form is published there; built byte by byte in
  the test with GREASE values added) → `t13d1516h2_8daaf6152771_e5627efa2ab1`; ALPN edge cases of
  the spec (non-alphanumeric, single character, empty); DNS: names with compression, loops
  rejected, truncated messages rejected. Fuzz targets `net_tls_client_hello`, `net_dns_message`.
- **Test:** `cargo test -p av-net`; `cargo +nightly fuzz build`.

### WP B — Indicator lists, the `Network` signal source and the network monitor

- `av-core`: `SignalSource::Network`, cap 60, never decisive (one enum variant and one cap line;
  shared-file change).
- `av-net::intel`: indicator list files `rules/net/*.txt`, one entry per line:
  `<kind> <value> <id> <score> [# comment]` with kinds `cidr` (IPv4/IPv6 prefix), `domain`
  (exact name), `domain-suffix` (the name and every subdomain), `ja3` (32 hex), `ja4`
  (`t13d1516h2_…` form); ids `NET-…`; score 1–60. Bounded loader (file size, entry count, line
  length), errors with line numbers. Matching: CIDR by masked lookups per prefix length
  (≤ 33 + 129 hash lookups per address), domains normalised (lower case, trailing dot) and walked
  label by label.
- `av-net::monitor`: `NetMonitor` takes attributed observations (`Connect`, `DnsQuery`,
  `DnsAnswer`, `TlsClientHello`, each with a process key or none) and returns `NetFinding`s with
  the matched indicator, the `Signal` and the process's current `Network` decision (`av_core::decide`).
  A finding is reported once per (process, indicator); state is bounded (processes, findings per
  process) and evictions are counted, never silent.
- `rules/net/`: the list format and the shipped lists. Third-party data is only shipped if its
  licence allows it and it is useful (D-401 records what is shipped and why).
- **Acceptance:** list parser accepts every documented form and rejects every malformed one with
  its line number; CIDR/domain/fingerprint matching tests (boundaries: /0, /32, /128, IPv4-mapped
  IPv6, suffix vs. look-alike `evil-example.com`); monitor: a listed C2 address reaches
  `Suspicious`, never `Malicious`, even with every indicator at once; per-process dedup.
  Fuzz target `net_lists_parse`.
- **Test:** `cargo test -p av-net -p av-core`.

### WP C — Offline analysis: pcap / pcapng, packet decoding, flows, `av-cli net pcap`

- `av-net::pcap`: classic pcap (both byte orders, µs/ns) and pcapng (SHB both byte orders, IDB,
  EPB, SPB; unknown blocks skipped) read from any `Read`, bounded (block ≤ 1 MiB, captured length
  ≤ 256 KiB, file and packet budgets).
- `av-net::packet`: Ethernet (+ up to two VLAN tags), Linux cooked v1, BSD loopback/null and raw
  IP link types; IPv4 (fragments counted and skipped), IPv6 (bounded extension-header walk),
  TCP and UDP.
- `av-net::flow`: TCP client-to-server reassembly of the first bytes of a flow (in-order segments
  only, at most 20 KiB per flow (a 16 KiB handshake plus record headers), at most 4,096
  flows, eviction counted) until a ClientHello is
  complete or the flow is not TLS; DNS over UDP 53 (queries and answers).
- `av-cli net pcap <file> [--lists DIR]`: JSON Lines (or human) records — one per TLS ClientHello
  (5-tuple, SNI, ALPN, JA3, JA4), DNS query/answer, indicator finding — and a summary with every
  counter (skipped fragments, evicted flows, malformed packets). Exit code 1 for a finding, 3 for
  an incomplete analysis.
- Test captures are **built at run time** by `av-testkit` (`net` module: Ethernet/IPv4/IPv6/TCP/UDP
  frames, pcap and pcapng writers); no captured traffic is committed.
- **Acceptance:** a generated pcap and a generated pcapng with a TLS ClientHello split over two
  TCP segments (with an out-of-order retransmission), a DNS query and answer, IPv6 and VLAN
  frames produce exactly the expected records, and with a test list the expected findings
  (`av-cli` integration test). Fuzz targets `net_pcap_read` (whole pipeline) and
  `net_packet_decode`.
- **Test:** `cargo test -p av-net -p av-cli --test net`.

### WP D — Live telemetry: `av-cli net watch`

- Connections and DNS queries come from the existing behaviour ETW sensor (`av_behavior`
  `NetworkConnect` / `DnsQuery` events, Kernel-Network and DNS-Client, already attributed to a
  process); no second connection sensor.
- Optional (`--tls`): ClientHellos and DNS answers from the in-box NDIS packet-capture ETW
  provider (`Microsoft-Windows-NDIS-PacketCapture`, event 1001 fragments) in an own real-time ETW
  session `OpenAV-Net-Capture`, parsed in memory by WP C's packet/flow code, attributed to a
  process by the 5-tuple of the ETW connect events. Bounded queue between the ETW callback and the
  parser; drops counted and reported. The session is stopped when the run ends.
- `av-cli net watch [--lists DIR] [--tls] [--for-secs N] [--format human|jsonl]`: records per
  finding (and per ClientHello/DNS fact with `--events`), summary with sensor counters. Passive.
- **Acceptance (Windows CI, blocking step):** with a test list containing a TEST-NET address and
  the JA4 of a hand-built ClientHello, the test process connects to the listed address and sends
  the hand-built ClientHello to an external TLS endpoint over a real adapter; `net watch --tls`
  reports a `Connect` finding and a `ja4` finding attributed to the test process's PID, both
  `Suspicious` at most. Linux: the same flow through a scripted sensor.
- **Test:** `cargo test -p av-cli --test net`; Windows CI `--ignored` test.

### WP E — Containment (opt-in WFP response)

- The dynamic-session WFP block of `av-ransom::netblock` (D-146) is reused as is (no second WFP
  implementation); `av-cli::net::contain_target` identifies the process by PID **and** creation
  time with `av_ransom::process::{key_of, inspect}` and checks it again right before the block.
  Refused targets: PID 0/4, this program and its ancestors, protected and critical processes
  (`inspect`), shared service hosts (`svchost.exe`, `dllhost.exe`, `taskhostw.exe`, …) and
  OpenAV's own programs — a block is per image, so it would cut unrelated services.
- `av-cli net contain --pid N [--for-secs S]`: blocks until the time is up or Ctrl-C, then the
  filters vanish with the session. `net watch --contain`: contains a process whose finding has a
  score ≥ 50 (list entries marked as high-confidence C2), once per image, with the same refusals.
- **Acceptance (Windows CI, blocking step):** a child process (a copy of a test helper) that can
  connect to the loopback RPC endpoint mapper before containment cannot while it is contained and
  can again after the session ends; refused targets are refused with a reason (unit tests on all
  platforms).
- **Test:** unit tests; Windows CI `--ignored` test.

### WP F — Exposure checks (passive)

- `av-net::exposure`: SMBv1 server (`LanmanServer\Parameters\SMB1`, the `srv`/`mrxsmb10` driver
  services' start type), SMBv1 client (`mrxsmb10` start type), Remote Desktop enabled without
  Network Level Authentication (`fDenyTSConnections` = 0 and `UserAuthentication` = 0), SMB server
  signing not required (`RequireSecuritySignature` = 0, Info). Pure evaluation of the registry
  values (unit-tested for every combination) plus a Windows reader.
- `av-cli net exposure [--format human|jsonl]`: one record per check (`exposed`, `not_exposed`,
  `unknown` with the reason); never changes a setting.
- **Acceptance:** evaluation tests; on the Windows CI runner every check returns a state (no
  `unknown` from a read failure) and the result matches `Get-SmbServerConfiguration` for SMB1.
- **Test:** `cargo test -p av-net`; Windows CI `--ignored` test.

### WP G — Documentation and closure

- `docs/THREAT_MODEL.md` (four questions per module), `docs/COVERAGE.md` (T1071, T1071.004,
  T1573, T1568, T1210, T1021.001/002 exposure), `docs/ARCHITECTURE.md` crate row, `THIRD_PARTY.md`
  (JA3 BSD-3 and JA4 BSD-3 specifications as ideas), `docs/PRIVACY.md` (what the capture sees),
  CI steps (WP D/E/F Windows tests, fuzz targets run by the existing fuzz job).
- **Acceptance:** local §4 commands pass; a full `ci.yml` run on the branch is green.

## 2. Out of scope (recorded)

- TLS interception and certificate inspection (P-HD-5); JA4+ (JA4S, JA4H, JA4X …: FoxIO licence).
- QUIC ClientHellos (encrypted with keys derived from the connection id; decrypting them is
  possible but is a QUIC parser of its own) — recorded as a blind spot.
- Hosting the network monitor in the service (`av-service` is being changed by Phase 9.5/10;
  the monitor is a library with a CLI host, like the guard before D-262).
- Missing-patch checks for wormable vulnerabilities: every supported Windows 10/11 build carries
  the MS17-010 fix and BlueKeep does not affect them; the check would only report unsupported
  builds, which is a different feature.

## Handoff (2026-12-01)

- **Done:** WP A–G as planned: `av-net` (TLS ClientHello, JA3/JA4, DNS, pcap/pcapng, packet and
  flow decoding, indicator lists, monitor, NDIS capture, exposure checks), `SignalSource::Network`
  (cap 60, not decisive), `av-cli net pcap|watch|contain|exposure|lists check`,
  `av-testkit::net`, six fuzz targets (`net_*`), tests on Linux, the Windows acceptance tests in
  `crates/av-cli/tests/net_windows.rs` with their CI step, decisions D-400..D-407, THREAT_MODEL
  T-400..T-407, COVERAGE, PRIVACY, ARCHITECTURE, THIRD_PARTY. Local checks pass (fmt, clippy on
  Linux and the Windows target, `cargo test --workspace`).
- **Windows evidence so far:** a focused run showed the live `net watch` acceptance logic passing
  (DNS query, connection and JA4 attributed to the test process); the test then deadlocked on its
  own lock, fixed in `50eb2ea`. The containment and exposure acceptance tests have not run on
  Windows yet.
- **Next:** a green full `ci.yml` on the final tree (requested in `docs/sessions/C-status.md`);
  on failure, fix once, then escalate per CLAUDE.md. Later work outside this sub-phase: host the
  monitor in the service (and its live parser in `av-worker`), QUIC ClientHellos, curated lists
  through signed definition updates (D-401).
- **Open problems:** none known beyond the pending CI result. Shared files changed are listed
  in `docs/sessions/C-status.md`; `CLAUDE.md` §1/§3 still need the `av-net` entries
  (coordinator).
- **Last audited commit:** unchanged (no audit in this sub-phase; the coordinator runs it).
