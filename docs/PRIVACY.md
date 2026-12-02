# Privacy and transparency statement

Aligned with the principles of the EICAR Minimum Standard for anti-malware products and with
GDPR / Turkey's KVKK (Law 6698) data-minimisation principles. This is a factual statement about
the software as it is today, not a legal compliance claim.

## What the software does with your data

- **Nothing leaves the device by default.** The scanner has no telemetry, no cloud lookup, no
  crash reporting and no update check. `av-cli scan`, `watch`, `behave`, `memscan`, `amsi` and
  `quarantine` contain no network code. The only network code is in the opt-in Phase 11 commands
  (`detonate`, `analyze`), described below; they send nothing without a configuration file and a
  recorded consent.
- Scan reports and quarantine audit logs are written **only** where you tell the CLI to write them
  (stdout) or into the local quarantine store. They contain file paths (which may include your user
  name), hashes and detection reasons — never file contents.
- Quarantined files are stored locally, encrypted with a per-store key, and can be restored or
  purged by you.

## The ransomware guard's backup copies (service)

When the service's ransomware guard is turned on with protected folders (`[guard]` in the
service configuration, off by default), it copies the files of those folders into its backup
cache in the service's private data directory (`guard/`, readable only by SYSTEM and
Administrators), encrypted and integrity-checked like quarantined files, within a quota
(`backup_quota_mb`, 1 GiB by default; the oldest copies go first). These copies exist so that
files a convicted process encrypted can be restored; they never leave the machine. The guard's
journal and incident file there record file paths and process ids, never file contents.
Turning the guard off stops the copying; the copies stay until the data directory is removed.

## Local alarms and other users of the same machine

The service's tamper-evident event log records detections and alarms with the file paths
involved. Its alarm feed (the `alarms` IPC verb that `av-agent` polls) is readable by every interactive
user of the machine, so one user can see the paths of files detected in another user's profile
(D-258). Only warning and alarm records are served (never informational records), and nothing
leaves the machine; a per-session filter is planned with the settings work of Phase 12.

## Transparency commitments

- No undocumented backdoors, hidden functionality, remote control or "test detection" behaviour.
- All code is open source; every third-party component and imported Claude Code skill is listed
  (`Cargo.lock`, `.claude/THIRD_PARTY.md`); release SBOMs are planned (`docs/STANDARDS.md`).
- Detection logic is explainable: every verdict records the signals and reasons that produced it.
- The scanner runs in passive mode by default: it detects and reports; it never deletes or
  quarantines a file unless you explicitly ask it to.

## Opt-in remote analysis (Phase 11: sandbox detonation and the LLM analyst)

The commands `av-cli detonate` and `av-cli analyze` can send data to servers **you** configure
(D-180..D-189). They are off by default and follow the rules below.

| | Sandbox hash lookup | Sandbox upload | LLM analyst |
|---|---|---|---|
| Consent scope | `cape-lookup` | `cape-upload` (implies the lookup) | `llm` |
| Data sent | the file's SHA-256 | the complete file content, under the neutral name `sample.<ext>` (no path, no original name) | a minimised evidence summary: SHA-256, size, file type, the scanner's verdict, score and signals (id, source, direction, score, ATT&CK ids, reason with the scanned path, file name and stem replaced by `<file>`), and if a sandbox report exists its malscore, families, signature names, ATT&CK ids, network indicators, sample commands and counts. **Never** file bytes, container member paths or byte offsets. At most 32 KiB |
| Purpose | find an existing analysis | run the file in the sandbox and get its behaviour report | one additional, capped vote |
| Destination | the CAPE server in `[cape] endpoint` (yours or your organisation's) | same | the provider in `[llm] endpoint`: a local OpenAI-compatible server on loopback (nothing leaves the machine) or a remote API (e.g. the Claude API; that provider's terms, retention and location apply — check them before granting consent, KVKK Art. 9 for servers outside Turkey) |
| Retention on our side | the local analysis log | the local analysis log | the local analysis log (it contains the exact evidence sent) |

- **Consent** is recorded in the hash-chained analysis log (`[log] path`), per scope **and exact
  endpoint**, together with the version and SHA-256 of the notice text you were shown
  (`av-cli consent --config CFG grant <scope>` prints the notice and records nothing without
  `--accept`; `revoke` withdraws it; `status` shows it). One-run consents are per scope
  and cover a single run: `--consent-once` the hash lookup only, `--consent-once-upload` the
  upload and `--consent-once-llm` the evidence summary for the LLM (D-258). Without consent nothing is sent and the refusal is logged.
- **Hash first:** detonation always asks for an existing report by SHA-256 before it uploads, and
  `--lookup-only` never uploads.
- **Transparency:** the exact evidence sent to the LLM is printed and stored in the log;
  `av-cli analyze --dry-run` shows it without sending anything.
- **Secrets** (sandbox token, API key) are read from an environment variable or a file you name,
  never written in the configuration, never logged.
- **Effect:** a sandbox report or an LLM vote can only add capped suspicion; neither can clear a
  finding of another layer or convict a file on its own.

### Local detonation in Windows Sandbox

`av-cli detonate --sandbox windows` (D-420..D-426) **executes** the file inside Windows Sandbox,
a disposable virtual machine on your own PC. Consent scope `local-sandbox`, with the same rules as
the sandbox upload: a persistent consent for the exact endpoint or `--consent-once`, refusals
logged. Endpoint `windows-sandbox:offline` (no network adapter: nothing leaves the PC) or
`windows-sandbox:networked` (`--networking`: the file can reach your network and the internet),
each with its own consent. The run directory (by default `wsb` next to the analysis log) keeps
the generated `.wsb` file, the job and the result; the copies of the file and of `av-cli.exe` are
deleted after the run. The result (process tree, file, registry and network events, behaviour
alerts) stays on the PC and is summarised in the analysis log.

## Network telemetry (`av-cli net`)

- `net watch` reads connection and DNS-query events of local processes from Windows (ETW). With
  `--tls` it also turns on the packet capture that Windows itself provides (the NDIS capture
  provider) for the duration of the run: every packet is parsed in memory and dropped at once.
  Only derived facts are reported — endpoints, the TLS server name, ALPN, JA3/JA4 client
  fingerprints, DNS names and addresses, and list matches. **No packet content is stored, logged
  or sent anywhere**; no capture file is written.
- `net pcap` reads a capture file you name, with the same rule: facts out, no content kept.
- Indicator lists are local files; nothing is looked up online.
- `net exposure` only reads registry settings. `net contain` changes the firewall state only
  while it runs and only when you ask for it.

## If this ever changes

Any future feature that sends data off the device (cloud reputation, sample submission,
telemetry, LLM analysis) must be:

1. **opt-in**, off by default, with a clear notice (KVKK Art. 10 disclosure notice / GDPR Art. 13);
2. **hash-first** (send a SHA-256 before ever sending content), with path redaction;
3. documented here with the exact data fields, purpose, retention and destination country
   (KVKK Art. 9 cross-border transfer rules apply to servers outside Turkey);
4. recorded as a decision in `docs/DECISIONS.md`.
