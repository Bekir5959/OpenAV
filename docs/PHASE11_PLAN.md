# Phase 11 Plan — Sandbox detonation (CAPE) and the optional LLM analyst

> Acceptance (`docs/PROJECT_BRIEF.md` §8): **reports and votes are logged.** Every detonation
> submission, every CAPE report (or its failure/timeout), every LLM request, vote (or failure) and
> every consent decision is written to an append-only, hash-chained analysis log; tests assert it,
> including the failure paths (never silent).
>
> Inputs: brief §8 (sandbox detonation + optional LLM analyst, prompt-injection resistant, single
> vote), brief §3 ("LLM analysis — NOT the sole decision maker"), D-99 (e) (CAPE only as a separate
> service over its REST API, never embedded or linked), `docs/PRIVACY.md` "If this ever changes"
> (opt-in, hash-first, documented fields, a decision), `docs/ARCHITECTURE.md` (`av-llm`: single vote,
> only in the "more suspicious" direction; "a clean vote from ML or the LLM can never cancel another
> layer's suspicion"), `docs/CRYPTO_POLICY.md` (SHA-256 for hash chains, OS CSPRNG).
> Decisions D-180..D-189, threat-model entries T-231..T-244.

## 0. Refresh (2026-11-30, against the code after Phase 7 WP D)

- **What exists.** `av-llm` is an empty skeleton. There is no network code in any shipped program
  (`docs/PRIVACY.md`: "no network code at all"); the only HTTP/TLS stack in the tree is `ureq` →
  `rustls` → `ring` inside `av-emu-worker` (libmwemu, D-106, dead code there). `ring` needs a C
  compiler for the Windows target, which is why the Windows type-check excludes `av-emu-worker`
  (D-105); pulling it into `av-cli` would break that check and add C/assembly to the main program.
  `av-quarantine::audit` has the hash-chain pattern (SHA-256 of the previous line, genesis of 64
  zeros, strict `verify`, fuzz target). `av-core::Policy` has per-source caps and a list of decisive
  sources; there is no source for detonation or the LLM. The existing crate `av-sandbox` is the
  Phase 9 worker launcher (AppContainer) and is **not** used here.
- **CAPE REST API (CAPEv2 `web/apiv2/urls.py` and `views.py`, read 2026-11-30):**
  `POST tasks/create/file/` (multipart field `file`) → `{"data": {"task_ids": [N], …}, "errors": []}`
  or `{"error": true, "error_value": "…"}`; `GET tasks/search/sha256/<hex>/` →
  `{"error": false|[], "data": [task, …]}` (task dicts with `id`, `status`); `GET tasks/status/<id>/`
  → `{"error": false, "data": "<status>"}`; `GET tasks/get/report/<id>/json/` → the report as a file
  download (or a JSON error object). Authentication: `Authorization: Token <token>`. The `error`
  field is a boolean **or** a list depending on the endpoint, so the parser accepts both.
- **TLS without `ring`.** On Windows (the product platform) HTTPS goes through **WinHTTP** (the OS
  TLS stack SChannel, the system certificate store and proxy settings; `windows-sys` only, no C
  compiler). Plain HTTP uses a small, bounded, first-party HTTP/1.1 client over `std::net`, allowed
  for loopback endpoints (a local CAPE or a local model server) or when the configuration says
  `allow_insecure_http = true` for a host-only lab network. On Linux (development only) HTTPS
  endpoints are refused with a clear error; tests use the plain client against in-process mock
  servers. The WinHTTP backend runs the same mock-server tests on the Windows CI runner over
  loopback HTTP, so its FFI is exercised there.
- **LLM API.** Two provider flavours behind one trait: the Anthropic Messages API (default model
  `claude-opus-5-5`, `anthropic-version: 2026-10-21`, structured output through
  `output_config.format` = JSON schema, effort `low` for a classification-sized task, server-side
  refusal fallback `fallbacks: "default"` with beta `server-side-fallback-2026-07-01`, a
  `stop_reason` of `refusal` is a logged non-vote) and an OpenAI-compatible chat-completions
  endpoint (for local servers such as Ollama or llama.cpp, so the evidence can stay on the
  machine). Whatever the provider returns is untrusted text that must match our own strict schema.

## 1. Architecture

```text
av-cli detonate … / av-cli analyze …         (opt-in, consent checked, JSON output)
   │                       │
   ▼                       ▼
av-detonate (CAPE client, report subset → facts → Signals, source Detonation)
av-llm      (evidence summary → fenced prompt → provider → strict vote → Signal, source Llm)
   │                       │
   └────────► av-remote ◄──┘   endpoint validation (SSRF), HTTP transport trait
                               (plain HTTP/1.1 client, WinHTTP on Windows), multipart,
                               consent records, append-only hash-chained analysis log
```

No CAPE code is linked or vendored (GPL-3.0, D-99 (e)): only JSON over HTTP. Nothing in Phase 11 runs
in the scan path of `av-cli scan`/`watch`; detonation and LLM analysis are separate, explicit
commands (the Phase 9 service may call the same libraries later, under the same consent rules).

## 2. Work packages

| WP | What | Crate |
|---|---|---|
| A | **Remote-analysis plumbing.** `Endpoint` (strict parser: `https://` or `http://`, host, port, base path; no userinfo, query, fragment, control characters or whitespace; plain HTTP only for loopback or with an explicit opt-in); `HttpTransport` trait with bounded request/response types; `PlainHttp` (HTTP/1.1, `Connection: close`, connect/read/write timeouts, Content-Length and chunked bodies, header and body caps, no redirects followed); `WinHttp` (Windows, redirects disabled, same caps); `system_transport()` picks the backend; multipart/form-data builder with a random boundary; `AnalysisLog` (JSON Lines, SHA-256 chain, strict `verify`, tail check before append, `fsync`); consent scopes and records (`cape-lookup`, `cape-upload`, `llm`), notice texts with their SHA-256, a consent query over the verified log; secrets from an environment variable or a file, never logged, `Debug` redacted | new `av-remote` |
| B | **CAPE client.** Hash lookup first (`tasks/search/sha256`, needs `cape-lookup` consent), upload only with `cape-upload` consent, poll `tasks/status` with exponential backoff and an overall deadline (injected clock/sleeper so tests run instantly), fetch the JSON report with a size cap, parse a bounded subset into `DetonationFacts` (malscore, signatures with severity/confidence/families, ATT&CK IDs, family detections, behaviour-summary counts and bounded samples, network IOCs: hosts, domains, HTTP URLs, DNS requests; dropped-file and payload SHA-256 values); map facts to `Signal`s of the new source `Detonation` (cap 60, never decisive); every step logged | new `av-detonate`, `av-core` |
| C | **LLM analyst.** `EvidenceSummary` built from the static scan (verdict, score, signal ids/sources/directions/scores, reasons with the scanned path and file name redacted, file type, size, SHA-256) and optional detonation facts — never file bytes; prompt with a fixed system instruction and the evidence as JSON inside a random-nonce fence, declared as data; providers behind `LlmProvider` (Anthropic Messages, OpenAI-compatible); strict response parsing (bounded size, exactly one JSON object, `deny_unknown_fields`, enum verdict, bounded rationale/techniques); the vote maps to at most one `Suspicious` signal of the new source `Llm` (cap 25, never decisive, never `Benign`); a benign/unknown answer is `Info`; every request (the exact evidence sent), vote and failure logged | `av-llm`, `av-core` |
| D | **CLI.** `av-cli detonate consent grant|revoke|status`, `av-cli detonate submit <FILE>`, `av-cli analyze <FILE>`; TOML configuration (`--config`), per-run `--consent-once`, `--dry-run` for the LLM (shows the evidence, sends nothing), `--format human|jsonl`; combined decision (static + detonation + LLM signals through `av_core::decide`); `av-cli analysis-log verify` | `av-cli` (new modules `remote.rs`, minimal wiring in `main.rs`) |
| E | **Fuzzing and docs.** Fuzz targets `http_response_parse`, `cape_report_parse`, `cape_api_parse`, `llm_response_parse`, `analysis_log_verify`; THREAT_MODEL, COVERAGE, TESTING, ARCHITECTURE, PRIVACY, THIRD_PARTY, DECISIONS | `fuzz/`, `docs/` |

## 3. Consent and privacy design

- **Off by default.** Without a configuration file nothing can be sent; without a recorded consent
  for the scope **and** the exact endpoint, the command refuses and logs the refusal.
- **Scopes.** `cape-lookup` (only the SHA-256 leaves the machine), `cape-upload` (the file itself,
  implies the lookup), `llm` (the evidence summary). Consent is recorded in the analysis log
  (`consent_granted` / `consent_revoked` with scope, endpoint, notice version and the notice's
  SHA-256); the latest record for a (scope, endpoint) pair wins. `--consent-once` records a
  one-time consent for this run only. The notice texts state exactly which fields are sent.
- **Hash-first.** Detonation always asks CAPE for an existing report of the same SHA-256 before it
  uploads anything (PRIVACY rule 2).
- **Minimised LLM evidence.** No file bytes, no full paths (the scanned path and file name are
  replaced by `<file>` in reasons; container paths are dropped), no user name. The exact JSON that
  is sent is printed (human output) and stored in the log record. `--dry-run` shows it without
  sending. A loopback endpoint keeps the data on the machine; the consent is still required.
- **Secrets** (CAPE token, LLM key) come from an environment variable or a file named in the
  configuration; they are never written to the log, the output or `Debug` text.

## 4. Scoring (policy caps)

| Source | Cap | Decisive | Signals |
|---|---|---|---|
| `Detonation` | 60 | no | `DETONATE-MALSCORE-HIGH` (malscore ≥ 7.0: 40), `DETONATE-MALSCORE-MEDIUM` (≥ 4.0: 15), `DETONATE-FAMILY` (CAPE family detection: 40), `DETONATE-SIG-<NAME>` per signature by severity (1: Info, 2: 5, 3: 10, ≥ 4: 20), network/dropped-file facts as Info |
| `Llm` | 25 | no | `LLM-VOTE-MALICIOUS` (25) or `LLM-VOTE-SUSPICIOUS` (15) when the model's confidence ≥ 50; `LLM-VOTE-NONE` (Info) for benign/unknown/low confidence; `LLM-NO-VOTE` (Info) for failures |

Detonation alone can reach `Suspicious` but never `Malicious` (60 < 100); with corroborating static
evidence it can. The LLM alone never reaches `Suspicious` (25 < 40) and can never lower a score
(it emits no `Benign` signal); tests pin both properties against `decide`.

## 5. Tests and acceptance

- **Acceptance (`av-cli` integration test, Linux and Windows CI):** an in-process mock CAPE and a
  mock LLM server on loopback; `av-cli detonate submit` and `av-cli analyze` on an EICAR file
  (`av_testkit::eicar()`); the analysis log then holds, in order and with a valid chain, the consent
  records, the hash lookup, the submission, the report record (malscore, signature count, report
  SHA-256) and the LLM request (with the evidence sent) and vote; `av-cli analysis-log verify`
  succeeds. Failure paths: CAPE timeout, CAPE `failed_analysis`, HTTP 500, oversized report,
  malformed report, LLM refusal, LLM answer outside the schema, LLM injection text — each produces a
  logged failure record and a non-zero exit, never silence.
- **Consent:** no consent → nothing is sent (the mock server records zero requests) and a refusal is
  logged; revoke after grant → refused again; consent for another endpoint does not count.
- **Policy:** `Llm` never decisive, never `Suspicious` alone, never lowers a decision; `Detonation`
  never `Malicious` alone.
- **Injection:** evidence containing fence-like text, instructions and JSON is escaped inside the
  fence; a nonce that appears in the evidence is replaced; model output with extra keys, two JSON
  objects, prose around the JSON or oversized text is rejected.
- **Endpoints:** userinfo, query, fragment, non-HTTP schemes, plain HTTP to a non-loopback host
  without opt-in, control characters → rejected; task IDs and hashes are validated before they
  are put into a path; 3xx responses are errors (no redirects).
- Fuzz targets (WP E) run 60 s each without findings.

## 6. Threat-model questions (written into THREAT_MODEL.md §3.28)

Evasion: sandbox-aware samples (VM checks, delays, user-interaction gates) produce an empty report;
a hash lookup returns an old, benign report; the LLM is talked out of its vote by injected text.
Weaponization: a hostile or tampered CAPE report (huge, deeply nested, odd types, forged signature
names, path text in IDs); a hostile LLM response (injection into our parser, gigantic output);
the analyst used to exfiltrate data (paths, names, contents) to a third party; SSRF through
configured endpoints or URLs inside reports; secrets leaking into logs. Failure: CAPE down, slow or
failing; model refusals and timeouts; log write failures. Blind spots: anything CAPE does not see,
anything the evidence summary omits, Linux HTTPS (development only).

## 7. What needs the maintainer

- A CAPE installation (its VM, guest images, network isolation) is the maintainer's; this phase
  ships only the client, tested against mock servers. Before first real use the client is checked
  against the maintainer's CAPE (API version, report fields) and any difference is recorded.
- Choosing an LLM provider and granting consent are the user's decisions; no key is ever
  committed.

## 8. Order

A → B → C → D → E (documentation updated with each WP; E closes the phase). Per D-95 the next
independent audit runs after Phase 8; Phase 11 work is included in the audit that follows it.

## 9. Status

- WP A (av-remote, D-180..D-183): implemented; fuzz targets `http_response_parse`,
  `analysis_log_verify`.
- WP B (av-detonate, `Detonation` source, D-184, D-185): implemented; fuzz targets
  `cape_report_parse`, `cape_api_parse`.
- WP C (av-llm, `Llm` source, D-186..D-188): implemented; fuzz target `llm_response_parse`.
- WP D (av-cli `consent`/`detonate`/`analyze`/`analysis-log`, D-189): implemented; the
  acceptance test `crates/av-cli/tests/phase11_acceptance.rs` passes locally on Linux.
- WP E (fuzzing, docs): done. Open: the Windows CI run (it exercises the WinHTTP transport
  against the loopback mock servers) and a first run against a real CAPE installation by the
  maintainer (API version and report fields checked, differences recorded). Phase 11 counts as
  done only after the Windows CI run.
