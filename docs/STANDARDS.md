# Standards alignment

> **This project is designed in alignment with the standards below. It is not certified, validated
> or independently evaluated against any of them.** Research date: 2026-11-28 (sources in the
> research summary at the end). Items marked [U] were not re-verified against a primary source.

## 1. Alignment matrix

| Standard / framework | Version | What applies here | Status | Where |
|---|---|---|---|---|
| **EICAR test file** | eicar.org definition | 68-byte string at offset 0, ≤ 128 bytes, only space/tab/LF/CR/CTRL-Z after it | ✅ implemented exactly | `rules/yara/eicar.yar`, `yara.rs::eicar_definition_boundaries` |
| **EICAR Minimum Standard** (principles; certification inactive since 2017) | 2015 | no undocumented backdoors, privacy, control of all code | ✅ stated | `docs/PRIVACY.md` |
| **AMTSO** Testing Protocol Standard / Security Features Check | TPS v1.3 (2019) | testability: documented CLI, stable JSON, no test-detection tricks; features check (manual download, PUA, compressed malware; drive-by/phishing/cloud = N/A until implemented) | 🟡 testability yes; PUA test file pending | `README.md` (CLI), `docs/TESTING.md` |
| **ISO/IEC 27001:2022 / 27002:2022** (organizational; used as control vocabulary) | 2022 (+Amd 1:2024 [U]) | 8.7 malware protection, 8.8 vulnerabilities, 8.15 logging, 8.24 cryptography, 8.25–8.29 secure development, 8.4 source access, 8.32 change management, 5.34 privacy | 🟡 aligned | `CLAUDE.md` §5, `docs/CRYPTO_POLICY.md`, audits, quarantine audit log |
| **Common Criteria (ISO/IEC 15408) / NIAP** — PP for Application Software v2.0, PP-Module EDR v2.0, Host Agent v1.0 | 2025/2026 | checklist: platform RNG, protected key storage, data at rest, consent before upload, ASLR/DEP (yara-x JIT = documented exception), documented APIs, third-party library list, signed updates, audit to platform log, unprivileged users cannot disable | 🟡 used as checklist | `docs/CRYPTO_POLICY.md`, D-14, Phase 9 plan |
| **NIST SP 800-83r1** malware incident prevention | r1 (2013) | quarantine = isolated, non-executable, restorable, every action recorded | 🟡 Phase 2 | `docs/PHASE2_PLAN.md` |
| **NIST SP 800-218 SSDF** | v1.1 (v1.2 draft Dec 2025) | PO/PS/PW/RV practices: threat model, secure coding rules, reviews, fuzzing, dependency control, vulnerability response | 🟡 largely met; formal mapping pending (M) | `CLAUDE.md`, `docs/THREAT_MODEL.md`, `docs/audits/`, `SECURITY.md` |
| **NIST-approved algorithms** (SP 800-38D AES-GCM, FIPS 180-4 SHA-256, SP 800-56C HKDF, FIPS 186-5 Ed25519) | current | quarantine AEAD, hashing, update signatures | ✅ chosen | `docs/CRYPTO_POLICY.md` |
| **FIPS 140-3** (module validation) | — | not applicable to an application; would require delegating to a validated module | ⛔ no claim | — |
| **SLSA** | v1.2 (Nov 2025) | Build L2 via signed provenance once CI runs | ⏳ blocked by CI runners | — |
| **SBOM**: CycloneDX (ECMA-424) / SPDX (ISO/IEC 5962:2021) | CycloneDX 1.7 | SBOM per release; `cargo-auditable` metadata in binaries | 🟡 CI job added | `.github/workflows/ci.yml` (`sbom`) |
| **OpenSSF** Scorecard / Best Practices badge | current | self-assessment ("passing" realistic) | ⏳ (S–M) | — |
| **EU Cyber Resilience Act** (Reg. 2024/2847) | reporting since 2026-09-11, full 2027-12-11 | non-monetised OSS is out of scope; keep CRA-ready hygiene (SBOM, disclosure policy, support period, secure defaults, separable security updates) | 🟡 hygiene | `SECURITY.md`, this file |
| **ISO/IEC 29147:2018 / 30111:2019** vulnerability disclosure/handling; CVSS v4.0; CWE | current | private reporting, triage, fix, advisory with CVSS v4 + CWE | ✅ policy | `SECURITY.md` |
| **OCSF** event schema | v1.9.0 (Aug 2026) | target format for detections (Detection Finding), scans (Scan Activity), quarantine (File Remediation Activity) | ⏳ `--format ocsf` planned (M) | — |
| **MITRE ATT&CK** | v20 (Oct 2026) | detection coverage map | 🟡 IDs to re-check for v20 (v19 split Defense Evasion) | `docs/COVERAGE.md` |
| **MITRE D3FEND** | 1.x [U] | countermeasure mapping (file hashing, file content rules, file eviction, restore file, decoy file …) | ⏳ column planned (M) | `docs/COVERAGE.md` |
| **CWE Top 25** | 2025 | CWE-22/59/367 (paths, links, TOCTOU) in quarantine; CWE-787/125 in FFI; CWE-502 parsing | ✅ addressed by design rules | `CLAUDE.md` §5, `docs/THREAT_MODEL.md` |
| **GDPR / KVKK (Law 6698)** | current | nothing leaves the device today, so no personal data processing by the developer; opt-in + hash-first + path redaction if that ever changes | ✅ by design | `docs/PRIVACY.md` |
| **CA/B Forum Code Signing BRs** + RFC 3161 | v3.11.0 (2026) | hardware-protected keys, ≤ 460-day certs, SHA-256 timestamps | ⏳ release signing (M) | — |
| **Microsoft platform** (WSC, MVI, driver signing, AMSI) | — | WSC/PPL/ELAM need MVI (not attainable); drivers test-signed only; AMSI provider minimal + signed | ✅ documented | D-14, D-17 |

## 2. What we do NOT claim

Never write or imply: "FIPS validated/compliant", "Common Criteria certified", "NIAP compliant",
"ISO 27001 certified/compliant", "AMTSO certified/member/compliant", "EICAR certified", "SLSA Level N"
(without verifiable provenance), "CRA compliant"/CE marking, blanket "GDPR/KVKK compliant",
"Microsoft-approved", "MVI member", "Windows Security Center registered", "replaces Defender",
"WHQL/WHCP-signed", "military-grade encryption", or any detection rate without an independent,
AMTSO-conformant test.

Allowed wording: "designed in alignment with …; not certified, not independently evaluated";
"uses NIST-approved algorithms (AES-256-GCM, SHA-256, HKDF-SHA256)"; "passes the AMTSO Security
Features Check for X" (only after actually running it).

## 3. Backlog derived from the standards

| Item | Effort | Phase |
|---|---|---|
| AMTSO PUA test file detection + archive variants | S | 1 (after fetching the official test file into tests at run time) |
| SSDF v1.1 practice mapping | M | now |
| ATT&CK v20 ID refresh + D3FEND column | M | now |
| `--format ocsf` (OCSF 1.9 Detection Finding / Scan Activity / File Remediation Activity) | M | 2–3 |
| OpenSSF Scorecard + Best Practices badge | S–M | when CI runs |
| Release signing: cosign + SLSA L2 provenance; Authenticode + RFC 3161 (SignPath Foundation [U]) | M | release |
| Reproducible-build verification | M | release |
| Windows Event Log provider; Host Agent-style telemetry list, 72 h offline cache | M–L | 9 |
| NIAP App PP v2.0 self-assessment incl. JIT exception | M | 9 |
| Driver: HVCI + Driver Verifier clean, altitude 320000–329999 | L | 10 |

## 4. Sources (selected)

amtso.org/standards · amtso.org/security-features-check · eicar.org/download-anti-malware-testfile ·
csrc.nist.gov/pubs/sp/800/218/r1/ipd · csrc.nist.gov/news/2026/gcm-and-gmac-block-cipher-modes-of-operation ·
nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf · commoncriteria.github.io/pp/esm-edr ·
commoncriteria.github.io/pp/esm-hostagent · slsa.dev/blog/2025/11/announce-slsa-v1.2 ·
ecma-international.org/publications-and-standards/standards/ecma-424 ·
digital-strategy.ec.europa.eu/en/factpages/cyber-resilience-act-implementation ·
github.com/ocsf/ocsf-schema/releases · cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html ·
attack.mitre.org/resources/updates · kvkk.gov.tr/Icerik/2053/Yurtdisina-Aktarim ·
cabforum.org/working-groups/code-signing/requirements ·
learn.microsoft.com/en-us/windows/win32/devnotes/windows-security-center
