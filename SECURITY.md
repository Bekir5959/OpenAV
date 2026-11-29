# Security Policy

This project is a security product that will run with SYSTEM privileges; a vulnerability in it has
serious consequences. The process below is aligned with ISO/IEC 29147:2018 (vulnerability
disclosure) and ISO/IEC 30111:2019 (vulnerability handling); it is not a certification claim.

## Reporting

- **Do not open vulnerabilities as public issues.** Use GitHub's "Report a vulnerability"
  (private security advisory) feature on this repository.
- Include: affected version/commit, component, reproduction steps, impact. A hash of a sample is
  enough — **never send real malware**.
- Classes we are particularly interested in: parser memory/panic bugs (archives, PE, signatures,
  quarantine files), redirection of file operations via junctions/symlinks/hardlinks (CWE-59,
  CWE-367), quarantine restore abuse, IPC authentication bypass, update signature/version rollback,
  detection bypasses that a single file can trigger (e.g. damaged archive entries hiding content).

## Handling (ISO/IEC 30111)

| Step | Target |
|---|---|
| Acknowledge the report | 7 days |
| Triage: reproduce, assess severity with **CVSS v4.0**, classify with **CWE** | 14 days |
| Fix, regression test, fuzz corpus entry where applicable | depends on severity; Critical/High first |
| Coordinated disclosure: GitHub Security Advisory (CVE requested through GitHub when warranted), credit to the reporter unless they decline | after a fix is available, or 90 days |

## Supported versions

The project is pre-release (phases 1–6 and 1.5 implemented; tested on Linux and on a GitHub-hosted Windows CI runner, not on real end-user machines). Only the latest commit on the development branch receives
fixes. A support period will be stated with the first release (EU CRA-ready hygiene; the project is
non-monetised open source and therefore currently outside the CRA's scope).

## Safe harbour

Good-faith research on your own systems, without accessing other people's data or systems, is
welcome. Never run real malware outside an isolated VM.
