# Privacy and transparency statement

Aligned with the principles of the EICAR Minimum Standard for anti-malware products and with
GDPR / Turkey's KVKK (Law 6698) data-minimisation principles. This is a factual statement about
the software as it is today, not a legal compliance claim.

## What the software does with your data

- **Nothing leaves the device.** The scanner has no telemetry, no cloud lookup, no sample upload,
  no crash reporting, no update check and no network code at all (Phase 1–2).
- Scan reports and quarantine audit logs are written **only** where you tell the CLI to write them
  (stdout) or into the local quarantine store. They contain file paths (which may include your user
  name), hashes and detection reasons — never file contents.
- Quarantined files are stored locally, encrypted with a per-store key, and can be restored or
  purged by you.

## Transparency commitments

- No undocumented backdoors, hidden functionality, remote control or "test detection" behaviour.
- All code is open source; every third-party component and imported Claude Code skill is listed
  (`Cargo.lock`, `.claude/THIRD_PARTY.md`); release SBOMs are planned (`docs/STANDARDS.md`).
- Detection logic is explainable: every verdict records the signals and reasons that produced it.
- The scanner runs in passive mode by default: it detects and reports; it never deletes or
  quarantines a file unless you explicitly ask it to.

## If this ever changes

Any future feature that sends data off the device (cloud reputation, sample submission,
telemetry, LLM analysis) must be:

1. **opt-in**, off by default, with a clear notice (KVKK Art. 10 disclosure notice / GDPR Art. 13);
2. **hash-first** (send a SHA-256 before ever sending content), with path redaction;
3. documented here with the exact data fields, purpose, retention and destination country
   (KVKK Art. 9 cross-border transfer rules apply to servers outside Turkey);
4. recorded as a decision in `docs/DECISIONS.md`.
