# Rules

- `yara/` — YARA-X rules (Phase 1)
- `behavior/` — ATT&CK-tagged behavior rules, TOML (Phase 4)
- `amsi/` — AMSI script rules S-0001…, TOML, embedded in the AMSI provider (Phase 5)
- `signers/` — signer list (`trusted` / `pua` / `revoked-malicious` by certificate SHA-256), TOML, compiled into `av-sig` (Phase 1.5 WP C, D-64; shipped empty)

Authoring guide: [docs/RULES.md](../docs/RULES.md). Rule packages are signed with Ed25519 for distribution.
