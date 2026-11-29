# Rules

- `yara/` — YARA-X rules (Phase 1)
- `behavior/` — ATT&CK-tagged behavior rules, TOML (Phase 4)
- `amsi/` — AMSI script rules S-0001…, TOML, embedded in the AMSI provider (Phase 5)
- `signers/` — signer list (`trusted` / `pua` / `revoked-malicious` by certificate SHA-256), TOML, compiled into `av-sig` (Phase 1.5 WP C, D-64; shipped empty)
- `fuzzy/` — TLSH family list, TOML, compiled into `av-scan` (Phase 1.5 WP E, D-75; shipped empty)
- `capa/` — Mandiant capa-rules (Apache-2.0), vendored unmodified at a pinned commit (main folders only), compiled into `av-scan` and matched by the capability matcher `av-scan::capa` (Phase 6.5 WP D, D-114; update procedure in `docs/RULES.md` §9)
- `icons/` — icon reference set (pHash values only, never icon files), TOML, compiled into `av-scan` (Phase 1.5 WP E, D-78; shipped empty)

Authoring guide: [docs/RULES.md](../docs/RULES.md). Rule packages are signed with Ed25519 for distribution.
