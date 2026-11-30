# Cryptography policy

Aligned with ISO/IEC 27002:2022 control 8.24 and NIST guidance. **Not FIPS validated**: the project
uses NIST-approved *algorithms* through RustCrypto/OS implementations, not a validated module.

## Approved algorithms

| Purpose | Algorithm | Standard | Implementation | Notes |
|---|---|---|---|---|
| Quarantine encryption + integrity | **AES-256-GCM** | NIST SP 800-38D | RustCrypto `aes-gcm` | Software AES is constant-time (fixsliced) on CPUs without AES-NI (e.g. older pre-2011-class CPUs); quarantine volume is small, so speed is not a concern |
| Per-item key derivation | **HKDF-SHA256** | NIST SP 800-56C / RFC 5869 | RustCrypto `hkdf` | fresh random 32-byte salt per item → every AES-GCM key encrypts exactly one message |
| Hashing (verdicts, integrity, audit hash chain) | **SHA-256** | FIPS 180-4 | RustCrypto `sha2` | MD5/SHA-1 never used for decisions (T-35); SHA-1 only inside Authenticode/catalog verification where the format requires it |
| Boot-record baseline integrity (Phase 8 WP F) | **HMAC-SHA256** | FIPS 198-1 / RFC 2104 | RustCrypto `hmac` + `sha2` | 32-byte random key per baseline key file (DPAPI machine scope on Windows, 0600 on Unix); tag verified in constant time before the file is parsed (D-155) |
| Update/rule-pack signatures (Phase 9) | **Ed25519** | FIPS 186-5 | `ed25519-dalek` 3.0 (`verify_strict`, non-weak keys only) | signatures over `"OpenAV update manifest v1\0" ‖ body` (domain separation, D-163); key id = SHA-256 of the public key |
| Event-log records, log anchor, update state (Phase 9) | **HMAC-SHA256** | FIPS 198-1 | RustCrypto `hmac` 0.12 | one installation key, a distinct label per purpose (`openav tlog record v1`, `openav tlog anchor v1`, `openav update state v1`); constant-time tag comparison (D-161, D-162) |
| Random numbers | OS CSPRNG | NIAP FCS_RBG_EXT.1 (platform RNG) | `getrandom` / `rand::rngs::OsRng` | |
| Authenticode verification | as required by the format | Microsoft Authenticode, RFC 3161 | OS `WinVerifyTrust`; pure-Rust `authenticode` | verification only |

**Not approved / not used by default:** XChaCha20-Poly1305 (algorithm id 2 is reserved for it but
not implemented), BLAKE3, Argon2. Adding a non-approved algorithm requires a decision record.

## Key management

- **Quarantine master key:** 256 bits from the OS CSPRNG, one per store.
  - Windows: stored wrapped with DPAPI (`CryptProtectData`, machine scope); Phase 9 adds a
    service-owned store with ACLs for SYSTEM/Administrators only.
  - Unix: raw key file with mode 0600.
  - Protects against offline copying of the store; **not** against a local administrator
    (documented threat-model limit).
- **Installation key (Phase 9, D-162):** 256 bits from the OS CSPRNG, created once by the service
  in its private data directory (`keys/install.key`; Unix `0600`, Windows a protected DACL for
  SYSTEM and Administrators only). Keys the HMACs of the event log and the update state. Not
  DPAPI-wrapped (machine-scope DPAPI does not keep other local processes out; the ACL does).
  Protects against non-administrators and offline edits, **not** against an administrator who
  reads the key and rewrites log, anchor and state while the service is stopped.
- **Update signing keys (Phase 9, D-164):** Ed25519, generated offline by the maintainer with
  `openav-release keygen` (32-byte secret file, mode `0600`, never in the repository); only public
  keys are compiled in (`crates/av-update/keys/root_keyset.toml`, empty until the release key
  exists). Rotation by a manifest signed by the threshold of both the old and the new keyset;
  revocation by omission from the next keyset.
- **Per-item keys:** derived (HKDF) per item, never stored.
- Keys are zeroized in memory after use (`zeroize`).
- **Rotation:** a new store key requires re-wrapping/re-encrypting items (tool planned); keys are
  never hardcoded, logged or committed.
- **Crypto agility:** every encrypted container carries a format version and an algorithm id;
  unknown ids are rejected.

## Purpose statement

Quarantine encryption exists to **neutralise** samples (they cannot be executed or re-detected by
other scanners while quarantined) and to make tampering **evident** (AEAD tag + SHA-256 check on
restore). It is not a confidentiality guarantee against someone with administrator rights on the
same machine.
