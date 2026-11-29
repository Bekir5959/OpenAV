# Phase 5 Plan — AMSI provider

> Acceptance criterion (`docs/PROJECT_BRIEF.md` §8): **an obfuscated PowerShell test script is
> scanned in its deobfuscated form.** Passive by default (D-41 style): findings are recorded, the
> host is told "not detected" unless blocking is explicitly configured. Registration changes system
> settings, so it is an explicit, administrator-only command and never happens implicitly.

## 1. Scope

| In | Out (later) |
|---|---|
| `av-amsi` cdylib: in-process COM server, `IAntimalwareProvider` + `IAntimalwareProvider2::Notify`, exports `DllGetClassObject`, `DllCanUnloadNow`, `DllRegisterServer`, `DllUnregisterServer` | Signed provider DLL (Authenticode) and PPL hosts |
| Platform-neutral `av_amsi::script`: UTF-16LE/UTF-8 decoding, normalisation, bounded Aho-Corasick matching against TOML script rules `rules/amsi/*.toml` (S-0001…) | YARA-X, ML or the full engine in-process (too heavy for every AMSI host) |
| Bounded JSON Lines findings log (rule ids, SHA-256, app name, size, excerpt ≤ 256 chars) | Forwarding findings to the service over IPC (Phase 9) |
| `av-cli amsi register / unregister / status` (Windows, administrator) | Installer integration (Phase 9) |
| Windows CI acceptance test (blocking step) | Office VBA / .NET specific decoding |

## 2. Design

- **COM over `windows-sys` with hand-written vtables** (no `windows` crate): the interfaces are
  small (3 + 3 methods), the workspace already uses `windows-sys`, and owning the vtables gives
  full control over reference counting and panic boundaries. Every exported function and COM
  method body runs inside `catch_unwind`; a panic becomes `E_UNEXPECTED` (or a plain return for
  `void` methods), never an unwind into the host.
- **Content access**: `CONTENT_SIZE` and `CONTENT_ADDRESS` are read with exact 8-byte buffers and
  the returned size is checked; without an address the content is pulled with `IAmsiStream::Read`
  in 64 KiB chunks into one reused buffer. The whole content is scanned as a stream in bounded
  windows (D-52; up to 64 MiB and 2 s per request); content beyond either budget, or that could
  not be read (failing HRESULT, oversized or early zero-byte read), is marked `partial` and always
  produces a (rate-limited) `unscanned` record. `APP_NAME` and
  `CONTENT_NAME` are read into bounded buffers (retry once on `E_NOT_SUFFICIENT_BUFFER`, ≤ 64 KiB),
  decoded up to the first NUL and truncated to 260 characters.
- **Script engine** (`script` module, `clippy::indexing_slicing` denied): streaming decode (BOM;
  UTF-16LE only for known UTF-16 hosts; otherwise both UTF-16LE and lossy UTF-8 are matched),
  normalise (lowercase, drop `` ` ``, `^` and NUL, collapse whitespace runs to one space) into
  256 KiB windows with a 4 KiB overlap (longer than any literal), one Aho-Corasick automaton over
  all rule literals (normalised the same way), matched against two views of each window: as is,
  and deobfuscated (`deobf`: quotes dropped, `'a'+'b'` joined, `"{0}{1}" -f 'a','b'` resolved,
  `[char]NN` / `[char[]](..)` resolved, `-join` dropped; one linear pass with bounded look-ahead).
  A rule fires when every condition has at least one literal hit — within one scan, or across the
  scans of one AMSI session (`session`: ≤ 64 sessions × 32 partial rules, 10-minute expiry,
  cleared by `CloseSession`). Excerpt: ≤ 256 characters of the matched view around the first
  hit, control/bidi characters replaced.
- **Rules** (`rules/amsi/*.toml`, embedded at compile time, schema in `docs/RULES.md` §3):
  mandatory `id` (`S-NNNN`), `name`, `attack`, `false_positives`, `severity`, `score`,
  `[[rule.condition]] any = [...]`, `tests.positive/negative` (named fixtures in the unit tests).
- **Configuration** (read once per process from `HKLM\SOFTWARE\AvProject\Amsi`, administrators
  only; never from the host's environment, which the scanned script controls): `LogPath`
  (REG_SZ, default `<ProgramData>\AvProject\amsi.log` resolved with `SHGetKnownFolderPath`) and
  `Block` (REG_DWORD 1 = return `AMSI_RESULT_DETECTED` for high/critical findings).
- **Log**: `register` creates the directory (SYSTEM + Administrators only, refuses a pre-existing
  directory not owned by them, refuses reparse points anywhere on the path) and the log file owned
  by Administrators with a protected DACL: SYSTEM/Administrators full, Authenticated Users
  append-only; an existing log must be admin-owned with exactly one link. The provider only opens
  an existing log (`OPEN_EXISTING`, no reparse, link count 1) and appends one line per finding
  with a single `WriteFile` on a `FILE_APPEND_DATA` handle; the log stops growing at 64 MiB. Lost
  records (log missing, locked, full) are counted per process, reported in the next record's
  `dropped` field and — rate-limited to one event per minute — in the Windows Application event
  log (source `AvProject-AMSI`, D-52).
- **DLL location** (D-52): `register` refuses a DLL unless the file and every ancestor directory
  are owned by SYSTEM/Administrators/TrustedInstaller, are not reparse points and grant no
  non-administrator write/append/delete/permission rights (ancestors: no right that could rename
  or replace an existing component); `--allow-unsafe-dll-path` overrides with a loud warning for
  CI runners only (`acl` module, platform-neutral unit tests).
- `DllCanUnloadNow` always returns `S_FALSE` (Rust statics are never torn down in a host).

## 3. Threat-model questions (written into `docs/THREAT_MODEL.md`)

Bypass: in-process AMSI patching (`AmsiScanBuffer` patch, `amsiInitFailed`, unhooking) disables
every provider — the bypass strings themselves are detected when they reach AMSI first, but a
successful patch blinds us (kernel/ETW sources needed); PowerShell v2 downgrade (no AMSI) — the
downgrade request is a rule and ETW sees `-version 2`. Weaponize: hostile content tries to crash
or stall the host (bounded size, no recursion, linear matching, panic boundaries); a writable DLL
path would be a privilege-escalation vector (register refuses relative paths, the DLL must live in
an administrator-only directory, documented). Failure: false positives in admin scripts (passive
default, `false_positives` field, negative tests); a full or unwritable log loses findings
(AppContainer hosts). Blind spot: hosts that do not call AMSI, content that never reaches AMSI
deobfuscated, findings forged by appending to the log (append-only, not authenticated).

## 4. Tests and acceptance

- Unit tests: decoder (BOMs, UTF-16 host hint, odd lengths), normaliser, excerpt bounds and
  escaping, rule schema validation (missing `attack`/tests rejected, bad ids, limits), every rule's
  positive and negative fixtures (fixtures are assembled at run time, so no AMSI-bypass string is
  stored whole), JSON record bounds.
- Fuzz target `amsi_script`: rule parser + decoder + normaliser + both match views + streaming
  equivalence (small chunks = one call) + session-memory bounds.
- Audit follow-up tests (D-52): marker after > 8 MiB of padding (UTF-8 and UTF-16), budget and
  read-failure `unscanned` records, chunk/window-boundary streaming, split multi-byte characters,
  both decodings for unknown hosts, obfuscated variants of every rule, benign scripts with
  concatenation/formatting, session memory (combine, expire, close, bounds), rate limit, ACL
  classification, and on Windows a mock `IAmsiStream` (content address, short reads, unknown
  size, zero read, failing HRESULT, oversized length, endless stream, long app name).
- Windows CI (blocking step): `amsi_acceptance` builds on `av_amsi.dll`, checks that a copy in
  the user's temp directory is refused, registers the build output with `av-cli amsi register
  --allow-unsafe-dll-path` (the runner's build directory is not administrator-only), runs `powershell -NoProfile -Command` with a script that assembles the
  project marker at run time (split, concatenation, char codes, Base64, `Invoke-Expression`) and
  requires an `S-0001` finding whose excerpt contains the whole marker, while the command line
  itself does not contain it. A guard unregisters the provider even on failure.
