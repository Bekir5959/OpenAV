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
  in 64 KiB chunks. At most 8 MiB is scanned; larger content is marked `partial`. `APP_NAME` and
  `CONTENT_NAME` are read into bounded buffers (retry once on `E_NOT_SUFFICIENT_BUFFER`, ≤ 64 KiB),
  decoded up to the first NUL and truncated to 260 characters.
- **Script engine** (`script` module, `clippy::indexing_slicing` denied): decode (BOM, then a
  UTF-16LE zero-byte heuristic, else lossy UTF-8), normalise (lowercase, drop `` ` ``, `^` and
  NUL, collapse whitespace runs to one space), one Aho-Corasick automaton over all rule literals
  (normalised the same way), a rule fires when every condition has at least one literal hit. Excerpt:
  ≤ 256 characters of the normalised text around the first hit, control/bidi characters replaced.
- **Rules** (`rules/amsi/*.toml`, embedded at compile time, schema in `docs/RULES.md` §3):
  mandatory `id` (`S-NNNN`), `name`, `attack`, `false_positives`, `severity`, `score`,
  `[[rule.condition]] any = [...]`, `tests.positive/negative` (named fixtures in the unit tests).
- **Configuration** (read once per process from `HKLM\SOFTWARE\AvProject\Amsi`, administrators
  only; never from the host's environment, which the scanned script controls): `LogPath`
  (REG_SZ, default `<ProgramData>\AvProject\amsi.log` resolved with `SHGetKnownFolderPath`) and
  `Block` (REG_DWORD 1 = return `AMSI_RESULT_DETECTED` for high/critical findings).
- **Log**: `register` creates the directory (SYSTEM + Administrators only, refuses a pre-existing
  directory not owned by them) and the log file with a protected DACL: SYSTEM/Administrators full,
  Authenticated Users append-only. The provider appends one line per non-clean scan with a single
  `WriteFile` on a `FILE_APPEND_DATA` handle; the log stops growing at 64 MiB.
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

- Unit tests: decoder (BOMs, UTF-16 heuristic, odd lengths), normaliser, excerpt bounds and
  escaping, rule schema validation (missing `attack`/tests rejected, bad ids, limits), every rule's
  positive and negative fixtures (fixtures are assembled at run time, so no AMSI-bypass string is
  stored whole), JSON record bounds.
- Fuzz target `amsi_script`: rule parser + decoder + normaliser + matcher.
- Windows CI (blocking step): `amsi_acceptance` builds on `av_amsi.dll`, registers it with
  `av-cli amsi register`, runs `powershell -NoProfile -Command` with a script that assembles the
  project marker at run time (split, concatenation, char codes, Base64, `Invoke-Expression`) and
  requires an `S-0001` finding whose excerpt contains the whole marker, while the command line
  itself does not contain it. A guard unregisters the provider even on failure.
