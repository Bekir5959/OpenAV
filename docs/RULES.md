# Rule Authoring Guide

## 1. YARA-X rules (`rules/yara/`)

- **Required meta** (enforced by `RuleSet::compile` and `av-cli rules check`; see `rules/yara/eicar.yar`):
  `id` (string, stable, unique — used as the signal id; convention: upper-case `FAMILY_NAME`),
  `verdict` (`"malicious" | "suspicious" | "info"`), `confidence` (integer 0–100), `score` (integer 0–1000),
  `attack` (comma-separated ATT&CK IDs, may be empty), `description`. Optional: `author`, `date`, `reference`, `fp_risk`.
- Only `verdict = "malicious"` with `confidence >= 90` is decisive (YARA is a decisive source, D-30/H-2 fix); everything else only contributes points.
- Rule files are compiled with includes disabled; files larger than 4 MiB are rejected. Write byte patterns that could themselves trigger other scanners (e.g. EICAR) as hex strings.
- Overly generic rules are forbidden (e.g. just `MZ` + a single short string). Before release every rule passes an FP test on the clean set (THREAT_MODEL T-36).
- A raw byte match in data containers (DB, log, VHDX, mailbox) does not lead to automatic deletion (T-12).
- The `magic` module is not used (it requires libmagic).
- **Pattern identifiers appear in reports** (D-60): every match signal carries `evidence`
  entries `{offset, length, pattern_id}` (offset relative to the scanned object, at most 16 per
  signal, 64 per object shared fairly between the object's signals (D-62); the rest is counted
  in `evidence_truncated`; never the matched bytes; pattern ids are kept as printable ASCII).
  Give patterns meaningful names (`$cfg_marker`, not `$a`) so a report says what matched;
  private patterns are reported too. Rules whose condition has no pattern (pure `filesize` /
  module conditions) produce a signal without evidence.

## 2. Behavior rules (`rules/behavior/*.toml`)

Final schema (Phase 4, decision D-46). Loaded and validated by `av_behavior::RuleSet::load_dir`
and `av-cli rules check <dir>` (checks `*.toml` in `<dir>` and in `<dir>/behavior`). Example
(`rules/behavior/B-0001_office_script_host.toml`):

```toml
[[rule]]
id = "B-0001"                        # mandatory, `B-` + letters/digits/`-`, unique; the signal id
name = "Office application started a script host"     # mandatory
description = "..."                  # optional
attack = ["T1204.002", "T1059"]      # mandatory, non-empty, T1234 or T1234.567
false_positives = ["Business macros that legitimately shell out (rare)."]  # mandatory, non-empty
severity = "high"                    # low | medium | high | critical (sets signal confidence 40/60/75/90)
score = 60                           # 1..=90: one rule alone never reaches Malicious (100)
# logic = "any"                      # any (default) | all | sequence | at_least
# window_secs = 60                   # required for all / sequence / at_least (1..=86400), invalid for any
# count = 20                         # at_least only (2..=1024)
# group_by = "to_extension"          # at_least only: the counted events share this field's value
# distinct = "remote_ip"             # at_least only: only events with different values count (D-134)

[[rule.condition]]
name = "script_host_from_office"     # mandatory, unique in the rule, [a-z0-9_-]
event = "process_start"              # event kind (see the table below; `lost` is not matchable)
scope = "self"                       # self (default) | parent | ancestor | child | descendant
match.image_name = ["powershell.exe", "pwsh.exe", "cmd.exe"]          # event fields
parent.image_name = ["winword.exe", "excel.exe"]                       # acting process's parent
# process.command_line = { contains = "..." }                          # acting process attributes

[rule.tests]
positive = ["office-spawns-powershell"]   # mandatory, non-empty: scenarios that must raise it
negative = ["office-spawns-splwow64"]     # mandatory, non-empty: scenarios that must not

# [[rule.allow]]                     # optional: lowers THIS rule's score for named images
# image_name = ["backup-agent.exe"]  # plain basenames only
# score = 10                         # lower than the rule's score; the rule still fires
# reason = "Vendor backup agent renames files in bulk"
```

**Matchers.** A field takes a string (= `exact`), an array (= `any_of`), a boolean (= `exact`
`"true"`/`"false"`, for `extension_changed`) or a table with one or more of `exact`, `any_of`,
`suffix`, `contains` (string or array: any), `contains_all` (array: every) and `glob` (`*` any
run, `?` one character; at most 16 `*`). Different kinds in one table must all match (AND).
Matching is case-insensitive; values and patterns are normalized the same way:

| Class | Fields | Normalization |
|---|---|---|
| path | `image`, `path`, `from`, `to` | lower case, `/` → `\`, `\\?\` / `\??\` stripped, NT device prefix → drive letter (sensor-supplied map) |
| name | `image_name`, `file_name`, `to_name` | basename, lower case |
| extension | `extension`, `from_extension`, `to_extension` | lower case, no leading dot |
| command line | `command_line` | lower case, `^` and `"` removed, Unicode dashes → `-`, whitespace collapsed; a pattern's leading/trailing space is kept as a token boundary (`" -e "` does not match `-executionpolicy`) |
| registry key | `key` | lower case, `HKLM\` / `HKEY_LOCAL_MACHINE\` → `\registry\machine\`, `HKU\` → `\registry\user\` (sensors report native `\REGISTRY\…` paths) |
| DNS | `name` | lower case, trailing dot removed |
| text | everything else | lower case |

| Event | Fields |
|---|---|
| `process_start` | `image`, `image_name`, `command_line`, `integrity`, `user_sid`, `session_id` |
| `process_stop` | `exit_code` |
| `image_load`, `file_create`, `file_write`, `file_delete` | `path`, `file_name`, `extension` |
| `file_rename` | `from`, `to`, `to_name`, `from_extension`, `to_extension`, `extension_changed` |
| `registry_create_key` | `key` |
| `registry_set_value` | `key`, `value`, `data` (bounded preview: `REG_SZ`/`REG_EXPAND_SZ` text, `REG_DWORD` decimal; the Windows sensor reads service-key values back when the Kernel-Registry record carries no data, which is the usual case — elsewhere `data` is usually absent, so data conditions belong on service keys) |
| `registry_delete` | `key`, `value` |
| `network_connect` | `transport`, `remote_ip`, `remote_port` |
| `dns_query` | `name` |

`process` / `parent` tables match attributes from the process tree (`image`, `image_name`,
`command_line`, `integrity`, `user_sid`) of the acting process / its parent. Processes the tree
never saw start (placeholders) have no attributes, so such matchers do not match them. A `parent`
table holds when it matches the reported parent **or** the real creating process
(`ProcessStart::creator`, set when the sensor knows it and it differs), so parent-PID spoofing
cannot hide an Office parent (T-72).

**Scope** names the acting process relative to the rule's *subject* (the process the alert and
score belong to): `self` — the subject acted; `child` — a direct child of the subject acted (for
`process_start`: the subject started it); `descendant` — any descendant; `parent` / `ancestor` —
the subject's parent / an ancestor acted (the subjects are the acting process's known children /
descendants at that moment).

**Logic.** `any`: one matching event. `all`: every condition within `window_secs`, any order.
`sequence`: conditions in file order within `window_secs` (one step per event). `at_least`:
`count` matching events within `window_secs`, grouped by `group_by` if set; with `distinct`
(Phase 8, D-134) only events with **different** values of that field count — a repeated value
refreshes its time instead of counting again (B-0010: ten distinct hosts, not ten connections to
one server), and an event without the field never matches. `distinct` and `group_by` must name
different fields valid for every condition. State is per rule and subject (and group), bounded;
evictions are counted, never silent.

**Scoring.** A hit emits an `av_core::Signal` (source `Behavior`, the rule's score after the
allow-list, ATT&CK tags). Each rule counts once per process within the score window (default
10 minutes); the process verdict is `av_core::decide` over those signals. The `Behavior` source
is capped at 130 and is not decisive (D-46), so two corroborating rules are needed for Malicious.

**Rules for authors.**

- Every rule names at least one positive and one negative scenario; each scenario is a synthetic
  event stream in `crates/av-behavior/tests/rule_pack.rs` (the test fails if a named scenario is
  missing or unused). Simulators for the Windows acceptance run follow in Phase 4 work package 2.
- Every rule is recorded under its techniques in `docs/COVERAGE.md`.
- Prefer negative tests for the closest benign variant (e.g. `vssadmin list shadows` for B-0002).
- Do not use the allow-list to silence noisy rules: it lowers one rule's score for named images
  only and is a bypass for anything that can choose its own file name (THREAT_MODEL T-78).
- Limits: 256 KiB per file, 256 rules per file, 1024 rules in a set, 16 conditions per rule, 16
  fields per section, 64 patterns per list, 512 bytes per pattern; unknown keys are errors.

## 3. AMSI script rules (`rules/amsi/*.toml`)

Phase 5, decision D-49. Embedded into `av_amsi.dll` at compile time (`av_amsi::builtin`; a test
keeps the list in sync with the directory) and validated by `av_amsi::script::parse_rules`. The
provider decodes the AMSI content (UTF-16LE/UTF-8), normalises it (lowercase; `` ` ``, `^` and NUL
removed; whitespace runs collapsed to one space) and matches every literal with one Aho-Corasick
pass per view: the normalised text as is, and a deobfuscated view in which quotes are dropped,
literal `+` concatenation is joined, simple `-f` format strings and `[char]`/`[char[]]` casts are
resolved and `-join` is dropped (D-52). Literals are normalised the same way when the rule is
loaded, so write them as they appear in scripts; a trailing space is trimmed, so anchor short
aliases on what follows them (`"iwr http"`, `"iwr -"`). Conditions of one rule may be satisfied
by different scans of the same AMSI session (bounded session memory, D-52).

```toml
[[rule]]
id = "S-0004"                        # mandatory, `S-` + 4 digits, unique
name = "PowerShell download cradle"  # mandatory
description = "..."                  # optional
attack = ["T1059.001", "T1105"]      # mandatory, non-empty, T1234 or T1234.567
false_positives = ["Installer one-liners ..."]   # mandatory, non-empty ("none known" allowed)
severity = "high"                    # low | medium | high | critical; high/critical block when Block = 1
score = 60                           # 1..=90

[[rule.condition]]                   # 1..=8 conditions; the rule fires when ALL match
name = "download"                    # unique in the rule
any = ["DownloadString(", "Net.WebClient"]   # 1..=32 literals; ANY match satisfies the condition

[[rule.condition]]
name = "execute"
any = ["Invoke-Expression", "iex(", "| iex"]

[rule.tests]                         # mandatory, both non-empty: named fixtures in av-amsi's tests
positive = ["cradle-webclient"]
negative = ["download-to-file"]
```

- Put the most specific condition first: the excerpt (≤ 256 characters of normalised text, control
  and bidi characters replaced) is taken around the first condition's first hit.
- Literals are 3..=128 bytes after normalisation; the matcher is literal-only (no regular
  expressions) so its cost stays linear in the content size inside every host process.
- Fixtures are assembled at run time from fragments in `crates/av-amsi/src/tests.rs`, so no
  AMSI-bypass string is stored whole in the source tree; every rule needs at least one positive
  and one negative fixture (the closest benign variant) and obfuscated variants in `evasions()`
  (concatenation, format string, char casts, backticks) that must still match.
- `S-0001` is the project's harmless test marker (AMTSO-style testability, Phase 5 acceptance).
- Limits: 64 KiB per file, 256 rules, 8 conditions per rule, 32 literals per condition, 32 entries
  per list, 1024 bytes per text field; unknown keys are errors.

## 4. Signer lists (`rules/signers/signers.toml`)

Phase 1.5 WP C, decision D-64. Signer certificates that are `trusted`, `pua` (potentially
unwanted software) or `revoked-malicious` (stolen or abused code-signing certificates). The
bundled file is compiled into `av-sig` (`SignerList::bundled`; signed updates arrive in Phase 9);
`av-cli scan|watch --signers FILE` merges one more file. Both are validated by
`av_sig::SignerList::parse` (fuzz target `signer_list_parse`); the whole list is rejected on the
first problem.

```toml
schema = 1                            # mandatory, must be 1

[[signer]]
id = "SL-0001"                        # mandatory, unique across all loaded lists; 1-64 of A-Z a-z 0-9 - _ .
category = "revoked-malicious"        # trusted | pua | revoked-malicious
sha256 = "<64 hex characters>"        # SHA-256 of the leaf (signer) certificate's DER bytes: the ONLY matching key
sha1 = "<40 hex characters>"          # optional, informational (what the Windows UI calls the thumbprint); never matched
subject = "CN=Example Corp"           # optional, informational
issuer = "CN=Example CA"              # optional, informational
serial = "0a1b2c"                     # optional, informational, hex (CERT_INFO byte order reversed for display)
reason = "certificate stolen and used to sign malware"   # mandatory for pua / revoked-malicious
reference = "https://example.invalid/advisory"           # optional; strongly recommended for pua / revoked-malicious
added = "2026-11-29"                  # optional, YYYY-MM-DD (a quoted string, not a TOML date)
not_before = "2025-01-01"             # optional, pua / revoked-malicious only, YYYY-MM-DD
```

- **Matching** is by `sha256` only. Names, issuer and serial are documentation: anybody can copy
  them into a self-made certificate (test `lookalike_certificate_is_not_a_hit`). Compute the value
  as `sha256sum` over the DER certificate (`certutil -hashfile cert.cer SHA256` on Windows for a
  DER-encoded `.cer`). For a catalog-signed file the OS reports the **catalog** signer.
- **Effects** (signals in `av-sig`, see the table in `crates/av-sig/src/signers.rs`):
  - `revoked-malicious`: `SIG-SIGNER-BLOCKLIST` (source `signer_list`, decisive, Malicious 100,
    T1553.002) when a signature by that certificate **binds** the file — the OS verified it, the OS
    rejected it only for the certificate's status (revoked, expired, untrusted root, explicit
    distrust …), or the pure inspection found it as the signer of a signature whose own digest
    matches. Otherwise `SIG-SIGNER-BLOCKLIST-CLAIMED` (Suspicious 40, source `signature`, capped
    at 60 with `SIG-HASH-MISMATCH`).
  - `pua`: `SIG-SIGNER-PUA` (Suspicious 40) under the same binding rule.
  - For both, `SIG-VALID` / `SIG-VALID-MICROSOFT` are suppressed (the signature must not lower the
    score) and the reputation is `unknown` — whether the entry matches the primary or any other
    signature of the file, whether that signature binds the file or is only claimed, and even
    when the file's hash is in the clean-hash list (D-66).
  - `trusted`: `SIG-SIGNER-TRUSTED` (Info, no score change) and reputation basis
    `trusted_signer` — **only** for an OS-verified signature by the primary signer, never from the
    pure path (an unverified signature can be forged), and only when no `pua` /
    `revoked-malicious` entry applies to the file.
- **`not_before`**: when the OS verified a counter-signature timestamp of a signature by that
  certificate and the time is earlier than `not_before` (00:00 UTC), the entry does not apply
  (software signed before the certificate was stolen). Without a trustworthy time — no timestamp,
  a timestamp the OS did not verify, the pure path — the entry applies.
- **Before adding a `pua` or `revoked-malicious` entry**, run the System32 calibration (D-22/D-45)
  with the new list (`AV_FP_CORPUS`, test `fp_corpus_calibration`); it prints every signer-list hit
  and must stay at 0 Malicious / 0 Suspicious. `trusted` entries are added only in a separately
  reviewed change (thumbprints collected on a licensed Windows installation), never test
  certificates.
- Phase 1.5 ships the bundled list **empty** (decision §6.5 of `docs/PHASE1_5_DESIGN_CDE.md`);
  tests build their own lists.
- Limits: 1 MiB per file, 10,000 entries per list and across all loaded lists, 256 characters per
  text field (no control or bidirectional-format characters), unique ids and unique `sha256`
  values (also across categories); unknown keys are errors.

## 5. Hash databases (`--hashdb`, `--clean-hashdb`)

Phase 1.5 WP D (H-6), decisions D-72–D-74. Two lists of whole-file SHA-256 digests:
`--hashdb FILE` (known-malicious: a match is the decisive `HASH-SHA256` signal) and
`--clean-hashdb FILE` (known-clean: a match only makes the object `Known`, D-64). Both options
accept either format and tell them apart by the first eight bytes (`AVHASHDB` = binary v2).

**Text format** (the source format, also accepted directly up to 1,000,000 entries):

```text
# comment
<64 hex characters>  <optional name>
```

- One entry per line, UTF-8; the whole file is rejected on the first malformed line. Lines read
  from a file may be at most 4,096 bytes. Names longer than 256 characters are cut; a digest listed
  twice keeps the last name.
- Larger lists must be converted to v2: a text list costs ≈ 50 bytes of heap per entry, v2 about
  2.3 bytes.

**Binary format `AVHASHDB` v2** (`crates/av-scan/src/hashdb/v2.rs` documents every byte): a
192-byte header (kind `malicious` / `clean`, `db_version`, record count, filter descriptor,
section table, SHA-256 of the body), a 65,537-entry fan-out table, a BinaryFuse16 front filter,
the sorted 32-byte records, optional labels (the names, ≤ 64 bytes each, at most 65,535 distinct)
and a zeroed Ed25519 signature slot reserved for Phase 9. A v2 file is refused in the slot of the
other kind. Every file is validated completely before use (structure, filter descriptor, body
hash, record order, fan-out, every record passing the filter, labels); any problem rejects the
whole database and stops the scanner from starting.

**Commands**:

```sh
av-cli hashdb build --kind malicious --out bad.avhashdb --db-version 3 feed1.txt feed2.txt
av-cli hashdb build --kind clean --out clean.avhashdb clean.txt
av-cli hashdb verify bad.avhashdb      # full validation; exit 3 if rejected
av-cli hashdb info bad.avhashdb        # header, counts, filter size (validated first)
av-cli hashdb bench bad.avhashdb       # 1 M lookups (99 % unlisted): median, RSS, wrong answers
av-cli hashdb synth --count 10000000 --seed 1 --out synth.txt   # synthetic test digests
```

- `build` streams the inputs (text format), merges duplicates (a merged entry keeps the name that
  appeared first in the input), turns names into labels (control characters become `?`, cut to
  64 bytes), writes a temporary file next to the output, syncs it, validates it completely and
  only then renames it over the output. The result is deterministic except for `created_unix`
  (set `SOURCE_DATE_EPOCH` for byte-identical rebuilds). Memory: ≈ 70 bytes per entry while
  building. The output is created owner-only (mode `0600` on Unix); grant read access where the
  scanner runs under another account, and keep the file in a directory ordinary users cannot
  write (on Linux nothing else stops a writer while the scanner has it open, T-117).
- Raise `--db-version` with every published database; it becomes the anti-rollback counter when
  databases are signed (Phase 9).
- Never put test digests (`hashdb synth`) into a shipped database, and run the System32
  calibration with a new clean list before relying on it.
- **Allow-only early exit** (H-1, D-84): a whole PE/MZ object whose digest is on the clean list
  (or whose OS-verified signer is on the `trusted` signer list, §4) skips the `fuzzy` (§6) and
  `icon` (§7) stages — and nothing else — when it has no Malicious/Suspicious signal, a complete
  status, Clean and complete children and no `pua` / `revoked-malicious` signer; the report lists
  them in `skipped_stages`. An entry therefore never hides a hash, YARA, PE, signature, carving
  or archive finding, but it does stop family-list and icon-reference matches for that exact
  file: list only files you would not want those checks to flag. An entry covers exactly one
  object (never its carved children or archive members) and never a prefix scan.

## 6. TLSH family list (`rules/fuzzy/families.toml`)

Phase 1.5 WP E (H-8), decision D-75. Every whole PE/MZ object of 256 bytes to 32 MiB gets a TLSH
digest (`tlsh2`, 128 buckets, 1-byte checksum: `T1` + 70 hex digits; reported as `tlsh`) that is
compared with this list. The bundled file is compiled into `av-scan` (`FamilyList::bundled`;
signed updates arrive in Phase 9); `av-cli scan|watch --fuzzy-families FILE` merges one more
file. Both are validated by `av_scan::fuzzy::FamilyList::parse` (fuzz target
`fuzzy_lists_parse`); the whole list is rejected on the first problem.

```toml
schema = 1                            # mandatory, must be 1

[[family]]
id = "F-0001"                         # mandatory, unique across all loaded lists; 1-64 of A-Z a-z 0-9 - _ .
family = "Example.Family"             # mandatory, shown in the signal reason
tlsh = "T1<70 hex characters>"        # mandatory; parsed by tlsh2 (any case, stored upper-case); unique
max_distance = 30                     # optional, 0..=70, default 30: the largest distance that still matches
reference = "report or feed the digest comes from"   # optional
false_positives = "known look-alikes"                # optional
added = "2026-11-29"                  # optional, YYYY-MM-DD (a quoted string)
```

- **Distance** is the TLSH difference *with* the length component. The best entry within its own
  `min(70, max_distance)` (smallest distance, the first in list order on a tie) gives one signal
  per object (source `fuzzy`, cap 40, never decisive):
  - `FUZZY-TLSH-NEAR` (Suspicious, confidence 70, score 40) for distance ≤ `min(30, max_distance)`:
    reaches Suspicious on its own by design, never Malicious;
  - `FUZZY-TLSH-FAR` (Suspicious, confidence 40, score 20) for 31 … `min(70, max_distance)`:
    corroboration only.
- **Choosing `max_distance`**: TLSH has no universal threshold (below 30 "very similar", 30–100
  "some similarity"); shared runtimes, installer stubs and packers make unrelated files look
  close. Keep the default 30 unless the family is distinctive, and record look-alikes in
  `false_positives`.
- **Digests come from reports and feeds, never from samples kept in this repository.** Phase 1.5
  ships the bundled list **empty** (decision §6.5 of `docs/PHASE1_5_DESIGN_CDE.md`); tests build
  their own lists. Before adding an entry, run the System32 calibration (`fp_corpus_calibration`),
  which prints every `FUZZY-*` hit and must stay at 0 Malicious / 0 Suspicious.
- Limits: 1 MiB per file, 10,000 entries per list and across all loaded lists, 256 characters per
  text field (no control or bidirectional-format characters), unique ids and digests; unknown keys
  are errors.

## 7. Icon reference set (`rules/icons/reference.toml`)

Phase 1.5 WP E (H-8), decisions D-76–D-78. The main icon of a PE image (the first
`RT_GROUP_ICON` in directory order, its first language, its largest image) is decoded and reduced
to a 64-bit perceptual hash (reported as `icon_phash`, 16 hex digits). A non-DLL image whose hash
is within Hamming distance 6 of a reference gets `PE-ICON-MASQUERADE` (source `pe`, Suspicious,
confidence 60, score 25, T1036.008; evidence: the `RT_ICON` data range). 25 points stay under the
PE cap of 35, so the signal never makes a file Suspicious alone: it needs another source, such as
a `NAME-DOUBLE-EXT` (`invoice.pdf.exe`). The bundled file is compiled into `av-scan`
(`IconReferences::bundled`); `av-cli scan|watch --icon-references FILE` merges one more file
(validated by `av_scan::icon::IconReferences::parse`, fuzz target `fuzzy_lists_parse`).

```toml
schema = 1                            # mandatory, must be 1

[[icon]]
id = "I-0001"                         # mandatory, unique across all loaded sets; 1-64 of A-Z a-z 0-9 - _ .
label = "pdf-document"                # mandatory, shown in the signal reason
class = "document"                    # document | folder | archive
phash = "<16 hex characters>"         # mandatory; the DC bit (the highest bit) must be clear
source = "product and version, resource group"   # mandatory: where the hash was taken from
added = "2026-11-29"                  # optional, YYYY-MM-DD
```

- **Hashes only.** The repository never contains Microsoft, Adobe or other third-party icon
  files. Produce hashes offline on a licensed installation with `av-cli icon-hash FILE...`
  (prints the main icon's hash; `--format jsonl` adds the icon id, size and data range) and
  review them before committing.
- A pHash matches near-copies of specific artwork, not "document-likeness": coverage depends on
  hashing the genuine icons (Windows `imageres.dll` / `shell32.dll` folder and document icons,
  Office, Acrobat, archive tools).
- Icons that cannot be decoded (interlaced PNG, compressed or `BI_BITFIELDS` DIBs, images larger
  than 512 × 512, malformed data) and near-flat icons give no hash and no signal; the scan stays
  complete (icons are optional content, D-76).
- Phase 1.5 ships the bundled set **empty** (decision §6.5); tests build their own sets from
  synthetic icons. System executables with folder- or document-like icons will match real
  references: run the System32 calibration (it prints every `PE-ICON-*` hit) before adding any;
  fallbacks if 0/0 breaks are a lower score or a smaller distance, never suppression by
  signature.
- Limits: 1 MiB per file, 4,096 entries per set and across all loaded sets, 256 characters per
  text field, unique ids; unknown keys are errors.

## 8. Emulation signals (`EMU-*`, `VIRUS-SELF-DECRYPT`, no rule file)

Phase 6.5 WP C (H-14) and WP E (H-13), decisions D-110, D-117, D-118. The engine's emulation
stage has no rule file: it turns the facts of the separate emulator worker (`av-emu-worker`,
D-107) into signals of source `emulation` (policy cap 40, never decisive, so never `Malicious`
on its own) and scans every memory dump as a child object `<emu-dump:0xADDR>` with the full
pipeline (hash database, YARA, PE analysis, carving); a dump is never emulated again. The stage
runs only for a whole PE/MZ object that the allow-only early exit did not stop and whose
reputation is `unknown`, at most `EmulationConfig::max_per_scan` (default 4) emulations per
scanned file:

- **File-infector candidates** (WP E, `av_scan::pe::infector`): a PE whose host does not look
  packed (no packer section name, host code section entropy not above 7.2, a non-empty import
  table) and whose last section is reached from the entry point (an earlier section is a code
  section) or from a `call rel32` / `jmp rel32` found by a bounded linear-sweep disassembly
  (`iced-x86`, ≤ 16 MiB) of the host code section is emulated from each such address (at most 4,
  in the order found, the entry point first) with the tight `EmulationConfig::infector_limits`
  (5,000,000 instructions, 2,000 ms), until one run self-decrypts. These runs replace the
  entry-point run below.
- **Otherwise**, once from the entry point when the PE analysis found a packing indication
  (`PE-PACKER-SECTION`, `PE-HIGH-ENTROPY-CODE`, `PE-WX-SECTION` or `PE-ENTRY-OUTSIDE`).

| ID | Direction / confidence / score | Meaning |
|---|---|---|
| `EMU-WX-EXEC` | Info / 100 / 0, T1027.002, T1140 | Emulated execution reached memory the sample had written itself (write → execute). Every unpacker does this, UPX included, and only objects the PE analysis already flagged as packed are emulated, so it adds no points (D-112): it explains the `<emu-dump:0x…>` children, whose scan decides. |
| `EMU-UNPACKED-CLEAN` | Info / 100 / 0 | At least one dump exists, none was cut by the dump budgets, and every dump scanned Clean and complete. (A region that ran without its whole dump makes the emulation incomplete, D-254.) When every emulation of the object also ended by itself (no budget, unsupported API, fault or run that could not start; D-246) or handed over to the program it unpacked (it stopped only at unimplemented API calls made by instructions inside a dump that is a whole write → execute region and holds at least as many program-like bytes as the object has bytes — blank or still-packed 4 KiB blocks do not count; D-253, D-254 — the object is still `Partial` with the API reason), the PE packer indicators (`PE-PACKER-SECTION`, `PE-HIGH-ENTROPY-CODE`, `PE-FEW-IMPORTS`, `PE-WX-SECTION`, `PE-ENTRY-OUTSIDE`) count at most 10 points together; after an incomplete emulation the signal is reported without that effect and says so. When capped, they stay in the report with their direction and say so in their reason. Signals of other sources (and `VIRUS-SELF-DECRYPT`) are never lowered, and a Malicious or Suspicious dump is not clean. |
| `VIRUS-SELF-DECRYPT` | Suspicious / 80 / 40, T1554, T1027.013, T1140 | A run from a file-infector candidate executed memory it had written itself: appended code decrypted and ran a body (H-13, D-118). Suspicious on its own (the source cap is 40), never Malicious; the reason names the hook (`entry point 0x… in the last section ".x"` or `call rel32 at 0x… in ".text" into the last section ".x" at 0x…`) and the first executed address. The decrypted body is an `<emu-dump:0x…>` child: a signature there convicts the file through the child. Legitimate protectors that meet every condition are Suspicious at most. Emitted at most once per object; the run that emits it ends the candidate search. |

A detection inside a dump keeps the ID and source of the layer that made it (for example
`EICAR_TEST_FILE` on `x.exe / <emu-dump:0x140001080>`); the PE's verdict is the worst of its own
decision and its children's, as for every container. Every candidate that should be emulated but
is not (cap, deadline, no PE emulation on this host, worker missing, budget, unsupported, a
candidate search cut at its bounds) makes the object `Partial`; reasons of candidate runs start
with `infector candidate 0x…:`. The System32 calibration prints the file-infector candidates of
every top-level PE and must stay 0 Malicious / 0 Suspicious.

## 9. Capability rules (`rules/capa/`, `CAPA-*`)

Phase 6.5 WP D, decisions D-114..D-116. `rules/capa/` holds Mandiant's
[capa-rules](https://github.com/mandiant/capa-rules) (Apache-2.0), **unmodified**, at the commit
recorded in `THIRD_PARTY.md` section 5 (main folders only: no `nursery/`, no `malware-family/`).
`av-scan` compiles every `*.yml` below `rules/capa/` into the binary (`build.rs`) and matches
them with its own bounded matcher (`av_scan::capa`); the capa engine (Python) is not used.

**What is matched.** A rule is evaluated at each of its two capa scopes (static, dynamic) that
the scanner can feed *exactly* — the result there equals capa's for the same facts:

| Scope | Facts | Rules |
|---|---|---|
| `file` | static facts of a whole native PE object: imports (`dll.name`, `name`, both also without `A`/`W`; `dll.#N`), exports (forwarded as `dll.symbol`), section names, `os: windows`, `format: pe`, `arch: i386`/`amd64`, every ASCII and UTF-16LE string of ≥ 4 characters | `static: file` or `dynamic: file` |
| `call` | one entry of the emulation API trace (WP C): the API name without the DLL, also without `A`/`W` | `dynamic: call` |
| `span of calls` | the 20 trace entries up to each call, unordered; a match repeated in overlapping windows is recorded once | `dynamic: span of calls` |

Statements `and`, `or`, `not`, `N or more`, `optional`, `count(…)` and descriptions follow capa
10.0.0 exactly; `match` resolves rule names and namespaces (namespaces first), `lib: true` rules
are evaluated only as dependencies and never reported, `internal/` rules are never reported.
Feature kinds (tier 1): `api`, `string` (exact; `/regex/` and `/regex/i` with `DOTALL`, Rust
`regex` syntax — a regex that does not compile is listed), `substring`, `bytes`, `number`,
`section`, `import`, `export`, `os`, `arch`, `format`, `match`.

**What is not matched, and listed.** `av-cli rules check rules/` prints every skipped rule with
its first reason and the number per reason; `crates/av-scan/src/capa/tests.rs`
(`bundled_rule_counts_are_pinned`) pins the counts, so an upstream update or a matcher change is
a visible diff. Reasons: a feature kind outside tier 1 (`mnemonic`, `offset`, `operand`,
`characteristic: …`, .NET `class`/`namespace`/`property`, `function-name`, `com/…`); no
supported scope (function, basic-block and instruction rules are never approximated at file
scope); `string`/`substring`/regex/`number`/`bytes` at `call` or `span of calls` (call arguments:
the trace has none); a dependency that is not exact where it is needed (for a file-scope rule
every scope of every dependency must be exact, because capa feeds the matches of all lower scopes
into the file scope); a dependency on a rule that is not imported (`nursery/`); a cycle; an
invalid rule (capa's own validation, reproduced).

**Signals.**

| ID | Direction / confidence / score | Meaning |
|---|---|---|
| `CAPA-<RULE-NAME>` (upper case, non-alphanumerics as `-`, e.g. `CAPA-PACKED-WITH-UPX`) | Info / 100 / 0, the rule's ATT&CK IDs | The capa rule matched. The reason names the rule, its namespace, the scopes it matched at, its ATT&CK and MBC entries, authors, references and file. Source `capability` (policy cap 20, never decisive). |

No capability adds points in WP D: scoring selected capabilities is a later decision made with
calibration data (the System32 calibration prints the most frequent matches). The stage runs for
every whole native PE object that the allow-only early exit did not stop (`skipped_stages` gains
`capabilities`), after the emulation stage; .NET images are not matched (capa analyses them with
its .NET extractor, which is not reproduced). Per object the string pass is limited (1,000,000
strings, 64 MiB) and the evaluation too (20,000,000 steps); a limit or the deadline makes the
object `Partial` with the reason.

**Updating the rules.** (1) Clone capa-rules, pick the commit; (2) replace the 16 main folders
under `rules/capa/` with the upstream ones, unmodified (never edit a rule: write an own rule
elsewhere instead); (3) update the commit in `THIRD_PARTY.md` and `REUSE.toml`; (4) run
`av-cli rules check rules/` and update the pinned counts in `bundled_rule_counts_are_pinned`,
explaining the difference in the commit message; (5) run the System32 calibration (0 Malicious,
0 Suspicious must hold; review the capability histogram). Own capability rules (not shipped
today) use the same format and are tested like the tests in `crates/av-scan/tests/capabilities.rs`.

## 10. Imported third-party rules and lists (`thirdparty_*`, D-284)

`tools/rules-import/import_rules.py` turns third-party detection data into the formats above. It
fetches nothing itself:

```sh
git clone --depth 1 https://github.com/reversinglabs/reversinglabs-yara-rules rl     # MIT
git clone --depth 1 https://github.com/Neo23x0/signature-base sb                     # DRL 1.1
curl -o ipblocklist.txt https://feodotracker.abuse.ch/downloads/ipblocklist.txt      # CC0
curl -o ja3.csv https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv                # CC0
python3 -I tools/rules-import/import_rules.py --reversinglabs rl --signature-base sb \
    --feodo ipblocklist.txt --ja3 ja3.csv --out . --drop tools/rules-import/drop.txt
```

What the tool does:
- **Meta:** every imported YARA rule keeps its original meta and gets the six OpenAV fields appended: `id` = `RL-<name>`, `SB-<name>` or `SB-HASH-<digest>`, plus verdict, confidence, score, ATT&CK and description. The description names the rule's author, source, licence and file. The verdict mapping is in D-284.
- **Licences:** a rule is taken only if its own `license` meta is empty or one of the accepted permissive licences (DRL 1.1, MIT, CC BY 4.0, OGL v3).
- **Global rules** are left out.
- **`drop.txt`:** lists rules that YARA-X cannot compile (external variables such as `filename`), plus duplicates of the project's own EICAR rule.
- **Updating:** after an update, compile and scan with `cargo test -p av-scan yara`. The System32 false-positive calibration of the full CI decides whether the update can be kept. A false positive goes into `drop.txt` with a comment.
- **Never imported:** sources whose terms do not allow redistribution (see D-284).
