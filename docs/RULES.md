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
| `registry_set_value` | `key`, `value`, `data` (bounded preview) |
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
`count` matching events within `window_secs`, grouped by `group_by` if set. State is per rule and
subject (and group), bounded; evictions are counted, never silent.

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
