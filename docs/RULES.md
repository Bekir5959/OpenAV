# Rule Authoring Guide (SKELETON)

> To be filled in with Phase 1 (YARA) and Phase 4 (behavior).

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

## 2. Behavior rules (`rules/behavior/*.toml`)

Draft schema (to be finalized in Phase 4):

```toml
[[rule]]
id = "B-0001"
name = "Office application spawned a script host"
attack = ["T1204.002", "T1059.001"]
severity = "high"          # low | medium | high | critical
score = 60                 # contribution to the cumulative per-process risk
action = "alert"           # alert | block (in passive mode block → alert)

[rule.match]
event = "process_start"
parent.image_name = ["winword.exe", "excel.exe", "powerpnt.exe", "onenote.exe"]
image_name = ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"]

[rule.tests]
positive = ["sim-office-macro"]
negative = ["clean-office-print"]
```

- Every rule is tied to at least one positive and one negative test; a rule without tests is rejected in CI.
- Every rule is recorded under the relevant technique in COVERAGE.md.
