# Plan additions — Addendum (VIRUSKOV)

> Source: review of the public description of the VIRUSKOV / HydraDragon EDR (2026-11-29): its
> product page and its wiki page (<https://viruskov.com/>, <https://viruskov.com/wiki/index.html>).
>
> **Status: proposal — awaiting approval** (`docs/PROJECT_BRIEF.md` §2 rule 1 — "plan first, wait
> for approval"). Nothing here changes the phase order or any accepted decision. Existing plan
> items are kept; this file only adds. The matching proposals are P-VK-1 … P-VK-12 in
> `docs/DECISIONS.md`.
>
> **Licence boundary.** The licence signals of that project are mixed (GPL-2.0 on one hosting
> site, AGPL on another, "OpenEDR fork, BSD-3" on its wiki). Same rule as
> `docs/PLAN_ADDENDUM_HYDRADRAGON.md`: **no code is copied and no code is read-and-rewritten**;
> only ideas from the two public pages are taken and every implementation is clean-room. Its
> source code and its policy files were not opened while writing this plan. Kernel interfaces named
> below are the ones Microsoft documents publicly.
>
> Constraints respected: Rust only, x86-64-v1, Windows 10 22H2, AGPL-3.0-or-later (D-63), no
> GPL/AGPL/LGPL dependencies (D-04), no ETW-TI/PPL/ELAM and no production driver (D-14), passive
> mode first, privacy (nothing leaves the machine). Licence facts in §6 were read from the official
> pages on 2026-11-29; anything that could not be confirmed carries **[?]**.

Legend — **Status**: ✅ present · 🟡 partial / planned but not implemented · ❌ absent.
**Decision**: **ADOPT** (planned into a named phase) · **DEFER** (not before a named phase, with
the reason) · **REJECT**. **4Q** = THREAT_MODEL questions: **E**vasion · **W**eaponization ·
**F**ailure · **B**lind spot.

## 0. Check against the current plan

The review input said that none of the twelve ideas is in the current plan. Verified against the
documents and the code on 2026-11-29:

| # | Idea | In the plan today? | Evidence |
|---|---|---|---|
| 1 | Trust softens the response only; a malicious/PUA signer overrides trust | 🟡 half | The *override* is in the Phase 1.5 WP C design (`docs/PHASE1_5_DESIGN_CDE.md` §0 K-2, §1.2, §1.5); "trusted processes stay monitored" is P-HD-6 / D-46. A *response* policy does not exist anywhere. |
| 2 | Raw-disk / MBR write rule | ❌ | No rule, no ATT&CK row for T1561 / T1542.003 in `docs/COVERAGE.md`. |
| 3 | Vulnerable-driver (BYOVD) rule | 🟡 goal only | Brief §4 ("loading of vulnerable drivers … should be checked"), T-10 mitigation text, COVERAGE T1068 and T1543.003 are ❌ with no rule and no data source. |
| 4 | Sigma import | ❌ | Not mentioned anywhere. |
| 5 | Behaviour-feature ML vote | ❌ | `docs/PHASE4_PLAN.md` §1 lists "ML on behaviour" as out of scope, with no later phase. |
| 6 | YARA rule suggestion tool | ❌ | Not mentioned anywhere. |
| 7 | Per-process distinct-file counter + filters | 🟡 goal only | Brief §8 Phase 8 says "entropy/magic"; `av-ransom` is an empty crate; B-0005 counts renames to one extension only (T-80). |
| 8 | Cumulative counters, shares, entropy unit | 🟡 goal only | Brief §5 already asks for "magic byte corruption + cumulative counters" and Phase 8 for "SMB share monitoring"; no design. |
| 9 | Quarantine the attacker's image | ❌ | Quarantine today acts on scanned files only. |
| 10 | Rollback grouped by process tree | ❌ | Brief says "rollback" only; the PID + creation-time keyed tree exists (`av-behavior::tree`). |
| 11 | Kernel: full read/write proof, mapped-write capture | ❌ | Phase 10 scope is "pre-execution blocking, handle protection". |
| 12 | Kernel: block MBR writes and vulnerable-driver loads | ❌ | Same. |

So ideas 3, 7 and 8 restate goals the brief already has; this addendum gives them a design, a
phase and a test. Idea 1 is half covered by a design that is being implemented right now.

## 1. Signer trust (Phase 1.5 WP C and the response layer)

### V-1 Trust softens the response, never the detection; a listed signer overrides trust
- **Idea:** a trusted signer may cancel the kill/quarantine but the alert is still recorded; a signer classed as malicious or PUA cancels that trust.
- **Status:** 🟡. The static half is in the WP C design; the response half does not exist.
- **Decision:** **ADOPT**, in two parts.
- **Part (a) — override invariant, Phase 1.5 WP C (`av-sig`, `av-scan`) — no design change, only checks.** The WP C design already says: a `pua` / `revoked-malicious` signer suppresses `SIG-VALID*` (K-2), `SIG-SIGNER-TRUSTED` is Info with score 0 and exists only for an OS-verified exact thumbprint, a thumbprint cannot be in two categories, and the H-1 skip needs a harmful score of 0. Evaluated against the idea, three points should be confirmed by the WP C implementer (this addendum does not edit WP C files):
  1. *Every signer counts.* The block/PUA check covers all signers (≤ 16) but "trusted" and `Reputation::Known` look at the OS primary signer. A dual-signed file with a trusted primary signer and a listed secondary signer must end with no `Known`, no `SIG-SIGNER-TRUSTED`, no Benign signal and no H-1 skip.
  2. *Every trust source is overridden*, not only the signature: a clean-hash hit (WP D) on a file with a listed signer must not give `Known` or a skip either.
  3. *The claimed case counts too:* `SIG-SIGNER-BLOCKLIST-CLAIMED` (digest mismatch) also removes trust.
- **Part (b) — response policy, Phase 8 (`av-core`, first consumer `av-ransom`; later Phase 9 service).** A pure function `plan_response(verdict, facts) -> Action`, separate from `decide()`:
  - `decide()` is unchanged. The existing bounded Benign signals (`SIG-VALID` −10, `SIG-VALID-MICROSOFT` −30, capped so that two behaviour rules still convict, D-46) stay as they are — see conflict C-1.
  - Trust (OS-verified signer on the trusted list, clean hash) may only change the **irreversible part** of a response: terminate → suspend and ask; quarantine of the image → none. It never removes the alert, the log entry, the pre-write backup or the rollback, and it never stops monitoring (P-HD-6).
  - No softening for script hosts, interpreters and LOLBins (the image is trusted, the code is not), for a process with a memory-scanner finding (hollowing), or when any listed signer or any `SIG-HASH-MISMATCH` is present.
  - The report records `response_planned`, `response_taken` and the reason for any difference.
- **Deps/licence:** none.
- **4Q:** E: ransomware inside a trusted signed process (injection, sideloaded DLL, script host) to earn the soft response → suspend instead of kill still stops the damage; no softening for interpreters or with memory findings; backups continue. W: making the product treat a legitimate vendor as malicious by planting a listed certificate → only the attacker's own file is affected (binding rule in WP C); list poisoning → compiled in now, signed in Phase 9. F: a legitimate signed backup/sync tool is suspended in mid-write → suspension is reversible, the user decides; a stolen-then-revoked certificate hits old legitimate software (`not_before`, WP C §6). B: Linux has no OS trust; catalog signer instead of a per-file signer; trust of a *process* is the trust of its main image only (loaded modules are not covered).
- **Acceptance/test:** (a) table-driven test over {trusted primary, listed secondary, clean hash, hash mismatch}: any listed signer ⇒ no `Known`, no Benign signature signal, no skip; EICAR in a trusted-signed file stays Malicious. (b) unit test of `plan_response`: Malicious + trusted image ⇒ `Suspend` + alert, never `None`; Malicious + trusted image + listed signer ⇒ `Terminate`; Malicious + `powershell.exe` ⇒ `Terminate` (no softening); the alert is present in all rows.
- **Priority:** **High** (a: cheap while WP C is open), Medium (b).

## 2. Behaviour rules and sensor (proposed work package "behaviour rule pack 2")

Placement: a first work package of **Phase 8**, the next phase that touches the behaviour sensor
(both rules are impact / defence-evasion detections next to ransomware). Alternative for the
maintainer: pull it forward as a small sub-phase after Phase 1.5. Both rules are **detect and
report only**; blocking is item V-12.

### V-2 Behaviour rule: raw write to a physical disk (MBR / partition-table tampering)
- **Idea:** flag a process that opens `\\.\PhysicalDriveN` for writing.
- **Status:** ❌.
- **Decision:** **ADOPT** (Phase 8 WP 0 · `rules/behavior/`, `av-behavior` sensor, `simulators/av-sim`), **conditional on a sensor spike**.
- **Sensor (no ETW-TI, no driver — D-14):**
  - *Preferred:* `Microsoft-Windows-Kernel-File`, which the sensor already enables (D-47). The create event (id 12) names the file object (`FileName`, e.g. `\Device\Harddisk0\DR0`) and the write event names the same object; the normalizer already joins them into `file_write { path }`. The create event carries `CreateOptions`, `CreateAttributes` and `ShareAccess` but **no desired access**, so "opened for write" is not visible; the rule therefore keys on an actual **write**, which is also the stronger evidence. **[?]** Whether this provider logs opens and writes on the raw disk device object (no file system involved) on Windows 10 22H2 could not be confirmed from documentation; it must be measured on the Windows CI runner first.
  - *Fallback if the spike is negative:* the disk I/O class of the system logger (`EVENT_TRACE_FLAG_DISK_IO` on the existing `-kernel` session; documented fields `DiskNumber`, `ByteOffset`, `TransferSize`, `IssuingThreadId`). A write to a disk at a byte offset in front of the first partition never comes from a file system. Cost: every disk write is an event; needs a new contract event (`disk_write { disk, offset, size }`), a D-47 amendment and a volume measurement. If neither source works the item moves to Phase 10 as V-12.
  - `Sysmon` event 9 (raw access read) is the usual public source for this detection but is a third-party driver, which this project does not bundle (P-HD-9).
- **Rule sketch (fits the D-46 schema unchanged):**
  ```toml
  [[rule]]
  id = "B-0007"                      # next free id at implementation time
  name = "Raw write to a physical disk device"
  attack = ["T1561.002", "T1542.003"]
  false_positives = ["Disk imaging, partitioning and USB-writer tools; hypervisors with raw-disk pass-through; boot repair tools."]
  severity = "high"
  score = 60                         # Suspicious alone; Malicious only with a second rule (D-46)

  [[rule.condition]]
  name = "write_to_physical_disk"
  event = "file_write"
  match.path = { glob = "\\device\\harddisk*\\dr*" }

  [rule.tests]
  positive = ["raw-disk-write"]
  negative = ["volume-file-write", "raw-disk-read-only"]
  ```
  The path class must keep raw device names as they are (they have no drive letter). Raw **volume** writes (`\Device\HarddiskVolumeN` with an empty remainder — boot-sector tampering) are a second condition once the spike shows how the normalizer reports them.
- **Deps/licence:** none.
- **4Q:** E: writing through a vulnerable driver or from kernel mode (A3, out of scope); `\\.\GLOBALROOT` and partition-object aliases (the event carries the resolved object name — to be confirmed by the spike); SCSI pass-through IOCTLs instead of a write (not visible); wiping by deleting partitions through the Virtual Disk Service (seen as `vds.exe`). W: none for a passive rule; an allow-list entry would be a bypass for anything that can pick its own file name (T-78), so the pack ships none. F: imaging and USB-writer tools score 60 → Suspicious, never Malicious alone; the reason names the disk. B: firmware/UEFI and GPT changes made through documented partition IOCTLs; writes before the sensor starts.
- **Acceptance/test:** (1) synthetic streams in `rule_pack.rs`: a write to `\Device\Harddisk1\DR1` fires; a file write on a volume and a read-only raw open do not. (2) Windows CI (blocking, like Phase 4): `av-sim raw-disk` creates a small virtual disk file in its test directory, attaches it, writes one sector of **that scratch disk only**, detaches and deletes it; `av-cli behave` must report the rule. The simulator never opens a disk it did not create (checked by the disk's backing-file path), needs `--i-am-in-a-vm`, and supports `--undo`. Attaching a virtual disk changes system state for the test's duration → **maintainer approval needed** before the simulator is written.
- **Priority:** Medium.

### V-3 Vulnerable-driver detection (BYOVD)
- **Idea:** flag the load of a driver that is on the Microsoft vulnerable driver blocklist.
- **Status:** 🟡 goal only (brief §4, T-10); COVERAGE T1068 ❌.
- **Decision:** **ADOPT**, split into three independent parts, all detect-only:
  - **(a) Rule on today's sensor — new kernel-driver service from a user-writable path** (Phase 8 WP 0 · `rules/behavior/`). `Microsoft-Windows-Kernel-Registry` set-value events (already decoded, with a bounded data preview) show the service key being prepared: value `Type` = `1` (kernel driver) and value `ImagePath` pointing outside `\SystemRoot\System32\drivers` and the driver store. This is exactly the T-10 mitigation "every new kernel driver service is flagged" and needs **no list**. Sketch: `logic = "all"`, `window_secs = 60`, two `registry_set_value` conditions on `key = { glob = "\\registry\\machine\\system\\*controlset*\\services\\*" }` (`value = "type"`, `data = "1"`; `value = "imagepath"`, `data = { contains = ["\\users\\", "\\programdata\\", "\\temp\\", "\\appdata\\"] }`), `attack = ["T1543.003", "T1068"]`, score 50. Schema gap: `all` cannot require both conditions to share one key (`group_by` exists for `at_least` only) → small schema extension or accept the looser match (decision at implementation).
  - **(b) Static signal for listed drivers** (after Phase 1.5 WP D · `av-scan`, data file). A third hash-DB kind (`vulnerable-driver`) next to malicious/clean (WP D header `kind`), keyed on the **Authenticode SHA-256** of the file (already computed by `av-sig::pure`), with the plain SHA-256 as a second key. The Authenticode digest ignores the checksum and certificate-table bytes, which is what defeats the hash-variation trick in T-10. Signal `DRV-VULNERABLE-LISTED`: Suspicious, non-decisive source, **never** quarantined automatically (a listed driver is a legitimate signed file that may be installed and boot-critical; do-not-touch rule, brief §6). It fires when the file is scanned on demand and, through `av-rt`, when it is **dropped** — before any load.
  - **(c) Load-time match** (Phase 8 WP 0, after a spike · `av-behavior`, embedder). On an `image_load` in the System process the embedder opens the file by handle (`av-fs`, no reparse), runs (b) and reports the result as an enrichment field of the event (`driver_list`), which a rule can match. **[?]** Whether `Microsoft-Windows-Kernel-Process` image-load events cover kernel images, or the system logger's image-load flag is needed (D-47 amendment, volume), must be measured.
  - **Posture check (read-only, any time):** `av-cli` reports whether the OS's own vulnerable-driver blocklist and memory integrity are enabled, and recommends the OS feature instead of replacing it (P-HD-9). Windows Code Integrity events 3076/3077 (audited/blocked driver) exist only when an OS policy is active, so they are an optional extra source, not a base.
- **Data source and licence (details §6):** **LOLDrivers** (Apache-2.0; YAML/JSON/CSV with SHA-256 and Authenticode hashes) is redistributable with attribution and is converted **offline** into our own format; entries marked context-only upstream are skipped. The **Microsoft blocklist download** has no data licence and falls under the general Microsoft terms (no redistribution) → **not redistributed**, exactly like Tranco (P-HD-10); a user-side import of the policy XML is possible later but needs an XML parser (new untrusted parser + fuzz target) and is not proposed now.
- **Deps/licence:** none new (hash DB v2 from WP D); data: LOLDrivers Apache-2.0 → `THIRD_PARTY.md` §5 and `REUSE.toml` entry when added.
- **4Q:** E: a vulnerable driver not on any list (the list is always late); loading by `NtLoadDriver` with a service key under a user hive (the glob in (a) must not assume `HKLM\SYSTEM` — second condition on any key with `Type` = 1 and an `ImagePath` ending in `.sys`); a driver dropped into `System32\drivers` first (then (b)/(c) are the only catch); once the driver runs the attacker is in the kernel and can blind every user-mode sensor (A3). W: a poisoned list marking a boot-critical driver → the signal never deletes or blocks, lists are compiled in until signed updates (Phase 9), every list update runs the System32 calibration (drivers included) first. F: hardware-vendor tools that install drivers from temp folders (score 50 = Suspicious only); listed drivers that are legitimately installed on many machines (alert text says "vulnerable, not malicious"). B: drivers loaded before the sensor starts (boot-start) — covered only by an on-demand scan of loaded drivers; Authenticode digest of catalog-signed drivers has no embedded signature but the digest is still computable.
- **Acceptance/test:** (a) synthetic streams: `Type`=1 + `ImagePath` under a user profile fires; a service with `Type`=16 (user-mode service) or an `ImagePath` under `System32\drivers` does not; Windows CI: `av-sim driver-service` writes those two values under a throw-away service key and removes it — **nothing is loaded and no driver file exists** (registry write → maintainer approval as for V-2). (b) a synthetic PE whose Authenticode digest is in a **test** list → `DRV-VULNERABLE-LISTED`, verdict Suspicious, quarantine refused; the same file with a changed checksum and certificate padding still matches; System32 calibration stays 0/0 with the real list. (c) synthetic `image_load` with the enrichment field fires the rule. **No real vulnerable driver enters the repository or is loaded in CI.**
- **Priority:** **High** (a), Medium (b, c).

### V-4 `av-cli rules import-sigma`
- **Idea:** convert Sigma rules into the TOML behaviour-rule schema.
- **Status:** ❌.
- **Decision:** **DEFER** until after Phase 9 (signed rule packs), as an optional offline authoring aid — not a bulk pipeline.
- **Why not now:**
  1. *Schema gap.* Most mature Sigma rules are `selection and not filter`; the D-46 schema has no negation. Regular-expression modifiers, `OriginalFileName`, signature fields and `DestinationHostname` have no counterpart in the event contract. Dropping an unsupported *filter* silently broadens a rule and dropping an unsupported *selection* field does too, so a converter must refuse such rules; without negation the usable share is small.
  2. *Our rules need tests.* D-46 requires a positive and a negative scenario per rule, written as synthetic streams. A converter cannot invent the closest benign variant; every imported rule still needs hand work.
  3. *False positives.* Sigma rules are written for analyst triage in a log platform, not for an endpoint verdict; there is no behaviour false-positive baseline yet (the System32 calibration covers static scanning only).
  4. *New parser.* Sigma is YAML: a YAML parser dependency (candidates to verify at that time **[?]**; H-7 avoided one on purpose) and a fuzz target.
- **Licence (details §6):** the Sigma specification is public domain; SigmaHQ rules are under the **Detection Rule License 1.1**: free use, modification and redistribution, but the author, a link to the rule and the licence notice must be kept when rules are shared, and **messages based on matches must name the rule's author**. Consequences when adopted: optional rule fields `author`, `reference`, `license`; the alert output prints `author`; converted rules live in their own directory with `DRL-1.1` in `REUSE.toml` (they are not AGPL files). pySigma (LGPL-2.1) and Hayabusa (AGPL-3.0) are **not used** as dependencies (D-04) and their code is not read.
- **Allowed before that:** a hand-written rule inspired by a Sigma rule already counts as a modified rule under the DRL → it must carry `author` and `reference`. The two attribution fields are therefore the only part worth adding early (with rule pack 2), together with a `not` matcher if rule authors need one.
- **4Q:** E: converted rules inherit Sigma's reliance on command-line strings (renamed binaries, argument spoofing). W: a malicious "community rule" that matches system processes to cause alert floods or, with `--terminate`, kills → imported rules are reviewed, capped (score ≤ 90, non-decisive source) and never fetched at run time. F: silent semantic drift in conversion → the converter refuses what it cannot express exactly and prints why. B: Sigma log sources we have no sensor for (Security event log, PowerShell script-block logs).
- **Acceptance/test (for the later phase):** a fixture set of our own Sigma-format rules (not copied from SigmaHQ): convertible ones produce TOML that `av-cli rules check` accepts and that fires on the generated positive stream; rules with negation/regex/unsupported fields are rejected with a named reason and **no output file**; `author` appears in the alert; fuzz target `sigma_import`.
- **Priority:** Low.

### V-5 Behaviour-feature ML model as one extra vote
- **Idea:** a model over run-time behaviour features next to the rule engine, never decisive.
- **Status:** ❌ (`docs/PHASE4_PLAN.md` lists it as out of scope).
- **Decision:** **DEFER** to after Phase 11.
- **Why:** there is no training data. EMBER has static features only; behaviour traces of malware can only come from detonating samples, which the roadmap allows only in the Phase 11 sandbox (isolated VM; samples never enter the repository). Public behaviour-trace datasets use other sensors and feature spaces and their terms are unverified **[?]**. The model also needs the Phase 7 evaluator and training pipeline.
- **Design constraints to record now** (so that Phases 7, 8 and 11 do not close the door): features are bounded per-process counters the engine already keeps (event counts by kind, distinct extensions/directories touched, rule partial matches, tree depth) — never paths or content (privacy); one extractor shared by training and scoring (P-HD-8); own tree evaluator (D-13); a separate `SignalSource` with a cap **below** the Suspicious threshold (40) and never in `decisive_sources`; it can only raise suspicion (same rule as `av-llm`).
- **4Q:** E: mimicry (padding behaviour with benign activity) → monotone features where possible, single capped vote. W: poisoning our own corpus through crafted samples in the sandbox. F: distribution shift between sandbox traces and real machines → calibrated on a benign trace set from the false-positive machines before any score is used. B: everything the sensor cannot see (no ETW-TI).
- **Acceptance/test (for the later phase):** reported AUC and false-positive rate on held-out families; a test proving that the vote alone can never produce Suspicious or Malicious; golden-file parity of the extractor.
- **Priority:** Low.

### V-6 Offline YARA rule suggestion tool
- **Idea:** propose candidate YARA rules from samples (strings that do not occur in clean software), inside the isolated VM.
- **Status:** ❌.
- **Decision:** **ADOPT** as an optional work package of Phase 7 (`av-train yara-suggest`), after the string-reputation index of H-16 exists (same data structure: sorted 64-bit string hashes).
- **Proposal:** clean-room from the published method description only (extract printable ASCII/UTF-16 strings, drop every string present in a clean-software index, score the rest, emit a rule with the required meta fields). The **clean-string index is built by us** in the VM from a licensed Windows installation and common software (hashes of strings only; never committed, like every dataset). Output rules are marked `status = "candidate"`, get `verdict = "suspicious"` and a confidence below the decisive bound, and are never loaded by the product until a person reviews them and the false-positive set passes (T-36). Samples are read as bytes, never executed, and stay in the git-ignored sample directory of the VM.
- **Deps/licence (details §6):** none. yarGen itself (BSD-3-Clause, Python, marked unmaintained) and its successor (GPL-3.0, Go) are **not used**; yarGen's prebuilt clean-string databases are not used either (provenance and terms of the underlying corpus are not stated **[?]**).
- **4Q:** E: samples whose only stable strings are common library strings → the tool reports "no rule" instead of a weak one. W: **crafted samples that steer the generator** towards strings of a system file missing from the clean index, so the suggested rule convicts clean software → candidates are never decisive, review + false-positive run are mandatory, strings shorter than a minimum or present in System32 are refused; the tool parses hostile files → VM only, the existing bounded extractors, a fuzz target for the string extractor. F: brittle string rules that stop matching after a recompilation → candidates are a starting point for a hand-written rule. B: packed or encrypted samples (no strings) → after Phase 6.5 the tool may read emulation dumps.
- **Acceptance/test:** fixtures built at test time (`av-testkit`): three synthetic "family" files sharing marker strings plus clean fixtures → the suggested rule compiles with `av-cli rules check`, matches the three, matches none of the clean fixtures, and contains none of the strings in the clean index; a fixture whose strings are all in the clean index yields no rule; fuzz target `strings_extract`.
- **Priority:** Low.

## 3. Ransomware protection (Phase 8; `av-ransom`)

These four items are input for the Phase 8 plan, which is still to be written and approved. The
described product judges a process by counting distinct files it changed within 60 s (threshold
3) through a chain of filters, then kills it, quarantines its image and restores backups for the
process, its root and its group.

### V-7 Per-process distinct-file counter with weighted indicators
- **Decision:** **ADOPT** (Phase 8 · `av-ransom`, fed by `av-behavior` events).
- **Proposal:**
  - Count **distinct files changed per process instance** (`ProcessKey` = pid + creation time). "Distinct" is by **file identity** (volume + file id; the ETW file key until the service has handles), not by path, so rename chains do not inflate or hide the count.
  - The filter chain of the reviewed product is a single AND chain: every filter is a hole (files under application-data folders, files with an unlisted extension, text-like ciphertext such as Base64, executables). Here **nothing is excluded from counting except our own backup store**; the same criteria become **weights**: user-document locations and known document types weigh more, build/cache/temp locations weigh less.
  - Evidence that a change is an *encryption-like* change comes from content, not from an extension list: **magic-byte loss** (the header matched a known type before and no longer does) and **entropy rise** between the last known state and the new state, sampled through `av-fs` handles by the embedder (D-41: sensors never open files).
  - The counter alone is **one** indicator. A response needs corroboration by an independent one (magic loss or entropy rise on several files, a touched canary, shadow-copy deletion B-0002, a mass rename B-0005). Open question for the Phase 8 plan: a `Ransom` signal source with its own cap versus more `Behavior` rules (C-5).
- **4Q:** E: staying under the count (V-8); spreading work over many processes (tree and machine-wide counters, V-8); encrypting inside a legitimate tool (weights, not exclusions; brief §5); in-place encryption that keeps the first bytes (sample more than the header). W: provoking a response against a legitimate bulk tool by making it touch many documents → corroboration rule; soft response for trusted images (V-1b). F: compression, photo import, build tools, backup software (the classic false positives, THREAT_MODEL §2.8) → weights + corroboration + passive default. B: memory-mapped writes and writes by `System` (V-11); encryption from another machine over SMB (V-8); content sampling races with the writer.
- **Acceptance/test:** brief §8 Phase 8 (the simulator's effect is fully rolled back) plus: the fake-ransomware simulator is detected when it writes only under an application-data folder, with random extensions, and with Base64-armoured output; an archiver compressing the same test tree and a bulk rename raise no response.
- **Priority:** **High**.

### V-8 Lessons from the published defects
- **Decision:** **ADOPT** (Phase 8 · `av-ransom`).
- **(a) No single fixed window.** Keep rate metrics over several horizons (for example one minute, ten minutes) **and** a cumulative counter per process lifetime, per process tree and machine-wide with slow decay; thresholds are on the pair (count, share of changed files that show content evidence). This is the brief's "cumulative counters" made concrete. State is bounded; evictions are counted, never silent.
- **(b) Coverage is every volume.** Fixed and removable volumes including drive roots, mapped drives and UNC paths written from this machine, and local folders shared over SMB (the writer appears as `System`; attribution comes from the SMB session, brief §4) — not only user-profile paths.
- **(c) Entropy has one unit.** A single newtype (bits per byte, 0.0 – 8.0) is the only way to carry an entropy value across crates; thresholds are constants of that type. A unit test pins the scale: a block of one repeated byte is 0, a block with all 256 byte values equally often is 8, and a fixed text sample lies in a stated band; a threshold outside 0 – 8 does not construct. The existing PE entropy helper in `av-scan` moves behind the same type.
- **4Q:** E: slower than any horizon → the lifetime and machine-wide counters plus canaries; encrypting only part of each file (intermittent encryption) → magic loss and sampling at several offsets. W: flooding the bounded counters with junk file events to evict a slow encryptor's state → per-process state is evicted last for processes with content evidence; overflow is reported. F: long-running legitimate processes (sync clients, indexers) accumulate large lifetime counts → the cumulative threshold needs content evidence, not count alone. B: shares written by unmanaged devices are detected without a local process to stop — report and (if configured) end the SMB session.
- **Acceptance/test:** a "slow" simulator mode (one file every few minutes, test directory only) is detected by the cumulative path within a stated number of files; a simulator run on a drive root of a scratch volume and on a loopback share is detected; the entropy unit test above; a state-flood test shows the slow encryptor's counter survives.
- **Priority:** **High**.

### V-9 Quarantine the attacker's image, not the victim files
- **Decision:** **ADOPT** (Phase 8 · `av-ransom`, `av-quarantine`), opt-in (passive default).
- **Proposal:** victim files are never quarantined by the ransomware response — they are user data and are restored by rollback. What may be quarantined is the **attacking object**:
  - the process's main image, opened through the process (handle → file identity, `av-fs`), never by re-resolving the path (junction rule, brief §6), and only after the process is stopped;
  - **not** when the image is a Windows component or on the do-not-touch list, an interpreter or LOLBin, or a trusted-signed image (V-1b) — then the object is the script, DLL or command line if it can be identified, otherwise the response is stop + alert only;
  - quarantine stays reversible (existing Phase 2 properties).
- **4Q:** E: fileless or deleted-on-start images; encryption from an injected trusted process (nothing to quarantine → memory scan first, Phase 6). W: **getting a system or business-critical binary quarantined** by running the encryption inside it (script host, hollowed process) → the exclusions above; image swapped between detection and quarantine → identity taken from the running process, hash recorded. F: a false positive now removes a program instead of a document — worse for the user than an alert → opt-in, corroboration (V-7), one-step restore. B: images on network shares or removable media that disappear.
- **Acceptance/test:** in the VM the fake-ransomware simulator's own executable is quarantined and restorable, the test documents are restored and none of them is in quarantine; the same simulator run through a script host leaves the script host in place and quarantines (or reports) the script; a junction at the image path does not redirect the quarantine.
- **Priority:** Medium.

### V-10 Rollback grouped by process tree
- **Decision:** **ADOPT** (Phase 8 · `av-ransom`, `av-behavior::tree`).
- **Proposal:** every backup-journal entry stores, **at write time**, the acting `ProcessKey`, its **attribution root** and the real creator when it differs from the reported parent (parent-PID spoofing, T-72). A conviction rolls back the files last changed by the convicted process, by its descendants, and by other members of the same attribution root that show the same evidence.
  - The root is the highest ancestor **below** a session/shell/service boundary (shell, service control manager, logon processes are never a root), otherwise "the whole session" becomes one group.
  - Rollback restores a file only if its **last** change came from the convicted set; a file changed afterwards by anyone else is not overwritten — the current version is kept next to the restored one. Rollback itself is journaled and reversible.
  - The tree evicts old exited nodes, so the journal never depends on looking the root up later.
- **4Q:** E: breaking the tree (scheduled task, WMI, service creation, COM launch) so the encryptor has another root → machine-wide counters still detect; those launch paths are behaviour rules of their own. W: **rollback as data destruction** — starting the encryptor inside a tree with the user's editors so that a rollback discards real work → the last-writer rule and keeping current versions; filling the backup store (THREAT_MODEL §2.8 W) → quotas, never-silent overflow. F: a cloud-sync client re-uploads or re-downloads encrypted versions (T-39). B: writes attributed to `System` (mapped writes, SMB) have no tree; injection edges are invisible without ETW-TI.
- **Acceptance/test:** a simulator that spawns two children which encrypt disjoint test files, while an unrelated process edits a third set → both children's files are restored, the unrelated edits are untouched; a file edited by the unrelated process after the simulator touched it keeps the newer content and the pre-attack version is offered separately; PID reuse between the attack and the rollback does not change the result.
- **Priority:** **High**.

## 4. Kernel driver (Phase 10) — proposals for the maintainer only

Per the project rules everything driver-related needs the maintainer's decision first. The two
items are recorded with their value, their conflicts and an acceptance test; no implementation is
planned here. **D-14 limits both:** the driver runs only in the test-signing VM, so neither
protection reaches a normal installation; their value is research and a complete Phase 10
evaluation.

### V-11 Minifilter: full read/write proof and memory-mapped write capture
- **Decision:** **DEFER** to the Phase 10 plan (maintainer approval required).
- **Value:** user mode cannot see writes made through a mapped view (the dirty pages are written later by the system, not by the process), and cannot prove that a process read a whole file and then rewrote it — the most specific ransomware pattern. Both are available to a file-system minifilter through documented callbacks.
- **Until then:** "mapped-file encryption is attributed to `System`" is recorded as a Phase 8 blind spot (V-7 B) and partly covered by content sampling, canaries and the cumulative counters.
- **4Q:** E: partial reads/writes that never complete a "full" pass; section handles duplicated into another process. W: any bug is a system crash (brief §6: minimal kernel code; decisions stay in user mode). F: our own reads and backups intercepted (exclude our process; deadlock tests). B: none added beyond D-14.
- **Acceptance test (Phase 10, VM only):** a simulator variant that modifies its test files only through a writable mapped view is attributed to the simulator process and rolled back; the driver verifier run stays clean; the system is clean after uninstall.

### V-12 Kernel blocking of MBR writes and of vulnerable-driver loads
- **Decision:** split.
  - **Blocking raw-disk (MBR) writes: REJECT** for the current roadmap. A file-system minifilter (the Phase 10 scope) does not sit on the raw-disk path; this would need a second, boot-critical driver class that the roadmap does not contain, for a threat that needs administrator rights to begin with. Detection stays with V-2.
  - **Blocking listed-driver loads: DEFER** to the Phase 10 plan as an optional, opt-in extension of "pre-execution blocking", test-signing VM only. Windows already offers this (the OS blocklist with memory integrity or App Control); the product should first **report whether it is enabled** (V-3 posture check) and must not ask users to weaken platform security (P-HD-9). Microsoft's own page warns that blocking drivers can break devices and, rarely, cause a blue screen.
- **Conflicts:** passive-mode rule (blocking is an active response → opt-in); D-14 (VM only); T-10 (hash lists are evaded; match on Authenticode digest and signer + version, as in V-3b).
- **4Q:** E: unlisted drivers; a driver already loaded before ours. W: **a poisoned or wrong list entry blocks a boot-start driver → unbootable system** → never block boot-start drivers, audit mode first, signed lists, automatic fallback to the last known good list (brief §6). F: hardware stops working after a list update. B: everything the OS loads before our driver.
- **Acceptance test (Phase 10, VM only):** a harmless test driver built by the project (it does nothing) whose digest is on a test list is refused at load, the refusal is logged with the requesting process, an unlisted copy loads, audit mode logs without refusing, and uninstalling leaves the system clean. No real vulnerable driver is used.

## 5. Conflicts with the existing plan (listed, not resolved)

| # | Conflict | Where | Proposed handling (needs a decision) |
|---|---|---|---|
| C-1 | "Trust never softens the detection" versus the existing Benign signals (`SIG-VALID` −10, `SIG-VALID-MICROSOFT` −30), which do lower the score | `av-core::decide`, D-46 | Keep `decide()` (the reduction is bounded and D-46 sized the behaviour cap around it); apply the idea to the response layer only (V-1b) |
| C-2 | V-1a touches a work package that is being implemented | `docs/PHASE1_5_DESIGN_CDE.md` §1 | No design change; three confirmation tests handed to WP C / the phase-end audit |
| C-3 | V-2/V-3c may need sensor changes (system-logger disk or image-load flags, a new contract event, an enrichment field) | D-47, `av-behavior::event` | Spike first; a D-entry amends D-47 only if the existing providers are not enough |
| C-4 | V-2/V-3 simulators attach a scratch virtual disk / write a throw-away service key | CLAUDE.md "ask before changing system settings" | Maintainer approval before the simulators are written; CI runner and VM only |
| C-5 | A single behaviour rule cannot convict (score ≤ 90, non-decisive, D-46), but ransomware response needs a verdict | D-46 | Corroboration by a second independent indicator (V-7); decide `Ransom` source vs more `Behavior` rules in the Phase 8 plan |
| C-6 | Phase 8 needs volume-wide file events and handles, but the volume-wide sensor is reserved for the elevated service (Phase 9) and sensors never open files | D-41 (a), (d) | Phase 8 runs in the foreground CLI as administrator like `av-cli behave`; content sampling is done by the embedder through `av-fs` |
| C-7 | V-9, V-10 and V-12 are active responses | Passive-mode rule (brief §6, Phase 4 plan) | All opt-in; default is detect and report |
| C-8 | "Pre-write backup" has no pre-write hook in user mode before Phase 10 | Brief §8 Phase 8 vs Phase 10 | Out of scope of this addendum; must be answered by the Phase 8 plan (V-10 only fixes how journal entries are keyed) |
| C-9 | V-11/V-12 protections would exist only in the test-signing VM | D-14 | Recorded as proposals; value is evaluation, not user protection |
| C-10 | Sigma tooling: pySigma is LGPL-2.1, Hayabusa AGPL-3.0, the yarGen successor GPL-3.0 | D-04 | None is used; own converter/tool, clean-room |
| C-11 | Imported third-party rules/data are not AGPL files | D-63 (REUSE) | Separate directories with their own licence in `REUSE.toml` (`DRL-1.1`, `Apache-2.0`) and rows in `THIRD_PARTY.md` §5 |
| C-12 | Microsoft blocklist data cannot be redistributed | P-HD-10 pattern | Use LOLDrivers; report the OS feature's state instead |
| C-13 | V-4 would add a YAML parser, which H-7 avoided | Addendum (HydraDragon) C-4 | Deferred; offline tool or optional feature only |
| C-14 | Work-package placement: no phase owns "more behaviour rules" | D-50 order | Phase 8 WP 0, or a small sub-phase after Phase 1.5 (P-VK-11) |

## 6. Licence findings (read 2026-11-29)

| Source | Licence / terms as stated | Use here | Reference |
|---|---|---|---|
| VIRUSKOV / HydraDragon | Mixed signals (GPL-2.0, AGPL, "OpenEDR fork, BSD-3" on its wiki); no licence text on the product page | Ideas only; source not opened | <https://viruskov.com/>, <https://viruskov.com/wiki/index.html> |
| Microsoft vulnerable driver blocklist (policy XML / binaries from the Download Center) | No licence stated on the page; general Microsoft Terms of Use apply (personal, non-commercial use; redistribution of downloads only under their own licence terms). Updated quarterly; the downloadable list is usually more complete than the one in the OS | **Not redistributed.** Posture check of the OS feature; optional user-side import later | <https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules>, <https://www.microsoft.com/en-us/legal/terms-of-use> |
| LOLDrivers (driver data: YAML, JSON, CSV) | Apache-2.0 (repository `LICENSE`); no separate data licence stated. Entries carry SHA-256 and Authenticode hashes; some are marked context-only | Redistributable with attribution (keep licence text and notices); converted offline to our format | <https://github.com/magicsword-io/LOLDrivers>, <https://www.loldrivers.io/> |
| Sigma specification | Public domain | Format may be implemented | <https://github.com/SigmaHQ/sigma-specification> |
| SigmaHQ rules | Detection Rule License 1.1 (SPDX `DRL-1.1`): use, modify, redistribute; keep author, rule link and licence notice when sharing; match messages must name the author | Deferred (V-4); needs `author`/`reference`/`license` rule fields and author in alerts | <https://github.com/SigmaHQ/Detection-Rule-License>, <https://github.com/SigmaHQ/sigma> |
| pySigma | LGPL-2.1 | Not used (D-04) | <https://github.com/SigmaHQ/pySigma> |
| Hayabusa (engine) | AGPL-3.0 | Not used (D-04); code not read | <https://github.com/Yamato-Security/hayabusa> |
| Hayabusa rule set | Not confirmed **[?]** (derived largely from SigmaHQ rules, so DRL terms apply at least to those) | Not used | <https://github.com/Yamato-Security/hayabusa-rules> |
| yarGen | BSD-3-Clause (repository `LICENSE`); Python; marked unmaintained upstream; prebuilt clean-string databases with unstated corpus terms **[?]** | Not used; method reimplemented clean-room, own clean-string index | <https://github.com/Neo23x0/yarGen> |
| yarGen successor (Go) | GPL-3.0 | Not used (D-04) | <https://github.com/Neo23x0/yarGen-Go> |
| Microsoft Learn pages cited (events, driver callbacks) | Documentation, cited by link only | References | — |

## 7. Threats and coverage introduced by the proposals (provisional)

`docs/THREAT_MODEL.md` and `docs/COVERAGE.md` are **not** changed until the proposals are
approved. The rows below move there (with normal T-numbers) on approval.

| ID | Threat | Category | Mitigation (proposed) |
|---|---|---|---|
| T-VK-1 | **Soft response earned by trust** (ransomware inside a trusted signed process or a script host) | E | Softening changes only irreversible actions (terminate → suspend), never alert/backup/rollback; none for interpreters, memory findings or listed signers (V-1) |
| T-VK-2 | **Listed secondary signer behind a trusted primary signer** | E | Any listed signer among all signers removes trust (V-1a) |
| T-VK-3 | **Raw-disk write through paths the sensor does not report** (pass-through IOCTLs, vulnerable driver) | B | Residual; V-2 covers plain writes only |
| T-VK-4 | **Driver list poisoning or list-driven breakage** (a boot-critical driver listed) | W, F | Detect only, never quarantine or block; calibration before every list update; signed lists from Phase 9 (V-3, V-12) |
| T-VK-5 | **Hash-variant vulnerable drivers** (T-10) | E | Authenticode digest as the key; signer + version rules later (V-3b) |
| T-VK-6 | **Hostile community rules / unfaithful conversion** | W, F | Converter refuses what it cannot express; review, caps, no run-time fetching (V-4) |
| T-VK-7 | **Rule generator steered by crafted samples** towards clean-software strings | W | Candidates never decisive; review + false-positive run; clean index; VM only (V-6) |
| T-VK-8 | **Counter evasion** (slow, intermittent, multi-process, excluded locations) | E | Weights instead of exclusions; several horizons + lifetime, tree and machine-wide counters; content evidence (V-7, V-8) |
| T-VK-9 | **Quarantine of a critical binary** by encrypting from inside it | W | Never quarantine system, interpreter or trusted images; identity from the running process (V-9) |
| T-VK-10 | **Rollback as data destruction** (legitimate edits discarded by a tree-wide rollback) | W, F | Last-writer rule; current versions kept; rollback reversible; roots stop at session boundaries (V-10) |
| T-VK-11 | **Memory-mapped encryption attributed to `System`** | B | Content sampling, canaries, cumulative counters now; kernel capture only in Phase 10 (V-11) |
| T-VK-12 | **Entropy unit mix-up** (thresholds in a different scale than the values) | F | One newtype, pinned by a unit test (V-8c) |

| Technique | Name | Today | Proposed by | Phase | Planned test |
|---|---|---|---|---|---|
| T1561.002 / T1542.003 | Disk structure wipe / bootkit (raw-disk write) | ❌ | V-2 rule | 8 (WP 0) | simulator writing one sector of its own scratch virtual disk |
| T1543.003 / T1068 | Kernel-driver service / exploitation via a vulnerable driver | ❌ | V-3a registry rule; V-3b listed-driver signal; V-3c load-time match | 8 (WP 0), after 1.5 WP D | throw-away service key; synthetic PE with a test digest; no driver loaded |
| T1553.002 | Code signing (listed signer overrides trust) | 🟡 (WP C in progress) | V-1a | 1.5 WP C | dual-signer and clean-hash override tests |
| T1486 | Data encrypted for impact | 🟡 (B-0005 only) | V-7, V-8, V-9, V-10 | 8 | fake ransomware incl. slow, application-data, drive-root, share and multi-process modes; full rollback |
| T1485 | Data destruction (against our own rollback/quarantine) | ❌ | V-9, V-10 safeguards | 8 | last-writer and critical-binary tests |

## 8. Summary

| # | Idea | Decision | Phase / crate | Priority |
|---|---|---|---|---|
| V-1 | Trust softens response only; listed signer overrides | ADOPT | (a) 1.5 WP C checks · `av-sig`/`av-scan`; (b) 8 · `av-core` response policy | High / Medium |
| V-2 | Raw-disk write rule | ADOPT (after sensor spike) | 8 WP 0 · `rules/behavior`, `av-behavior`, `av-sim` | Medium |
| V-3 | Vulnerable-driver detection | ADOPT | (a) 8 WP 0 rule; (b) after 1.5 WP D · `av-scan`; (c) 8 WP 0 after spike | High / Medium |
| V-4 | Sigma import | DEFER | after 9 · `av-cli` (optional) | Low |
| V-5 | Behaviour ML vote | DEFER | after 11 · `av-ml`, `av-behavior` | Low |
| V-6 | YARA suggestion tool | ADOPT | 7 (optional WP) · `av-train` | Low |
| V-7 | Distinct-file counter, weighted indicators | ADOPT | 8 · `av-ransom` | High |
| V-8 | Cumulative counters, all volumes, entropy unit | ADOPT | 8 · `av-ransom` | High |
| V-9 | Quarantine the attacker's image | ADOPT (opt-in) | 8 · `av-ransom`, `av-quarantine` | Medium |
| V-10 | Tree-grouped rollback | ADOPT | 8 · `av-ransom`, `av-behavior::tree` | High |
| V-11 | Kernel read/write proof, mapped writes | DEFER (maintainer) | 10 | — |
| V-12 | Kernel blocking: MBR writes / driver loads | REJECT (MBR) / DEFER (driver loads, maintainer) | — / 10 | — |
