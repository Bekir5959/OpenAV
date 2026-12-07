# End-of-work audit: release preparation, Phase 12 WP F–F3, the WSB sub-phase and the deferred MINORs

- **Scope:** `git diff 7f38e3c..3f46e4f` on the branch `integration` (D-95). 7f38e3c is the last
  audited commit of `docs/audits/2026-12-02-phase9_5-10-12-net.md`. The diff covers:
  - A-3/A-6 fixes (D-290, D-291);
  - release preparation (D-292, D-293);
  - Phase 12 WP F, F2 and F3 (D-313..D-327);
  - the WSB sub-phase: Windows Sandbox backend and local CAPE VM scripts (D-420..D-432);
  - the deferred-MINOR fixes (D-280, D-294..D-299).
- **Method:** one read-only review on the review model (`fable-auditor`), prioritised by privilege
  boundary, then untrusted-input parsers, then sandbox isolation claims, then test integrity. It
  read code only; nothing was built, run or fuzzed. The review stopped at its turn limit and
  reported what it had read; the gaps are listed under "Not covered".
- **Fixes:** the IMPORTANT finding goes to one `fable-solver` brief
  (`.claude/escalations/2026-12-02-end-audit-s1.md`, not versioned). MINOR findings are fixed in
  their lanes or deferred with a reason in `docs/DECISIONS.md`.

## Findings

No CRITICAL findings.

### IMPORTANT

| # | Area | Finding |
|---|---|---|
| S-1 (suspected) | `tools/windows/cape-vm` (09, 04, 02, 00 `-Final`) | The analysis guest sits on libvirt's default NAT network. The scripts drop only INPUT to the CAPE API and SSH on the Ubuntu VM: nothing drops FORWARD from the guest network to the internal switch (or anywhere else), and the host has no firewall rule against the VM. A detonated sample could reach the host's listeners on 192.168.250.1 through the VM's masquerade. `-Final` does not check this direction, although the README claims host-and-VM-only isolation. |

### MINOR

| # | Area | Finding |
|---|---|---|
| M-1 | `av-ipc::trust` | The elevation check walks the lexical path while the security read follows reparse points; a user-made junction to the install folder passes and can be retargeted before the launch. |
| M-2 | `av-desktop` `cape_vm_run` | Picked ISO/SHA256SUMS paths may end in `\`, so a quoted path can escape its quotes on the elevated script's argument line. |
| M-3 | `av-desktop` CAPE VM runner; `CapeVm.psm1` state | The elevated run writes fixed file names in a folder of the user's profile that a medium-integrity process controls (link-following). |
| M-4 | `av-detonate::wsb::runner` | After a run, files the sample wrote into the writable `out\` folder (up to 64 MiB / 4,096 entries) stay in the user's profile. |
| M-5 | `av-desktop-model::remote::endpoint_ok` | `http://localhost:80@evil.example/` passes the local/private check; the command line refuses it later, so the app saves a configuration that fails. |
| M-6 (suspected) | `av-service` driver verdict cache (D-285) | The key is content hash plus definitions fingerprint; a verdict that depends on the file name (name tricks) could be reused for the same bytes under another name. |
| M-7 | `av-desktop` `wsb_supported` | A transient failure of the capability probe is cached as "not supported" until the app restarts. |

### INFO

- **Driver hashing time:** every execute request now hashes up to `MAX_DATA` before the cache lookup. Very large images could pass the driver timeout and fail open. Watch `driver-soak`.
- **Recovery targets:** `restore_from_shadow` and `undelete_extract` validate the shape of `to`/`path` but do not bind them to a picker result. A compromised web view plus one UAC approval could write to any administrator-writable place.
- **`wsb-record` guard:** relies on `USERNAME` and fixed paths. It guards against mistakes, not attackers (documented).
- **Machine checks:** `SYSTEM_DISK = 0` is an assumption (D-315). `ScanMemory` is open to the agent role and spends the shared memory-scan budget.
- **CAPEv2 checkout:** `04-install-cape.ps1` clones CAPEv2 at an unpinned HEAD and runs its installers as root inside the VM.
- **Elevation by another account:** elevating as a different administrator puts the CAPE scripts' `%LOCALAPPDATA%` state in that account's profile.

### Checked and found sound

- B-8 `full_path`: never sent to clients.
- `av_ipc::trust::offending`: fails closed.
- The new IPC verbs: roles and bounds.
- A-3 and A-6 as described.
- The elevated `av-cli` argument kinds.
- The WSB result parser and its fuzz target.
- The `.wsb` configuration: networking off by default, input read-only, XML-escaped paths, a fixed logon command.

## Test integrity (CLAUDE.md §5)

- No deleted test, no new `#[ignore]`, no `continue-on-error`.
- Changed expectations:
  - `av-net` `state_is_bounded_and_counted` (A-4, D-287): documented and at least as strict.
  - `ui/av-desktop-model/src/view.rs`, the Protection row's state, from "Command line only" to "Not reported by the service" (WP F, commit 1cab7c8): an intentional behaviour change with added assertions, not a weakening. It was not called out before; it is recorded here.
- The B-10 CI step (D-280): a pipe stage's exit code is not propagated, but `test -x` and the `1 passed` check keep the step blocking.
- No automated acceptance exists yet for Windows Sandbox (manual test `docs/WSB_PLAN.md` §6) or for the CAPE VM scripts (parse check and sizing tests only). The CAPE VM scripts have not run on real hardware.

## Not covered

- `ui/av-desktop/web/app.js` and `app.css`.
- Most of `av-desktop-model` (`tools.rs`, `machine.rs`, `view.rs`, the tails of `capevm.rs` and `remote.rs`).
- `av-detonate` `backend.rs`, `wsb/signals.rs`, the tails of `wsb/job.rs` and `wsb/host.rs`.
- Parts of `av-cli` (`wsb.rs` printing, `service.rs`, `main.rs`).
- `av-service::netmon` and the `av-net` fixes (D-295..D-298).
- `av-agent::settings_win` and `av-remote::consent`.
- The new test files.
- `install.ps1`, `uninstall.ps1` and `build-release.ps1`.
- CAPE scripts 01, 03 and 05–08 in detail.
- The documents against the code.

These are recorded as not audited by the review model. The full CI covers the mechanical part.

## Status

- **Last audited commit:** 3f46e4f (diff 7f38e3c..3f46e4f).
- **Fixes:** recorded below when done.

## Fixes

- **IMPORTANT, fixed:** S-1, commit e1473ad (D-282). Inside the Ubuntu VM, `openav-guest-guard.service` drops FORWARD from the guest network to the internal network and to everything else. It uses the mangle table, ahead of libvirt's filter rules. The host's firewall blocks all inbound on the internal switch's interface. `00-preflight -Final` checks both (`guest-forward`, `host-firewall`). 13 sizing-test expectations cover the rule lines. Not yet run on real hardware.
- **MINOR:**
  - M-4 fixed (D-283, test `the_output_folder_keeps_only_the_result`).
  - M-6 deferred with its reason (D-283).
  - M-1, M-2, M-3, M-5 and M-7 fixed in the desktop-app lane (D-328):
    - M-1: no reparse point anywhere on the elevation path; test `only_plain_absolute_paths_are_walked` and a junction case on Windows.
    - M-2: no trailing `\`.
    - M-3: the elevated run writes into a fresh, admin-only run folder under `%ProgramData%`, refused if the folder is a reparse point or owned by someone else.
    - M-5: the authority is parsed, so `@` and extra colons are refused.
    - M-7: only a definite answer is cached.
- **Full CI** of the tree with all fixes (1626a78): run 46837581299, green.
