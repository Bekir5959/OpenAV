# End-user tests on a real Windows PC

This is a checklist for testing an installed OpenAV build (`docs/INSTALL.md`) the way a home user
would meet it. Each test lists what you do, what you should see in the app (and, where it
helps, on the command line), and what counts as a failure. Write down what you see; a failure is
as useful as a pass.

**Safety:**
- Use a test computer.
- The harmless simulators (`dist\test-tools\av-sim.exe`) only touch files they create in a folder
  you name, and they refuse to run without `--i-am-in-a-vm` (the flag means "this is a test
  machine").
- Real malware belongs only on an isolated machine without your accounts, network shares or
  backups; never copy samples into the repository.
- In a terminal, `av-cli` means `& "C:\Program Files\OpenAV\av-cli.exe"`.

Create a test folder first, for example `C:\Users\<you>\Desktop\avtest` (inside the default
protected and watched folders).

## A. First look (2 minutes)

| # | Do | Expect |
|---|---|---|
| A1 | Sign in after installing | The tray icon (AV mark) appears; the main window opens from the tray. |
| A2 | Open Overview | Today's figures, an empty "To review" list, and a Protection section that lists only components that are off or degraded. |
| A3 | Settings → About | Version, GNU AGPL-3.0-or-later, source link, definitions fingerprint. |
| A4 | `av-cli service status` | `running`, components listed, `log intact`. |
| A5 | Open Protection | Network exposure, Script scanning and Secure Boot checks, each with its reason ("Unknown" with the reason where Windows did not answer); Boot records and Recovery fill in after a moment. |
| A6 | Event log → Verify log | "The event log is intact: every record up to number N checks out". |

## B. Viruses and malicious files

| # | Do | Expect |
|---|---|---|
| B1 | Download the EICAR test file from <https://www.eicar.org> (`eicar.com`, `eicar.com.txt`, `eicar_com.zip`) into the test folder | Within seconds: an alert ("Malicious", the file name, "OpenAV moved the file to the vault" with the response policy on, or "didn't touch the file" in passive mode), the trust line, and an entry in Findings. |
| B2 | Open the finding | Score 100, the decision line, the reason `EICAR_TEST_FILE` (YARA), "What OpenAV did". |
| B3 | The zipped EICAR | Found inside the archive; the object path shows the entry. |
| B4 | Vault → Restore, then Delete | Restore asks for an administrator (UAC) and puts the file back in its old place unchanged; Delete removes it for good. |
| B5 | Scan → Folder → the test folder | Progress, counters; "Files that couldn't be scanned aren't counted as clean". |
| B6 | Scan → Quick | Your Downloads and Desktop; no false alarms on your normal files. |
| B7 | A program you trust that was flagged → Finding → Trust | UAC; afterwards it is no longer flagged or blocked. |
| B8 | *(isolated machine only)* Real samples | Record verdict, score and reasons for each; note misses and false positives. |
| B9 | An installer or tool you use daily | No alert. A *Suspicious* verdict on a clean program is a false positive: note the reasons shown. |
| B10 | *(only with your own CAPE server or AI analyst key)* Settings → Remote analysis: fill in the address and key, Save; "Grant…" on a scope shows the notice, "I agree" records it. Then open a finding whose file is still in place → "Submit to sandbox" / "Ask AI analyst" | The notice names the endpoint; the consent row says Granted; the finding page shows the tool's answer. Revoke removes the buttons. Without a granted consent nothing is sent. |

## C. Ransomware

The guard protects Documents, Pictures and Desktop by default. Run in a terminal inside the
test folder's parent:

```powershell
$t = "$env:USERPROFILE\Desktop\avtest\ransom"; New-Item -ItemType Directory -Force $t
dist\test-tools\av-sim.exe ransom-sim --i-am-in-a-vm --dir $t --prepare --files 200
dist\test-tools\av-sim.exe ransom-sim --i-am-in-a-vm --dir $t --pace-ms 100
dist\test-tools\av-sim.exe ransom-sim --i-am-in-a-vm --dir $t --verify
dist\test-tools\av-sim.exe ransom-sim --i-am-in-a-vm --dir $t --undo
```

| # | Do | Expect |
|---|---|---|
| C1 | The run above, response policy on (default) | Within a few seconds the simulator is suspended. Settings → "Stop malicious processes" decides whether it is also terminated. Its changes are rolled back. `--verify` prints that every file is back, byte-identical, and no note is left. Event log: `guard.indicator`, `guard.response`, `guard.rollback`. |
| C2 | The same with Settings → Response switches off (passive) | Detected and reported (indicators, response record "allowed: none"), but nothing stopped. `--verify` fails until you run `--undo`. |
| C3 | Two processes: add `--children 2` | Both children stopped; the rollback covers both. |
| C4 | Unpaced (no `--pace-ms`) | Finished before detection: the rollback still restores the files after the fact. |
| C5 | Protection → Recovery: the shadow copies; "Restore a file" on one, type the file's path, choose where to save (UAC). Protection → Deleted files → "Find deleted files" on the drive (UAC), "Recover" one. Protection → Identify ransomware → choose the folder with the encrypted files and the note. | Shadow copies listed (or "No shadow copies"); the restored copy is saved where you chose; deleted files listed by what can be recovered; the family identified where known, with the disclaimer. |
| C6 | Only with the driver installed in enforce mode (`docs/INSTALL.md` §5): after C1, start the same `av-sim.exe ransom-sim` again from a normal (not elevated) PowerShell. | Refused at start ("Access is denied"); the event log has a `driver.detection` record with `block_list` true and no new `guard.indicator` records (Phase 13 WP 2, D-443). |

## D. Behaviour (living-off-the-land tricks)

Each simulator imitates one technique harmlessly; use `--undo` where it applies:

```powershell
$d = "$env:USERPROFILE\Desktop\avtest\sim"; New-Item -ItemType Directory -Force $d
foreach ($s in 'office-child','encoded-ps','run-key','rename-burst','certutil-dryrun','shadow-delete-dryrun') {
  dist\test-tools\av-sim.exe $s --i-am-in-a-vm --dir $d
}
dist\test-tools\av-sim.exe run-key --i-am-in-a-vm --dir $d --undo
```

| # | Expect |
|---|---|
| D1 | A `behavior.alert` per simulator (B-0001…B-0006) in the event log and the app's Event log, with ATT&CK ids. |
| D2 | `shadow-list` (the negative case) produces no alert. |

## E. Memory and scripts

| # | Do | Expect |
|---|---|---|
| E1 | `dist\test-tools\av-sim.exe mem-decrypt --i-am-in-a-vm --dir $d` (it waits; press Enter to end), and meanwhile `av-cli memscan --pid <its pid>` | `EICAR_EMBEDDED` in a private executable region (`MEM-PRIVATE-EXEC`). |
| E2 | `av-cli amsi register` (elevated), then in PowerShell: `$a='X5O!P%@AP[4\PZX54(P^)7CC)7}$'; $b='EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'; Write-Output ($a+$b)` | The AMSI provider reports the deobfuscated script (passive). `av-cli amsi unregister` afterwards. |

## F. Network

The service can run the network monitor itself: Settings → "Watch network connections" (UAC). It reads the indicator lists from `C:\ProgramData\OpenAV\net-lists\*.txt` (copy the test list there first, then switch it on, or switch it off and on again after changing the lists). List hits appear in the Event log as `net.finding`. The command-line monitor below still works beside it, and is needed for TLS fingerprints (`--tls`).
The installer puts the imported lists there (signature-base C2 domains and addresses, abuse.ch Feodo C2 addresses and JA3 fingerprints, D-284). For a predictable hit, make a test list as well:

```powershell
$l = "$env:USERPROFILE\Desktop\avtest\lists"; New-Item -ItemType Directory -Force $l
"domain  openav-test.example  NET-TEST-DOMAIN  50" | Set-Content "$l\test.txt"
av-cli net lists check $l
av-cli net watch --lists $l --tls --for-secs 60     # elevated; in another window:
Resolve-DnsName openav-test.example                  # NXDOMAIN is fine: the query itself is the signal
```

| # | Do | Expect |
|---|---|---|
| F1 | The steps above | A finding for the process that asked (PowerShell), `NET-TEST-DOMAIN`, score 50 → Suspicious. |
| F1b | With the test list in `C:\ProgramData\OpenAV\net-lists\` and Settings → "Watch network connections" on, repeat the DNS query of F1 (no terminal monitor needed) | Overview: "network monitor" in the running sentence. Event log: a `net.finding` warning for the process, `NET-TEST-DOMAIN`. |
| F5 | Protection → Analyse a capture → choose a pcap/pcapng file | The tool's lines (TLS ClientHellos, DNS, findings when lists are installed next to av-cli in `net-lists`), "Nothing found" / "Findings" / "Malicious". |
| F2 | Browse a few HTTPS sites during `net watch --tls` | TLS facts (SNI, JA3, JA4) with `--events`; no findings without list hits. |
| F3 | Protection → Network exposure (or `av-cli net exposure`) | SMBv1, Remote Desktop without NLA, SMB signing: each Fine / Needs attention / Unknown with the reason. An exposed SMBv1 or Remote Desktop also shows on the Overview. Nothing is changed. |
| F4 | `av-cli net watch --lists $l --contain` and repeat F1 | The process's network access is blocked until the run ends (WFP dynamic session). |

## G. USB, downloads, archives

| # | Do | Expect |
|---|---|---|
| G1 | Copy the EICAR zip onto a USB stick and plug it in (with `--devices` in a `av-cli watch`, or the service's device arrival) | The file is found when the stick mounts. |
| G2 | A file with a double extension (`invoice.pdf.exe`, a copy of any harmless exe renamed) | A name-trick reason (`NAME-DOUBLE-EXT`), Suspicious at least. |
| G3 | A RAR or 7z with EICAR inside | Found in the archive (RAR through `av-rar-worker`). |

## H. Self-protection

| # | Do | Expect |
|---|---|---|
| H1 | Task Manager → end `av-service.exe` | The watchdog restarts it within seconds; a `service.restarted` alarm. |
| H2 | `sc stop OpenAV` (elevated) | Refused (unauthorised stop recorded). `av-cli service authorise-stop --reason test` allows one stop for 60 s. |
| H3 | Edit `C:\ProgramData\OpenAV\config\service.toml` by hand | `tamper.config` alarm. |
| H4 | Restart Windows, sign in, wait one minute; then `sc query OpenAV`, `sc query OpenAVWatchdog` (with the driver also `sc query OpenAVFilter`) and repeat C1. | Both services `RUNNING` without anything started by hand (automatic start); the desktop app is in the tray and shows Protected; with the driver the filter is running; C1 gives the same result as before the restart. The event log has a new `service.started` record after the boot. No CI runner can restart, so this is the only check of the start after a boot. |

## I. Boot records

| # | Do | Expect |
|---|---|---|
| I1 | Protection → Boot records → "Take baseline" (UAC prompt), then open Protection again | "Disk 0 · baseline taken just now", "Unchanged". Secure Boot's state is in the Secure Boot section. The command line keeps its own baselines for other disks: `av-cli boot baseline --disk N --out … --key … --new-key`. |

## J. Known limits of this build

- **Local sandbox analysis:** Windows Sandbox (`av-cli detonate --sandbox windows`) and the local CAPE VM (`tools/windows/cape-vm/`) are tested by the procedure in `docs/WSB_PLAN.md` §6 and the CAPE VM README, not in this list.
- **Remote analysis:** set up in Settings → Remote analysis with your own CAPE server and/or AI analyst key (D-322); nothing is sent before you grant a consent there. "Submit to sandbox" / "Ask AI analyst" appear on a finding while the consent is granted and the file is still at its place.
- **Command line only (D-317, D-321):** TLS fingerprints from the packet capture (`av-cli net watch --tls`) and containment of one process by hand (`av-cli net contain`); the app's network monitor watches connections and DNS only and responds through the guard's "Cut a suspicious process's network access" switch. The app's Boot records check reads disk 0 only. Network findings are in the Event log, not in Findings (which lists files).
- **Shared computers:** findings are visible to every user of the app on the same PC (T-412). From the integration branch on, another user's scan cannot be paused or stopped (audit A-3).
- **The minifilter:** optional and test-signed; Driver Verifier is still open (D-268).
- **Ransomware canaries (D-439, T-478):** a script or shell (cmd, PowerShell, python, node, ...) that deletes or rewrites a protected folder in bulk, for example `rmdir /s /q` or `Remove-Item -Recurse -Force` over a subfolder of Documents, changes a hidden canary file and is convicted at once: the shell and the programs started from it are suspended and its changes rolled back. Delete such folders in Explorer instead, or use the finding's Trust action to lift a wrong verdict. Please note when this happens to you.
- **Administrator actions** (Restore, Trust, Take baseline, Settings, the CAPE VM steps) work only
  in the installed copy under `C:\Program Files\OpenAV`; from `dist\` the app says so (D-327).
- **The tray popup:** whether it closes when you click elsewhere is checked by hand only (D-312). Please note what you see.
