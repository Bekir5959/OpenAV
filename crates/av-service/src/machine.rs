// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Machine checks for the desktop app (Phase 12 WP F, D-313..D-316): the posture of the
//! machine (network exposure, the script scanning provider, Secure Boot), a verification of
//! the event log on request, the system disk's boot records against a baseline the service
//! keeps in its data directory, and the list of shadow copies. Everything here only reads,
//! except taking a boot baseline (administrator CLI), which writes into the data directory.
//! The service runs as SYSTEM, so it can read what the unprivileged app cannot (registry
//! values, the physical disk, WMI's shadow copies) and hands the app the result only.

use std::path::{Path, PathBuf};

use av_boot::baseline::{self, Baseline};
use av_boot::check::{self, Severity};
use av_boot::disk::Disk;
use av_boot::fat::FatLimits;
use av_boot::layout::read_layout;
use av_ipc::checks::{
    BootFinding, BootReport, BootState, Check, CheckGroup, CheckState, LogCheck, MAX_BOOT_FINDINGS,
    MAX_CHECKS, MAX_SHADOW_COPIES, ShadowCopy,
};
use av_ipc::policy::ClientIdentity;
use av_ipc::{Request, Response};
use av_net::exposure::{ExposureCheck, ExposureSeverity, ExposureState};
use av_tlog::{Entry, Severity as LogSeverity};

use crate::core::ServiceCore;

/// The disk whose boot records are checked: the first physical disk, which holds the boot
/// records on a typical single-disk home computer (D-315).
pub const SYSTEM_DISK: u32 = 0;

/// `boot/` in the data directory: the baseline and its key.
fn boot_dir(data: &Path) -> PathBuf {
    data.join("boot")
}

fn baseline_file(data: &Path) -> PathBuf {
    boot_dir(data).join("baseline.bin")
}

fn key_file(data: &Path) -> PathBuf {
    boot_dir(data).join("baseline.key")
}

fn failed(message: impl Into<String>) -> Response {
    Response::Error {
        code: "failed".into(),
        message: message.into(),
    }
}

impl ServiceCore {
    /// Answers the machine-check verbs.
    pub fn handle_machine(&self, request: &Request, client: &ClientIdentity) -> Response {
        match request {
            Request::Posture => Response::Posture { checks: posture() },
            Request::VerifyLog => Response::LogCheck(self.verify_log()),
            Request::BootStatus => match open_system_disk() {
                Ok(mut d) => Response::Boot(Box::new(boot_status(
                    d.as_mut(),
                    SYSTEM_DISK,
                    &self.layout().data,
                ))),
                Err(e) => Response::Boot(Box::new(unreadable(SYSTEM_DISK, &self.layout().data, e))),
            },
            Request::BootBaseline => {
                let taken = open_system_disk()
                    .and_then(|mut d| take_baseline(d.as_mut(), &self.layout().data, now()));
                match taken {
                    Ok(()) => {
                        self.record(
                            Entry::new(
                                LogSeverity::Info,
                                "boot.baseline",
                                "service",
                                "a new boot-record baseline of the system disk was taken",
                            )
                            .field("disk", SYSTEM_DISK)
                            .field("pid", client.peer.pid)
                            .field("user", &client.peer.user),
                        );
                        match open_system_disk() {
                            Ok(mut d) => Response::Boot(Box::new(boot_status(
                                d.as_mut(),
                                SYSTEM_DISK,
                                &self.layout().data,
                            ))),
                            Err(e) => failed(e),
                        }
                    }
                    Err(e) => failed(e),
                }
            }
            Request::ScanMemory { pid } => self.scan_memory(*pid, client),
            Request::ShadowCopies => match av_ransom::recovery::vss::list() {
                Ok(list) => Response::ShadowCopies {
                    items: shadow_copies(list),
                },
                Err(e) => failed(format!("shadow copies: {e}")),
            },
            _ => Response::Error {
                code: "bad_request".into(),
                message: "not a machine check".into(),
            },
        }
    }

    /// Queues a memory scan of `pid` for the memory scanner (D-319): the same scan, budget
    /// and records as a scan the guard asks for (`memscan.finding`, `memscan.clean`,
    /// `memscan.skipped`, `memscan.incomplete`).
    fn scan_memory(&self, pid: u32, client: &ClientIdentity) -> Response {
        let key = match av_ransom::process::key_of(pid) {
            Ok(k) => k,
            Err(e) => return failed(format!("process {pid}: {e}")),
        };
        if !self.request_memscan(key) {
            return failed("memory scanning is off, or its queue is full; try again later");
        }
        self.record(
            Entry::new(
                LogSeverity::Info,
                "memscan.requested",
                "service",
                &format!("a memory scan of process {pid} was requested"),
            )
            .field("subject", pid)
            .field("pid", client.peer.pid)
            .field("user", &client.peer.user),
        );
        Response::Done {
            message: format!(
                "the memory of process {pid} is queued for a scan; the result appears in the event log"
            ),
        }
    }

    /// Verifies the current log segment against the writer's head and anchor now. A problem
    /// goes through the integrity check, which records the alarm and seals the segment.
    fn verify_log(&self) -> LogCheck {
        let (checked, last_record) = self.check_log();
        match checked {
            Ok(()) => LogCheck {
                intact: true,
                last_record,
                problem: None,
            },
            Err(t) => {
                let problem = av_ipc::app::cut(&t.to_string(), av_ipc::app::MAX_PATH);
                // Records `tamper.log`, seals the segment and marks the log as not intact.
                let _ = self.check_integrity();
                LogCheck {
                    intact: false,
                    last_record,
                    problem: Some(problem),
                }
            }
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The posture checks of this machine.
#[must_use]
pub fn posture() -> Vec<Check> {
    let mut out = exposure(&av_net::exposure::evaluate(
        &av_net::exposure::read_registry(),
    ));
    out.push(script_scanning(script_provider()));
    out.push(secure_boot(&av_boot::secureboot::report()));
    out.truncate(MAX_CHECKS);
    out
}

/// The network exposure checks as posture checks.
#[must_use]
pub fn exposure(checks: &[ExposureCheck]) -> Vec<Check> {
    checks
        .iter()
        .map(|c| Check {
            id: c.id.to_owned(),
            group: CheckGroup::Network,
            title: c.title.to_owned(),
            state: match c.state {
                ExposureState::Exposed => CheckState::Attention,
                ExposureState::NotExposed => CheckState::Ok,
                ExposureState::Unknown => CheckState::Unknown,
            },
            warning: c.severity == ExposureSeverity::Warning,
            detail: av_ipc::app::cut(&c.detail, av_ipc::app::MAX_PATH),
        })
        .collect()
}

/// Whether the OpenAV script scanning (AMSI) provider is registered: `Ok(true/false)`, or why
/// it could not be read.
#[cfg(windows)]
fn script_provider() -> Result<bool, String> {
    let s = av_amsi::win::status();
    Ok(s.provider_registered && s.dll.is_some())
}

#[cfg(not(windows))]
fn script_provider() -> Result<bool, String> {
    Err("script scanning exists on Windows only".into())
}

/// The script scanning check.
#[must_use]
pub fn script_scanning(registered: Result<bool, String>) -> Check {
    let (state, detail) = match registered {
        Ok(true) => (
            CheckState::Ok,
            "the OpenAV provider is registered with the Antimalware Scan Interface".to_owned(),
        ),
        Ok(false) => (
            CheckState::Attention,
            "the OpenAV provider is not registered (av-cli amsi register)".to_owned(),
        ),
        Err(e) => (CheckState::Unknown, e),
    };
    Check {
        id: "script_scanning".into(),
        group: CheckGroup::Scripts,
        title: "Script scanning (PowerShell, scripts, macros)".into(),
        state,
        warning: false,
        detail,
    }
}

/// The Secure Boot check.
#[must_use]
pub fn secure_boot(r: &av_boot::secureboot::SecureBootReport) -> Check {
    use av_boot::secureboot::{Firmware, Tri};
    let (state, detail) = match (r.firmware, r.secure_boot, r.setup_mode) {
        (_, Tri::On, Tri::On) => (
            CheckState::Attention,
            "Secure Boot is on, but the firmware is in setup mode: anyone can enroll keys"
                .to_owned(),
        ),
        (_, Tri::On, _) => (CheckState::Ok, "Secure Boot is on".to_owned()),
        (Firmware::Bios, _, _) => (
            CheckState::Attention,
            "the computer starts in legacy BIOS mode, which has no Secure Boot".to_owned(),
        ),
        (_, Tri::Off, _) => (CheckState::Attention, "Secure Boot is off".to_owned()),
        (_, Tri::Unknown, _) => (
            CheckState::Unknown,
            r.notes
                .first()
                .cloned()
                .unwrap_or_else(|| "the Secure Boot state could not be read".to_owned()),
        ),
    };
    Check {
        id: "secure_boot".into(),
        group: CheckGroup::Boot,
        title: "Secure Boot".into(),
        state,
        warning: false,
        detail: av_ipc::app::cut(&detail, av_ipc::app::MAX_PATH),
    }
}

#[cfg(windows)]
fn open_system_disk() -> Result<Box<dyn Disk>, String> {
    Ok(Box::new(
        av_boot::disk::PhysicalDrive::open(SYSTEM_DISK)
            .map_err(|e| format!("PhysicalDrive{SYSTEM_DISK}: {e}"))?,
    ))
}

#[cfg(not(windows))]
fn open_system_disk() -> Result<Box<dyn Disk>, String> {
    Err("boot records are read on Windows only".into())
}

fn baseline_taken(data: &Path) -> Option<u64> {
    load_baseline(data).ok().map(|b| b.created)
}

fn load_baseline(data: &Path) -> Result<Baseline, String> {
    let key = baseline::load_key(&key_file(data)).map_err(|e| format!("baseline key: {e}"))?;
    let bytes = baseline::read_file(&baseline_file(data)).map_err(|e| format!("baseline: {e}"))?;
    Baseline::load(&bytes, &key).map_err(|e| format!("baseline: {e}"))
}

fn unreadable(disk: u32, data: &Path, why: String) -> BootReport {
    BootReport {
        disk,
        state: BootState::Unreadable,
        baseline_taken: baseline_taken(data),
        findings: Vec::new(),
        detail: Some(av_ipc::app::cut(&why, av_ipc::app::MAX_PATH)),
    }
}

/// Checks the boot records on `disk` (structure, and against the baseline in `data` when
/// there is one).
pub fn boot_status(disk: &mut dyn Disk, number: u32, data: &Path) -> BootReport {
    let layout = match read_layout(disk, &FatLimits::default()) {
        Ok(l) => l,
        Err(e) => return unreadable(number, data, e.to_string()),
    };
    let mut findings = check::structural(&layout);
    let mut detail = None;
    let mut taken = None;
    if baseline_file(data).exists() {
        match load_baseline(data) {
            Ok(b) => {
                taken = Some(b.created);
                findings.extend(check::diff(&b, &layout));
            }
            // A baseline that does not verify is itself a finding: tampered or damaged.
            Err(e) => findings.push(check::Finding {
                severity: Severity::Critical,
                code: "BASELINE-UNREADABLE",
                message: e,
            }),
        }
    } else {
        detail = Some("no baseline yet: take one while the computer is known to be clean".into());
    }
    findings.sort_by_key(|f| std::cmp::Reverse(rank(f.severity)));
    let state = match check::worst(&findings) {
        Some(Severity::Critical) => BootState::Critical,
        Some(Severity::Warning) => BootState::Warning,
        Some(Severity::Info) | None => BootState::Ok,
    };
    findings.truncate(MAX_BOOT_FINDINGS);
    BootReport {
        disk: number,
        state,
        baseline_taken: taken,
        findings: findings
            .into_iter()
            .map(|f| BootFinding {
                severity: match f.severity {
                    Severity::Info => "info",
                    Severity::Warning => "warning",
                    Severity::Critical => "critical",
                }
                .into(),
                code: f.code.into(),
                message: av_ipc::app::cut(&f.message, av_ipc::app::MAX_PATH),
            })
            .collect(),
        detail,
    }
}

fn rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Warning => 1,
        Severity::Critical => 2,
    }
}

/// Takes a new baseline of `disk` into `data/boot/` (its key is created once and kept). The
/// new baseline is written next to the old one and renamed over it, so a failure leaves the
/// old baseline in place.
///
/// # Errors
/// Disk, key or file errors.
pub fn take_baseline(disk: &mut dyn Disk, data: &Path, created: u64) -> Result<(), String> {
    let dir = boot_dir(data);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let key_path = key_file(data);
    let key = if key_path.exists() {
        baseline::load_key(&key_path)
    } else {
        baseline::create_key(&key_path)
    }
    .map_err(|e| format!("baseline key: {e}"))?;
    let layout = read_layout(disk, &FatLimits::default()).map_err(|e| e.to_string())?;
    let bytes = Baseline::from_layout(&layout, created)
        .encode(&key)
        .map_err(|e| e.to_string())?;
    let fresh = dir.join("baseline.new");
    match std::fs::remove_file(&fresh) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", fresh.display())),
    }
    baseline::write_new(&fresh, &bytes).map_err(|e| format!("{}: {e}", fresh.display()))?;
    std::fs::rename(&fresh, baseline_file(data)).map_err(|e| format!("baseline: {e}"))
}

/// The shadow copies, newest first, bounded.
#[must_use]
pub fn shadow_copies(list: Vec<av_ransom::recovery::vss::ShadowCopy>) -> Vec<ShadowCopy> {
    let mut items: Vec<ShadowCopy> = list
        .into_iter()
        .map(|s| ShadowCopy {
            created: cim_time(&s.install_date),
            id: av_ipc::app::cut(&s.id, av_ipc::app::MAX_SHORT),
            volume: av_ipc::app::cut(&s.volume_name, av_ipc::app::MAX_SHORT),
            client_accessible: s.client_accessible,
            // Only a device name the shadow-copy layer validated is handed on.
            device: if av_ransom::recovery::vss::valid_device_object(&s.device_object) {
                s.device_object
            } else {
                String::new()
            },
        })
        .collect();
    items.sort_by_key(|s| std::cmp::Reverse(s.created));
    items.truncate(MAX_SHADOW_COPIES);
    items
}

fn digits(s: &str, from: usize, len: usize) -> Option<i64> {
    let part = s.get(from..from.checked_add(len)?)?;
    if part.bytes().all(|b| b.is_ascii_digit()) {
        part.parse().ok()
    } else {
        None
    }
}

/// Days since 1970-01-01 of a civil date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y.saturating_sub(1) } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = m.saturating_add(9).rem_euclid(12);
    let doy =
        (153_i64.saturating_mul(mp).saturating_add(2) / 5).saturating_add(d.saturating_sub(1));
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe / 4)
        .saturating_sub(yoe / 100)
        .saturating_add(doy);
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

/// A WMI CIM datetime (`yyyymmddHHMMSS.ffffff+UUU`, UUU = minutes east of UTC) as Unix
/// seconds.
#[must_use]
pub fn cim_time(s: &str) -> Option<i64> {
    let (y, mo, d) = (digits(s, 0, 4)?, digits(s, 4, 2)?, digits(s, 6, 2)?);
    let (h, mi, se) = (digits(s, 8, 2)?, digits(s, 10, 2)?, digits(s, 12, 2)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    if s.get(14..15)? != "." {
        return None;
    }
    let sign = match s.get(21..22)? {
        "+" => 1,
        "-" => -1,
        _ => return None,
    };
    let offset = digits(s, 22, 3)?;
    let local = days_from_civil(y, mo, d)
        .saturating_mul(86_400)
        .saturating_add(h.saturating_mul(3600))
        .saturating_add(mi.saturating_mul(60))
        .saturating_add(se);
    Some(local.saturating_sub(offset.saturating_mul(60).saturating_mul(sign)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use av_boot::disk::ImageDisk;
    use av_boot::secureboot::{Firmware, SecureBootReport, Tri};

    #[test]
    fn cim_datetimes_become_unix_seconds() {
        assert_eq!(cim_time("19700101000000.000000+000"), Some(0));
        // 2026-12-01 12:00:00 at UTC+1 is 11:00:00 UTC.
        assert_eq!(cim_time("20261201120000.000000+060"), Some(1_796_122_800));
        assert_eq!(cim_time("20261201120000.000000-060"), Some(1_796_130_000));
        for bad in [
            "",
            "2026",
            "20261301120000.000000+000",
            "2026120112000x.000000+000",
            "20261201120000x000000+000",
            "20261201120000.000000*000",
        ] {
            assert_eq!(cim_time(bad), None, "{bad}");
        }
    }

    #[test]
    fn exposure_maps_states_and_severity() {
        let inputs = av_net::exposure::ExposureInputs {
            smb1_server_setting: Ok(Some(1)),
            smb1_server_driver_start: Ok(Some(3)),
            smb1_client_driver_start: Ok(Some(4)),
            rdp_deny_connections: Ok(Some(1)),
            rdp_user_authentication: Err("access denied".into()),
            rdp_policy_deny_connections: Ok(None),
            rdp_policy_user_authentication: Ok(None),
            smb_require_signing: Ok(Some(1)),
        };
        let checks = exposure(&av_net::exposure::evaluate(&inputs));
        assert!(!checks.is_empty());
        assert!(checks.iter().all(|c| c.group == CheckGroup::Network));
        let smb1 = checks
            .iter()
            .find(|c| c.id == "EXPOSURE-SMB1-SERVER")
            .unwrap();
        assert_eq!(smb1.state, CheckState::Attention);
        assert!(smb1.warning);
        assert!(checks.iter().any(|c| c.state == CheckState::Ok));
    }

    #[test]
    fn script_and_secure_boot_checks() {
        assert_eq!(script_scanning(Ok(true)).state, CheckState::Ok);
        assert_eq!(script_scanning(Ok(false)).state, CheckState::Attention);
        let u = script_scanning(Err("no registry".into()));
        assert_eq!(
            (u.state, u.detail.as_str()),
            (CheckState::Unknown, "no registry")
        );

        let report = |firmware, secure_boot, setup_mode| SecureBootReport {
            firmware,
            secure_boot,
            setup_mode,
            registry_secure_boot_enabled: None,
            dbx: None,
            notes: vec!["not readable".into()],
        };
        assert_eq!(
            secure_boot(&report(Firmware::Uefi, Tri::On, Tri::Off)).state,
            CheckState::Ok
        );
        assert_eq!(
            secure_boot(&report(Firmware::Uefi, Tri::On, Tri::On)).state,
            CheckState::Attention
        );
        assert_eq!(
            secure_boot(&report(Firmware::Uefi, Tri::Off, Tri::Off)).state,
            CheckState::Attention
        );
        assert_eq!(
            secure_boot(&report(Firmware::Bios, Tri::Unknown, Tri::Unknown)).state,
            CheckState::Attention
        );
        let unknown = secure_boot(&report(Firmware::Unknown, Tri::Unknown, Tri::Unknown));
        assert_eq!(
            (unknown.state, unknown.detail.as_str()),
            (CheckState::Unknown, "not readable")
        );
    }

    fn image(dir: &Path, bytes: &[u8]) -> ImageDisk {
        let p = dir.join("disk.img");
        std::fs::write(&p, bytes).unwrap();
        ImageDisk::open(&p, 512).unwrap()
    }

    #[test]
    fn boot_baseline_round_trip_and_change() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let mut bytes = av_testkit::disk::standard_gpt_disk();

        // No baseline yet: structure only, and the report says so.
        let r = boot_status(&mut image(tmp.path(), &bytes), 0, &data);
        assert_eq!(r.baseline_taken, None);
        assert!(r.detail.as_deref().unwrap().contains("no baseline"));
        assert_ne!(r.state, BootState::Unreadable);

        take_baseline(&mut image(tmp.path(), &bytes), &data, 1_700_000_000).unwrap();
        let r = boot_status(&mut image(tmp.path(), &bytes), 0, &data);
        assert_eq!(r.baseline_taken, Some(1_700_000_000));
        assert_eq!(r.state, BootState::Ok, "{:?}", r.findings);
        assert!(r.detail.is_none());

        // Changed boot code in sector 0 is critical.
        bytes[16] ^= 0xFF;
        let r = boot_status(&mut image(tmp.path(), &bytes), 0, &data);
        assert_eq!(r.state, BootState::Critical, "{:?}", r.findings);
        assert_eq!(r.findings.first().unwrap().severity, "critical");

        // A new baseline replaces the old one and keeps the key.
        take_baseline(&mut image(tmp.path(), &bytes), &data, 1_700_000_100).unwrap();
        let r = boot_status(&mut image(tmp.path(), &bytes), 0, &data);
        assert_eq!(
            (r.baseline_taken, r.state),
            (Some(1_700_000_100), BootState::Ok)
        );

        // A tampered baseline file is a critical finding, never silently ignored.
        let file = baseline_file(&data);
        let mut b = std::fs::read(&file).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        std::fs::write(&file, b).unwrap();
        let r = boot_status(&mut image(tmp.path(), &bytes), 0, &data);
        assert_eq!(r.state, BootState::Critical);
        assert!(r.findings.iter().any(|f| f.code == "BASELINE-UNREADABLE"));
    }

    #[test]
    fn an_unreadable_disk_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let r = boot_status(&mut image(tmp.path(), &[0_u8; 100]), 0, tmp.path());
        assert_eq!(r.state, BootState::Unreadable);
        assert!(r.detail.is_some());
    }

    #[test]
    fn shadow_copies_sorted_newest_first() {
        let sc = |id: &str, t: &str| av_ransom::recovery::vss::ShadowCopy {
            id: id.into(),
            device_object: if id == "{c}" {
                "\\\\.\\C:".into()
            } else {
                format!("{}7", av_ransom::recovery::vss::DEVICE_PREFIX)
            },
            volume_name: "\\\\?\\Volume{1}\\".into(),
            install_date: t.into(),
            client_accessible: true,
        };
        let items = shadow_copies(vec![
            sc("{a}", "20261101000000.000000+000"),
            sc("{b}", "20261201000000.000000+000"),
            sc("{c}", "garbage"),
        ]);
        let ids: Vec<&str> = items.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["{b}", "{a}", "{c}"]);
        assert_eq!(items.last().unwrap().created, None);
        assert!(items[0].device.ends_with("HarddiskVolumeShadowCopy7"));
        assert_eq!(
            items[2].device, "",
            "an invalid device name is not handed on"
        );
    }
}
