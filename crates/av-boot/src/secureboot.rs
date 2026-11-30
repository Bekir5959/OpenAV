// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Secure Boot state report (D-158): firmware type, the `SecureBoot` and `SetupMode` UEFI
//! variables, the Windows registry flag, and a summary of the `dbx` revocation list.
//!
//! Read-only. Anything that cannot be determined — BIOS firmware, a VM without the variables,
//! a missing privilege — is reported as `unknown` with a note, never as an error and never as
//! "off". Windows: `GetFirmwareType`, `GetFirmwareEnvironmentVariableExW` (needs
//! `SeSystemEnvironmentPrivilege`), `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`.
//! Linux (development): `/sys/firmware/efi` and `efivarfs`.
//!
//! `dbx` is an `EFI_SIGNATURE_LIST` sequence (UEFI spec §32.4.1); [`parse_signature_lists`] is a
//! bounded parser (fuzzed in `boot_mbr_gpt`) that counts the entries by type. Whether the dbx is
//! *current* needs Microsoft's published revocation list and is not judged here.

use serde::Serialize;

use crate::bytes::{Guid, guid_at, sha256_hex, u32_at};

/// `EFI_GLOBAL_VARIABLE` (`SecureBoot`, `SetupMode`).
pub const EFI_GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
/// `EFI_IMAGE_SECURITY_DATABASE_GUID` (`db`, `dbx`).
pub const EFI_IMAGE_SECURITY_DB: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
/// `EFI_CERT_SHA256_GUID`.
pub const CERT_SHA256: &str = "c1c41626-504c-4092-aca9-41f936934328";
/// `EFI_CERT_X509_GUID`.
pub const CERT_X509: &str = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072";
/// Largest variable read.
pub const MAX_VAR: usize = 1024 * 1024;
/// Signature lists parsed.
pub const MAX_LISTS: u32 = 4096;

/// A three-state answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tri {
    /// Enabled.
    On,
    /// Disabled.
    Off,
    /// Could not be determined.
    Unknown,
}

/// Firmware type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Firmware {
    /// UEFI.
    Uefi,
    /// Legacy BIOS.
    Bios,
    /// Could not be determined.
    Unknown,
}

/// Summary of a signature database (`dbx`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureDbSummary {
    /// Variable size in bytes.
    pub bytes: u64,
    /// SHA-256 of the variable data.
    pub sha256: String,
    /// Signature lists.
    pub lists: u32,
    /// SHA-256 hash entries.
    pub sha256_entries: u64,
    /// X.509 certificate entries.
    pub x509_entries: u64,
    /// Entries of other types.
    pub other_entries: u64,
    /// A list was malformed (parsing stopped there).
    pub malformed: bool,
}

/// The report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecureBootReport {
    /// Firmware type.
    pub firmware: Firmware,
    /// `SecureBoot` variable.
    pub secure_boot: Tri,
    /// `SetupMode` variable (On = keys can be enrolled without authentication).
    pub setup_mode: Tri,
    /// Windows registry `UEFISecureBootEnabled` (None = absent or not Windows).
    pub registry_secure_boot_enabled: Option<bool>,
    /// `dbx` summary, if readable.
    pub dbx: Option<SignatureDbSummary>,
    /// Why values are unknown, and other remarks.
    pub notes: Vec<String>,
}

/// Interprets a one-byte boolean UEFI variable.
#[must_use]
pub fn bool_var(data: &[u8]) -> Tri {
    match data {
        [0] => Tri::Off,
        [1] => Tri::On,
        _ => Tri::Unknown,
    }
}

/// Parses a sequence of `EFI_SIGNATURE_LIST`s (bounded).
#[must_use]
pub fn parse_signature_lists(data: &[u8]) -> SignatureDbSummary {
    let data = data.get(..MAX_VAR.min(data.len())).unwrap_or_default();
    let mut s = SignatureDbSummary {
        bytes: u64::try_from(data.len()).unwrap_or(u64::MAX),
        sha256: sha256_hex(data),
        lists: 0,
        sha256_entries: 0,
        x509_entries: 0,
        other_entries: 0,
        malformed: false,
    };
    let sha = Guid::parse(CERT_SHA256);
    let x509 = Guid::parse(CERT_X509);
    let mut at = 0_usize;
    while at < data.len() {
        if s.lists >= MAX_LISTS {
            s.malformed = true;
            break;
        }
        let (Some(kind), Some(list_size), Some(header_size), Some(sig_size)) = (
            guid_at(data, at),
            u32_at(data, at.saturating_add(16)),
            u32_at(data, at.saturating_add(20)),
            u32_at(data, at.saturating_add(24)),
        ) else {
            s.malformed = true;
            break;
        };
        let (Ok(list_size), Ok(header_size), Ok(sig_size)) = (
            usize::try_from(list_size),
            usize::try_from(header_size),
            usize::try_from(sig_size),
        ) else {
            s.malformed = true;
            break;
        };
        let body = list_size
            .checked_sub(28)
            .and_then(|b| b.checked_sub(header_size));
        let end = at.checked_add(list_size);
        let (Some(body), Some(end)) = (body, end) else {
            s.malformed = true;
            break;
        };
        if sig_size < 16 || end > data.len() || !body.is_multiple_of(sig_size) {
            s.malformed = true;
            break;
        }
        let n = u64::try_from(body.checked_div(sig_size).unwrap_or(0)).unwrap_or(u64::MAX);
        if Some(kind) == sha {
            s.sha256_entries = s.sha256_entries.saturating_add(n);
        } else if Some(kind) == x509 {
            s.x509_entries = s.x509_entries.saturating_add(n);
        } else {
            s.other_entries = s.other_entries.saturating_add(n);
        }
        s.lists = s.lists.saturating_add(1);
        at = end;
    }
    s
}

/// Reports the Secure Boot state of this machine.
#[must_use]
pub fn report() -> SecureBootReport {
    platform::report()
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use super::{Firmware, SecureBootReport, Tri};

    pub(super) fn report() -> SecureBootReport {
        SecureBootReport {
            firmware: Firmware::Unknown,
            secure_boot: Tri::Unknown,
            setup_mode: Tri::Unknown,
            registry_secure_boot_enabled: None,
            dbx: None,
            notes: vec!["no Secure Boot backend for this platform".to_owned()],
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::io::Read;

    use super::{
        EFI_GLOBAL, EFI_IMAGE_SECURITY_DB, Firmware, MAX_VAR, SecureBootReport, Tri, bool_var,
        parse_signature_lists,
    };

    /// efivarfs file content: 4 attribute bytes, then the data.
    fn var(name: &str, guid: &str) -> Result<Vec<u8>, String> {
        let path = format!("/sys/firmware/efi/efivars/{name}-{guid}");
        let f = std::fs::File::open(&path).map_err(|e| format!("{name}: {e}"))?;
        let mut buf = Vec::new();
        f.take(u64::try_from(MAX_VAR).unwrap_or(u64::MAX).saturating_add(4))
            .read_to_end(&mut buf)
            .map_err(|e| format!("{name}: {e}"))?;
        Ok(buf.get(4..).unwrap_or_default().to_vec())
    }

    pub(super) fn report() -> SecureBootReport {
        let mut notes = Vec::new();
        let uefi = std::path::Path::new("/sys/firmware/efi").is_dir();
        let mut r = SecureBootReport {
            firmware: if uefi {
                Firmware::Uefi
            } else {
                Firmware::Unknown
            },
            secure_boot: Tri::Unknown,
            setup_mode: Tri::Unknown,
            registry_secure_boot_enabled: None,
            dbx: None,
            notes: Vec::new(),
        };
        if !uefi {
            notes.push(
                "no /sys/firmware/efi: legacy BIOS, a container, or efivarfs not available"
                    .to_owned(),
            );
            r.notes = notes;
            return r;
        }
        match var("SecureBoot", EFI_GLOBAL) {
            Ok(d) => r.secure_boot = bool_var(&d),
            Err(e) => notes.push(e),
        }
        match var("SetupMode", EFI_GLOBAL) {
            Ok(d) => r.setup_mode = bool_var(&d),
            Err(e) => notes.push(e),
        }
        match var("dbx", EFI_IMAGE_SECURITY_DB) {
            Ok(d) => r.dbx = Some(parse_signature_lists(&d)),
            Err(e) => notes.push(e),
        }
        r.notes = notes;
        r
    }
}

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, LUID,
    };
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW,
    };
    use windows_sys::Win32::System::SystemInformation::{
        FIRMWARE_TYPE, FirmwareTypeBios, FirmwareTypeUefi, GetFirmwareType,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::System::WindowsProgramming::GetFirmwareEnvironmentVariableExW;

    use super::{
        EFI_GLOBAL, EFI_IMAGE_SECURITY_DB, Firmware, MAX_VAR, SecureBootReport, Tri, bool_var,
        parse_signature_lists,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// Enables `SeSystemEnvironmentPrivilege`; returns why not.
    fn enable_privilege() -> Result<(), String> {
        let name = wide("SeSystemEnvironmentPrivilege");
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        // SAFETY: `name` is NUL-terminated; `luid` is a valid out-pointer.
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), name.as_ptr(), &mut luid) } == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo-handle of this process; `token` is a valid out-pointer.
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        // SAFETY: `token` is open with TOKEN_ADJUST_PRIVILEGES; `tp` has one valid entry.
        let ok = unsafe {
            AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut())
        };
        // SAFETY: reads the last-error value of the call above (before CloseHandle).
        let last = unsafe { GetLastError() };
        // SAFETY: `token` came from OpenProcessToken and is closed once.
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return Err(format!("AdjustTokenPrivileges failed ({last})"));
        }
        if last == ERROR_NOT_ALL_ASSIGNED {
            return Err(
                "the token does not hold SeSystemEnvironmentPrivilege (run elevated)".to_owned(),
            );
        }
        Ok(())
    }

    fn var(name: &str, guid: &str) -> Result<Vec<u8>, String> {
        let n = wide(name);
        let g = wide(&format!("{{{guid}}}"));
        let mut buf = vec![0_u8; MAX_VAR];
        let mut attrs = 0_u32;
        let size = u32::try_from(buf.len()).map_err(|e| e.to_string())?;
        // SAFETY: `n` and `g` are NUL-terminated; `buf` has `size` writable bytes; `attrs` is
        // a valid out-pointer.
        let len = unsafe {
            GetFirmwareEnvironmentVariableExW(
                n.as_ptr(),
                g.as_ptr(),
                buf.as_mut_ptr().cast(),
                size,
                &mut attrs,
            )
        };
        if len == 0 {
            return Err(format!("{name}: {}", std::io::Error::last_os_error()));
        }
        buf.truncate(usize::try_from(len).map_err(|e| e.to_string())?);
        Ok(buf)
    }

    fn registry_enabled() -> Option<bool> {
        let key = wide(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State");
        let value = wide("UEFISecureBootEnabled");
        let mut data = 0_u32;
        let mut size = u32::try_from(std::mem::size_of::<u32>()).ok()?;
        // SAFETY: NUL-terminated key/value names; `data`/`size` describe a DWORD buffer.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                std::ptr::from_mut(&mut data).cast(),
                &mut size,
            )
        };
        (rc == 0).then_some(data != 0)
    }

    pub(super) fn report() -> SecureBootReport {
        let mut notes = Vec::new();
        let mut ft: FIRMWARE_TYPE = 0;
        // SAFETY: `ft` is a valid out-pointer.
        let firmware = if unsafe { GetFirmwareType(&mut ft) } == 0 {
            notes.push(format!(
                "GetFirmwareType: {}",
                std::io::Error::last_os_error()
            ));
            Firmware::Unknown
        } else if ft == FirmwareTypeUefi {
            Firmware::Uefi
        } else if ft == FirmwareTypeBios {
            Firmware::Bios
        } else {
            Firmware::Unknown
        };
        let mut r = SecureBootReport {
            firmware,
            secure_boot: Tri::Unknown,
            setup_mode: Tri::Unknown,
            registry_secure_boot_enabled: registry_enabled(),
            dbx: None,
            notes: Vec::new(),
        };
        if firmware != Firmware::Uefi {
            notes.push(
                "not UEFI firmware (or unknown): Secure Boot variables do not apply".to_owned(),
            );
            r.notes = notes;
            return r;
        }
        if let Err(e) = enable_privilege() {
            notes.push(e);
        }
        match var("SecureBoot", EFI_GLOBAL) {
            Ok(d) => r.secure_boot = bool_var(&d),
            Err(e) => notes.push(e),
        }
        match var("SetupMode", EFI_GLOBAL) {
            Ok(d) => r.setup_mode = bool_var(&d),
            Err(e) => notes.push(e),
        }
        match var("dbx", EFI_IMAGE_SECURITY_DB) {
            Ok(d) => r.dbx = Some(parse_signature_lists(&d)),
            Err(e) => notes.push(e),
        }
        r.notes = notes;
        r
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn list(kind: &str, sig_size: u32, count: u32) -> Vec<u8> {
        let mut v = Guid::parse(kind).unwrap().0.to_vec();
        v.extend((28 + sig_size * count).to_le_bytes());
        v.extend(0_u32.to_le_bytes());
        v.extend(sig_size.to_le_bytes());
        v.extend(vec![0xAB; (sig_size * count) as usize]);
        v
    }

    #[test]
    fn signature_lists_are_counted() {
        let mut d = list(CERT_SHA256, 48, 3);
        d.extend(list(CERT_X509, 100, 1));
        let s = parse_signature_lists(&d);
        assert_eq!(
            (s.lists, s.sha256_entries, s.x509_entries, s.malformed),
            (2, 3, 1, false)
        );
        d.push(1);
        assert!(parse_signature_lists(&d).malformed);
        let mut bad = list(CERT_SHA256, 48, 1);
        bad[16..20].copy_from_slice(&10_u32.to_le_bytes());
        assert!(parse_signature_lists(&bad).malformed);
    }

    #[test]
    fn bool_vars() {
        assert_eq!(bool_var(&[1]), Tri::On);
        assert_eq!(bool_var(&[0]), Tri::Off);
        assert_eq!(bool_var(&[]), Tri::Unknown);
        assert_eq!(bool_var(&[1, 0]), Tri::Unknown);
    }

    #[test]
    fn report_never_fails() {
        let r = report();
        if r.secure_boot == Tri::Unknown {
            assert!(
                !r.notes.is_empty(),
                "an unknown state always carries a reason"
            );
        }
    }
}
