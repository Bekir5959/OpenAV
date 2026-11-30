// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Reads a registry value back for a set-value event that carried no data (the
//! [`crate::etw::ValueReader`] of the ETW sensor, D-134): `Microsoft-Windows-Kernel-Registry`
//! captures no data for most writes, so rules that match on data (B-0008) would never fire.
//! Read-only, bounded (`REG_SZ`, `REG_EXPAND_SZ` unexpanded, `REG_DWORD`; at most
//! [`MAX_DATA`] bytes), through `RegGetValueW` on the predefined root of the NT key path.

use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, RRF_NOEXPAND, RRF_RT_REG_DWORD, RRF_RT_REG_EXPAND_SZ,
    RRF_RT_REG_SZ, RegGetValueW,
};

use crate::etw_decode::registry_preview;

/// Most bytes of value data read.
const MAX_DATA: usize = 4096;

fn strip_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| s.get(prefix.len()..))
        .flatten()
}

/// The predefined root and sub key of an NT registry path (`\REGISTRY\MACHINE\…`,
/// `\REGISTRY\USER\…`).
fn split(key: &str) -> Option<(HKEY, &str)> {
    if let Some(rest) = strip_ci(key, "\\REGISTRY\\MACHINE\\") {
        return Some((HKEY_LOCAL_MACHINE, rest));
    }
    strip_ci(key, "\\REGISTRY\\USER\\").map(|rest| (HKEY_USERS, rest))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The current data of `value` under `key` as a bounded preview, or `None`.
pub(super) fn read_value(key: &str, value: &str) -> Option<String> {
    let (root, sub) = split(key)?;
    let wsub = wide(sub);
    let wvalue = wide(value);
    let mut buf = vec![0u8; MAX_DATA];
    let mut len = u32::try_from(buf.len()).ok()?;
    let mut kind = 0u32;
    // SAFETY: predefined root; NUL-terminated sub key and value name; `buf` has `len` writable
    // bytes; out pointers to locals. Data larger than the buffer fails with ERROR_MORE_DATA and
    // writes nothing beyond `len`.
    let rc = unsafe {
        RegGetValueW(
            root,
            wsub.as_ptr(),
            wvalue.as_ptr(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_DWORD | RRF_NOEXPAND,
            &raw mut kind,
            buf.as_mut_ptr().cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let n = usize::try_from(len).ok()?.min(buf.len());
    registry_preview(kind, buf.get(..n)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nt_paths_map_to_roots_and_values_are_read() {
        assert!(
            split(r"\REGISTRY\MACHINE\SYSTEM\X")
                .is_some_and(|(r, s)| r == HKEY_LOCAL_MACHINE && s == r"SYSTEM\X")
        );
        assert!(
            split(r"\registry\user\S-1-5-18\Software")
                .is_some_and(|(r, s)| r == HKEY_USERS && s == r"S-1-5-18\Software")
        );
        assert!(split(r"HKLM\SYSTEM").is_none());
        // Every Windows installation has these (read-only test).
        let ty = read_value(
            r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip",
            "Type",
        );
        assert_eq!(ty.as_deref(), Some("1"), "Tcpip is a kernel driver service");
        let image = read_value(
            r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip",
            "ImagePath",
        );
        assert!(image.is_some_and(|p| p.to_ascii_lowercase().contains("tcpip.sys")));
        assert_eq!(
            read_value(
                r"\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip",
                "NoSuchValue"
            ),
            None
        );
    }
}
