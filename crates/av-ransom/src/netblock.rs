// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Opt-in network block of a convicted image through a Windows Filtering Platform **dynamic
//! session** (Phase 8 WP C, P-5, P-6, D-146).
//!
//! [`NetworkBlock::block_image`] adds BLOCK filters at the ALE connect and receive/accept layers
//! (IPv4 and IPv6) with the condition `FWPM_CONDITION_ALE_APP_ID` = the image's application id
//! (`FwpmGetAppIdFromFileName0`). The session is opened with `FWPM_SESSION_FLAG_DYNAMIC`, so
//! **every filter disappears when the session closes** — when the [`NetworkBlock`] is dropped or
//! the process ends, even by a crash: no stale filter can outlive the guard. The block therefore
//! lasts only as long as the foreground `av-cli guard` run that made it; the service does not
//! hold such a session yet (D-233). Needs an elevated administrator.
//! Never used by tests on a development machine; exercised only by the Windows CI step.

/// A set of WFP block filters that lives as long as this value.
#[derive(Debug)]
pub struct NetworkBlock {
    #[cfg(windows)]
    engine: windows_sys::Win32::Foundation::HANDLE,
    blocked: Vec<std::path::PathBuf>,
}

impl NetworkBlock {
    /// Opens a dynamic WFP session.
    ///
    /// # Errors
    /// A message (not Windows, not elevated, WFP error code).
    pub fn open() -> Result<Self, String> {
        imp::open()
    }

    /// Images blocked so far.
    #[must_use]
    pub fn blocked(&self) -> &[std::path::PathBuf] {
        &self.blocked
    }

    /// Blocks all inbound and outbound connections of processes running `image`.
    ///
    /// # Errors
    /// A message; filters added before the error stay until the session ends.
    pub fn block_image(&mut self, image: &std::path::Path) -> Result<(), String> {
        imp::block(self, image)?;
        self.blocked.push(image.to_path_buf());
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for NetworkBlock {
    fn drop(&mut self) {
        // SAFETY: the engine handle came from a successful FwpmEngineOpen0 and is closed once;
        // closing a dynamic session removes its filters.
        unsafe {
            windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmEngineClose0(
                self.engine,
            )
        };
    }
}

#[cfg(windows)]
mod imp {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_EMPTY, FWP_MATCH_EQUAL,
        FWPM_CONDITION_ALE_APP_ID, FWPM_FILTER_CONDITION0, FWPM_FILTER0,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0,
    };
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

    use super::NetworkBlock;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub(super) fn open() -> Result<NetworkBlock, String> {
        let mut name = wide("OpenAV guard (dynamic)");
        let mut session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..FWPM_SESSION0::default()
        };
        session.displayData.name = name.as_mut_ptr();
        let mut engine = std::ptr::null_mut();
        // SAFETY: local engine (null server name), NTLM/Kerberos default auth, a fully
        // initialised session whose name outlives the call, out pointer to a local.
        let rc = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                &raw const session,
                &raw mut engine,
            )
        };
        if rc != 0 {
            return Err(format!(
                "FwpmEngineOpen0 failed ({rc:#x}); elevated administrator needed"
            ));
        }
        Ok(NetworkBlock {
            engine,
            blocked: Vec::new(),
        })
    }

    /// The long form of `path` (8.3 short components expanded, e.g. `C:\Users\RUNNER~1` →
    /// `C:\Users\runneradmin`). The ALE layer matches the long-name image path, so an app id
    /// taken from a short path would never match the process (D-408); a path that cannot be
    /// expanded is an error, never a silent no-op block.
    fn long_path(path: &Path) -> Result<Vec<u16>, String> {
        let short: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut buf: Vec<u16> = vec![0; 512];
        for _ in 0..3 {
            let cap = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `short` is NUL-terminated; `buf` is writable for `cap` UTF-16 units.
            let n = unsafe { GetLongPathNameW(short.as_ptr(), buf.as_mut_ptr(), cap) };
            let n = usize::try_from(n).unwrap_or(usize::MAX);
            if n == 0 {
                return Err(format!(
                    "GetLongPathNameW failed for {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ));
            }
            if n < buf.len() {
                buf.truncate(n);
                buf.push(0);
                return Ok(buf);
            }
            // Too small: `n` is the size needed, terminator included.
            buf = vec![0; n];
        }
        Err(format!(
            "GetLongPathNameW: path of {} keeps growing",
            path.display()
        ))
    }

    pub(super) fn block(nb: &NetworkBlock, image: &Path) -> Result<(), String> {
        let wpath = long_path(image)?;
        let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: NUL-terminated path; the call allocates `app_id`, freed below.
        let rc = unsafe { FwpmGetAppIdFromFileName0(wpath.as_ptr(), &raw mut app_id) };
        if rc != 0 || app_id.is_null() {
            return Err(format!("FwpmGetAppIdFromFileName0 failed ({rc:#x})"));
        }
        let mut name = wide("OpenAV: block convicted image");
        let mut result = Ok(());
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            let mut cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                ..FWPM_FILTER_CONDITION0::default()
            };
            cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
            cond.conditionValue.Anonymous.byteBlob = app_id;
            let mut filter = FWPM_FILTER0 {
                layerKey: layer,
                numFilterConditions: 1,
                filterCondition: &raw mut cond,
                ..FWPM_FILTER0::default()
            };
            filter.displayData.name = name.as_mut_ptr();
            filter.action.r#type = FWP_ACTION_BLOCK;
            filter.weight.r#type = FWP_EMPTY;
            let mut id = 0u64;
            // SAFETY: open engine handle; the filter and its condition and name live on this
            // stack frame for the call; no security descriptor.
            let rc = unsafe {
                FwpmFilterAdd0(
                    nb.engine,
                    &raw const filter,
                    std::ptr::null_mut(),
                    &raw mut id,
                )
            };
            if rc != 0 {
                result = Err(format!("FwpmFilterAdd0 failed ({rc:#x})"));
                break;
            }
        }
        let mut p = app_id.cast::<core::ffi::c_void>();
        // SAFETY: `app_id` was allocated by FwpmGetAppIdFromFileName0 and is freed once.
        unsafe { FwpmFreeMemory0(&raw mut p) };
        result
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use super::NetworkBlock;

    pub(super) fn open() -> Result<NetworkBlock, String> {
        Err("the network block uses the Windows Filtering Platform (Windows only)".to_owned())
    }

    pub(super) fn block(_nb: &NetworkBlock, _image: &Path) -> Result<(), String> {
        Err("Windows only".to_owned())
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    #[test]
    fn unavailable_outside_windows() {
        assert!(super::NetworkBlock::open().unwrap_err().contains("Windows"));
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::time::Duration;

    /// Blocks this test executable's own connections, checks that a loopback connection to the
    /// RPC endpoint mapper fails, then drops the session and checks that it works again.
    /// Changes the firewall state for seconds: run by the dedicated Windows CI step only.
    #[test]
    #[ignore = "needs an elevated administrator and changes WFP state; run by the Windows CI step"]
    fn dynamic_block_vanishes_with_the_session() {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 135));
        let connect = || std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3));
        assert!(
            connect().is_ok(),
            "port 135 must be reachable before the block"
        );
        let me = std::env::current_exe().unwrap();
        let mut nb = super::NetworkBlock::open().unwrap();
        nb.block_image(&me).unwrap();
        assert!(connect().is_err(), "blocked while the session lives");
        drop(nb);
        std::thread::sleep(Duration::from_millis(500));
        assert!(connect().is_ok(), "the filters vanished with the session");
    }
}
