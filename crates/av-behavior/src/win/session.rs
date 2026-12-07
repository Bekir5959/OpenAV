// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! ETW controller side: start, enable, query and stop one real-time session.

use std::mem::{offset_of, size_of};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_WMI_INSTANCE_NOT_FOUND,
};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_FLAG_PROCESS, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    EVENT_TRACE_SYSTEM_LOGGER_MODE, EnableTraceEx2, StartTraceW, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::core::GUID;

use crate::etw::EtwError;

/// Longest accepted session name (characters, without the terminating NUL).
pub(super) const MAX_SESSION_NAME: usize = 120;

/// `EVENT_TRACE_PROPERTIES` followed by room for the logger name, as `StartTraceW` and
/// `ControlTraceW` require (`LoggerNameOffset` points at `name`).
#[repr(C)]
struct PropsBuf {
    props: EVENT_TRACE_PROPERTIES,
    name: [u16; MAX_SESSION_NAME + 8],
}

fn win32(call: &'static str, code: u32) -> EtwError {
    if code == ERROR_ACCESS_DENIED {
        EtwError::NeedsAdministrator
    } else {
        EtwError::Win32 { call, code }
    }
}

fn props_buf() -> Box<PropsBuf> {
    let mut b = Box::new(PropsBuf {
        props: EVENT_TRACE_PROPERTIES::default(),
        name: [0; MAX_SESSION_NAME + 8],
    });
    b.props.Wnode.BufferSize = u32::try_from(size_of::<PropsBuf>()).unwrap_or(u32::MAX);
    b.props.LoggerNameOffset = u32::try_from(offset_of!(PropsBuf, name)).unwrap_or(0);
    b
}

/// NUL-terminated UTF-16 session name; rejects empty, overlong or NUL-containing names.
pub(super) fn wide_name(name: &str) -> Result<Vec<u16>, EtwError> {
    let w: Vec<u16> = name.encode_utf16().collect();
    if w.is_empty() || w.len() > MAX_SESSION_NAME || w.contains(&0) {
        return Err(EtwError::InvalidConfig(format!(
            "session name must be 1..={MAX_SESSION_NAME} characters without NUL"
        )));
    }
    Ok(w.into_iter().chain(std::iter::once(0)).collect())
}

/// Stops a session by name; "not found" is success.
fn stop_by_name(name: &[u16]) -> Result<(), EtwError> {
    let mut b = props_buf();
    // SAFETY: `name` is NUL-terminated (from `wide_name`); `b` is a properly sized, writable
    // properties buffer whose `Wnode.BufferSize`/`LoggerNameOffset` describe its real layout.
    let rc = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            name.as_ptr(),
            &raw mut b.props,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    match rc {
        0 | ERROR_WMI_INSTANCE_NOT_FOUND => Ok(()),
        code => Err(win32("ControlTraceW(stop stale session)", code)),
    }
}

/// Lost-event counters of a session.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SessionLoss {
    pub events_lost: u32,
    pub realtime_buffers_lost: u32,
}

/// A running real-time session; stopped on drop.
pub(super) struct Session {
    handle: CONTROLTRACE_HANDLE,
    name: Vec<u16>,
    running: bool,
}

impl Session {
    /// Starts a real-time session (stopping a stale one with the same name first). With
    /// `system_logger`, the session is a private system logger receiving kernel process events
    /// (Windows 8+).
    pub(super) fn start(name: &str, guid: GUID, system_logger: bool) -> Result<Self, EtwError> {
        let wname = wide_name(name)?;
        stop_by_name(&wname)?;
        for attempt in 0..2 {
            let mut b = props_buf();
            b.props.Wnode.Guid = guid;
            b.props.Wnode.ClientContext = 1; // QPC; delivered as FILETIME (no raw timestamps)
            b.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            b.props.BufferSize = 64; // KB
            b.props.MinimumBuffers = 16;
            b.props.MaximumBuffers = 256;
            b.props.FlushTimer = 1; // seconds
            b.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            if system_logger {
                b.props.LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;
                b.props.EnableFlags = EVENT_TRACE_FLAG_PROCESS;
            }
            let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
            // SAFETY: `handle` is a valid out pointer, `wname` is NUL-terminated and `b` is a
            // writable properties buffer with room for the name at `LoggerNameOffset`.
            let rc = unsafe { StartTraceW(&raw mut handle, wname.as_ptr(), &raw mut b.props) };
            match rc {
                0 => {
                    return Ok(Self {
                        handle,
                        name: wname,
                        running: true,
                    });
                }
                ERROR_ALREADY_EXISTS if attempt == 0 => stop_by_name(&wname)?,
                code => return Err(win32("StartTraceW", code)),
            }
        }
        Err(EtwError::Win32 {
            call: "StartTraceW",
            code: ERROR_ALREADY_EXISTS,
        })
    }

    /// The NUL-terminated session name (for `OpenTraceW`).
    pub(super) fn name(&self) -> &[u16] {
        &self.name
    }

    /// Enables a provider with a level and a keyword mask.
    pub(super) fn enable(&self, provider: &GUID, level: u8, keywords: u64) -> Result<(), EtwError> {
        // SAFETY: `provider` points to a valid GUID for the duration of the call; no enable
        // parameters are passed (null is allowed).
        let rc = unsafe {
            EnableTraceEx2(
                self.handle,
                ptr::from_ref(provider),
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                level,
                keywords,
                0,
                0,
                ptr::null(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(win32("EnableTraceEx2", rc))
        }
    }

    /// Current lost-event counters.
    pub(super) fn query(&self) -> Result<SessionLoss, EtwError> {
        let mut b = props_buf();
        // SAFETY: valid session handle and a writable, correctly sized properties buffer; the
        // name pointer may be null when a handle is given.
        let rc = unsafe {
            ControlTraceW(
                self.handle,
                ptr::null(),
                &raw mut b.props,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if rc != 0 {
            return Err(win32("ControlTraceW(query)", rc));
        }
        Ok(SessionLoss {
            events_lost: b.props.EventsLost,
            realtime_buffers_lost: b.props.RealTimeBuffersLost,
        })
    }

    /// Hands the session's partly filled buffers to its consumer now instead of at the next
    /// `FlushTimer` period (1 s), for [`crate::EtwConfig::early_starts`] (D-458).
    pub(super) fn flush(&self) -> Result<(), EtwError> {
        let mut b = props_buf();
        // SAFETY: as in `query`.
        let rc = unsafe {
            ControlTraceW(
                self.handle,
                ptr::null(),
                &raw mut b.props,
                EVENT_TRACE_CONTROL_FLUSH,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(win32("ControlTraceW(flush)", rc))
        }
    }

    /// Stops the session (idempotent). A session that is already gone counts as stopped.
    pub(super) fn stop(&mut self) -> Result<(), EtwError> {
        if !self.running {
            return Ok(());
        }
        self.running = false;
        let mut b = props_buf();
        // SAFETY: as in `query`.
        let rc = unsafe {
            ControlTraceW(
                self.handle,
                ptr::null(),
                &raw mut b.props,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        match rc {
            0 | ERROR_WMI_INSTANCE_NOT_FOUND => Ok(()),
            code => Err(win32("ControlTraceW(stop)", code)),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
