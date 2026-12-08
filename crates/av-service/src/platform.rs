// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Platform hooks: the event-log fallback, keeping the watchdog running, and (Windows) the SCM
//! service host and installer.

use std::sync::Arc;

use av_tlog::Fallback;

#[cfg(windows)]
pub mod win;

/// Where lost log records are reported: the Windows Application event log (source `OpenAV`),
/// stderr elsewhere.
#[must_use]
pub fn fallback() -> Arc<dyn Fallback> {
    #[cfg(windows)]
    {
        Arc::new(win::EventLogFallback)
    }
    #[cfg(not(windows))]
    {
        Arc::new(av_tlog::StderrFallback)
    }
}

/// Writes an alarm that must survive without the service's own log (the watchdog's, while
/// the service cannot be reached): the Windows Application event log (source `OpenAV`, type
/// warning); elsewhere the caller's stderr line is all there is.
pub fn report_alarm(text: &str) {
    #[cfg(windows)]
    {
        win::EventLogFallback::report_warning(text);
    }
    #[cfg(not(windows))]
    {
        let _ = text;
    }
}

/// Makes sure service `name` runs: `Some(problem)` when it was not running (it is started
/// again, or the start failed); `None` when it runs. Always `None` off Windows (the
/// development watchdog is not supervised by the service).
#[must_use]
pub fn ensure_running(name: &str) -> Option<String> {
    #[cfg(windows)]
    {
        win::ensure_running(name)
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        None
    }
}

/// Sets the anti-malware launch protection of service `name` (Windows, D-446).
///
/// # Errors
/// The SCM refuses the change; always off Windows.
pub fn set_launch_protected(name: &str, protected: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::set_launch_protected(name, protected)
    }
    #[cfg(not(windows))]
    {
        let _ = (name, protected);
        Err("launch protection exists only on Windows".into())
    }
}
