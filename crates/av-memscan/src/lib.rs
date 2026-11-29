// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Process memory scanning (Phase 6, `docs/PHASE6_PLAN.md`, D-51).
//!
//! The scanner enumerates the committed regions of one process, reads the scannable ones in
//! bounded, overlapping chunks and hands every chunk to a [`Matcher`] (in production the YARA-X
//! rule set of `av-scan`). Region attributes add low-score heuristic signals (source
//! [`av_core::SignalSource::Memory`], capped below `Suspicious`); only matcher hits from a decisive
//! source can convict. For the main image of a Windows process (located from the PEB and the
//! kernel's mapped-file record, never from its own headers) every executable section is compared
//! with the file on disk after applying the relocations (D-53).
//!
//! Layout:
//! - platform-neutral core: [`region`] (classification and heuristics), [`plan`] (chunk/overlap
//!   planner), [`pe`] (bounded PE header/relocation parser and code comparison), [`maps`]
//!   (`/proc/<pid>/maps` parser), [`scan`] (the scan loop over a [`MemorySource`]), [`report`]
//!   (per-process report and summary);
//! - `win` (Windows): `VirtualQueryEx`/`ReadProcessMemory` with
//!   `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ` only; protected processes are skipped;
//! - `linux` (Linux development backend, like the Phase 3 inotify sensor): `/proc/<pid>/maps` and
//!   `/proc/<pid>/mem`, restricted to this process and its direct children.
//!
//! Reports never contain memory contents: only addresses, sizes, protections and rule ids.
//! Nothing here ever writes to another process.

#![deny(clippy::indexing_slicing)]

pub mod maps;
pub mod pe;
pub mod plan;
pub mod region;
pub mod report;
pub mod scan;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod win;

pub use region::{Protection, Region, RegionKind};
pub use report::{ImageCheck, ProcessOutcome, ProcessReport, RegionReport, Summary};
pub use scan::{
    ImageLocation, MemScanLimits, MemorySource, OpenError, ReadOutcome, RegionList, scan_process,
};

/// A content matcher applied to every chunk (normally `av_scan::yara::YaraScanner::scan`).
///
/// A timeout or engine error must be reported as a non-complete [`av_core::ScanStatus`], never as
/// "no match".
pub trait Matcher {
    /// Scans one chunk of memory.
    fn scan(
        &mut self,
        data: &[u8],
        timeout: std::time::Duration,
    ) -> (Vec<av_core::Signal>, av_core::ScanStatus);
}

impl<F> Matcher for F
where
    F: FnMut(&[u8], std::time::Duration) -> (Vec<av_core::Signal>, av_core::ScanStatus),
{
    fn scan(
        &mut self,
        data: &[u8],
        timeout: std::time::Duration,
    ) -> (Vec<av_core::Signal>, av_core::ScanStatus) {
        self(data, timeout)
    }
}

/// Platform backend: open a process for reading and list processes.
pub mod platform {
    use crate::scan::{MemorySource, OpenError};

    /// Process ids to scan.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct ProcessList {
        /// Process ids (this process excluded).
        pub pids: Vec<u32>,
        /// The list was cut at the backend's cap; further processes exist but are not listed.
        pub truncated: bool,
    }

    /// Opens `pid` for memory reading with the platform backend.
    ///
    /// # Errors
    /// [`OpenError`] describing why the process is skipped (protected, access denied, exited,
    /// unsupported platform).
    pub fn open(pid: u32) -> Result<Box<dyn MemorySource>, OpenError> {
        #[cfg(windows)]
        {
            crate::win::WinProcess::open(pid).map(|p| Box::new(p) as Box<dyn MemorySource>)
        }
        #[cfg(target_os = "linux")]
        {
            crate::linux::ProcMem::open(pid).map(|p| Box::new(p) as Box<dyn MemorySource>)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = pid;
            Err(OpenError::Unsupported(
                "memory scanning is not supported on this platform".to_owned(),
            ))
        }
    }

    /// Lists the process ids `--all` scans (Windows: every process except this one).
    ///
    /// # Errors
    /// The enumeration failed or the platform backend cannot scan arbitrary processes (the Linux
    /// development backend only reads this process and its direct children).
    pub fn list_processes() -> Result<ProcessList, String> {
        #[cfg(windows)]
        {
            crate::win::list_processes()
        }
        #[cfg(not(windows))]
        {
            Err(
                "--all needs the Windows backend; the Linux development backend scans only \
                 direct child processes (--pid)"
                    .to_owned(),
            )
        }
    }
}
