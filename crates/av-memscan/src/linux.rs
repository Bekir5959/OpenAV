// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Linux development backend over `/proc/<pid>/maps` and `/proc/<pid>/mem`.
//!
//! Like the Phase 3 inotify sensor this exists so the scanner logic can be exercised end to end on
//! the Linux CI. It is restricted to this process and its direct children (the acceptance test's
//! simulator); `/proc/<pid>/mem` is opened read-only.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;

use crate::maps::parse_maps;
use crate::scan::{MemorySource, OpenError, ReadOutcome, RegionList};

/// Largest maps file read.
const MAX_MAPS_BYTES: u64 = 16 * 1024 * 1024;

/// `/proc/<pid>/pagemap` entry bit: the page is a guard region (`MADV_GUARD_INSTALL`, Linux 6.15+;
/// `Documentation/admin-guide/mm/pagemap.rst`). Older kernels never set it.
const PM_GUARD_REGION: u64 = 1 << 58;

/// Size of one pagemap entry.
const PAGEMAP_ENTRY: u64 = 8;

/// An opened process.
#[derive(Debug)]
pub(crate) struct ProcMem {
    pid: u32,
    mem: File,
    /// `/proc/<pid>/pagemap`, used only to classify pages whose read failed; `None` if it could
    /// not be opened (then no page is ever treated as a guard page).
    pagemap: Option<File>,
}

/// Parent pid from `/proc/<pid>/stat` (field 4, after the parenthesised command name, which can
/// contain spaces and parentheses itself).
fn parent_pid(pid: u32) -> Result<u32, OpenError> {
    let mut stat = String::new();
    File::open(format!("/proc/{pid}/stat"))
        .and_then(|f| f.take(4096).read_to_string(&mut stat))
        .map_err(|e| OpenError::Exited(format!("process {pid}: {e}")))?;
    let after = stat
        .rfind(')')
        .and_then(|i| stat.get(i.saturating_add(1)..))
        .ok_or_else(|| OpenError::Failed("malformed /proc stat".to_owned()))?;
    after
        .split_whitespace()
        .nth(1)
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| OpenError::Failed("malformed /proc stat".to_owned()))
}

impl ProcMem {
    pub(crate) fn open(pid: u32) -> Result<Self, OpenError> {
        let me = std::process::id();
        if pid != me && parent_pid(pid)? != me {
            return Err(OpenError::Unsupported(format!(
                "process {pid}: the Linux development backend scans only this process and its \
                 direct children"
            )));
        }
        let mem = File::open(format!("/proc/{pid}/mem")).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => OpenError::Exited(format!("process {pid}: {e}")),
            std::io::ErrorKind::PermissionDenied => {
                OpenError::AccessDenied(format!("process {pid}: {e}"))
            }
            _ => OpenError::Failed(format!("process {pid}: {e}")),
        })?;
        let pagemap = File::open(format!("/proc/{pid}/pagemap")).ok();
        Ok(Self { pid, mem, pagemap })
    }
}

impl MemorySource for ProcMem {
    fn regions(&mut self, max_regions: usize) -> Result<RegionList, String> {
        let mut text = Vec::new();
        File::open(format!("/proc/{}/maps", self.pid))
            .and_then(|f| f.take(MAX_MAPS_BYTES).read_to_end(&mut text))
            .map_err(|e| format!("reading maps: {e}"))?;
        let parsed = parse_maps(&text, max_regions);
        Ok(RegionList {
            regions: parsed.regions,
            truncated: parsed.truncated || text.len() as u64 >= MAX_MAPS_BYTES,
            malformed: parsed.malformed,
            incomplete: None,
        })
    }

    fn read(&mut self, address: u64, buf: &mut [u8]) -> ReadOutcome {
        let mut done = 0usize;
        while let Some(rest) = buf.get_mut(done..).filter(|r| !r.is_empty()) {
            match self.mem.read_at(rest, address.saturating_add(done as u64)) {
                Ok(0) => break,
                Ok(n) => done = done.saturating_add(n),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if done == 0 => return ReadOutcome::Failed(e.to_string()),
                Err(_) => break,
            }
        }
        if done == buf.len() {
            ReadOutcome::Full
        } else if done == 0 {
            ReadOutcome::Failed("no bytes readable".to_owned())
        } else {
            ReadOutcome::Partial(done)
        }
    }

    fn is_guard_page(&mut self, page: u64) -> bool {
        let Some(pagemap) = &self.pagemap else {
            return false;
        };
        let mut entry = [0u8; 8];
        let offset = (page / crate::scan::PAGE_SIZE).saturating_mul(PAGEMAP_ENTRY);
        match pagemap.read_exact_at(&mut entry, offset) {
            Ok(()) => u64::from_ne_bytes(entry) & PM_GUARD_REGION != 0,
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_own_memory_and_refuses_unrelated_processes() {
        let marker: Vec<u8> = b"own-memory-marker-".iter().chain(b"42").copied().collect();
        let mut p = ProcMem::open(std::process::id()).unwrap();
        let list = p.regions(100_000).unwrap();
        assert!(!list.regions.is_empty());
        assert!(!list.truncated);
        let addr = marker.as_ptr() as u64;
        assert!(
            list.regions
                .iter()
                .any(|r| r.contains_range(addr, marker.len() as u64))
        );
        let mut buf = vec![0u8; marker.len()];
        assert_eq!(p.read(addr, &mut buf), ReadOutcome::Full);
        assert_eq!(buf, marker);
        // Unmapped address: a failure, never fake zeros.
        assert!(matches!(p.read(0, &mut buf), ReadOutcome::Failed(_)));
        // PID 1 is not our child.
        assert!(matches!(
            ProcMem::open(1),
            Err(OpenError::Unsupported(_) | OpenError::Exited(_))
        ));
    }

    /// glibc places thread-stack guards with `MADV_GUARD_INSTALL`: the page stays inside an
    /// `rw-` mapping but every read of it fails (`EIO`). The scanner must classify it through
    /// pagemap as a guard page, scan both neighbours, and not call the chunk partial.
    #[test]
    fn guard_pages_are_classified_and_their_neighbours_scanned() {
        const MADV_GUARD_INSTALL: libc::c_int = 102;
        let page = usize::try_from(crate::scan::PAGE_SIZE).unwrap();
        // SAFETY: anonymous private mapping, no address hint, checked for MAP_FAILED below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                3 * page,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        // SAFETY: `base` is a fresh 3-page RW mapping owned by this test.
        let mem = unsafe { std::slice::from_raw_parts_mut(base.cast::<u8>(), 3 * page) };
        mem[..4].copy_from_slice(b"head");
        mem[2 * page..2 * page + 4].copy_from_slice(b"tail");
        let addr = base as u64;
        let mut p = ProcMem::open(std::process::id()).unwrap();
        assert!(
            !p.is_guard_page(addr),
            "an ordinary page is not a guard page"
        );

        // SAFETY: the middle page lies inside the mapping above; it is not accessed afterwards
        // except through /proc/self/mem, which reports an error instead of faulting.
        let rc =
            unsafe { libc::madvise(base.cast::<u8>().add(page).cast(), page, MADV_GUARD_INSTALL) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            assert_eq!(err.raw_os_error(), Some(libc::EINVAL), "madvise: {err}");
            eprintln!("kernel without guard regions (madvise EINVAL); guard path not exercised");
        } else {
            let mut one = vec![0u8; page];
            assert!(
                !matches!(p.read(addr + page as u64, &mut one), ReadOutcome::Full),
                "a guard page must not read as data"
            );
            assert!(p.is_guard_page(addr + page as u64));
            assert!(!p.is_guard_page(addr + 2 * page as u64));
            let mut buf = vec![0u8; 3 * page];
            let got = crate::scan::read_chunk(&mut p, addr, &mut buf);
            assert_eq!(got.runs, [(0, page), (2 * page, 3 * page)]);
            assert_eq!(got.guard, [(page, 2 * page)]);
            assert_eq!(got.problem, None);
            assert_eq!(&buf[..4], b"head");
            assert_eq!(&buf[2 * page..2 * page + 4], b"tail");
        }
        // SAFETY: unmaps exactly the mapping created above; `mem` is not used afterwards.
        assert_eq!(unsafe { libc::munmap(base, 3 * page) }, 0);
    }
}
