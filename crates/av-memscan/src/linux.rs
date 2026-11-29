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

/// An opened process.
#[derive(Debug)]
pub(crate) struct ProcMem {
    pid: u32,
    mem: File,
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
        Ok(Self { pid, mem })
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
}
