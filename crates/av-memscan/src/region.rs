// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Memory regions: protection decoding, classification and heuristic signals.

use av_core::{Signal, SignalSource};
use serde::{Deserialize, Serialize};

/// Signal id: private (non-image, non-mapped) executable memory.
pub const ID_PRIVATE_EXEC: &str = "MEM-PRIVATE-EXEC";
/// Signal id: writable and executable at the same time.
pub const ID_RWX: &str = "MEM-RWX";
/// Signal id: executable section/file mapping that is not an image mapping.
pub const ID_EXEC_UNBACKED: &str = "MEM-EXEC-UNBACKED";
/// Signal id: the main image's code section differs from the file on disk.
pub const ID_CODE_MODIFIED: &str = "MEM-CODE-MODIFIED";
/// Signal id: the main image's headers do not match the file on disk.
pub const ID_IMAGE_MISMATCH: &str = "MEM-IMAGE-MISMATCH";
/// Signal id: the main image file declares relocations over an abnormal share of its code.
pub const ID_RELOC_DENSITY: &str = "MEM-RELOC-DENSITY";

/// Windows `PAGE_*` protection constants (winnt.h); kept here so the decoding is testable on any
/// host.
pub mod page {
    /// `PAGE_NOACCESS`.
    pub const NOACCESS: u32 = 0x01;
    /// `PAGE_READONLY`.
    pub const READONLY: u32 = 0x02;
    /// `PAGE_READWRITE`.
    pub const READWRITE: u32 = 0x04;
    /// `PAGE_WRITECOPY`.
    pub const WRITECOPY: u32 = 0x08;
    /// `PAGE_EXECUTE`.
    pub const EXECUTE: u32 = 0x10;
    /// `PAGE_EXECUTE_READ`.
    pub const EXECUTE_READ: u32 = 0x20;
    /// `PAGE_EXECUTE_READWRITE`.
    pub const EXECUTE_READWRITE: u32 = 0x40;
    /// `PAGE_EXECUTE_WRITECOPY`.
    pub const EXECUTE_WRITECOPY: u32 = 0x80;
    /// `PAGE_GUARD`.
    pub const GUARD: u32 = 0x100;
}

/// Windows `MEM_*` region types (winnt.h).
pub mod mem {
    /// `MEM_IMAGE`.
    pub const IMAGE: u32 = 0x0100_0000;
    /// `MEM_MAPPED`.
    pub const MAPPED: u32 = 0x0004_0000;
    /// `MEM_PRIVATE`.
    pub const PRIVATE: u32 = 0x0002_0000;
    /// `MEM_COMMIT`.
    pub const COMMIT: u32 = 0x1000;
}

/// Page protection of a region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Protection {
    /// Readable.
    pub read: bool,
    /// Writable (including copy-on-write).
    pub write: bool,
    /// Executable.
    pub execute: bool,
    /// Guard page (`PAGE_GUARD`): touching it raises an exception in the owner, never read.
    pub guard: bool,
}

impl Protection {
    /// Decodes a Windows `PAGE_*` value. Unknown base values decode as no access.
    #[must_use]
    pub fn from_windows(protect: u32) -> Self {
        let (read, write, execute) = match protect & 0xFF {
            page::READONLY => (true, false, false),
            page::READWRITE | page::WRITECOPY => (true, true, false),
            page::EXECUTE => (false, false, true),
            page::EXECUTE_READ => (true, false, true),
            page::EXECUTE_READWRITE | page::EXECUTE_WRITECOPY => (true, true, true),
            _ => (false, false, false),
        };
        Self {
            read,
            write,
            execute,
            guard: protect & page::GUARD != 0,
        }
    }

    /// `rwx`-style text, with `+guard` for guard pages.
    #[must_use]
    pub fn text(self) -> String {
        let mut s = String::with_capacity(9);
        s.push(if self.read { 'r' } else { '-' });
        s.push(if self.write { 'w' } else { '-' });
        s.push(if self.execute { 'x' } else { '-' });
        if self.guard {
            s.push_str("+guard");
        }
        s
    }
}

/// What backs a region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionKind {
    /// An executable image mapping (`MEM_IMAGE`; on Linux a regular file mapping).
    Image,
    /// A section or file mapping that is not an image (`MEM_MAPPED`; on Linux shared anonymous,
    /// `memfd:` and deleted-file mappings).
    Mapped,
    /// Private memory (`MEM_PRIVATE`; on Linux anonymous, heap and stack mappings).
    Private,
}

impl RegionKind {
    /// Decodes a Windows `MEM_*` type; unknown values are treated as private (the most
    /// suspicious interpretation for executable memory).
    #[must_use]
    pub fn from_windows(kind: u32) -> Self {
        match kind {
            mem::IMAGE => Self::Image,
            mem::MAPPED => Self::Mapped,
            _ => Self::Private,
        }
    }
}

/// One committed memory region.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    /// Base address.
    pub base: u64,
    /// Size in bytes.
    pub size: u64,
    /// Allocation base (Windows); equals `base` where unknown.
    pub allocation_base: u64,
    /// Protection.
    pub protection: Protection,
    /// Backing.
    pub kind: RegionKind,
    /// Kernel-provided special mapping that cannot be read (Linux `[vvar]`, `[vsyscall]`).
    pub special: bool,
    /// Backing file or pseudo name (Linux dev backend only), sanitised and truncated.
    pub label: Option<String>,
}

impl Region {
    /// End address (saturating).
    #[must_use]
    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }

    /// Whether `[start, start + len)` lies inside this region.
    #[must_use]
    pub fn contains_range(&self, start: u64, len: u64) -> bool {
        start >= self.base && start.saturating_add(len) <= self.end()
    }

    /// Why the region is not read at all (by design, not a failure), or `None` if it is read.
    #[must_use]
    pub fn unscannable_reason(&self) -> Option<&'static str> {
        if self.size == 0 {
            Some("empty region")
        } else if self.special {
            Some("special kernel mapping")
        } else if self.protection.guard {
            Some("guard page")
        } else if !self.protection.read && !self.protection.execute {
            Some("no access")
        } else {
            None
        }
    }
}

/// Low-score heuristic signals for one region (source `Memory`, capped by policy).
#[must_use]
pub fn region_signals(region: &Region) -> Vec<Signal> {
    let mut out = Vec::new();
    let p = region.protection;
    if !p.execute {
        return out;
    }
    if region.kind == RegionKind::Private {
        out.push(
            Signal::suspicious(
                SignalSource::Memory,
                50,
                10,
                ID_PRIVATE_EXEC,
                "private executable memory (shellcode, reflective loading or a JIT engine)",
            )
            .with_attack(vec!["T1055".to_owned(), "T1620".to_owned()]),
        );
    }
    if region.kind == RegionKind::Mapped {
        out.push(
            Signal::suspicious(
                SignalSource::Memory,
                50,
                10,
                ID_EXEC_UNBACKED,
                "executable mapping that is not backed by an image",
            )
            .with_attack(vec!["T1620".to_owned()]),
        );
    }
    if p.write {
        out.push(
            Signal::suspicious(
                SignalSource::Memory,
                60,
                15,
                ID_RWX,
                "memory that is writable and executable at the same time",
            )
            .with_attack(vec!["T1055".to_owned()]),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region(protect: u32, kind: u32) -> Region {
        Region {
            base: 0x1000,
            size: 0x2000,
            allocation_base: 0x1000,
            protection: Protection::from_windows(protect),
            kind: RegionKind::from_windows(kind),
            special: false,
            label: None,
        }
    }

    fn ids(r: &Region) -> Vec<String> {
        region_signals(r).into_iter().map(|s| s.id).collect()
    }

    #[test]
    fn windows_protection_decoding() {
        let rx = Protection::from_windows(page::EXECUTE_READ);
        assert_eq!(
            (rx.read, rx.write, rx.execute, rx.guard),
            (true, false, true, false)
        );
        assert_eq!(rx.text(), "r-x");
        let g = Protection::from_windows(page::READWRITE | page::GUARD);
        assert_eq!(g.text(), "rw-+guard");
        assert_eq!(
            Protection::from_windows(page::EXECUTE_WRITECOPY).text(),
            "rwx"
        );
        assert_eq!(Protection::from_windows(page::EXECUTE).text(), "--x");
        assert_eq!(Protection::from_windows(page::NOACCESS).text(), "---");
        assert_eq!(Protection::from_windows(0xFF).text(), "---");
        // Modifier bits (NOCACHE 0x200, WRITECOMBINE 0x400) do not change the base protection.
        assert_eq!(
            Protection::from_windows(page::READWRITE | 0x200).text(),
            "rw-"
        );
    }

    #[test]
    fn scannability() {
        assert_eq!(
            region(page::READWRITE | page::GUARD, mem::PRIVATE).unscannable_reason(),
            Some("guard page")
        );
        assert_eq!(
            region(page::NOACCESS, mem::PRIVATE).unscannable_reason(),
            Some("no access")
        );
        assert_eq!(
            region(page::EXECUTE, mem::PRIVATE).unscannable_reason(),
            None
        );
        assert_eq!(
            region(page::READONLY, mem::IMAGE).unscannable_reason(),
            None
        );
        let mut special = region(page::READONLY, mem::IMAGE);
        special.special = true;
        assert!(special.unscannable_reason().is_some());
        assert!(special.contains_range(0x1000, 0x2000));
        assert!(!special.contains_range(0x1000, 0x2001));
        assert!(!special.contains_range(0xFFF, 1));
    }

    #[test]
    fn heuristics() {
        assert!(ids(&region(page::READWRITE, mem::PRIVATE)).is_empty());
        assert!(ids(&region(page::EXECUTE_READ, mem::IMAGE)).is_empty());
        assert_eq!(
            ids(&region(page::EXECUTE_READ, mem::PRIVATE)),
            [ID_PRIVATE_EXEC]
        );
        assert_eq!(
            ids(&region(page::EXECUTE_READWRITE, mem::PRIVATE)),
            [ID_PRIVATE_EXEC, ID_RWX]
        );
        assert_eq!(
            ids(&region(page::EXECUTE_READ, mem::MAPPED)),
            [ID_EXEC_UNBACKED]
        );
        // A writable+executable image page (e.g. a patched or packed image) is RWX only.
        assert_eq!(ids(&region(page::EXECUTE_WRITECOPY, mem::IMAGE)), [ID_RWX]);
        for s in region_signals(&region(page::EXECUTE_READWRITE, mem::MAPPED)) {
            assert_eq!(s.source, SignalSource::Memory);
            assert!(s.score <= 15 && s.score > 0);
            assert!(!s.attack.is_empty());
        }
    }
}
