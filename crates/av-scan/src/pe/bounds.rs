// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Cost bounds for goblin's import and export table parsing (audit of Phases 6.5 and 7, D-248).
//!
//! goblin 0.10.7 follows the import directory until a zero descriptor and every lookup table
//! until a zero entry, and reads one NUL-terminated name per entry; nothing stops many
//! descriptors from sharing one long table, or many entries from sharing one long name. A file
//! of a few hundred kilobytes can so describe billions of entries or name bytes, which goblin
//! turns into vectors and the callers into strings. The export table has the same shape (name
//! pointers sharing one name, forwarder strings).
//!
//! [`check`] walks both tables itself, with the same RVA → offset mapping goblin uses
//! (`goblin::pe::utils::find_offset` over the raw section headers), counts what goblin would
//! visit and stops as soon as a bound is passed. The walk never under-counts: where goblin
//! skips something (a directory the header does not declare, an entry it cannot map) the
//! walk still counts it. Its own work is bounded by the limits below. The caller then leaves the
//! import table out of the goblin parse, or does not call goblin at all (exports cannot be
//! turned off).
//!
//! Parser of untrusted input: no indexing, no panics, checked arithmetic; driven by the
//! `pe_analyze`, `infector_candidates` and `capa_match` fuzz targets through its callers.

use goblin::pe::options::ParseOptions;
use goblin::pe::section_table::SectionTable;
use goblin::pe::utils::find_offset;

/// Most import descriptors (imported DLLs).
pub const MAX_IMPORT_DESCRIPTORS: usize = 4096;
/// Most import thunks goblin may visit (lookup and address tables of every descriptor
/// together; an image with N imports has about 2 N).
pub const MAX_IMPORT_THUNKS: usize = 1 << 17;
/// Most bytes of import names (DLL and function names, every visit counted).
pub const MAX_IMPORT_NAME_BYTES: usize = 4 << 20;
/// Most export name pointers.
pub const MAX_EXPORT_NAMES: usize = 1 << 18;
/// Most bytes of export names and forwarder strings (every visit counted).
pub const MAX_EXPORT_NAME_BYTES: usize = 16 << 20;

/// Which tables are over their bound (`Some(reason)`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableBounds {
    /// The import table: goblin must be called with `parse_imports = false`.
    pub imports: Option<String>,
    /// The export table: goblin must not be called.
    pub exports: Option<String>,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(<[u8; 2]>::try_from(bytes).ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(<[u8; 4]>::try_from(bytes).ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(<[u8; 8]>::try_from(bytes).ok()?))
}

fn to_usize(v: u32) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// The header fields the walks need.
struct Layout {
    is_64: bool,
    file_alignment: u32,
    /// Export and import data directories: (RVA, size).
    export_dir: (u32, u32),
    import_dir: (u32, u32),
    sections: Vec<SectionTable>,
}

/// Reads the layout like goblin locates it (`e_lfanew`, COFF header, optional header by its
/// magic, section headers after `SizeOfOptionalHeader`). `None`: not a PE image goblin would
/// walk tables of.
fn layout(data: &[u8]) -> Option<Layout> {
    if !data.starts_with(b"MZ") {
        return None;
    }
    let pe = to_usize(u32_at(data, 0x3c)?);
    let coff = pe.checked_add(4)?;
    let section_count = usize::from(u16_at(data, coff.checked_add(2)?)?);
    let optional_size = usize::from(u16_at(data, coff.checked_add(16)?)?);
    let optional = coff.checked_add(20)?;
    let (is_64, dirs) = match u16_at(data, optional)? {
        0x010b => (false, optional.checked_add(96)?),
        0x020b => (true, optional.checked_add(112)?),
        _ => return None,
    };
    let file_alignment = u32_at(data, optional.checked_add(36)?)?;
    let dir = |index: usize| -> (u32, u32) {
        let at = dirs.saturating_add(index.saturating_mul(8));
        match (u32_at(data, at), u32_at(data, at.saturating_add(4))) {
            (Some(rva), Some(size)) => (rva, size),
            _ => (0, 0),
        }
    };
    // goblin refuses more sections than fit into the file (40 bytes each).
    if section_count > data.len() / 40 {
        return None;
    }
    let mut sections = Vec::with_capacity(section_count);
    let mut at = optional.checked_add(optional_size)?;
    for _ in 0..section_count {
        let Some(virtual_size) = u32_at(data, at.checked_add(8)?) else {
            break;
        };
        sections.push(SectionTable {
            virtual_size,
            virtual_address: u32_at(data, at.checked_add(12)?)?,
            size_of_raw_data: u32_at(data, at.checked_add(16)?)?,
            pointer_to_raw_data: u32_at(data, at.checked_add(20)?)?,
            ..SectionTable::default()
        });
        at = at.checked_add(40)?;
    }
    Some(Layout {
        is_64,
        file_alignment,
        export_dir: dir(0),
        import_dir: dir(1),
        sections,
    })
}

/// A running count against a limit.
struct Meter {
    used: usize,
    limit: usize,
}

impl Meter {
    const fn new(limit: usize) -> Self {
        Self { used: 0, limit }
    }

    /// Adds `n`; `false` once the limit is passed.
    fn add(&mut self, n: usize) -> bool {
        self.used = self.used.saturating_add(n);
        self.used <= self.limit
    }

    const fn left(&self) -> usize {
        self.limit.saturating_sub(self.used)
    }
}

/// Charges the NUL-terminated string at `offset` (to the end of the file without a NUL),
/// `times` over; `false` once the limit is passed. Scans at most what is left of the limit.
fn charge_name(data: &[u8], offset: Option<usize>, times: usize, bytes: &mut Meter) -> bool {
    let Some(tail) = offset.and_then(|o| data.get(o..)) else {
        return true;
    };
    let window = tail.get(..bytes.left().saturating_add(1)).unwrap_or(tail);
    let len = window.iter().position(|b| *b == 0).unwrap_or(window.len());
    bytes.add(len.saturating_add(1).saturating_mul(times))
}

struct Walk<'a> {
    data: &'a [u8],
    layout: &'a Layout,
    opts: ParseOptions,
}

impl Walk<'_> {
    fn offset(&self, rva: u32) -> Option<usize> {
        find_offset(
            to_usize(rva),
            &self.layout.sections,
            self.layout.file_alignment,
            &self.opts,
        )
    }

    /// Counts the thunks of the table at `offset` up to its zero entry or the end of the file;
    /// with `names`, also the name every non-ordinal entry points at. `false`: over a bound.
    fn thunks(
        &self,
        offset: Option<usize>,
        names: bool,
        thunks: &mut Meter,
        bytes: &mut Meter,
    ) -> bool {
        let Some(mut at) = offset else {
            return true;
        };
        loop {
            let (value, size, ordinal) = if self.layout.is_64 {
                let Some(v) = u64_at(self.data, at) else {
                    return true;
                };
                (v, 8_usize, v >> 63 != 0)
            } else {
                let Some(v) = u32_at(self.data, at) else {
                    return true;
                };
                (u64::from(v), 4_usize, v >> 31 != 0)
            };
            if value == 0 {
                return true;
            }
            if !thunks.add(1) {
                return false;
            }
            if names && !ordinal {
                let rva = u32::try_from(value & 0x7fff_ffff).unwrap_or(u32::MAX);
                // The hint (2 bytes) precedes the name.
                let name = self.offset(rva).and_then(|o| o.checked_add(2));
                if !charge_name(self.data, name, 1, bytes) {
                    return false;
                }
            }
            at = at.saturating_add(size);
        }
    }

    fn imports(&self) -> Option<String> {
        let (rva, _) = self.layout.import_dir;
        if rva == 0 {
            return None;
        }
        let mut at = self.offset(rva)?;
        let mut descriptors = Meter::new(MAX_IMPORT_DESCRIPTORS);
        let mut thunks = Meter::new(MAX_IMPORT_THUNKS);
        let mut bytes = Meter::new(MAX_IMPORT_NAME_BYTES);
        loop {
            // goblin stops at a descriptor that does not fit into the file.
            self.data.get(at..at.checked_add(20)?)?;
            let lookup = u32_at(self.data, at)?;
            let name = u32_at(self.data, at.checked_add(12)?)?;
            let address = u32_at(self.data, at.checked_add(16)?)?;
            if name == 0 || address == 0 {
                // goblin ends the directory at a descriptor without a name or address table.
                return None;
            }
            if !descriptors.add(1) {
                return Some(format!(
                    "the import table has more than {MAX_IMPORT_DESCRIPTORS} descriptors"
                ));
            }
            // goblin: the lookup table is the one at the lookup RVA when that maps, else the
            // one at the address RVA; the address table is walked as well (numbers only).
            let lookup_at = self.offset(lookup).or_else(|| self.offset(address));
            let address_at = self.offset(address);
            let within = charge_name(self.data, self.offset(name), 1, &mut bytes)
                && self.thunks(lookup_at, true, &mut thunks, &mut bytes)
                && self.thunks(address_at, false, &mut thunks, &mut bytes);
            if !within {
                return Some(if thunks.used > MAX_IMPORT_THUNKS {
                    format!("the import table has more than {MAX_IMPORT_THUNKS} entries")
                } else {
                    format!(
                        "the import table names more than {MAX_IMPORT_NAME_BYTES} bytes of names"
                    )
                });
            }
            at = at.checked_add(20)?;
        }
    }

    fn exports(&self) -> Option<String> {
        let (rva, size) = self.layout.export_dir;
        if rva == 0 {
            return None;
        }
        let dir = self.offset(rva)?;
        let address_entries = to_usize(u32_at(self.data, dir.checked_add(20)?)?);
        let names = to_usize(u32_at(self.data, dir.checked_add(24)?)?);
        let addresses_at = self.offset(u32_at(self.data, dir.checked_add(28)?)?);
        let pointers_at = self.offset(u32_at(self.data, dir.checked_add(32)?)?);
        let ordinals_at = self.offset(u32_at(self.data, dir.checked_add(36)?)?);
        let mut pointers_at = pointers_at?;
        let mut bytes = Meter::new(MAX_EXPORT_NAME_BYTES);
        let end = u64::from(rva).saturating_add(u64::from(size));
        for index in 0..names {
            let Some(pointer) = u32_at(self.data, pointers_at) else {
                // goblin stops reading the table at the end of the file.
                return None;
            };
            if index >= MAX_EXPORT_NAMES {
                return Some(format!(
                    "the export table has more than {MAX_EXPORT_NAMES} names"
                ));
            }
            pointers_at = pointers_at.saturating_add(4);
            let mut within = charge_name(self.data, self.offset(pointer), 1, &mut bytes);
            // A forwarder (an address inside the export directory) is read as a string too,
            // up to three times.
            let forwarder = ordinals_at
                .and_then(|o| u16_at(self.data, o.checked_add(index.checked_mul(2)?)?))
                .map(usize::from)
                .filter(|ordinal| *ordinal < address_entries)
                .and_then(|ordinal| {
                    u32_at(
                        self.data,
                        addresses_at?.checked_add(ordinal.checked_mul(4)?)?,
                    )
                })
                .filter(|address| (u64::from(rva)..end).contains(&u64::from(*address)));
            if let Some(address) = forwarder {
                within = within && charge_name(self.data, self.offset(address), 3, &mut bytes);
            }
            if !within {
                return Some(format!(
                    "the export table names more than {MAX_EXPORT_NAME_BYTES} bytes of names"
                ));
            }
        }
        None
    }
}

/// Checks the import and export tables of the PE image `data` against the bounds (see the
/// module documentation). Data that is not a PE image is within every bound (goblin fails on
/// it before it reaches a table). Never panics.
#[must_use]
pub fn check(data: &[u8]) -> TableBounds {
    let Some(layout) = layout(data) else {
        return TableBounds::default();
    };
    let walk = Walk {
        data,
        layout: &layout,
        opts: ParseOptions::default(),
    };
    TableBounds {
        imports: walk.imports(),
        exports: walk.exports(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

    use super::*;
    use crate::capa::{PeFacts, pe_facts};
    use crate::pe::{MALFORMED_ID, analyze_pe};
    use av_core::{ScanLimits, ScanStatus};
    use av_testkit::authenticode::Bits;
    use av_testkit::emu::{
        HostTail, Infection, host_pe, host_with_shared_export_name, host_with_shared_import_table,
        infected_host,
    };

    #[test]
    fn ordinary_images_are_within_every_bound() {
        for bits in [Bits::Pe64, Bits::Pe32] {
            for pe in [
                host_pe(bits, HostTail::Resources),
                infected_host(bits, Infection::Epo),
                av_testkit::emu::write_execute_pe(bits),
            ] {
                assert_eq!(check(&pe), TableBounds::default(), "{bits:?}");
            }
        }
        assert_eq!(check(b""), TableBounds::default());
        assert_eq!(check(b"MZ not a PE"), TableBounds::default());
        let host = host_pe(Bits::Pe64, HostTail::Resources);
        for cut in [0x40, 0x90, 0x150, 0x300, 0x700] {
            assert_eq!(check(&host[..cut]), TableBounds::default(), "{cut:#x}");
        }
    }

    /// Tables below the bounds are left to goblin, and the walk sees what goblin sees: 40
    /// descriptors sharing a table of 100 names are 4,000 imports (each walked twice).
    #[test]
    fn shared_tables_below_the_bounds_are_parsed() {
        let pe = host_with_shared_import_table(40, 100, 8);
        assert_eq!(check(&pe), TableBounds::default());
        let PeFacts::Native(facts) = pe_facts(&pe) else {
            panic!("not parsed");
        };
        // `k.FFFFFFFF` and `FFFFFFFF` per import.
        assert_eq!(facts.imports.len(), 2 * 40 * 100);
        let report = analyze_pe(&pe, &ScanLimits::default());
        assert_eq!(report.facts.unwrap().imports, 40 * 100);
        assert_eq!(report.status, ScanStatus::Complete);

        let pe = host_with_shared_export_name(1000, 1000);
        assert_eq!(check(&pe), TableBounds::default());
        let PeFacts::Native(facts) = pe_facts(&pe) else {
            panic!("not parsed");
        };
        assert_eq!(facts.exports.len(), 1000);
    }

    /// Audit E-3: a 46 KiB file whose 1,000 descriptors share one table of 3,000 entries
    /// describes 3,000,000 imports. It is over the bound, goblin is not asked for its imports,
    /// the PE analysis says so (`Partial`, facts without imports) and the capability facts are
    /// not built.
    #[test]
    fn many_descriptors_sharing_one_table_are_over_the_bound() {
        let pe = host_with_shared_import_table(1000, 3000, 8);
        assert!(pe.len() < 64 * 1024);
        let bounds = check(&pe);
        assert_eq!(
            bounds.imports.as_deref(),
            Some("the import table has more than 131072 entries")
        );
        assert_eq!(bounds.exports, None);

        let report = analyze_pe(&pe, &ScanLimits::default());
        let facts = report.facts.expect("the image itself is analyzed");
        assert_eq!(facts.imports, 0);
        assert_eq!(facts.sections, 3);
        let reasons = report.status.reasons().join(" | ");
        assert!(
            reasons.contains(
                "import table could not be parsed (the import table has more than 131072 \
                 entries; not parsed)"
            ),
            "{reasons}"
        );
        assert!(report.signals.iter().all(|s| s.id != MALFORMED_ID));

        assert_eq!(
            pe_facts(&pe),
            PeFacts::OverBound("the import table has more than 131072 entries".to_owned())
        );
    }

    #[test]
    fn descriptor_count_and_name_bytes_are_bounded() {
        let pe = host_with_shared_import_table(MAX_IMPORT_DESCRIPTORS + 1, 1, 1);
        assert_eq!(
            check(&pe).imports.as_deref(),
            Some("the import table has more than 4096 descriptors")
        );
        let pe = host_with_shared_import_table(MAX_IMPORT_DESCRIPTORS, 1, 1);
        assert_eq!(check(&pe).imports, None);
        // 300 entries naming one 20,000-byte name: 6 MB of names from a 26 KiB file.
        let pe = host_with_shared_import_table(1, 300, 20_000);
        assert_eq!(
            check(&pe).imports.as_deref(),
            Some("the import table names more than 4194304 bytes of names")
        );
        // A name without a terminator runs to the end of the file and is counted so.
        let mut pe = host_with_shared_import_table(1, 300, 20_000);
        let len = pe.len();
        pe[len - 0x400..].fill(b'F');
        assert!(check(&pe).imports.is_some());
    }

    /// The export table cannot be left out of a goblin parse, so an image whose export names
    /// are over the bound is not parsed at all: no facts, `Unscanned`, `PE-MALFORMED`.
    #[test]
    fn export_names_over_the_bound_stop_the_parse() {
        let pe = host_with_shared_export_name(20_000, 100_000);
        assert!(pe.len() < 256 * 1024);
        let bounds = check(&pe);
        assert_eq!(
            bounds.exports.as_deref(),
            Some("the export table names more than 16777216 bytes of names")
        );
        let report = analyze_pe(&pe, &ScanLimits::default());
        assert!(report.facts.is_none());
        assert!(matches!(report.status, ScanStatus::Unscanned { .. }));
        assert!(
            report.status.reasons().join(" ").contains("export table"),
            "{:?}",
            report.status
        );
        assert!(report.signals.iter().any(|s| s.id == MALFORMED_ID));
        assert!(matches!(pe_facts(&pe), PeFacts::OverBound(_)));
        assert!(crate::pe::image_extent(&pe).is_none());
        assert!(
            crate::pe::infector::find_candidates(&pe, &mut || true)
                .candidates
                .is_empty()
        );

        let pe = host_with_shared_export_name(MAX_EXPORT_NAMES + 1, 1);
        assert_eq!(
            check(&pe).exports.as_deref(),
            Some("the export table has more than 262144 names")
        );
        let pe = host_with_shared_export_name(MAX_EXPORT_NAMES, 1);
        assert_eq!(check(&pe).exports, None);
    }
}
