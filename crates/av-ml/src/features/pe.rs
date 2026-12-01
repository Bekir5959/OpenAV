// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! A bounded PE reader with **pefile 2024.8.26 semantics**, written for feature parity with
//! thrember (D-120). It reproduces what pefile's `PE(data=...)` (full load) exposes to thrember:
//! the tolerant header parsing (zero-padded short optional headers, at most 16 data
//! directories), the section table walk with its warnings and early stops, sections sorted by
//! virtual address, pefile's address adjustment and RVA mapping (including its last-used-section
//! cache and Python slice semantics), the import, export, base-relocation and x64 exception
//! (unwind data) directories, the Rich header, the overlay offset and the warnings these steps
//! emit.
//!
//! Not reproduced (listed in `docs/PHASE7_FEATURES.md`): the resource, debug, TLS, load-config,
//! delay-import and bound-import directories (only their warnings and `has_dynamic_relocs`
//! depend on them).
//!
//! All arithmetic on file-controlled values is done in `i128` (Python integers never overflow;
//! every value here is a sum of a few 64-bit quantities, so `i128` is exact) with saturating
//! operations to satisfy the lints. Every loop is bounded by pefile's own limits or by the input.

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, HashSet};

use av_core::{Budget, LimitHit};

use super::FeatureError;
use super::pefile_tables::ord_lookup;

/// Integer type standing in for Python's unbounded `int`.
type Py = i128;

/// pefile raised (`PEFormatError` or an `AttributeError` thrember also catches): the file is
/// "not a PE" for thrember and every PE group stays empty.
#[derive(Debug)]
pub(crate) struct NotPe;

/// A `PEFormatError` raised inside a directory parser (its message).
#[derive(Debug)]
struct PyFormatError(String);

const MAX_SECTIONS: u64 = 0x800;
const MAX_IMPORT_SYMBOLS: u64 = 0x2000;
const MAX_IMPORT_NAME_LENGTH: Py = 0x200;
const MAX_DLL_LENGTH: Py = 0x200;
const MAX_SYMBOL_NAME_LENGTH: Py = 0x200;
const MAX_SYMBOL_EXPORT_COUNT: usize = 0x2000;
/// Most RUNTIME_FUNCTION entries of the exception directory that are read (24 MiB of entries).
/// pefile has no such limit; above it the extraction stops with [`LimitHit::Entries`]
/// (`docs/PHASE7_FEATURES.md` D11, D-249).
const MAX_RUNTIME_FUNCTIONS: Py = 0x20_0000;
const MAX_REPEATED_SYMBOL: usize = 120;
const CORRUPT: &str = "Data length less than expected header length.";

/// Python `data[start:end]` with negative-index and clamping semantics.
fn py_slice(data: &[u8], start: Py, end: Option<Py>) -> &[u8] {
    let n = data.len() as Py;
    let norm = |v: Py| {
        if v < 0 {
            v.saturating_add(n).max(0)
        } else {
            v.min(n)
        }
    };
    let s = norm(start);
    let e = end.map_or(n, norm);
    if e <= s {
        return &[];
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    data.get(s as usize..e as usize).unwrap_or(&[])
}

fn u16_at(d: &[u8], off: usize) -> u16 {
    match d.get(off..off.saturating_add(2)) {
        Some([a, b]) => u16::from_le_bytes([*a, *b]),
        _ => 0,
    }
}

fn u32_at(d: &[u8], off: usize) -> u32 {
    match d.get(off..off.saturating_add(4)) {
        Some([a, b, c, e]) => u32::from_le_bytes([*a, *b, *c, *e]),
        _ => 0,
    }
}

fn u64_at(d: &[u8], off: usize) -> u64 {
    match d.get(off..off.saturating_add(8)) {
        Some(s) => {
            let mut b = [0u8; 8];
            b.copy_from_slice(s);
            u64::from_le_bytes(b)
        }
        None => 0,
    }
}

/// `get_word_from_data(data, i)`.
fn word_from_data(d: &[u8], i: Py) -> Option<u16> {
    let off = usize::try_from(i.checked_mul(2)?).ok()?;
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([*b.first()?, *b.get(1)?]))
}

/// `get_dword_from_data(data, i)`.
fn dword_from_data(d: &[u8], i: Py) -> Option<u32> {
    let off = usize::try_from(i.checked_mul(4)?).ok()?;
    let b = d.get(off..off.checked_add(4)?)?;
    Some(u32_at(b, 0))
}

/// pefile's `get_string_from_data(0, data)`: up to the first NUL.
fn c_string(d: &[u8]) -> Vec<u8> {
    let end = d.iter().position(|b| *b == 0).unwrap_or(d.len());
    d.get(..end).unwrap_or(&[]).to_vec()
}

fn power_of_two(v: u32) -> bool {
    v != 0 && v & v.wrapping_sub(1) == 0
}

/// `is_valid_dos_filename`.
fn valid_dos_filename(s: &[u8]) -> bool {
    s.iter()
        .all(|c| c.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~+,.;=[]:\\/".contains(c))
}

/// `is_valid_function_name(s, relax_allowed_characters)`.
fn valid_function_name(s: &[u8], relaxed: bool) -> bool {
    let extra: &[u8] = if relaxed {
        b"!\"#$%&'()*+,-./:<>?[\\]^_`{|}~@"
    } else {
        b"._?@$()<>"
    };
    s.iter()
        .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// `cache_adjust_SectionAlignment`.
fn adjust_section_alignment(val: Py, section_alignment: u32, file_alignment: u32) -> Py {
    let sa = if section_alignment < 0x1000 {
        file_alignment
    } else {
        section_alignment
    };
    let sa = Py::from(sa);
    if sa != 0 && val.rem_euclid(sa) != 0 {
        return sa.saturating_mul(val.div_euclid(sa));
    }
    val
}

/// One section header (pefile `SectionStructure`).
#[derive(Debug, Clone)]
pub(crate) struct Section {
    pub(crate) name: [u8; 8],
    pub(crate) vsize: u32,
    pub(crate) va: u32,
    pub(crate) raw_size: u32,
    pub(crate) raw_ptr: u32,
    pub(crate) characteristics: u32,
    /// `get_PointerToRawData_adj()`.
    ptr_adj: Py,
    /// `get_VirtualAddress_adj()`.
    va_adj: Py,
    /// `contains_rva` range `[min, max)` (pefile caches it on first use, always after sorting).
    range: (Py, Py),
}

impl Section {
    /// `contains_rva(rva)`.
    pub(crate) fn contains(&self, rva: Py) -> bool {
        self.contains_rva(rva)
    }

    fn contains_rva(&self, rva: Py) -> bool {
        self.range.0 <= rva && rva < self.range.1
    }

    /// `SectionStructure.get_data(start, length)`.
    fn get_data<'d>(&self, data: &'d [u8], start: Option<Py>, length: Option<Py>) -> &'d [u8] {
        let offset = match start {
            None => self.ptr_adj,
            Some(s) => s.saturating_sub(self.va_adj).saturating_add(self.ptr_adj),
        };
        let mut end = match length {
            Some(l) => offset.saturating_add(l),
            None => offset.saturating_add(Py::from(self.raw_size)),
        };
        let limit = Py::from(self.raw_ptr).saturating_add(Py::from(self.raw_size));
        if end > limit {
            end = limit;
        }
        py_slice(data, offset, Some(end))
    }
}

/// The optional header fields thrember reads (PE32 and PE32+ in one shape).
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub(crate) struct Optional {
    pub(crate) magic: u16,
    pub(crate) major_linker: u8,
    pub(crate) minor_linker: u8,
    pub(crate) size_code: u32,
    pub(crate) size_init: u32,
    pub(crate) size_uninit: u32,
    pub(crate) entry: u32,
    pub(crate) base_code: u32,
    pub(crate) image_base: u64,
    pub(crate) section_alignment: u32,
    pub(crate) file_alignment: u32,
    pub(crate) major_os: u16,
    pub(crate) minor_os: u16,
    pub(crate) major_image: u16,
    pub(crate) minor_image: u16,
    pub(crate) major_subsystem: u16,
    pub(crate) minor_subsystem: u16,
    pub(crate) size_image: u32,
    pub(crate) size_headers: u32,
    pub(crate) checksum: u32,
    pub(crate) subsystem: u16,
    pub(crate) dll_characteristics: u16,
    pub(crate) stack_reserve: u64,
    pub(crate) stack_commit: u64,
    pub(crate) heap_reserve: u64,
    pub(crate) heap_commit: u64,
    pub(crate) number_of_rva: u32,
}

impl Optional {
    fn parse32(d: &[u8]) -> Self {
        Self {
            magic: u16_at(d, 0),
            major_linker: d.get(2).copied().unwrap_or(0),
            minor_linker: d.get(3).copied().unwrap_or(0),
            size_code: u32_at(d, 4),
            size_init: u32_at(d, 8),
            size_uninit: u32_at(d, 12),
            entry: u32_at(d, 16),
            base_code: u32_at(d, 20),
            image_base: u64::from(u32_at(d, 28)),
            section_alignment: u32_at(d, 32),
            file_alignment: u32_at(d, 36),
            major_os: u16_at(d, 40),
            minor_os: u16_at(d, 42),
            major_image: u16_at(d, 44),
            minor_image: u16_at(d, 46),
            major_subsystem: u16_at(d, 48),
            minor_subsystem: u16_at(d, 50),
            size_image: u32_at(d, 56),
            size_headers: u32_at(d, 60),
            checksum: u32_at(d, 64),
            subsystem: u16_at(d, 68),
            dll_characteristics: u16_at(d, 70),
            stack_reserve: u64::from(u32_at(d, 72)),
            stack_commit: u64::from(u32_at(d, 76)),
            heap_reserve: u64::from(u32_at(d, 80)),
            heap_commit: u64::from(u32_at(d, 84)),
            number_of_rva: u32_at(d, 92),
        }
    }

    fn parse64(d: &[u8]) -> Self {
        Self {
            magic: u16_at(d, 0),
            major_linker: d.get(2).copied().unwrap_or(0),
            minor_linker: d.get(3).copied().unwrap_or(0),
            size_code: u32_at(d, 4),
            size_init: u32_at(d, 8),
            size_uninit: u32_at(d, 12),
            entry: u32_at(d, 16),
            base_code: u32_at(d, 20),
            image_base: u64_at(d, 24),
            section_alignment: u32_at(d, 32),
            file_alignment: u32_at(d, 36),
            major_os: u16_at(d, 40),
            minor_os: u16_at(d, 42),
            major_image: u16_at(d, 44),
            minor_image: u16_at(d, 46),
            major_subsystem: u16_at(d, 48),
            minor_subsystem: u16_at(d, 50),
            size_image: u32_at(d, 56),
            size_headers: u32_at(d, 60),
            checksum: u32_at(d, 64),
            subsystem: u16_at(d, 68),
            dll_characteristics: u16_at(d, 70),
            stack_reserve: u64_at(d, 72),
            stack_commit: u64_at(d, 80),
            heap_reserve: u64_at(d, 88),
            heap_commit: u64_at(d, 96),
            number_of_rva: u32_at(d, 108),
        }
    }
}

/// COFF file header.
#[derive(Debug, Clone, Default)]
#[allow(missing_docs)]
pub(crate) struct FileHeader {
    pub(crate) machine: u16,
    pub(crate) number_of_sections: u16,
    pub(crate) timestamp: u32,
    pub(crate) pointer_to_symbol_table: u32,
    pub(crate) number_of_symbols: u32,
    pub(crate) size_of_optional_header: u16,
    pub(crate) characteristics: u16,
}

/// One imported symbol (`ImportData`: `name` after the `ordlookup` substitution).
#[derive(Debug, Clone)]
pub(crate) struct ImportSymbol {
    pub(crate) name: Option<Vec<u8>>,
    pub(crate) ordinal: Option<u64>,
}

/// One import descriptor (`ImportDescData`).
#[derive(Debug, Clone)]
pub(crate) struct ImportDesc {
    pub(crate) dll: Vec<u8>,
    pub(crate) imports: Vec<ImportSymbol>,
}

/// One exported symbol (`ExportData`).
#[derive(Debug, Clone)]
pub(crate) struct ExportSymbol {
    pub(crate) name: Option<Vec<u8>>,
    pub(crate) ordinal: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeType {
    Pe32,
    Pe32Plus,
}

/// pefile's `UnwindInfo` (only what decides its warnings).
#[derive(Debug)]
struct UnwindInfo {
    file_offset: Py,
    /// `sizeof()`: 4 until the first stage computed the full size.
    full_size: Py,
    finished: bool,
    function_entry: Option<u32>,
    chained: bool,
}

impl UnwindInfo {
    fn new(file_offset: Py) -> Self {
        Self {
            file_offset,
            full_size: 4,
            finished: false,
            function_entry: None,
            chained: false,
        }
    }

    /// `UnwindInfo.unpack_in_stages(data)`: `Ok(Some(warning))`, or `Err` where pefile raises.
    fn unpack_in_stages(&mut self, data: &[u8]) -> Result<Option<String>, PyFormatError> {
        if self.finished {
            return Ok(None);
        }
        if data.len() < 4 {
            return Err(PyFormatError(CORRUPT.to_owned()));
        }
        let b0 = data.first().copied().unwrap_or(0);
        let count = data.get(2).copied().unwrap_or(0);
        let version = b0 & 0x7;
        let flags = b0 >> 3;
        let codes_max = (usize::from(count).saturating_add(1)) & !1;
        let handler_offset = codes_max.saturating_mul(2).saturating_add(4);
        let full = handler_offset.saturating_add(if flags == 0 { 0 } else { 4 });
        self.full_size = full as Py;
        if data.len() < full {
            return Ok(None);
        }
        if version != 1 && version != 2 {
            return Ok(Some(format!(
                "Unsupported version of UNWIND_INFO at {:#x}",
                self.file_offset
            )));
        }
        let mut ro = 4usize;
        let mut left = i32::from(count);
        let mut epilog_seen = false;
        while left > 0 {
            let op_byte = data.get(ro.saturating_add(1)).copied().unwrap_or(0);
            let (op, info) = (op_byte & 0xF, op_byte >> 4);
            let slots: usize = match op {
                0 | 2 | 3 | 10 => 1,
                1 if info == 0 => 2,
                1 => 3,
                4 | 8 => 2,
                5 | 9 => 3,
                6 if !epilog_seen && info & 1 == 0 => 2,
                6 => 1,
                _ => {
                    return Ok(Some(format!(
                        "Unknown UNWIND_CODE at {:#x}",
                        self.file_offset.saturating_add(ro as Py)
                    )));
                }
            };
            let size = slots.saturating_mul(2);
            if data.get(ro..ro.saturating_add(size)).is_none() {
                return Err(PyFormatError(CORRUPT.to_owned()));
            }
            if op == 6 {
                epilog_seen = true;
            }
            ro = ro.saturating_add(size);
            left = left.saturating_sub(i32::try_from(slots).unwrap_or(i32::MAX));
        }
        if flags & 0x4 != 0 {
            self.function_entry = Some(u32_at(data, handler_offset));
        }
        self.finished = true;
        Ok(None)
    }
}

/// The parsed file, as thrember sees `pefile.PE`.
#[derive(Debug)]
pub(crate) struct Pe<'a> {
    data: &'a [u8],
    /// The warnings so far, already normalised to their `pefile_warnings.txt` entries
    /// (`normalize_warning`): a set bounded by that table, whatever the input repeats (D-249).
    warnings: BTreeSet<String>,
    /// A limit hit inside a parser that reports pefile errors (taken by its caller).
    limit: Option<LimitHit>,
    pub(crate) dos: [u64; 17],
    pub(crate) file: FileHeader,
    pub(crate) opt: Optional,
    pe_type: Option<PeType>,
    opt_offset: Py,
    /// `DATA_DIRECTORY` entries (VirtualAddress, Size).
    pub(crate) data_dirs: Vec<(u32, u32)>,
    pub(crate) sections: Vec<Section>,
    header_len: Py,
    last_used: Cell<Option<usize>>,
    total_import_symbols: u64,
    pub(crate) imports: Option<Vec<ImportDesc>>,
    pub(crate) exports: Option<Vec<ExportSymbol>>,
    pub(crate) has_relocs: bool,
    pub(crate) rich_values: Option<Vec<u32>>,
}

impl<'a> Pe<'a> {
    /// `pefile.PE(data=data)` with the default full load. `Ok(Err(NotPe))` when pefile would
    /// raise for this input.
    pub(crate) fn parse(
        data: &'a [u8],
        budget: &Budget,
    ) -> Result<Result<Self, NotPe>, FeatureError> {
        let mut pe = Self {
            data,
            warnings: BTreeSet::new(),
            limit: None,
            dos: [0; 17],
            file: FileHeader::default(),
            opt: Optional::default(),
            pe_type: None,
            opt_offset: 0,
            data_dirs: Vec::new(),
            sections: Vec::new(),
            header_len: 0,
            last_used: Cell::new(None),
            total_import_symbols: 0,
            imports: None,
            exports: None,
            has_relocs: false,
            rich_values: None,
        };
        if pe.parse_headers().is_err() {
            return Ok(Err(NotPe));
        }
        budget.check_deadline()?;
        pe.parse_data_directories(budget)?;
        pe.rich_values = pe.parse_rich_header();
        Ok(Ok(pe))
    }

    fn len(&self) -> Py {
        self.data.len() as Py
    }

    fn warn(&mut self, w: String) {
        if let Some(entry) = super::normalize_warning(&w) {
            self.warnings.insert(entry);
        }
    }

    /// The warnings as thrember's `PEFormatWarnings.raw_features` lists them: normalised,
    /// sorted, unique.
    pub(crate) fn warnings(&self) -> Vec<String> {
        self.warnings.iter().cloned().collect()
    }

    fn byte_warnings(&mut self) {
        let n = self.data.len();
        if n == 0 {
            return;
        }
        let mut counts = [0u64; 256];
        let mut order = Vec::new();
        for &b in self.data {
            if let Some(c) = counts.get_mut(usize::from(b)) {
                if *c == 0 {
                    order.push(b);
                }
                *c = c.saturating_add(1);
            }
        }
        for b in order {
            let count = counts.get(usize::from(b)).copied().unwrap_or(0);
            let frac = count as f64 / n as f64;
            if (b == 0 && frac > 0.5) || (b != 0 && frac > 0.15) {
                self.warn(format!(
                    "Byte 0x{b:02x} makes up {:.4}% of the file's contents. This may indicate \
                     truncation / malformation.",
                    100.0 * frac
                ));
            }
        }
    }

    fn corrupt(&mut self, name: &str, offset: Py) {
        self.warn(format!(
            "Corrupt header \"{name}\" at file offset {offset}. Exception: {CORRUPT}"
        ));
    }

    #[allow(clippy::too_many_lines)]
    fn parse_headers(&mut self) -> Result<(), NotPe> {
        let data = self.data;
        self.byte_warnings();
        let dos = data.get(..64).ok_or(NotPe)?;
        let e_magic = u16_at(dos, 0);
        if e_magic == 0x4D5A || e_magic != 0x5A4D {
            return Err(NotPe);
        }
        let mut members = [0u64; 17];
        for (i, m) in members.iter_mut().enumerate().take(14) {
            *m = u64::from(u16_at(dos, i.saturating_mul(2)));
        }
        members[14] = u64::from(u16_at(dos, 36)); // e_oemid (after the 8-byte e_res)
        members[15] = u64::from(u16_at(dos, 38)); // e_oeminfo
        let e_lfanew = u32_at(dos, 60);
        members[16] = u64::from(e_lfanew);
        self.dos = members;
        let nt = Py::from(e_lfanew);
        if nt > self.len() {
            return Err(NotPe);
        }
        let sig = py_slice(data, nt, Some(nt.saturating_add(8)));
        if sig.len() < 4 {
            self.corrupt("IMAGE_NT_HEADERS", nt);
            return Err(NotPe);
        }
        let signature = u32_at(sig, 0);
        let low = signature & 0xFFFF;
        if signature == 0
            || low == 0x454E
            || low == 0x454C
            || low == 0x584C
            || low == 0x5A56
            || signature != 0x0000_4550
        {
            return Err(NotPe);
        }
        let fh = py_slice(data, nt.saturating_add(4), Some(nt.saturating_add(36)));
        if fh.len() < 20 {
            self.corrupt("IMAGE_FILE_HEADER", nt.saturating_add(4));
            return Err(NotPe);
        }
        self.file = FileHeader {
            machine: u16_at(fh, 0),
            number_of_sections: u16_at(fh, 2),
            timestamp: u32_at(fh, 4),
            pointer_to_symbol_table: u32_at(fh, 8),
            number_of_symbols: u32_at(fh, 12),
            size_of_optional_header: u16_at(fh, 16),
            characteristics: u16_at(fh, 18),
        };
        let opt_off = nt.saturating_add(24);
        self.opt_offset = opt_off;
        let sections_offset = opt_off.saturating_add(Py::from(self.file.size_of_optional_header));

        let window = py_slice(data, opt_off, Some(opt_off.saturating_add(0x200)));
        let mut opt: Option<Optional> = None;
        let first = py_slice(data, opt_off, Some(opt_off.saturating_add(256)));
        if first.len() >= 96 {
            opt = Some(Optional::parse32(first));
        } else {
            self.corrupt("IMAGE_OPTIONAL_HEADER", opt_off);
            if window.len() >= 69 {
                let mut padded = window.to_vec();
                padded.resize(window.len().saturating_add(128), 0);
                opt = Some(Optional::parse32(&padded));
            }
        }
        let mut sizeof: Py = 96;
        if let Some(o) = &opt {
            if o.magic == 0x10B {
                self.pe_type = Some(PeType::Pe32);
            } else if o.magic == 0x20B {
                self.pe_type = Some(PeType::Pe32Plus);
                sizeof = 112;
                opt = None;
                if window.len() >= 112 {
                    opt = Some(Optional::parse64(window));
                } else {
                    self.corrupt("IMAGE_OPTIONAL_HEADER64", opt_off);
                    if window.len() >= 73 {
                        let mut padded = window.to_vec();
                        padded.resize(window.len().saturating_add(128), 0);
                        opt = Some(Optional::parse64(&padded));
                    }
                }
            }
        }
        let opt = opt.ok_or(NotPe)?;
        if self.pe_type.is_none() {
            self.warn(format!(
                "Invalid type 0x{:04x} in Optional Header.",
                opt.magic
            ));
        }
        if opt.entry < opt.size_headers {
            self.warn(
                "SizeOfHeaders is smaller than AddressOfEntryPoint: this file cannot run under \
                 Windows 8."
                    .to_owned(),
            );
        }
        if opt.number_of_rva > 0x10 {
            self.warn(format!(
                "Suspicious NumberOfRvaAndSizes in the Optional Header. Normal values are never \
                 larger than 0x10, the value is: 0x{:x}",
                opt.number_of_rva
            ));
        }
        let mut offset = opt_off.saturating_add(sizeof);
        let dirs_end = opt_off.saturating_add(sizeof).saturating_add(128);
        for i in 0..(opt.number_of_rva & 0x7FFF_FFFF) {
            let remaining = self.len().saturating_sub(offset);
            if remaining == 0 {
                break;
            }
            let mut entry = py_slice(data, offset, Some(offset.saturating_add(8))).to_vec();
            entry.resize(8, 0);
            if i >= 16 {
                break;
            }
            offset = offset.saturating_add(8);
            self.data_dirs.push((u32_at(&entry, 0), u32_at(&entry, 4)));
            if offset >= dirs_end {
                break;
            }
        }
        self.opt = opt;

        let end = self.parse_sections(sections_offset)?;
        let lowest = self
            .sections
            .iter()
            .filter(|s| s.raw_ptr > 0)
            .map(|s| Py::from(s.raw_ptr & !0x1FF))
            .min();
        let header_end = match lowest {
            Some(l) if l != 0 && l >= end => l,
            _ => end,
        };
        self.header_len = header_end.clamp(0, self.len());

        let entry = Py::from(self.opt.entry);
        if let Some(idx) = self.section_by_rva(entry) {
            let off = self.sections.get(idx).map_or(entry, |s| {
                entry.saturating_sub(s.va_adj).saturating_add(s.ptr_adj)
            });
            if off > self.len() {
                self.warn(format!(
                    "Possibly corrupt file. AddressOfEntryPoint lies outside the file. \
                     AddressOfEntryPoint: 0x{:x}",
                    self.opt.entry
                ));
            }
        } else {
            self.warn(format!(
                "AddressOfEntryPoint lies outside the sections' boundaries. AddressOfEntryPoint: \
                 0x{:x}",
                self.opt.entry
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn parse_sections(&mut self, offset: Py) -> Result<Py, NotPe> {
        let data = self.data;
        let sa = self.opt.section_alignment;
        let fa = self.opt.file_alignment;
        let mut fa_warned = false;
        let mut sa_warned = false;
        let n = u64::from(self.file.number_of_sections);
        let mut parsed: Vec<Section> = Vec::new();
        for i in 0..n {
            if i >= MAX_SECTIONS {
                self.warn(format!("Too many sections {n} (>={MAX_SECTIONS})"));
                break;
            }
            let mut errors = 0u32;
            let off = offset.saturating_add(Py::from(i).saturating_mul(40));
            let raw = py_slice(data, off, Some(off.saturating_add(40)));
            if raw.len() == 40 && raw.iter().all(|b| *b == 0) {
                self.warn(format!("Invalid section {i}. Contents are null-bytes."));
                break;
            }
            if raw.is_empty() {
                self.warn(format!(
                    "Invalid section {i}. No data in the file (is this corkami's virtsectblXP?)."
                ));
                break;
            }
            if raw.len() < 40 {
                // `section.__unpack__` raises PEFormatError outside any handler.
                return Err(NotPe);
            }
            let mut name = [0u8; 8];
            name.copy_from_slice(raw.get(..8).unwrap_or(&[0; 8]));
            let vsize = u32_at(raw, 8);
            let va = u32_at(raw, 12);
            let raw_size = u32_at(raw, 16);
            let raw_ptr = u32_at(raw, 20);
            let characteristics = u32_at(raw, 36);

            if Py::from(raw_size).saturating_add(Py::from(raw_ptr)) > self.len() {
                errors = errors.saturating_add(1);
                self.warn(format!(
                    "Error parsing section {i}. SizeOfRawData is larger than file."
                ));
            }
            // adjust_PointerToRawData (with its one-time FileAlignment warning).
            if fa >= 0x200 && !fa_warned && !power_of_two(fa) {
                self.warn(format!(
                    "If FileAlignment > 0x200 it should be a power of 2. Value: {fa:x}"
                ));
                fa_warned = true;
            }
            if Py::from(raw_ptr & !0x1FF) > self.len() {
                errors = errors.saturating_add(1);
                self.warn(format!(
                    "Error parsing section {i}. PointerToRawData points beyond the end of the \
                     file."
                ));
            }
            if vsize > 0x1000_0000 {
                errors = errors.saturating_add(1);
                self.warn(format!(
                    "Suspicious value found parsing section {i}. VirtualSize is extremely large \
                     > 256MiB."
                ));
            }
            if sa < 0x1000 && fa != sa && !sa_warned {
                self.warn(format!(
                    "If SectionAlignment(0x{sa:x}) < 0x1000 it should equal \
                     FileAlignment(0x{fa:x})"
                ));
                sa_warned = true;
            }
            let va_adj = adjust_section_alignment(Py::from(va), sa, fa);
            if va_adj > 0x1000_0000 {
                errors = errors.saturating_add(1);
                self.warn(format!(
                    "Suspicious value found parsing section {i}. VirtualAddress is beyond \
                     0x10000000."
                ));
            }
            if fa != 0 && !raw_ptr.is_multiple_of(fa) {
                errors = errors.saturating_add(1);
                self.warn(format!(
                    "Error parsing section {i}. PointerToRawData should normally be a multiple \
                     of FileAlignment, this might imply the file is trying to confuse tools \
                     which parse this incorrectly."
                ));
            }
            if errors >= 3 {
                self.warn("Too many warnings parsing section. Aborting.".to_owned());
                break;
            }
            if characteristics & 0x8000_0000 != 0 && characteristics & 0x2000_0000 != 0 {
                let trimmed = name
                    .iter()
                    .rposition(|b| *b != 0)
                    .map_or(&name[..0], |p| name.get(..=p).unwrap_or(&[]));
                if trimmed == b"PAGE" {
                    // `is_driver()` parses the import directory before the section list is
                    // complete; pefile then raises AttributeError (thrember: not a PE) as soon
                    // as an import directory RVA is present.
                    if self.data_dirs.get(1).is_some_and(|(rva, _)| *rva != 0) {
                        return Err(NotPe);
                    }
                }
                self.warn(format!(
                    "Suspicious flags set for section {i}. Both IMAGE_SCN_MEM_WRITE and \
                     IMAGE_SCN_MEM_EXECUTE are set. This might indicate a packed executable."
                ));
            }
            let mut ptr_adj = Py::from(raw_ptr & !0x1FF);
            if sa < 0x1000 && raw_ptr == va {
                ptr_adj = Py::from(va);
            }
            parsed.push(Section {
                name,
                vsize,
                va,
                raw_size,
                raw_ptr,
                characteristics,
                ptr_adj,
                va_adj,
                range: (0, 0),
            });
        }
        parsed.sort_by_key(|s| s.va);
        let count = parsed.len();
        let len = self.len();
        let nexts: Vec<Option<u32>> = (0..count)
            .map(|i| parsed.get(i.saturating_add(1)).map(|s| s.va))
            .collect();
        for (s, next) in parsed.iter_mut().zip(nexts) {
            let raw_size = Py::from(s.raw_size);
            let vsize = Py::from(s.vsize);
            let mut size = if len.saturating_sub(s.ptr_adj) < raw_size {
                vsize
            } else {
                raw_size.max(vsize)
            };
            if let Some(next) = next {
                let next = Py::from(next);
                if next > Py::from(s.va) && s.va_adj.saturating_add(size) > next {
                    size = next.saturating_sub(s.va_adj);
                }
            }
            s.range = (s.va_adj, s.va_adj.saturating_add(size));
        }
        self.sections = parsed;
        if n > 0 && !self.sections.is_empty() {
            Ok(offset.saturating_add(Py::from(n).saturating_mul(40)))
        } else {
            Ok(offset)
        }
    }

    /// `get_section_by_rva` with pefile's last-used cache.
    fn section_by_rva(&self, rva: Py) -> Option<usize> {
        if let Some(i) = self.last_used.get()
            && self.sections.get(i).is_some_and(|s| s.contains_rva(rva))
        {
            return Some(i);
        }
        let found = self.sections.iter().position(|s| s.contains_rva(rva));
        if found.is_some() {
            self.last_used.set(found);
        }
        found
    }

    /// `PE.get_data(rva, length)`.
    fn get_data(&self, rva: Py, length: Option<Py>) -> Result<&'a [u8], PyFormatError> {
        let data = self.data;
        match self.section_by_rva(rva).and_then(|i| self.sections.get(i)) {
            Some(s) => Ok(s.get_data(data, Some(rva), length)),
            None => {
                let end = length.map(|l| rva.saturating_add(l));
                if rva < self.header_len {
                    let header = py_slice(data, 0, Some(self.header_len));
                    Ok(py_slice(header, rva, end))
                } else if rva < self.len() {
                    Ok(py_slice(data, rva, end))
                } else {
                    Err(PyFormatError(
                        "data at RVA can't be fetched. Corrupt header?".to_owned(),
                    ))
                }
            }
        }
    }

    /// `PE.get_offset_from_rva(rva)`.
    fn offset_from_rva(&self, rva: Py) -> Result<Py, PyFormatError> {
        match self.section_by_rva(rva).and_then(|i| self.sections.get(i)) {
            Some(s) => Ok(rva.saturating_sub(s.va_adj).saturating_add(s.ptr_adj)),
            None if rva < self.len() => Ok(rva),
            None => Err(PyFormatError(format!(
                "data at RVA 0x{rva:x} can't be fetched"
            ))),
        }
    }

    /// `PE.get_string_at_rva(rva, max_length)`.
    fn string_at_rva(&self, rva: Py, max_length: Py) -> Vec<u8> {
        let data = self.data;
        match self.section_by_rva(rva).and_then(|i| self.sections.get(i)) {
            None => c_string(py_slice(data, rva, Some(rva.saturating_add(max_length)))),
            Some(s) => c_string(s.get_data(data, Some(rva), Some(max_length))),
        }
    }

    /// `parse_data_directories()` for the directories this reader implements.
    fn parse_data_directories(&mut self, budget: &Budget) -> Result<(), FeatureError> {
        const ORDER: [(&str, usize); 10] = [
            ("IMAGE_DIRECTORY_ENTRY_IMPORT", 1),
            ("IMAGE_DIRECTORY_ENTRY_EXPORT", 0),
            ("IMAGE_DIRECTORY_ENTRY_RESOURCE", 2),
            ("IMAGE_DIRECTORY_ENTRY_DEBUG", 6),
            ("IMAGE_DIRECTORY_ENTRY_BASERELOC", 5),
            ("IMAGE_DIRECTORY_ENTRY_TLS", 9),
            ("IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG", 10),
            ("IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT", 13),
            ("IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT", 11),
            ("IMAGE_DIRECTORY_ENTRY_EXCEPTION", 3),
        ];
        for (name, idx) in ORDER {
            let Some(&(rva, size)) = self.data_dirs.get(idx) else {
                break;
            };
            if rva == 0 {
                continue;
            }
            budget.check_deadline()?;
            let (rva, size) = (Py::from(rva), Py::from(size));
            let result = match idx {
                1 => {
                    let v = self.parse_import_directory(rva);
                    if !v.is_empty() {
                        self.imports = Some(v);
                    }
                    Ok(())
                }
                0 => {
                    let parsed = self.parse_export_directory(rva, size, budget);
                    if let Some(hit) = self.limit.take() {
                        return Err(hit.into());
                    }
                    parsed.map(|v| {
                        if v.is_some() {
                            self.exports = v;
                        }
                    })
                }
                5 => {
                    self.has_relocs = self.parse_relocations_directory(rva, size, budget)?;
                    Ok(())
                }
                3 => self.parse_exceptions_directory(rva, size, budget)?,
                _ => Ok(()),
            };
            if let Err(PyFormatError(msg)) = result {
                self.warn(format!("Failed to process directory \"{name}\": {msg}"));
            }
        }
        Ok(())
    }

    fn thunk_layout(&self) -> (u64, Py, u64) {
        match self.pe_type {
            Some(PeType::Pe32Plus) => (0x8000_0000_0000_0000, 8, 0x7FFF_FFFF_FFFF_FFFF),
            _ => (0x8000_0000, 4, 0x7FFF_FFFF),
        }
    }

    /// `parse_import_directory(rva, size)`.
    fn parse_import_directory(&mut self, mut rva: Py) -> Vec<ImportDesc> {
        let mut descs: Vec<ImportDesc> = Vec::new();
        let mut error_count = 0u32;
        loop {
            let Ok(raw) = self.get_data(rva, Some(20)) else {
                self.warn(format!(
                    "Error parsing the import directory at RVA: 0x{rva:x}"
                ));
                break;
            };
            let file_offset = self.offset_from_rva(rva).unwrap_or(rva);
            if raw.len() < 20 {
                self.corrupt("IMAGE_IMPORT_DESCRIPTOR", file_offset);
                break;
            }
            if raw.iter().all(|b| *b == 0) {
                break;
            }
            let oft = Py::from(u32_at(raw, 0));
            let name_rva = Py::from(u32_at(raw, 12));
            let ft = Py::from(u32_at(raw, 16));
            rva = rva.saturating_add(20);
            let mut max_len = self.len().saturating_sub(file_offset);
            if rva > oft || rva > ft {
                max_len = rva.saturating_sub(oft).max(rva.saturating_sub(ft));
            }
            let import_data = match self.parse_imports(oft, ft, max_len) {
                Ok(v) => v.unwrap_or_default(),
                Err(PyFormatError(e)) => {
                    self.warn(format!(
                        "Error parsing the import directory. Invalid Import data at RVA: \
                         0x{rva:x} ({e})"
                    ));
                    Vec::new()
                }
            };
            if error_count > 5 {
                self.warn(format!(
                    "Too many errors parsing the import directory. Invalid import data at RVA: \
                     0x{rva:x}"
                ));
                break;
            }
            if import_data.is_empty() {
                error_count = error_count.saturating_add(1);
                continue;
            }
            let mut dll = self.string_at_rva(name_rva, MAX_DLL_LENGTH);
            if !valid_dos_filename(&dll) {
                dll = b"*invalid*".to_vec();
            }
            if !dll.is_empty() {
                let lower = dll.to_ascii_lowercase();
                let mut imports = import_data;
                for sym in &mut imports {
                    if sym.name.is_none()
                        && let Some(ord) = sym.ordinal
                    {
                        sym.name = ord_lookup(&lower, ord).map(String::into_bytes);
                    }
                }
                descs.push(ImportDesc { dll, imports });
            }
        }
        let mut suspicious = 0usize;
        let mut total = 0usize;
        for d in &descs {
            for s in &d.imports {
                if let Some(name) = s.name.as_deref().filter(|n| !n.is_empty())
                    && (name.starts_with(b"LoadLibrary") || name.starts_with(b"GetProcAddress"))
                {
                    suspicious = suspicious.saturating_add(1);
                }
                total = total.saturating_add(1);
            }
        }
        if suspicious == 2 && total < 20 {
            self.warn("Imported symbols contain entries typical of packed executables.".to_owned());
        }
        descs
    }

    /// `parse_imports(original_first_thunk, first_thunk, forwarder_chain, max_length)`.
    fn parse_imports(
        &mut self,
        oft: Py,
        ft: Py,
        max_len: Py,
    ) -> Result<Option<Vec<ImportSymbol>>, PyFormatError> {
        let ilt = self.import_table(oft, max_len);
        let iat = self.import_table(ft, max_len);
        let empty = |t: &Option<Vec<u64>>| t.as_ref().is_none_or(Vec::is_empty);
        if empty(&iat) && empty(&ilt) {
            self.warn(format!(
                "Damaged Import Table information. ILT and/or IAT appear to be broken. \
                 OriginalFirstThunk: 0x{oft:x} FirstThunk: 0x{ft:x}"
            ));
            return Ok(Some(Vec::new()));
        }
        let table = if !empty(&ilt) {
            ilt.unwrap_or_default()
        } else if !empty(&iat) {
            iat.unwrap_or_default()
        } else {
            return Ok(None);
        };
        let (ordinal_flag, _, address_mask) = self.thunk_layout();
        let mut out = Vec::new();
        let mut num_invalid = 0usize;
        for (idx, value) in table.iter().copied().enumerate() {
            let mut imp_ord: Option<u64> = None;
            let mut imp_name: Option<Vec<u8>> = None;
            if value & ordinal_flag != 0 {
                imp_ord = Some(value & 0xFFFF);
            } else {
                let hint_rva = Py::from(value & address_mask);
                if self.get_data(hint_rva, Some(2)).is_ok() {
                    let name = self
                        .string_at_rva(Py::from(value).saturating_add(2), MAX_IMPORT_NAME_LENGTH);
                    imp_name = Some(if valid_function_name(&name, false) {
                        name
                    } else {
                        b"*invalid*".to_vec()
                    });
                }
            }
            if imp_ord.is_none() && imp_name.is_none() {
                return Err(PyFormatError(
                    "Invalid entries, aborting parsing.".to_owned(),
                ));
            }
            if imp_name.as_deref() == Some(b"*invalid*") {
                if num_invalid > 1000 && num_invalid == idx {
                    return Err(PyFormatError(
                        "Too many invalid names, aborting parsing.".to_owned(),
                    ));
                }
                num_invalid = num_invalid.saturating_add(1);
                continue;
            }
            let has_ord = imp_ord.is_some_and(|o| o != 0);
            let has_name = imp_name.as_ref().is_some_and(|n| !n.is_empty());
            if has_ord || has_name {
                out.push(ImportSymbol {
                    name: imp_name,
                    ordinal: imp_ord,
                });
            }
        }
        Ok(Some(out))
    }

    /// `get_import_table(rva, max_length)`: `None` for pefile's `return None`.
    fn import_table(&mut self, mut rva: Py, max_len: Py) -> Option<Vec<u64>> {
        const MAX_ADDRESS_SPREAD: u64 = 128 * (1 << 20);
        const MAX_REPEATED_ADDRESSES: u32 = 15;
        let (ordinal_flag, size, _) = self.thunk_layout();
        let start = rva;
        let mut table = Vec::new();
        let mut repeated = 0u32;
        // pefile's two `AddressSet`s (below / above 4 GiB): members and (min, max).
        type AddressSet = (HashSet<u64>, Option<(u64, u64)>);
        let mut sets: [AddressSet; 2] = [(HashSet::new(), None), (HashSet::new(), None)];
        let spread = |r: &Option<(u64, u64)>| r.map_or(0, |(lo, hi)| hi.saturating_sub(lo));
        while rva != 0 {
            if rva >= start.saturating_add(max_len) {
                self.warn("Error parsing the import table. Entries go beyond bounds.".to_owned());
                break;
            }
            if self.total_import_symbols > MAX_IMPORT_SYMBOLS {
                self.warn(format!(
                    "Excessive number of imports {} (>{MAX_IMPORT_SYMBOLS})",
                    self.total_import_symbols
                ));
                break;
            }
            self.total_import_symbols = self.total_import_symbols.saturating_add(1);
            if repeated >= MAX_REPEATED_ADDRESSES {
                return Some(Vec::new());
            }
            if sets.iter().any(|(_, r)| spread(r) > MAX_ADDRESS_SPREAD) {
                return Some(Vec::new());
            }
            let raw = match self.get_data(rva, Some(size)) {
                Ok(d) if d.len() as Py == size => d,
                _ => {
                    self.warn(format!(
                        "Error parsing the import table. Invalid data at RVA: 0x{rva:x}"
                    ));
                    return None;
                }
            };
            let value = if size == 8 {
                u64_at(raw, 0)
            } else {
                u64::from(u32_at(raw, 0))
            };
            let v = Py::from(value);
            if v >= start && v <= rva {
                self.warn(format!(
                    "Error parsing the import table. AddressOfData overlaps with THUNK_DATA for \
                     THUNK at RVA 0x{rva:x}"
                ));
                break;
            }
            if value != 0 {
                if value & ordinal_flag != 0 {
                    if value & 0x7FFF_FFFF > 0xFFFF {
                        return Some(Vec::new());
                    }
                } else {
                    let set = if value >= 1 << 32 {
                        &mut sets[1]
                    } else {
                        &mut sets[0]
                    };
                    if !set.0.insert(value) {
                        repeated = repeated.saturating_add(1);
                    }
                    set.1 = Some(match set.1 {
                        None => (value, value),
                        Some((lo, hi)) => (lo.min(value), hi.max(value)),
                    });
                }
            }
            if value == 0 {
                break;
            }
            rva = rva.saturating_add(size);
            table.push(value);
        }
        Some(table)
    }

    /// `length_until_eof` inside `parse_export_directory`.
    fn length_until_eof(&self, rva: Py) -> Result<Py, PyFormatError> {
        Ok(self.len().saturating_sub(self.offset_from_rva(rva)?))
    }

    /// `safety_boundary` for an export array.
    fn safety_boundary(&self, rva: Py) -> Py {
        match self.section_by_rva(rva).and_then(|i| self.sections.get(i)) {
            Some(s) => Py::from(s.va)
                .saturating_add(s.get_data(self.data, None, None).len() as Py)
                .saturating_sub(rva),
            None => self.len(),
        }
    }

    /// `parse_export_directory(rva, size)`: `Ok(None)` when pefile returns None.
    #[allow(clippy::too_many_lines)]
    ///
    /// Both loops ask `budget` for the deadline every 4,096 entries (D-123); a hit is left in
    /// `self.limit` for the caller and ends the parse.
    fn parse_export_directory(
        &mut self,
        rva: Py,
        size: Py,
        budget: &Budget,
    ) -> Result<Option<Vec<ExportSymbol>>, PyFormatError> {
        let fetched = self
            .get_data(rva, Some(40))
            .and_then(|d| self.offset_from_rva(rva).map(|o| (d, o)));
        let Ok((raw, file_offset)) = fetched else {
            self.warn(format!("Error parsing export directory at RVA: 0x{rva:x}"));
            return Ok(None);
        };
        if raw.len() < 40 {
            self.corrupt("IMAGE_EXPORT_DIRECTORY", file_offset);
            return Ok(None);
        }
        let all_zero = raw.iter().take(40).all(|b| *b == 0);
        let base = Py::from(u32_at(raw, 16));
        let number_of_functions = Py::from(u32_at(raw, 20));
        let number_of_names = Py::from(u32_at(raw, 24));
        let address_of_functions = Py::from(u32_at(raw, 28));
        let address_of_names = Py::from(u32_at(raw, 32));
        let address_of_name_ordinals = Py::from(u32_at(raw, 36));

        let arrays = (|| -> Result<_, PyFormatError> {
            let names = self.get_data(
                address_of_names,
                Some(
                    self.length_until_eof(address_of_names)?
                        .min(number_of_names.saturating_mul(4)),
                ),
            )?;
            let ordinals = self.get_data(
                address_of_name_ordinals,
                Some(
                    self.length_until_eof(address_of_name_ordinals)?
                        .min(number_of_names.saturating_mul(4)),
                ),
            )?;
            let functions = self.get_data(
                address_of_functions,
                Some(
                    self.length_until_eof(address_of_functions)?
                        .min(number_of_functions.saturating_mul(4)),
                ),
            )?;
            Ok((names, ordinals, functions))
        })();
        let Ok((names, ordinals, functions)) = arrays else {
            self.warn(format!("Error parsing export directory at RVA: 0x{rva:x}"));
            return Ok(None);
        };

        let mut exports: Vec<ExportSymbol> = Vec::new();
        let mut max_failed = 10i32;
        let safety = self.safety_boundary(address_of_names);
        // `int(safety_boundary / 4)` truncates toward zero; `range()` of a negative is empty.
        let count = number_of_names.min(safety / 4).max(0);
        let mut counts: HashMap<(Vec<u8>, u32), usize> = HashMap::new();
        let mut completed = true;
        let mut i: Py = 0;
        while i < count {
            let cur = i;
            i = i.saturating_add(1);
            if cur % 4096 == 4095
                && let Err(hit) = budget.check_deadline()
            {
                self.limit = Some(hit);
                return Ok(None);
            }
            let symbol_ordinal = word_from_data(ordinals, cur);
            let symbol_address = match symbol_ordinal {
                Some(o) if (Py::from(o).saturating_mul(4)) < functions.len() as Py => {
                    dword_from_data(functions, Py::from(o))
                }
                _ => return Ok(None),
            };
            let Some(symbol_address) = symbol_address.filter(|a| *a != 0) else {
                continue;
            };
            let ordinal = Py::from(symbol_ordinal.unwrap_or(0));
            let addr = Py::from(symbol_address);
            // A forwarder: pefile reads its string here (up to 1 MiB) and uses it only for a
            // field the features do not have, so the string is not read (D-249).
            if addr >= rva && addr < rva.saturating_add(size) && self.offset_from_rva(addr).is_err()
            {
                continue;
            }
            let Some(name_rva) = dword_from_data(names, cur) else {
                // pefile decrements its failure budget here, but then `get_string_at_rva(None)`
                // is None, which is not a valid name: the loop ends either way.
                completed = false;
                break;
            };
            let name_rva = Py::from(name_rva);
            let symbol_name = self.string_at_rva(name_rva, MAX_SYMBOL_NAME_LENGTH);
            if !valid_function_name(&symbol_name, true) {
                completed = false;
                break;
            }
            if self.offset_from_rva(name_rva).is_err() {
                max_failed = max_failed.saturating_sub(1);
                if max_failed <= 0 {
                    completed = false;
                    break;
                }
                max_failed = max_failed.saturating_sub(1);
                if max_failed <= 0 {
                    completed = false;
                    break;
                }
                continue;
            }
            let slot = counts
                .entry((symbol_name.clone(), symbol_address))
                .or_insert(0);
            *slot = slot.saturating_add(1);
            if *slot > 10 {
                self.warn(format!(
                    "Export directory contains more than 10 repeated entries ({}, \
                     {symbol_address:#x}). Assuming corrupt.",
                    py_bytes_repr(&symbol_name)
                ));
                break;
            } else if counts.len() > MAX_SYMBOL_EXPORT_COUNT {
                self.warn(format!(
                    "Export directory contains more than {MAX_SYMBOL_EXPORT_COUNT} symbol \
                     entries. Assuming corrupt."
                ));
                break;
            }
            self.offset_from_rva(address_of_name_ordinals.saturating_add(cur.saturating_mul(2)))?;
            self.offset_from_rva(address_of_functions.saturating_add(ordinal.saturating_mul(4)))?;
            exports.push(ExportSymbol {
                name: Some(symbol_name),
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                ordinal: base.saturating_add(ordinal) as u64,
            });
        }
        if !completed {
            self.warn(format!(
                "RVA AddressOfNames in the export directory points to an invalid address: \
                 {address_of_names:x}"
            ));
        }
        let ordinals_seen: HashSet<u64> = exports.iter().map(|e| e.ordinal).collect();
        let mut max_failed = 10i32;
        let safety = self.safety_boundary(address_of_functions);
        let count = number_of_functions.min(safety / 4).max(0);
        let mut counts: HashMap<Option<u32>, usize> = HashMap::new();
        let mut completed = true;
        let mut idx: Py = 0;
        while idx < count {
            let cur = idx;
            idx = idx.saturating_add(1);
            if cur % 4096 == 4095
                && let Err(hit) = budget.check_deadline()
            {
                self.limit = Some(hit);
                return Ok(None);
            }
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let ordinal = cur.saturating_add(base) as u64;
            if ordinals_seen.contains(&ordinal) {
                continue;
            }
            let symbol_address = dword_from_data(functions, cur);
            if symbol_address.is_none() {
                max_failed = max_failed.saturating_sub(1);
                if max_failed <= 0 {
                    completed = false;
                    break;
                }
            }
            if symbol_address == Some(0) {
                continue;
            }
            // (pefile reads a forwarder string here as well; it has no effect on the features
            // and is not read, D-249.)
            let slot = counts.entry(symbol_address).or_insert(0);
            *slot = slot.saturating_add(1);
            if *slot > MAX_REPEATED_SYMBOL {
                self.warn(format!(
                    "Export directory contains more than {MAX_REPEATED_SYMBOL} repeated ordinal \
                     entries (0x{:x}). Assuming corrupt.",
                    symbol_address.unwrap_or(0)
                ));
                break;
            } else if counts.len() > MAX_SYMBOL_EXPORT_COUNT {
                self.warn(format!(
                    "Export directory contains more than {MAX_SYMBOL_EXPORT_COUNT} ordinal \
                     entries. Assuming corrupt."
                ));
                break;
            }
            exports.push(ExportSymbol {
                name: None,
                ordinal,
            });
        }
        if !completed {
            self.warn(format!(
                "RVA AddressOfFunctions in the export directory points to an invalid address: \
                 {address_of_functions:x}"
            ));
            return Ok(None);
        }
        if exports.is_empty() && all_zero {
            return Ok(None);
        }
        Ok(Some(exports))
    }

    /// `parse_relocations_directory(rva, size)`: whether the block list is non-empty.
    fn parse_relocations_directory(
        &mut self,
        mut rva: Py,
        size: Py,
        budget: &Budget,
    ) -> Result<bool, FeatureError> {
        let end = rva.saturating_add(size);
        let size_of_image = Py::from(self.opt.size_image);
        let mut blocks = 0usize;
        while rva < end {
            if blocks % 4096 == 4095 {
                budget.check_deadline()?;
            }
            let fetched = self
                .get_data(rva, Some(8))
                .and_then(|d| self.offset_from_rva(rva).map(|o| (d, o)));
            let Ok((raw, file_offset)) = fetched else {
                self.warn(format!(
                    "Invalid relocation information. Can't read data at RVA: 0x{rva:x}"
                ));
                break;
            };
            if raw.len() < 8 {
                self.corrupt("IMAGE_BASE_RELOCATION", file_offset);
                break;
            }
            let va = u32_at(raw, 0);
            let size_of_block = u32_at(raw, 4);
            if Py::from(va) > size_of_image {
                self.warn(format!(
                    "Invalid relocation information. VirtualAddress outside of Image: 0x{va:x}"
                ));
                break;
            }
            if Py::from(size_of_block) > size_of_image {
                self.warn(format!(
                    "Invalid relocation information. SizeOfBlock too large: {size_of_block}"
                ));
                break;
            }
            self.parse_relocation_entries(
                rva.saturating_add(8),
                Py::from(va),
                Py::from(size_of_block).saturating_sub(8),
            );
            blocks = blocks.saturating_add(1);
            if size_of_block == 0 {
                break;
            }
            rva = rva.saturating_add(Py::from(size_of_block));
        }
        Ok(blocks > 0)
    }

    /// `parse_relocations(data_rva, rva, size)` (only its warnings matter for the features).
    fn parse_relocation_entries(&mut self, data_rva: Py, rva: Py, size: Py) {
        let fetched = self
            .get_data(data_rva, Some(size))
            .and_then(|d| self.offset_from_rva(data_rva).map(|_| d));
        let Ok(raw) = fetched else {
            self.warn(format!("Bad RVA in relocation data: 0x{data_rva:x}"));
            return;
        };
        let mut seen: HashSet<(u16, u16)> = HashSet::new();
        for pair in raw.chunks_exact(2) {
            let word = u16_at(pair, 0);
            let key = (word & 0x0FFF, word >> 12);
            if !seen.insert(key) {
                self.warn(format!(
                    "Overlapping offsets in relocation data at RVA: 0x{:x}",
                    Py::from(key.0).saturating_add(rva)
                ));
                break;
            }
        }
    }

    /// `parse_exceptions_directory(rva, size)` (x64 / IA-64 only): only its warnings matter.
    fn parse_exceptions_directory(
        &mut self,
        mut rva: Py,
        size: Py,
        budget: &Budget,
    ) -> Result<Result<(), PyFormatError>, FeatureError> {
        if self.file.machine != 0x8664 && self.file.machine != 0x0200 {
            return Ok(Ok(()));
        }
        let mut infos: Vec<UnwindInfo> = Vec::new();
        let mut by_rva: HashMap<u32, usize> = HashMap::new();
        // (RUNTIME_FUNCTION file offset, its UNWIND_INFO), only for the functions the pass
        // after the loop looks at: those whose UNWIND_INFO has a chained function entry.
        let mut functions: Vec<(Py, usize)> = Vec::new();
        let mut by_begin: HashSet<u32> = HashSet::new();
        let count = size / 12;
        let mut n: Py = 0;
        while n < count {
            if n % 4096 == 4095 {
                budget.check_deadline()?;
            }
            if n >= MAX_RUNTIME_FUNCTIONS {
                // The bookkeeping below grows with every entry (D-249).
                return Err(FeatureError::Limit(LimitHit::Entries));
            }
            n = n.saturating_add(1);
            let step = self
                .get_data(rva, Some(12))
                .and_then(|raw| self.offset_from_rva(rva).map(|off| (raw, off)));
            let (raw, off) = match step {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            };
            if raw.len() < 12 {
                self.corrupt("RUNTIME_FUNCTION", off);
                break;
            }
            let begin = u32_at(raw, 0);
            let unwind = u32_at(raw, 8);
            if unwind & 1 == 0 {
                let idx = match by_rva.get(&unwind) {
                    Some(i) => *i,
                    None => {
                        let file_offset = match self.offset_from_rva(Py::from(unwind)) {
                            Ok(o) => o,
                            Err(e) => return Ok(Err(e)),
                        };
                        infos.push(UnwindInfo::new(file_offset));
                        let i = infos.len().saturating_sub(1);
                        by_rva.insert(unwind, i);
                        i
                    }
                };
                let mut warning = None;
                for _ in 0..2 {
                    let Some(want) = infos.get(idx).map(|i| i.full_size) else {
                        break;
                    };
                    let data = match self.get_data(Py::from(unwind), Some(want)) {
                        Ok(d) => d,
                        Err(e) => return Ok(Err(e)),
                    };
                    let Some(info) = infos.get_mut(idx) else {
                        break;
                    };
                    match info.unpack_in_stages(data) {
                        Ok(None) => {}
                        Ok(Some(w)) => {
                            warning = Some(w);
                            break;
                        }
                        Err(e) => return Ok(Err(e)),
                    }
                }
                if let Some(w) = warning {
                    self.warn(w);
                    break;
                }
                if infos.get(idx).is_some_and(|i| i.function_entry.is_some()) {
                    functions.push((off, idx));
                }
            }
            by_begin.insert(begin);
            rva = rva.saturating_add(12);
        }
        for (off, ui) in functions {
            let Some(info) = infos.get_mut(ui) else {
                continue;
            };
            let Some(entry) = info.function_entry else {
                continue;
            };
            if !by_begin.contains(&entry) {
                self.warn(format!(
                    "FunctionEntry of UNWIND_INFO at {off:x} points to an entry that does not exist"
                ));
                continue;
            }
            if info.chained {
                self.warn(format!(
                    "Failed parsing FunctionEntry of UNWIND_INFO at {off:x}: Chained function \
                     entry cannot be changed"
                ));
                continue;
            }
            info.chained = true;
        }
        Ok(Ok(()))
    }

    /// `parse_rich_header()`: the decoded `values`, `None` without a Rich header.
    fn parse_rich_header(&mut self) -> Option<Vec<u32>> {
        const DANS: u32 = 0x536E_6144;
        const RICH: u32 = 0x6863_6952;
        let data = self.data;
        // data.find(b"Rich", 0x80, OPTIONAL_HEADER file offset)
        let search_end = usize::try_from(self.opt_offset.clamp(0, self.len())).ok()?;
        let window = data.get(0x80..search_end)?;
        let pos = window.windows(4).position(|w| w == b"Rich")?;
        let rich_index = pos.saturating_add(0x80);
        let rich_data = py_slice(data, 0x80, Some(rich_index.saturating_add(8) as Py));
        let usable = rich_data.len().saturating_sub(rich_data.len() % 4);
        let words: Vec<u32> = rich_data
            .get(..usable)
            .unwrap_or(&[])
            .chunks_exact(4)
            .map(|c| u32_at(c, 0))
            .collect();
        let rich_pos = words.iter().position(|w| *w == RICH)?;
        // thrember would crash (IndexError) without a key word; treat it as no Rich header.
        let checksum = *words.get(rich_pos.saturating_add(1))?;
        let word = |i: usize| words.get(i).copied();
        let malformed_ms = word(0).map(|w| w ^ checksum) != Some(DANS)
            || word(1) != Some(checksum)
            || word(2) != Some(checksum)
            || word(3) != Some(checksum);
        if malformed_ms {
            self.warn("Rich Header is not in Microsoft format, possibly malformed".to_owned());
        }
        let body = words.get(4..).unwrap_or(&[]);
        let mut values = Vec::new();
        for pair in body.chunks_exact(2) {
            let (a, b) = (pair.first().copied()?, pair.get(1).copied()?);
            if a == RICH {
                if b != checksum {
                    self.warn("Rich Header is malformed".to_owned());
                }
                break;
            }
            values.push(a ^ checksum);
            values.push(b ^ checksum);
        }
        Some(values)
    }

    /// `get_overlay_data_start_offset()`.
    pub(crate) fn overlay_offset(&self) -> Option<Py> {
        let len = self.len();
        let mut largest: (Py, Py) = (0, 0);
        let mut update = |off: Py, size: Py| {
            let sum = off.saturating_add(size);
            if largest.0.saturating_add(largest.1) < sum && sum <= len {
                largest = (off, size);
            }
        };
        update(self.opt_offset, Py::from(self.file.size_of_optional_header));
        for s in &self.sections {
            update(Py::from(s.raw_ptr), Py::from(s.raw_size));
        }
        for (idx, (rva, size)) in self.data_dirs.iter().enumerate() {
            if idx == 4 {
                continue;
            }
            if let Ok(off) = self.offset_from_rva(Py::from(*rva)) {
                update(off, Py::from(*size));
            }
        }
        let end = largest.0.saturating_add(largest.1);
        (len > end).then_some(end)
    }

    /// The bytes of the whole file.
    pub(crate) fn data(&self) -> &'a [u8] {
        self.data
    }

    /// `section.get_data()` (raw data used for the section entropy).
    pub(crate) fn section_data(&self, s: &Section) -> &'a [u8] {
        s.get_data(self.data, None, None)
    }
}

/// Python's `repr(bytes)` (only used inside a warning text that is normalised away).
fn py_bytes_repr(b: &[u8]) -> String {
    let mut s = String::from("b'");
    for &c in b {
        match c {
            b'\'' => s.push_str("\\'"),
            b'\\' => s.push_str("\\\\"),
            0x20..=0x7e => s.push(char::from(c)),
            _ => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s.push('\'');
    s
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    use super::super::test_corpus as corpus;
    use av_core::ScanLimits;
    use corpus::{RDATA, Sec, export_section, rich_pe};

    fn parse(data: &[u8]) -> Result<Pe<'_>, FeatureError> {
        let budget = Budget::new(ScanLimits::default());
        Pe::parse(data, &budget).map(|pe| pe.expect("a PE image"))
    }

    /// Audit E-5 (D-249): a warning that the input can repeat without limit is kept once. 50,000
    /// relocation blocks with a duplicated entry each gave 50,000 warning strings; the reader
    /// now keeps the normalised entry, which is all the features use.
    #[test]
    fn repeated_warnings_are_kept_once() {
        let blocks: Vec<(u32, Vec<(u16, u16)>)> = (0..50_000)
            .map(|_| (0x1000, vec![(3, 0x10), (3, 0x10)]))
            .collect();
        let reloc = corpus::reloc_section(&blocks);
        let mut spec = rich_pe(true);
        spec.dirs[5] = (0x4000, reloc.len() as u32);
        spec.sections[3] = Sec::new(b".reloc", 0x4000, reloc, 0x4200_0040);
        let image = spec.build();
        let pe = parse(&image).unwrap();
        assert!(pe.has_relocs);
        let warnings = pe.warnings();
        assert!(
            warnings.contains(&"Overlapping offsets in relocation data...".to_owned()),
            "{warnings:?}"
        );
        assert!(
            warnings.len() <= super::super::thrember_tables::PEFILE_WARNINGS.len(),
            "{} warnings kept",
            warnings.len()
        );
        // What the features see is what `normalize_warnings` made of the raw list before.
        let budget = Budget::new(ScanLimits::default());
        let raw = super::super::extract(&image, &budget).unwrap();
        assert_eq!(raw.pefilewarnings, warnings);
        let mut sorted = warnings.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(warnings, sorted);
    }

    /// Audit E-4 (D-249): the export loops do not read forwarder strings they then discard.
    /// 983,040 ordinal entries (8,192 distinct addresses inside the export directory, 120
    /// times each: pefile's own limits) each pointed at a megabyte of text; reading it made
    /// one export table cost about 10^12 byte copies. All entries are still exports.
    #[test]
    fn forwarder_strings_are_not_read_in_the_export_loops() {
        const DISTINCT: u32 = 0x2000;
        const ENTRIES: usize = DISTINCT as usize * 120;
        let rva = 0x3000_u32;
        let dll = "big.dll";
        // Layout of `export_section`: directory, function table, DLL name; the text follows.
        let text_rva = rva + 40 + (ENTRIES as u32) * 4 + dll.len() as u32 + 1;
        let functions: Vec<u32> = (0..ENTRIES as u32)
            .map(|i| text_rva + i % DISTINCT)
            .collect();
        let (mut edata, _) = export_section(rva, dll, 1, &[], &functions);
        assert_eq!(rva + edata.len() as u32, text_rva);
        edata.resize(edata.len() + DISTINCT as usize + (1 << 20), b'A');
        let mut spec = rich_pe(true);
        spec.dirs[0] = (rva, edata.len() as u32);
        spec.dirs[5] = (0, 0);
        spec.sections.truncate(2);
        spec.sections.push(Sec::new(b".edata", rva, edata, RDATA));
        let image = spec.build();
        let started = std::time::Instant::now();
        let pe = parse(&image).unwrap();
        let elapsed = started.elapsed();
        assert_eq!(pe.exports.as_ref().map(Vec::len), Some(ENTRIES));
        assert!(
            pe.exports
                .as_ref()
                .is_some_and(|e| e.iter().all(|x| x.name.is_none()))
        );
        // Reading the strings took minutes; without them the table parses in about a second.
        assert!(
            elapsed < std::time::Duration::from_secs(20),
            "the export table took {elapsed:?}"
        );
    }

    /// Audit E-5 (D-249): the exception directory's bookkeeping is bounded. Up to the cap every
    /// RUNTIME_FUNCTION is read as before; one more ends the extraction with the entry limit.
    #[test]
    fn runtime_function_count_is_capped() {
        let cap = usize::try_from(MAX_RUNTIME_FUNCTIONS).unwrap();
        let build = |count: usize| {
            let mut pdata = Vec::with_capacity(count * 12);
            for i in 0..count as u32 {
                pdata.extend_from_slice(&(0x1000 + i).to_le_bytes());
                pdata.extend_from_slice(&(0x1001 + i).to_le_bytes());
                // Bit 0 set: the entry points at another RUNTIME_FUNCTION, no UNWIND_INFO.
                pdata.extend_from_slice(&1_u32.to_le_bytes());
            }
            let mut spec = rich_pe(true);
            spec.dirs[3] = (0x5000, pdata.len() as u32);
            spec.sections
                .push(Sec::new(b".pdata", 0x5000, pdata, RDATA));
            spec.build()
        };
        let image = build(cap);
        assert!(parse(&image).is_ok());
        let image = build(cap + 1);
        assert_eq!(
            parse(&image).err(),
            Some(FeatureError::Limit(LimitHit::Entries))
        );
    }

    #[test]
    fn python_slice_semantics() {
        let d = b"0123456789";
        assert_eq!(py_slice(d, 2, Some(5)), b"234");
        assert_eq!(py_slice(d, 8, None), b"89");
        assert_eq!(py_slice(d, 2, Some(-3)), b"23456");
        assert_eq!(py_slice(d, -2, None), b"89");
        assert_eq!(py_slice(d, 5, Some(2)), b"");
        assert_eq!(py_slice(d, 20, Some(30)), b"");
        assert_eq!(py_slice(d, 0, Some(-20)), b"");
    }

    #[test]
    fn section_alignment_adjustment() {
        assert_eq!(adjust_section_alignment(0x1234, 0x1000, 0x200), 0x1000);
        assert_eq!(adjust_section_alignment(0x1234, 0x200, 0x200), 0x1200);
        assert_eq!(adjust_section_alignment(0x1234, 0, 0), 0x1234);
    }

    #[test]
    fn name_validators() {
        assert!(valid_dos_filename(b"KERNEL32.dll"));
        assert!(!valid_dos_filename(b"bad name"));
        assert!(valid_function_name(b"CreateFileA", false));
        assert!(!valid_function_name(b"a-b", false));
        assert!(valid_function_name(b"a-b", true));
        assert!(valid_function_name(b"", false));
    }
}
