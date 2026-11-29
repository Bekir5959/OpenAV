// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded PE header and base-relocation parser for the image-vs-disk code check.
//!
//! Both inputs are hostile: the file on disk can be crafted, and the in-memory headers belong to
//! the scanned (possibly malicious) process. Every offset is checked, counts are capped and no
//! slice is indexed directly. The idea (compare an image's code in memory with its file after
//! relocation-independent normalisation) follows tools like pe-sieve; no code is taken from them.

/// Maximum number of sections (the Windows loader's limit).
pub const MAX_SECTIONS: usize = 96;
/// Maximum number of relocation entries considered.
pub const MAX_RELOCATIONS: usize = 1 << 20;
/// Header bytes read from memory for the main image.
pub const HEADER_BYTES: usize = 4096;

/// `IMAGE_FILE_DLL`.
const FILE_DLL: u16 = 0x2000;
/// `IMAGE_SCN_MEM_EXECUTE`.
const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// `IMAGE_SCN_CNT_CODE`.
const SCN_CNT_CODE: u32 = 0x0000_0020;
/// Bytes compared per window by [`check_image`] (the in-memory side is read window by window).
pub const CODE_WINDOW: usize = 64 * 1024;

/// Why PE parsing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeError {
    /// Not an MZ/PE image or a header field points outside the data.
    Malformed(&'static str),
    /// A cap was exceeded.
    TooLarge(&'static str),
}

impl std::fmt::Display for PeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed PE: {what}"),
            Self::TooLarge(what) => write!(f, "PE limit exceeded: {what}"),
        }
    }
}

impl std::error::Error for PeError {}

/// One section header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Section {
    /// Raw name (NUL padded).
    pub name: [u8; 8],
    /// `VirtualSize`.
    pub virtual_size: u32,
    /// `VirtualAddress` (RVA).
    pub virtual_address: u32,
    /// `SizeOfRawData`.
    pub raw_size: u32,
    /// `PointerToRawData`.
    pub raw_offset: u32,
    /// `Characteristics`.
    pub characteristics: u32,
}

impl Section {
    /// Whether the section holds executable code.
    #[must_use]
    pub fn is_code(&self) -> bool {
        self.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE) != 0
    }
}

/// The header fields the code check needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeHeaders {
    /// `IMAGE_FILE_DLL` is set.
    pub is_dll: bool,
    /// PE32+.
    pub is_64: bool,
    /// `TimeDateStamp`.
    pub time_date_stamp: u32,
    /// `SizeOfImage`.
    pub size_of_image: u32,
    /// `ImageBase` (the preferred load address; relocations are relative to it).
    pub image_base: u64,
    /// Base relocation directory `(rva, size)`, if present.
    pub reloc_dir: Option<(u32, u32)>,
    /// Import address table directory `(rva, size)`, if present (the loader writes resolved
    /// import addresses there, so its bytes are not compared).
    pub iat_dir: Option<(u32, u32)>,
    /// Section table.
    pub sections: Vec<Section>,
}

fn u16_at(d: &[u8], off: usize) -> Option<u16> {
    let b = d.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes(b.try_into().ok()?))
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    let b = d.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(b.try_into().ok()?))
}

fn add(a: usize, b: usize) -> Result<usize, PeError> {
    a.checked_add(b)
        .ok_or(PeError::Malformed("offset overflow"))
}

/// Parses the DOS, NT and section headers.
///
/// # Errors
/// [`PeError`] for anything outside the data or above the caps.
pub fn parse_headers(data: &[u8]) -> Result<PeHeaders, PeError> {
    if data.get(..2) != Some(b"MZ".as_slice()) {
        return Err(PeError::Malformed("no MZ signature"));
    }
    let nt = u32_at(data, 0x3C).ok_or(PeError::Malformed("truncated DOS header"))?;
    let nt = usize::try_from(nt).map_err(|_| PeError::Malformed("e_lfanew"))?;
    if data.get(nt..add(nt, 4)?) != Some(b"PE\0\0".as_slice()) {
        return Err(PeError::Malformed("no PE signature"));
    }
    let fh = add(nt, 4)?;
    let field16 = |off: usize| -> Result<u16, PeError> {
        u16_at(data, add(fh, off)?).ok_or(PeError::Malformed("truncated file header"))
    };
    let nsections = usize::from(field16(2)?);
    if nsections > MAX_SECTIONS {
        return Err(PeError::TooLarge("section count"));
    }
    let time_date_stamp =
        u32_at(data, add(fh, 4)?).ok_or(PeError::Malformed("truncated file header"))?;
    let opt_size = usize::from(field16(16)?);
    let characteristics = field16(18)?;
    let opt = add(fh, 20)?;
    let opt_field = |off: usize| -> Result<u32, PeError> {
        if off.saturating_add(4) > opt_size {
            return Err(PeError::Malformed("optional header too small"));
        }
        u32_at(data, add(opt, off)?).ok_or(PeError::Malformed("truncated optional header"))
    };
    let magic = u16_at(data, opt).ok_or(PeError::Malformed("truncated optional header"))?;
    let is_64 = match magic {
        0x10B => false,
        0x20B => true,
        _ => return Err(PeError::Malformed("unknown optional header magic")),
    };
    let size_of_image = opt_field(56)?;
    let image_base = if is_64 {
        let lo = opt_field(24)?;
        let hi = opt_field(28)?;
        u64::from(lo) | (u64::from(hi) << 32)
    } else {
        u64::from(opt_field(28)?)
    };
    // NumberOfRvaAndSizes and the data directories (8 bytes each): 5 = base relocations,
    // 12 = import address table.
    let (count_off, dirs_off) = if is_64 { (108, 112_usize) } else { (92, 96) };
    let dir_count = opt_field(count_off)?;
    let directory = |index: u8| -> Result<Option<(u32, u32)>, PeError> {
        if dir_count <= u32::from(index) {
            return Ok(None);
        }
        let off = dirs_off.saturating_add(usize::from(index).saturating_mul(8));
        let rva = opt_field(off)?;
        let size = opt_field(off.saturating_add(4))?;
        Ok((rva != 0 && size != 0).then_some((rva, size)))
    };
    let reloc_dir = directory(5)?;
    let iat_dir = directory(12)?;
    let table = add(opt, opt_size)?;
    let mut sections = Vec::with_capacity(nsections);
    for i in 0..nsections {
        let s = add(table, i.saturating_mul(40))?;
        let raw = data
            .get(s..add(s, 40)?)
            .ok_or(PeError::Malformed("truncated section table"))?;
        let mut name = [0u8; 8];
        name.copy_from_slice(raw.get(..8).ok_or(PeError::Malformed("section name"))?);
        let f = |off: usize| u32_at(raw, off).ok_or(PeError::Malformed("section header"));
        sections.push(Section {
            name,
            virtual_size: f(8)?,
            virtual_address: f(12)?,
            raw_size: f(16)?,
            raw_offset: f(20)?,
            characteristics: f(36)?,
        });
    }
    Ok(PeHeaders {
        is_dll: characteristics & FILE_DLL != 0,
        is_64,
        time_date_stamp,
        size_of_image,
        image_base,
        reloc_dir,
        iat_dir,
        sections,
    })
}

impl PeHeaders {
    /// The code section: `.text` if it is code, otherwise the first code section.
    #[must_use]
    pub fn code_section(&self) -> Option<&Section> {
        self.sections
            .iter()
            .find(|s| s.is_code() && s.name.starts_with(b".text"))
            .or_else(|| self.sections.iter().find(|s| s.is_code()))
    }

    /// Converts an RVA to a file offset (only inside a section's raw data).
    #[must_use]
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        self.sections.iter().find_map(|s| {
            let delta = rva.checked_sub(s.virtual_address)?;
            if delta >= s.raw_size {
                return None;
            }
            usize::try_from(s.raw_offset.checked_add(delta)?).ok()
        })
    }
}

/// What the loader does at a base relocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocKind {
    /// `IMAGE_REL_BASED_HIGHLOW`: adds the low 32 bits of the load delta to a 32-bit value.
    HighLow,
    /// `IMAGE_REL_BASED_DIR64`: adds the load delta to a 64-bit value.
    Dir64,
    /// Any other type (not used by x86/x64 images): its bytes are masked, not verified.
    Other(u8),
}

/// One base relocation from the file's relocation table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reloc {
    /// RVA of the patched value.
    pub rva: u64,
    /// Relocation type.
    pub kind: RelocKind,
}

impl Reloc {
    /// Bytes the loader patches (4 for unknown types, conservatively).
    #[must_use]
    pub fn width(&self) -> u8 {
        match self.kind {
            RelocKind::Dir64 => 8,
            RelocKind::HighLow | RelocKind::Other(_) => 4,
        }
    }

    /// RVA just past the patched value.
    #[must_use]
    pub fn end(&self) -> u64 {
        self.rva.saturating_add(u64::from(self.width()))
    }
}

/// The base relocations whose patched bytes overlap `[window_rva, window_rva + window_len)`,
/// sorted by RVA (an entry straddling the window start is kept whole).
///
/// # Errors
/// [`PeError`] if the table is malformed or has more than `max_entries` entries.
pub fn relocations_in(
    file: &[u8],
    headers: &PeHeaders,
    window_rva: u32,
    window_len: u64,
    max_entries: usize,
) -> Result<Vec<Reloc>, PeError> {
    let mut out = Vec::new();
    let Some((rva, size)) = headers.reloc_dir else {
        return Ok(out);
    };
    let start = headers
        .rva_to_offset(rva)
        .ok_or(PeError::Malformed("relocation directory outside sections"))?;
    let size = usize::try_from(size).map_err(|_| PeError::Malformed("relocation size"))?;
    let table = file
        .get(start..add(start, size)?)
        .ok_or(PeError::Malformed("truncated relocation directory"))?;
    let window_start = u64::from(window_rva);
    let window_end = window_start.saturating_add(window_len);
    let mut pos = 0usize;
    let mut seen = 0usize;
    while pos.saturating_add(8) <= table.len() {
        let page = u32_at(table, pos).ok_or(PeError::Malformed("relocation block"))?;
        let block = u32_at(table, add(pos, 4)?).ok_or(PeError::Malformed("relocation block"))?;
        let block = usize::try_from(block).map_err(|_| PeError::Malformed("block size"))?;
        if block < 8 {
            return Err(PeError::Malformed(
                "relocation block smaller than its header",
            ));
        }
        let entries = table
            .get(add(pos, 8)?..add(pos, block)?)
            .ok_or(PeError::Malformed("relocation block past the directory"))?;
        // IMAGE_REL_BASED_HIGHADJ uses the following entry as its parameter.
        let mut parameter_slot = false;
        for e in entries.chunks_exact(2) {
            seen = seen.saturating_add(1);
            if seen > max_entries {
                return Err(PeError::TooLarge("relocation entries"));
            }
            if std::mem::take(&mut parameter_slot) {
                continue;
            }
            let e = u16::from_le_bytes([
                e.first().copied().unwrap_or(0),
                e.get(1).copied().unwrap_or(0),
            ]);
            let kind = match e >> 12 {
                0 => continue, // IMAGE_REL_BASED_ABSOLUTE: padding
                3 => RelocKind::HighLow,
                10 => RelocKind::Dir64,
                t => {
                    parameter_slot = t == 4;
                    RelocKind::Other(u8::try_from(t).unwrap_or(u8::MAX))
                }
            };
            let r = Reloc {
                rva: u64::from(page).saturating_add(u64::from(e & 0x0FFF)),
                kind,
            };
            if r.end() > window_start && r.rva < window_end {
                out.push(r);
            }
        }
        pos = add(pos, block)?;
    }
    out.sort_by_key(|r| r.rva);
    Ok(out)
}

/// Result of comparing in-memory code with the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CodeDiff {
    /// Bytes compared (every window read from memory, masked bytes included).
    pub compared: u64,
    /// Bytes excluded from the comparison: the import address table and relocation types this
    /// check cannot recompute.
    pub masked: u64,
    /// Compared bytes the loader relocates; they are checked against the file value plus the load
    /// delta, never skipped.
    pub relocated: u64,
    /// Bytes that differ outside the masked positions.
    pub differing: u64,
    /// RVA of the first differing byte.
    pub first_difference_rva: Option<u64>,
}

/// Outcome of the image-vs-disk check of a main image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeCheck {
    /// Every executable section is identical to the file after applying the relocations.
    Unmodified(CodeDiff),
    /// Code differs from the file.
    Modified(CodeDiff),
    /// The compared code matched, but not all code was compared (cap reached or memory
    /// unreadable). Never reported as unmodified.
    Incomplete(CodeDiff, String),
    /// In-memory headers do not describe the file on disk.
    HeaderMismatch(String),
    /// The check could not be performed.
    Failed(String),
}

/// One executable section and the number of its bytes compared (its virtual size; bytes past
/// the raw data are zero-filled by the loader).
struct CodeSpan {
    section: Section,
    len: u32,
}

/// The file byte at `rva` (0 outside every section's raw data, as the loader zero-fills).
fn file_byte(disk: &[u8], headers: &PeHeaders, rva: u64) -> u8 {
    u32::try_from(rva)
        .ok()
        .and_then(|r| headers.rva_to_offset(r))
        .and_then(|o| disk.get(o).copied())
        .unwrap_or(0)
}

/// Sets `flags` for the RVAs `[from, to)` inside the window starting at `window_rva`.
fn mark(flags: &mut [bool], window_rva: u64, from: u64, to: u64) {
    let len = flags.len() as u64;
    let s = from.saturating_sub(window_rva).min(len);
    let e = to.saturating_sub(window_rva).min(len);
    if let (Ok(s), Ok(e)) = (usize::try_from(s), usize::try_from(e))
        && let Some(f) = flags.get_mut(s..e.max(s))
    {
        f.fill(true);
    }
}

/// Inputs shared by every window of one image check.
struct Expected<'a> {
    disk: &'a [u8],
    headers: &'a PeHeaders,
    relocs: &'a [Reloc],
    delta: u64,
}

impl Expected<'_> {
    /// Fills `out` with the bytes the loader is expected to have produced at `offset` of `span`,
    /// sets `masked` for bytes that are not compared and `relocated` for bytes recomputed from a
    /// relocation. Overlapping relocations (never produced by a linker) are each applied to the
    /// file value, so such a crafted file is reported as modified rather than hidden.
    fn fill(
        &self,
        span: &CodeSpan,
        offset: u32,
        out: &mut [u8],
        masked: &mut [bool],
        relocated: &mut [bool],
    ) {
        let s = &span.section;
        out.fill(0);
        masked.fill(false);
        relocated.fill(false);
        let avail = usize::try_from(s.raw_size.saturating_sub(offset))
            .unwrap_or(0)
            .min(out.len());
        let src = usize::try_from(s.raw_offset.saturating_add(offset))
            .ok()
            .and_then(|o| self.disk.get(o..o.checked_add(avail)?));
        if let (Some(src), Some(dst)) = (src, out.get_mut(..avail)) {
            dst.copy_from_slice(src);
        }
        let window_rva = u64::from(s.virtual_address).saturating_add(u64::from(offset));
        let window_end = window_rva.saturating_add(out.len() as u64);
        if let Some((rva, size)) = self.headers.iat_dir {
            let rva = u64::from(rva);
            mark(masked, window_rva, rva, rva.saturating_add(u64::from(size)));
        }
        let first = self.relocs.partition_point(|r| r.end() <= window_rva);
        for r in self.relocs.get(first..).unwrap_or_default() {
            if r.rva >= window_end {
                break;
            }
            let width = usize::from(r.width());
            let mut value = [0u8; 8];
            for (k, b) in (0u64..).zip(value.iter_mut().take(width)) {
                *b = file_byte(self.disk, self.headers, r.rva.saturating_add(k));
            }
            let patched = match r.kind {
                RelocKind::Dir64 => u64::from_le_bytes(value)
                    .wrapping_add(self.delta)
                    .to_le_bytes(),
                RelocKind::HighLow => {
                    let low = u32::try_from(self.delta & 0xFFFF_FFFF).unwrap_or(0);
                    let [a, b, c, d, ..] = value;
                    let [a, b, c, d] = u32::from_le_bytes([a, b, c, d])
                        .wrapping_add(low)
                        .to_le_bytes();
                    [a, b, c, d, 0, 0, 0, 0]
                }
                RelocKind::Other(_) => {
                    mark(masked, window_rva, r.rva, r.end());
                    continue;
                }
            };
            mark(relocated, window_rva, r.rva, r.end());
            for (k, b) in (0u64..).zip(patched.iter().take(width)) {
                let at = r.rva.saturating_add(k);
                if at < window_rva || at >= window_end {
                    continue;
                }
                if let Some(slot) = usize::try_from(at.saturating_sub(window_rva))
                    .ok()
                    .and_then(|i| out.get_mut(i))
                {
                    *slot = *b;
                }
            }
        }
    }
}

/// Reads `buf.len()` bytes of the in-memory image at an RVA; an error means they could not be
/// read completely.
pub type ReadCode<'a> = dyn FnMut(u32, &mut [u8]) -> Result<(), String> + 'a;

/// Compares the main image: `mem_headers` are the first bytes of the image in memory, `disk` the
/// image file, `loaded_base` the address the image is mapped at and `read(rva, buf)` fills `buf`
/// from the image in memory (an error means the bytes could not be read completely).
///
/// Every executable section is compared over its virtual size, at most `max_code` bytes in total;
/// relocated bytes are compared with the file value plus `loaded_base - ImageBase`. Only the
/// import address table and relocation types other than HIGHLOW/DIR64 are masked.
pub fn check_image(
    mem_headers: &[u8],
    disk: &[u8],
    loaded_base: u64,
    max_code: u64,
    read: &mut ReadCode<'_>,
) -> CodeCheck {
    let disk_h = match parse_headers(disk) {
        Ok(h) => h,
        Err(e) => return CodeCheck::Failed(format!("image file: {e}")),
    };
    let mem_h = match parse_headers(mem_headers) {
        Ok(h) => h,
        Err(e) => return CodeCheck::HeaderMismatch(format!("in-memory headers: {e}")),
    };
    if disk_h.time_date_stamp != mem_h.time_date_stamp
        || disk_h.size_of_image != mem_h.size_of_image
        || disk_h.sections.len() != mem_h.sections.len()
        || disk_h.is_64 != mem_h.is_64
    {
        return CodeCheck::HeaderMismatch(
            "timestamp, image size or section table differ from the file".to_owned(),
        );
    }
    let mut spans = Vec::new();
    for s in disk_h.sections.iter().filter(|s| s.is_code()) {
        if mem_h
            .sections
            .iter()
            .all(|m| m.virtual_address != s.virtual_address || m.virtual_size != s.virtual_size)
        {
            return CodeCheck::HeaderMismatch("code section moved in memory".to_owned());
        }
        let len = if s.virtual_size == 0 {
            s.raw_size
        } else {
            s.virtual_size
        };
        if s.virtual_address.checked_add(len).is_none() {
            return CodeCheck::Failed("code section past the address space".to_owned());
        }
        let in_file = usize::try_from(s.raw_offset)
            .ok()
            .zip(usize::try_from(s.raw_size.min(len)).ok())
            .and_then(|(o, l)| o.checked_add(l))
            .is_some_and(|end| end <= disk.len());
        if !in_file {
            return CodeCheck::Failed("code section outside the file".to_owned());
        }
        if len > 0 {
            spans.push(CodeSpan { section: *s, len });
        }
    }
    let lo = spans.iter().map(|c| c.section.virtual_address).min();
    let hi = spans
        .iter()
        .map(|c| u64::from(c.section.virtual_address).saturating_add(u64::from(c.len)))
        .max();
    let (Some(lo), Some(hi)) = (lo, hi) else {
        return CodeCheck::Failed("no code section".to_owned());
    };
    let relocs = match relocations_in(
        disk,
        &disk_h,
        lo,
        hi.saturating_sub(u64::from(lo)),
        MAX_RELOCATIONS,
    ) {
        Ok(r) => r,
        Err(e) => return CodeCheck::Failed(format!("relocations: {e}")),
    };
    let expected = Expected {
        disk,
        headers: &disk_h,
        relocs: &relocs,
        delta: loaded_base.wrapping_sub(disk_h.image_base),
    };
    let mut mem = vec![0u8; CODE_WINDOW];
    let mut want = vec![0u8; CODE_WINDOW];
    let mut masked = vec![false; CODE_WINDOW];
    let mut relocated = vec![false; CODE_WINDOW];
    let mut diff = CodeDiff::default();
    let mut remaining = max_code;
    let mut stopped: Option<String> = None;
    'spans: for span in &spans {
        let mut offset = 0u32;
        while offset < span.len {
            if remaining == 0 {
                stopped = Some(format!(
                    "code comparison capped at {max_code} bytes; the rest was not compared"
                ));
                break 'spans;
            }
            let w = u64::from(span.len.saturating_sub(offset))
                .min(CODE_WINDOW as u64)
                .min(remaining);
            let (Ok(w), Ok(w32)) = (usize::try_from(w), u32::try_from(w)) else {
                stopped = Some("code window does not fit in memory".to_owned());
                break 'spans;
            };
            let rva = span.section.virtual_address.saturating_add(offset);
            let (Some(m), Some(e), Some(k), Some(r)) = (
                mem.get_mut(..w),
                want.get_mut(..w),
                masked.get_mut(..w),
                relocated.get_mut(..w),
            ) else {
                stopped = Some("code window does not fit in memory".to_owned());
                break 'spans;
            };
            if let Err(err) = read(rva, m) {
                stopped = Some(format!("in-memory code at RVA {rva:#x} unreadable: {err}"));
                break 'spans;
            }
            expected.fill(span, offset, e, k, r);
            let bytes = m.iter().zip(e.iter()).zip(k.iter()).zip(r.iter());
            for (i, (((have, want), skip), reloc)) in (0u64..).zip(bytes) {
                if *skip {
                    diff.masked = diff.masked.saturating_add(1);
                    continue;
                }
                if *reloc {
                    diff.relocated = diff.relocated.saturating_add(1);
                }
                if have != want {
                    diff.differing = diff.differing.saturating_add(1);
                    diff.first_difference_rva
                        .get_or_insert(u64::from(rva).saturating_add(i));
                }
            }
            diff.compared = diff.compared.saturating_add(w as u64);
            offset = offset.saturating_add(w32);
            remaining = remaining.saturating_sub(w as u64);
        }
    }
    // Best effort: do not keep another process's code around in this process.
    mem.fill(0);
    std::hint::black_box(&mem);
    match stopped {
        _ if diff.differing > 0 => CodeCheck::Modified(diff),
        Some(reason) if diff.compared == 0 => CodeCheck::Failed(reason),
        Some(reason) => CodeCheck::Incomplete(diff, reason),
        None => CodeCheck::Unmodified(diff),
    }
}

/// Preferred `ImageBase` written by [`build_test_image`].
#[doc(hidden)]
pub const TEST_IMAGE_BASE: u64 = 0x1_4000_0000;

/// Builds a minimal valid PE32+ image (tests and fuzz seeds): headers in the first 0x200 bytes,
/// one `.text` section (file offset 0x200, RVA 0x1000) and one `.reloc` section (next free page)
/// holding `relocs` (RVAs of DIR64 entries). `ImageBase` is [`TEST_IMAGE_BASE`].
#[doc(hidden)]
#[must_use]
pub fn build_test_image(code: &[u8], relocs: &[u32], timestamp: u32) -> Vec<u8> {
    build_test_image_with(&[(b".text", 0x1000, code)], relocs, timestamp)
}

/// Like [`build_test_image`] with several executable sections `(name, rva, contents)` (RVAs
/// ascending, page aligned, non-overlapping), their raw data at 0x200-aligned file offsets in
/// order, then `.reloc`.
#[doc(hidden)]
#[must_use]
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]
pub fn build_test_image_with(
    sections: &[(&[u8], u32, &[u8])],
    relocs: &[u32],
    timestamp: u32,
) -> Vec<u8> {
    let mut reloc = Vec::new();
    let mut i = 0;
    while i < relocs.len() {
        let page = relocs[i] & !0xFFF;
        let mut j = i;
        while j < relocs.len() && relocs[j] & !0xFFF == page {
            j += 1;
        }
        reloc.extend_from_slice(&page.to_le_bytes());
        reloc.extend_from_slice(&(8 + 2 * (j - i) as u32).to_le_bytes());
        for r in &relocs[i..j] {
            reloc.extend_from_slice(&((10u16 << 12) | (r - page) as u16).to_le_bytes());
        }
        i = j;
    }
    let align = |n: usize, a: usize| n.div_ceil(a).max(1) * a;
    let count = sections.len() + 1;
    let header_len = align(0x188 + 40 * count, 0x200);
    let reloc_rva = sections
        .iter()
        .map(|(_, rva, data)| rva + data.len().max(1) as u32)
        .max()
        .unwrap_or(0x1000)
        .div_ceil(0x1000)
        * 0x1000;
    let mut layout = Vec::new(); // (name, vsize, rva, raw, offset, characteristics, data)
    let mut offset = header_len;
    for (name, rva, data) in sections {
        let raw = align(data.len(), 0x200);
        layout.push((*name, data.len(), *rva, raw, offset, 0x6000_0020u32, *data));
        offset += raw;
    }
    let reloc_raw = align(reloc.len(), 0x200);
    layout.push((
        b".reloc".as_slice(),
        reloc.len(),
        reloc_rva,
        reloc_raw,
        offset,
        0x4200_0040,
        reloc.as_slice(),
    ));
    let mut d = vec![0u8; offset + reloc_raw];
    d[0..2].copy_from_slice(b"MZ");
    d[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    d[0x80..0x84].copy_from_slice(b"PE\0\0");
    let fh = 0x84;
    d[fh..fh + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    d[fh + 2..fh + 4].copy_from_slice(&(count as u16).to_le_bytes());
    d[fh + 4..fh + 8].copy_from_slice(&timestamp.to_le_bytes());
    d[fh + 16..fh + 18].copy_from_slice(&240u16.to_le_bytes());
    d[fh + 18..fh + 20].copy_from_slice(&0x0022u16.to_le_bytes());
    let opt = fh + 20;
    d[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    d[opt + 24..opt + 32].copy_from_slice(&TEST_IMAGE_BASE.to_le_bytes());
    d[opt + 56..opt + 60].copy_from_slice(&(reloc_rva + 0x1000).to_le_bytes());
    d[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    if !reloc.is_empty() {
        d[opt + 152..opt + 156].copy_from_slice(&reloc_rva.to_le_bytes());
        d[opt + 156..opt + 160].copy_from_slice(&(reloc.len() as u32).to_le_bytes());
    }
    let table = opt + 240;
    for (i, (name, vsize, rva, raw, off, ch, data)) in layout.into_iter().enumerate() {
        let s = table + i * 40;
        d[s..s + name.len()].copy_from_slice(name);
        d[s + 8..s + 12].copy_from_slice(&(vsize as u32).to_le_bytes());
        d[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
        d[s + 16..s + 20].copy_from_slice(&(raw as u32).to_le_bytes());
        d[s + 20..s + 24].copy_from_slice(&(off as u32).to_le_bytes());
        d[s + 36..s + 40].copy_from_slice(&ch.to_le_bytes());
        d[off..off + data.len()].copy_from_slice(data);
    }
    d
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    /// Where the tests "load" images (64 KiB aligned like real image bases, so the low two bytes
    /// of the load delta are zero).
    const LOADED: u64 = 0x7FF6_1234_0000;

    fn code() -> Vec<u8> {
        (0..300u32).map(|i| (i * 7 % 251) as u8).collect()
    }

    /// The value the loader writes into a DIR64 slot of `code` at `off`.
    fn relocated(code: &[u8], off: usize) -> [u8; 8] {
        u64::from_le_bytes(code[off..off + 8].try_into().unwrap())
            .wrapping_add(LOADED.wrapping_sub(TEST_IMAGE_BASE))
            .to_le_bytes()
    }

    fn reader(mem: &[u8], rva_base: u32) -> impl FnMut(u32, &mut [u8]) -> Result<(), String> + '_ {
        move |rva: u32, buf: &mut [u8]| {
            let start = (rva - rva_base) as usize;
            buf.copy_from_slice(&mem[start..start + buf.len()]);
            Ok(())
        }
    }

    #[test]
    fn parses_the_test_image() {
        let img = build_test_image(&code(), &[0x1010, 0x1100], 0x1234);
        let h = parse_headers(&img).unwrap();
        assert!(h.is_64 && !h.is_dll);
        assert_eq!(h.time_date_stamp, 0x1234);
        assert_eq!(h.image_base, TEST_IMAGE_BASE);
        assert_eq!(h.iat_dir, None);
        assert_eq!(h.sections.len(), 2);
        let c = h.code_section().unwrap();
        assert_eq!((c.virtual_address, c.virtual_size), (0x1000, 300));
        assert_eq!(h.rva_to_offset(0x1004), Some(0x204));
        assert_eq!(h.rva_to_offset(0x9000), None);
        let dir64 = |rva| Reloc {
            rva,
            kind: RelocKind::Dir64,
        };
        let r = relocations_in(&img, &h, 0x1000, 300, MAX_RELOCATIONS).unwrap();
        assert_eq!(r, [dir64(0x1010), dir64(0x1100)]);
        // An entry straddling the window start is kept whole; entries outside are dropped.
        let r = relocations_in(&img, &h, 0x1014, 0x10, MAX_RELOCATIONS).unwrap();
        assert_eq!(r, [dir64(0x1010)]);
        assert!(matches!(
            relocations_in(&img, &h, 0x1000, 300, 1),
            Err(PeError::TooLarge(_))
        ));
    }

    #[test]
    fn rejects_malformed_headers() {
        let img = build_test_image(&code(), &[], 1);
        assert!(parse_headers(&[]).is_err());
        assert!(parse_headers(b"MZ").is_err());
        for cut in [0x40, 0x84, 0x90, 0x100, 0x180, 0x1C0] {
            assert!(parse_headers(&img[..cut]).is_err(), "cut at {cut:#x}");
        }
        let mut bad = img.clone();
        bad[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse_headers(&bad).is_err());
        let mut many = img;
        many[0x86..0x88].copy_from_slice(&1000u16.to_le_bytes());
        assert_eq!(
            parse_headers(&many).unwrap_err(),
            PeError::TooLarge("section count")
        );
    }

    #[test]
    fn code_check_verifies_relocations_and_finds_patches() {
        let disk = build_test_image(&code(), &[0x1010], 7);
        let headers = disk[..0x200].to_vec();
        let mut mem = code();
        // The loader added the load delta to the 8 bytes at RVA 0x1010: verified, not skipped.
        let slot = relocated(&code(), 0x10);
        mem[0x10..0x18].copy_from_slice(&slot);
        let r = check_image(&headers, &disk, LOADED, 1 << 20, &mut reader(&mem, 0x1000));
        let CodeCheck::Unmodified(d) = r else {
            panic!("{r:?}")
        };
        assert_eq!(
            (d.compared, d.masked, d.relocated, d.differing),
            (300, 0, 8, 0)
        );
        // A patched pointer inside the relocated slot is a modification.
        let mut patched = mem.clone();
        patched[0x12] ^= 0x40;
        let r = check_image(
            &headers,
            &disk,
            LOADED,
            1 << 20,
            &mut reader(&patched, 0x1000),
        );
        let CodeCheck::Modified(d) = r else {
            panic!("{r:?}")
        };
        assert_eq!((d.differing, d.first_difference_rva), (1, Some(0x1012)));
        // The unrelocated file value at a different base is a modification too (from the third
        // byte of the slot: the low 16 bits of the delta are zero).
        let r = check_image(
            &headers,
            &disk,
            LOADED,
            1 << 20,
            &mut reader(&code(), 0x1000),
        );
        assert!(matches!(r, CodeCheck::Modified(d) if d.first_difference_rva == Some(0x1012)));
        // Loaded at the preferred base, relocations change nothing.
        let r = check_image(
            &headers,
            &disk,
            TEST_IMAGE_BASE,
            1 << 20,
            &mut reader(&code(), 0x1000),
        );
        assert!(matches!(r, CodeCheck::Unmodified(d) if d.relocated == 8));
        // An inline hook at offset 0x40 is reported.
        let mut hooked = mem.clone();
        hooked[0x40..0x45].copy_from_slice(&[0xE9, 1, 2, 3, 4]);
        let r = check_image(
            &headers,
            &disk,
            LOADED,
            1 << 20,
            &mut reader(&hooked, 0x1000),
        );
        let CodeCheck::Modified(d) = r else {
            panic!("{r:?}")
        };
        assert_eq!(d.first_difference_rva, Some(0x1040));
        assert!(d.differing >= 4);
        // Hollowing-style mismatch: different timestamp in memory.
        let other = build_test_image(&code(), &[0x1010], 8);
        assert!(matches!(
            check_image(
                &other[..0x200],
                &disk,
                LOADED,
                1 << 20,
                &mut reader(&mem, 0x1000)
            ),
            CodeCheck::HeaderMismatch(_)
        ));
        // Unreadable or short memory is a failure, never "unmodified".
        assert!(matches!(
            check_image(&headers, &disk, LOADED, 1 << 20, &mut |_, _| Err(
                "unreadable".to_owned()
            )),
            CodeCheck::Failed(_)
        ));
        assert!(matches!(
            check_image(&headers, &disk, LOADED, 1 << 20, &mut |_, _| Err(
                "partial copy".to_owned()
            )),
            CodeCheck::Failed(_)
        ));
        // The comparison is capped; a capped comparison is incomplete, never "unmodified".
        let r = check_image(&headers, &disk, LOADED, 16, &mut reader(&mem, 0x1000));
        let CodeCheck::Incomplete(d, reason) = r else {
            panic!("{r:?}")
        };
        assert_eq!((d.compared, d.differing), (16, 0));
        assert!(reason.contains("capped at 16 bytes"), "{reason}");
    }

    #[test]
    fn code_check_covers_every_executable_section() {
        let a = code();
        let b: Vec<u8> = (0..0x1800u32).map(|i| (i * 13 % 239) as u8).collect();
        let disk = build_test_image_with(
            &[(b".text", 0x1000, &a), (b"PAGE", 0x2000, &b)],
            &[0x2FF8],
            9,
        );
        let headers = disk[..0x200].to_vec();
        let mut mem = vec![0u8; 0x2800];
        mem[..a.len()].copy_from_slice(&a);
        mem[0x1000..0x1000 + b.len()].copy_from_slice(&b);
        let slot = relocated(&b, 0xFF8);
        mem[0x1FF8..0x2000].copy_from_slice(&slot);
        let r = check_image(&headers, &disk, LOADED, 1 << 20, &mut reader(&mem, 0x1000));
        let CodeCheck::Unmodified(d) = r else {
            panic!("{r:?}")
        };
        assert_eq!((d.compared, d.relocated), (300 + 0x1800, 8));
        // A patch in the second executable section is found.
        mem[0x2100] ^= 1;
        let r = check_image(&headers, &disk, LOADED, 1 << 20, &mut reader(&mem, 0x1000));
        assert!(matches!(r, CodeCheck::Modified(d) if d.first_difference_rva == Some(0x3100)));
        // Bytes past the raw data must be the loader's zero fill.
        let tail_disk = build_test_image(&[0x90; 16], &[], 3);
        let mut h = tail_disk.clone();
        // Grow .text's virtual size beyond its raw size (0x200).
        let s = 0x84 + 20 + 240;
        h[s + 8..s + 12].copy_from_slice(&0x300u32.to_le_bytes());
        let mut mem = vec![0u8; 0x300];
        mem[..16].fill(0x90);
        let r = check_image(&h[..0x200], &h, LOADED, 1 << 20, &mut reader(&mem, 0x1000));
        assert!(
            matches!(r, CodeCheck::Unmodified(d) if d.compared == 0x300),
            "{r:?}"
        );
        mem[0x2F0] = 0xCC;
        let r = check_image(&h[..0x200], &h, LOADED, 1 << 20, &mut reader(&mem, 0x1000));
        assert!(matches!(r, CodeCheck::Modified(d) if d.first_difference_rva == Some(0x12F0)));
    }

    #[test]
    fn code_check_masks_the_import_address_table_only() {
        let disk = build_test_image(&code(), &[], 5);
        let mut with_iat = disk.clone();
        // Data directory 12 (IAT) at RVA 0x1020, 16 bytes.
        let opt = 0x84 + 20;
        with_iat[opt + 208..opt + 212].copy_from_slice(&0x1020u32.to_le_bytes());
        with_iat[opt + 212..opt + 216].copy_from_slice(&16u32.to_le_bytes());
        let mut mem = code();
        mem[0x20..0x30].fill(0xAB); // resolved imports
        let r = check_image(
            &with_iat[..0x200],
            &with_iat,
            LOADED,
            1 << 20,
            &mut reader(&mem, 0x1000),
        );
        assert!(
            matches!(r, CodeCheck::Unmodified(d) if d.masked == 16),
            "{r:?}"
        );
        // Without an IAT directory the same bytes are a modification.
        let r = check_image(
            &disk[..0x200],
            &disk,
            LOADED,
            1 << 20,
            &mut reader(&mem, 0x1000),
        );
        assert!(matches!(r, CodeCheck::Modified(d) if d.differing == 16));
    }
}
