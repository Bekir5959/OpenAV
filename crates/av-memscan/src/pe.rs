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
    /// Base relocation directory `(rva, size)`, if present.
    pub reloc_dir: Option<(u32, u32)>,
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
    // NumberOfRvaAndSizes and the base relocation entry (data directory 5, 8 bytes each).
    let (count_off, reloc_off) = if is_64 { (108, 152) } else { (92, 136) };
    let dir_count = opt_field(count_off)?;
    let reloc_dir = if dir_count > 5 {
        let rva = opt_field(reloc_off)?;
        let size = opt_field(reloc_off.saturating_add(4))?;
        (rva != 0 && size != 0).then_some((rva, size))
    } else {
        None
    };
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
        reloc_dir,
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

/// Positions (relative to `window_rva`) and widths of the bytes the loader patches inside
/// `[window_rva, window_rva + window_len)`, from the file's base relocation table.
///
/// # Errors
/// [`PeError`] if the table is malformed or has more than `max_entries` entries.
pub fn relocations_in(
    file: &[u8],
    headers: &PeHeaders,
    window_rva: u32,
    window_len: u32,
    max_entries: usize,
) -> Result<Vec<(u32, u8)>, PeError> {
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
    let window_end = u64::from(window_rva).saturating_add(u64::from(window_len));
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
        for e in entries.chunks_exact(2) {
            seen = seen.saturating_add(1);
            if seen > max_entries {
                return Err(PeError::TooLarge("relocation entries"));
            }
            let e = u16::from_le_bytes([
                e.first().copied().unwrap_or(0),
                e.get(1).copied().unwrap_or(0),
            ]);
            let width: u8 = match e >> 12 {
                0 => continue, // IMAGE_REL_BASED_ABSOLUTE: padding
                10 => 8,       // DIR64
                _ => 4,        // HIGHLOW and anything else: mask 4 bytes conservatively
            };
            let target = u64::from(page).saturating_add(u64::from(e & 0x0FFF));
            // Keep entries that overlap the window (a patched value may straddle its start).
            if target.saturating_add(u64::from(width)) > u64::from(window_rva)
                && target < window_end
            {
                let rel = target.saturating_sub(u64::from(window_rva));
                let skip = u64::from(window_rva).saturating_sub(target);
                let width = u64::from(width).saturating_sub(skip);
                out.push((
                    u32::try_from(rel).map_err(|_| PeError::Malformed("relocation target"))?,
                    u8::try_from(width).unwrap_or(8),
                ));
            }
        }
        pos = add(pos, block)?;
    }
    Ok(out)
}

/// Result of comparing two code buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeDiff {
    /// Bytes compared (the shorter buffer).
    pub compared: u64,
    /// Bytes excluded because the loader relocates them.
    pub masked: u64,
    /// Bytes that differ outside the masked positions.
    pub differing: u64,
    /// Offset of the first differing byte.
    pub first_difference: Option<u64>,
}

/// Compares `memory` with `disk`, ignoring the relocated positions in `masks`.
#[must_use]
pub fn compare_code(memory: &[u8], disk: &[u8], masks: &[(u32, u8)]) -> CodeDiff {
    let len = memory.len().min(disk.len());
    let mut mask = vec![false; len];
    for &(off, width) in masks {
        let Ok(off) = usize::try_from(off) else {
            continue;
        };
        let end = off.saturating_add(usize::from(width)).min(len);
        if let Some(m) = mask.get_mut(off.min(end)..end) {
            m.fill(true);
        }
    }
    let mut diff = CodeDiff {
        compared: len as u64,
        masked: 0,
        differing: 0,
        first_difference: None,
    };
    for (i, ((a, b), masked)) in memory.iter().zip(disk).zip(&mask).enumerate() {
        if *masked {
            diff.masked = diff.masked.saturating_add(1);
        } else if a != b {
            diff.differing = diff.differing.saturating_add(1);
            diff.first_difference.get_or_insert(i as u64);
        }
    }
    diff
}

/// Outcome of the image-vs-disk check of a main image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeCheck {
    /// Code section identical after masking relocations.
    Unmodified(CodeDiff),
    /// Code section differs from the file.
    Modified(CodeDiff),
    /// In-memory headers do not describe the file on disk.
    HeaderMismatch(String),
    /// The check could not be completed.
    Failed(String),
}

/// Compares the main image: `mem_headers` are the first bytes of the image in memory, `disk` the
/// image file, and `read_code(rva, len)` reads the in-memory code section. At most `max_code`
/// bytes of the code section are compared.
pub fn check_image(
    mem_headers: &[u8],
    disk: &[u8],
    max_code: u32,
    read_code: &mut dyn FnMut(u32, u32) -> Option<Vec<u8>>,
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
    let Some(code) = disk_h.code_section() else {
        return CodeCheck::Failed("no code section".to_owned());
    };
    if mem_h
        .sections
        .iter()
        .all(|s| s.virtual_address != code.virtual_address || s.virtual_size != code.virtual_size)
    {
        return CodeCheck::HeaderMismatch("code section moved in memory".to_owned());
    }
    let len = code
        .raw_size
        .min(if code.virtual_size == 0 {
            code.raw_size
        } else {
            code.virtual_size
        })
        .min(max_code);
    if len == 0 {
        return CodeCheck::Failed("empty code section".to_owned());
    }
    let Some(disk_code) = usize::try_from(code.raw_offset).ok().and_then(|o| {
        let end = o.checked_add(usize::try_from(len).ok()?)?;
        disk.get(o..end)
    }) else {
        return CodeCheck::Failed("code section outside the file".to_owned());
    };
    let masks = match relocations_in(disk, &disk_h, code.virtual_address, len, MAX_RELOCATIONS) {
        Ok(m) => m,
        Err(e) => return CodeCheck::Failed(format!("relocations: {e}")),
    };
    let Some(mem_code) = read_code(code.virtual_address, len) else {
        return CodeCheck::Failed("in-memory code section unreadable".to_owned());
    };
    if mem_code.len() != disk_code.len() {
        return CodeCheck::Failed("in-memory code section partially readable".to_owned());
    }
    let diff = compare_code(&mem_code, disk_code, &masks);
    if diff.differing == 0 {
        CodeCheck::Unmodified(diff)
    } else {
        CodeCheck::Modified(diff)
    }
}

/// Builds a minimal valid PE image (tests and fuzz seeds). Layout: headers in the first 0x200
/// bytes, one `.text` section (file offset 0x200, RVA 0x1000) and one `.reloc` section (file
/// offset `0x200 + code.len()` rounded, RVA 0x2000) holding `relocs` (RVAs of DIR64 entries).
#[doc(hidden)]
#[must_use]
#[allow(
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::arithmetic_side_effects
)]
pub fn build_test_image(code: &[u8], relocs: &[u32], timestamp: u32) -> Vec<u8> {
    let code_raw = code.len().div_ceil(0x200).max(1) * 0x200;
    let mut reloc = Vec::new();
    if !relocs.is_empty() {
        let page = relocs[0] & !0xFFF;
        reloc.extend_from_slice(&page.to_le_bytes());
        let size = 8 + 2 * relocs.len() as u32;
        reloc.extend_from_slice(&size.to_le_bytes());
        for r in relocs {
            reloc.extend_from_slice(&((10u16 << 12) | (r - page) as u16).to_le_bytes());
        }
    }
    let reloc_raw = reloc.len().div_ceil(0x200).max(1) * 0x200;
    let mut d = vec![0u8; 0x200 + code_raw + reloc_raw];
    d[0..2].copy_from_slice(b"MZ");
    d[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    d[0x80..0x84].copy_from_slice(b"PE\0\0");
    let fh = 0x84;
    d[fh..fh + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    d[fh + 2..fh + 4].copy_from_slice(&2u16.to_le_bytes());
    d[fh + 4..fh + 8].copy_from_slice(&timestamp.to_le_bytes());
    d[fh + 16..fh + 18].copy_from_slice(&240u16.to_le_bytes());
    d[fh + 18..fh + 20].copy_from_slice(&0x0022u16.to_le_bytes());
    let opt = fh + 20;
    d[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
    d[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    d[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    if !reloc.is_empty() {
        d[opt + 152..opt + 156].copy_from_slice(&0x2000u32.to_le_bytes());
        d[opt + 156..opt + 160].copy_from_slice(&(reloc.len() as u32).to_le_bytes());
    }
    let table = opt + 240;
    let mut section = |i: usize, name: &[u8], vsize: u32, rva: u32, raw: u32, off: u32, ch: u32| {
        let s = table + i * 40;
        d[s..s + name.len()].copy_from_slice(name);
        d[s + 8..s + 12].copy_from_slice(&vsize.to_le_bytes());
        d[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
        d[s + 16..s + 20].copy_from_slice(&raw.to_le_bytes());
        d[s + 20..s + 24].copy_from_slice(&off.to_le_bytes());
        d[s + 36..s + 40].copy_from_slice(&ch.to_le_bytes());
    };
    section(
        0,
        b".text",
        code.len() as u32,
        0x1000,
        code_raw as u32,
        0x200,
        0x6000_0020,
    );
    section(
        1,
        b".reloc",
        reloc.len() as u32,
        0x2000,
        reloc_raw as u32,
        (0x200 + code_raw) as u32,
        0x4200_0040,
    );
    d[0x200..0x200 + code.len()].copy_from_slice(code);
    d[0x200 + code_raw..0x200 + code_raw + reloc.len()].copy_from_slice(&reloc);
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

    fn code() -> Vec<u8> {
        (0..300u32).map(|i| (i * 7 % 251) as u8).collect()
    }

    #[test]
    fn parses_the_test_image() {
        let img = build_test_image(&code(), &[0x1010, 0x1100], 0x1234);
        let h = parse_headers(&img).unwrap();
        assert!(h.is_64 && !h.is_dll);
        assert_eq!(h.time_date_stamp, 0x1234);
        assert_eq!(h.sections.len(), 2);
        let c = h.code_section().unwrap();
        assert_eq!((c.virtual_address, c.virtual_size), (0x1000, 300));
        assert_eq!(h.rva_to_offset(0x1004), Some(0x204));
        assert_eq!(h.rva_to_offset(0x9000), None);
        let r = relocations_in(&img, &h, 0x1000, 300, MAX_RELOCATIONS).unwrap();
        assert_eq!(r, [(0x10, 8), (0x100, 8)]);
        // Window clipping: an entry straddling the window start is clipped, outside is dropped.
        let r = relocations_in(&img, &h, 0x1014, 0x10, MAX_RELOCATIONS).unwrap();
        assert_eq!(r, [(0, 4)]);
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
    fn code_check_masks_relocations_and_finds_patches() {
        let disk = build_test_image(&code(), &[0x1010], 7);
        let headers = disk[..0x200].to_vec();
        let mut mem = code();
        // Relocated pointer: the loader patched 8 bytes at RVA 0x1010 — ignored.
        mem[0x10..0x18].copy_from_slice(&0xDEAD_BEEF_u64.to_le_bytes());
        let mut read = |rva: u32, len: u32| {
            assert_eq!(rva, 0x1000);
            Some(mem[..len as usize].to_vec())
        };
        let r = check_image(&headers, &disk, 1 << 20, &mut read);
        let CodeCheck::Unmodified(d) = r else {
            panic!("{r:?}")
        };
        assert_eq!((d.compared, d.masked, d.differing), (300, 8, 0));
        // An inline hook at offset 0x40 is reported.
        let mut hooked = mem.clone();
        hooked[0x40..0x45].copy_from_slice(&[0xE9, 1, 2, 3, 4]);
        let mut read = |_: u32, len: u32| Some(hooked[..len as usize].to_vec());
        let r = check_image(&headers, &disk, 1 << 20, &mut read);
        let CodeCheck::Modified(d) = r else {
            panic!("{r:?}")
        };
        assert_eq!(d.first_difference, Some(0x40));
        assert!(d.differing >= 4);
        // Hollowing-style mismatch: different timestamp in memory.
        let other = build_test_image(&code(), &[0x1010], 8);
        let mut read = |_: u32, len: u32| Some(mem[..len as usize].to_vec());
        assert!(matches!(
            check_image(&other[..0x200], &disk, 1 << 20, &mut read),
            CodeCheck::HeaderMismatch(_)
        ));
        // Unreadable or short memory is a failure, never "unmodified".
        assert!(matches!(
            check_image(&headers, &disk, 1 << 20, &mut |_, _| None),
            CodeCheck::Failed(_)
        ));
        assert!(matches!(
            check_image(&headers, &disk, 1 << 20, &mut |_, _| Some(vec![0; 3])),
            CodeCheck::Failed(_)
        ));
        // The comparison is capped.
        let mut read = |_: u32, len: u32| Some(mem[..len as usize].to_vec());
        let CodeCheck::Unmodified(d) = check_image(&headers, &disk, 16, &mut read) else {
            panic!()
        };
        assert_eq!(d.compared, 16);
    }
}
