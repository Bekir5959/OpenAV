// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The generated test corpus of the extraction parity test (Phase 7 WP A, D-122).
//!
//! Every file is built here, deterministically, from `av-testkit` images and a small PE / DER
//! builder; nothing is a real sample and nothing is ever executed. `examples/ember_corpus.rs`
//! writes the same files to a directory so `tools/ember-golden/thrember_golden.py extract` can
//! run thrember (pefile + signify) on them; `tests/ember_parity.rs` rebuilds them in memory and
//! compares our extraction with the committed goldens.
#![allow(
    dead_code,
    clippy::too_many_lines,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

use av_testkit::authenticode::{self as ak, Alg, Bits, SignerSpec};

// ------------------------------------------------------------------------------ PE builder

/// One section of a [`PeSpec`].
#[derive(Debug, Clone)]
pub struct Sec {
    pub name: [u8; 8],
    pub va: u32,
    pub vsize: u32,
    pub data: Vec<u8>,
    /// Override of `SizeOfRawData` (default: `data.len()` rounded up to the file alignment).
    pub raw_size: Option<u32>,
    /// Override of `PointerToRawData` (default: next file-aligned offset).
    pub raw_ptr: Option<u32>,
    pub chars: u32,
}

pub const CODE: u32 = 0x6000_0020; // CNT_CODE | MEM_EXECUTE | MEM_READ
pub const IDATA: u32 = 0xC000_0040; // CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE
pub const RDATA: u32 = 0x4000_0040; // CNT_INITIALIZED_DATA | MEM_READ

pub fn name8(s: &[u8]) -> [u8; 8] {
    let mut n = [0u8; 8];
    for (d, c) in n.iter_mut().zip(s) {
        *d = *c;
    }
    n
}

impl Sec {
    pub fn new(name: &[u8], va: u32, data: Vec<u8>, chars: u32) -> Self {
        let vsize = u32::try_from(data.len()).unwrap().max(1);
        Self {
            name: name8(name),
            va,
            vsize,
            data,
            raw_size: None,
            raw_ptr: None,
            chars,
        }
    }
}

/// A PE image description.
#[derive(Debug, Clone)]
pub struct PeSpec {
    pub pe64: bool,
    pub machine: u16,
    pub timestamp: u32,
    pub characteristics: u16,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub entry: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_headers: u32,
    pub size_of_image: Option<u32>,
    pub number_of_rva: u32,
    pub dirs: [(u32, u32); 16],
    pub sections: Vec<Sec>,
    /// Bytes placed at 0x80 (a Rich header); `e_lfanew` follows them.
    pub rich: Vec<u8>,
    pub overlay: Vec<u8>,
    /// Override of `SizeOfOptionalHeader` (default 224 / 240).
    pub size_of_optional_header: Option<u16>,
    /// Override of `NumberOfSections` (default: `sections.len()`).
    pub number_of_sections: Option<u16>,
    pub checksum: u32,
    pub linker: (u8, u8),
    pub os_version: (u16, u16),
}

impl PeSpec {
    pub fn new(pe64: bool) -> Self {
        Self {
            pe64,
            machine: if pe64 { 0x8664 } else { 0x014C },
            timestamp: 0x5F5E_1000,
            characteristics: if pe64 { 0x0022 } else { 0x0102 },
            subsystem: 2,
            dll_characteristics: 0x8160,
            entry: 0x1000,
            image_base: if pe64 { 0x1_4000_0000 } else { 0x40_0000 },
            section_alignment: 0x1000,
            file_alignment: 0x200,
            size_of_headers: 0x400,
            size_of_image: None,
            number_of_rva: 16,
            dirs: [(0, 0); 16],
            sections: Vec::new(),
            rich: Vec::new(),
            overlay: Vec::new(),
            size_of_optional_header: None,
            number_of_sections: None,
            checksum: 0,
            linker: (14, 29),
            os_version: (6, 0),
        }
    }

    pub fn build(&self) -> Vec<u8> {
        let fa = self.file_alignment.max(1) as usize;
        let align = |v: usize| v.div_ceil(fa) * fa;
        let mut out = vec![0u8; self.size_of_headers as usize];
        let e_lfanew = 0x80 + self.rich.len().div_ceil(8) * 8;
        // DOS header + stub text.
        out[0] = b'M';
        out[1] = b'Z';
        out[2..4].copy_from_slice(&0x90u16.to_le_bytes());
        out[4..6].copy_from_slice(&3u16.to_le_bytes());
        out[8..10].copy_from_slice(&4u16.to_le_bytes());
        out[0x0C..0x0E].copy_from_slice(&0xFFFFu16.to_le_bytes());
        out[0x10..0x12].copy_from_slice(&0xB8u16.to_le_bytes());
        out[0x18..0x1A].copy_from_slice(&0x40u16.to_le_bytes());
        out[0x3C..0x40].copy_from_slice(&u32::try_from(e_lfanew).unwrap().to_le_bytes());
        let stub = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.\r\r\n$";
        out[0x40..0x40 + stub.len()].copy_from_slice(stub);
        out[0x80..0x80 + self.rich.len()].copy_from_slice(&self.rich);
        let nt = e_lfanew;
        out[nt..nt + 4].copy_from_slice(b"PE\0\0");
        let opt_size: u16 =
            self.size_of_optional_header
                .unwrap_or(if self.pe64 { 240 } else { 224 });
        let nsec = self
            .number_of_sections
            .unwrap_or(u16::try_from(self.sections.len()).unwrap());
        let fh = nt + 4;
        out[fh..fh + 2].copy_from_slice(&self.machine.to_le_bytes());
        out[fh + 2..fh + 4].copy_from_slice(&nsec.to_le_bytes());
        out[fh + 4..fh + 8].copy_from_slice(&self.timestamp.to_le_bytes());
        out[fh + 16..fh + 18].copy_from_slice(&opt_size.to_le_bytes());
        out[fh + 18..fh + 20].copy_from_slice(&self.characteristics.to_le_bytes());
        let o = fh + 20;
        let w16 =
            |b: &mut Vec<u8>, at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
        let w32 =
            |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let w64 =
            |b: &mut Vec<u8>, at: usize, v: u64| b[at..at + 8].copy_from_slice(&v.to_le_bytes());
        w16(&mut out, o, if self.pe64 { 0x20B } else { 0x10B });
        out[o + 2] = self.linker.0;
        out[o + 3] = self.linker.1;
        let code: u32 = self
            .sections
            .iter()
            .filter(|s| s.chars & 0x20 != 0)
            .map(|s| align(s.data.len()) as u32)
            .sum();
        w32(&mut out, o + 4, code);
        w32(&mut out, o + 16, self.entry);
        w32(&mut out, o + 20, 0x1000);
        if self.pe64 {
            w64(&mut out, o + 24, self.image_base);
        } else {
            w32(&mut out, o + 24, 0x2000);
            w32(&mut out, o + 28, u32::try_from(self.image_base).unwrap());
        }
        w32(&mut out, o + 32, self.section_alignment);
        w32(&mut out, o + 36, self.file_alignment);
        w16(&mut out, o + 40, self.os_version.0);
        w16(&mut out, o + 42, self.os_version.1);
        w16(&mut out, o + 48, 6);
        let image_end = self
            .sections
            .iter()
            .map(|s| s.va + s.vsize.max(s.data.len() as u32))
            .max()
            .unwrap_or(0x1000);
        let sa = self.section_alignment.max(1);
        let size_of_image = self.size_of_image.unwrap_or(image_end.div_ceil(sa) * sa);
        w32(&mut out, o + 56, size_of_image);
        w32(&mut out, o + 60, self.size_of_headers);
        w32(&mut out, o + 64, self.checksum);
        w16(&mut out, o + 68, self.subsystem);
        w16(&mut out, o + 70, self.dll_characteristics);
        let (dirs_at, nrva_at) = if self.pe64 {
            w64(&mut out, o + 72, 0x10_0000);
            w64(&mut out, o + 80, 0x1000);
            w64(&mut out, o + 88, 0x10_0000);
            w64(&mut out, o + 96, 0x1000);
            (o + 112, o + 108)
        } else {
            w32(&mut out, o + 72, 0x10_0000);
            w32(&mut out, o + 76, 0x1000);
            w32(&mut out, o + 80, 0x10_0000);
            w32(&mut out, o + 84, 0x1000);
            (o + 96, o + 92)
        };
        w32(&mut out, nrva_at, self.number_of_rva);
        for (i, (va, size)) in self.dirs.iter().enumerate() {
            let at = dirs_at + i * 8;
            if at + 8 <= o + opt_size as usize && at + 8 <= out.len() {
                w32(&mut out, at, *va);
                w32(&mut out, at + 4, *size);
            }
        }
        // Section table + raw data.
        let table = o + opt_size as usize;
        let mut cursor = align(out.len());
        let mut raws: Vec<(usize, Vec<u8>)> = Vec::new();
        for (i, s) in self.sections.iter().enumerate() {
            let raw_size = s.raw_size.unwrap_or(align(s.data.len()) as u32);
            let raw_ptr = s
                .raw_ptr
                .unwrap_or(if s.data.is_empty() { 0 } else { cursor as u32 });
            if s.raw_ptr.is_none() && !s.data.is_empty() {
                cursor += align(s.data.len());
            }
            let at = table + i * 40;
            if at + 40 > out.len() {
                out.resize(at + 40, 0);
            }
            out[at..at + 8].copy_from_slice(&s.name);
            w32(&mut out, at + 8, s.vsize);
            w32(&mut out, at + 12, s.va);
            w32(&mut out, at + 16, raw_size);
            w32(&mut out, at + 20, raw_ptr);
            w32(&mut out, at + 36, s.chars);
            if !s.data.is_empty() {
                raws.push((raw_ptr as usize, s.data.clone()));
            }
        }
        for (ptr, data) in raws {
            let end = align(ptr + data.len());
            if out.len() < end {
                out.resize(end, 0);
            }
            out[ptr..ptr + data.len()].copy_from_slice(&data);
        }
        out.extend_from_slice(&self.overlay);
        out
    }
}

/// A Rich header ("DanS" ... "Rich" key) for `entries` = (comp id, count).
pub fn rich_header(entries: &[(u32, u32)], key: u32, break_checksum: bool) -> Vec<u8> {
    let mut words = vec![
        0x536E_6144 ^ key,
        key,
        key,
        if break_checksum { key ^ 1 } else { key },
    ];
    for (id, count) in entries {
        words.push(id ^ key);
        words.push(count ^ key);
    }
    words.push(0x6863_6952);
    words.push(key);
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// An import section at `rva`: (dll, entries) where an entry is `Ok(name)` or `Err(ordinal)`.
/// Returns (section bytes, import directory (rva, size)).
pub fn import_section(
    rva: u32,
    pe64: bool,
    dlls: &[(&str, Vec<Result<&str, u16>>)],
) -> (Vec<u8>, (u32, u32)) {
    let thunk = if pe64 { 8 } else { 4 };
    let desc_size = (dlls.len() + 1) * 20;
    let mut ilts_size = 0usize;
    for (_, e) in dlls {
        ilts_size += (e.len() + 1) * thunk;
    }
    let ilt_base = desc_size;
    let iat_base = ilt_base + ilts_size;
    let names_base = iat_base + ilts_size;
    let mut names: Vec<u8> = Vec::new();
    let mut thunks_ilt: Vec<u8> = Vec::new();
    let mut descs: Vec<u8> = Vec::new();
    for (dll, entries) in dlls {
        let ilt_rva = rva + (ilt_base + thunks_ilt.len()) as u32;
        let iat_rva = rva + (iat_base + thunks_ilt.len()) as u32;
        for e in entries {
            let v: u64 = match e {
                Ok(name) => {
                    if names.len() % 2 == 1 {
                        names.push(0);
                    }
                    let at = rva + (names_base + names.len()) as u32;
                    names.extend_from_slice(&[0, 0]);
                    names.extend_from_slice(name.as_bytes());
                    names.push(0);
                    u64::from(at)
                }
                Err(ord) => {
                    let flag = if pe64 { 1u64 << 63 } else { 1u64 << 31 };
                    flag | u64::from(*ord)
                }
            };
            if pe64 {
                thunks_ilt.extend_from_slice(&v.to_le_bytes());
            } else {
                thunks_ilt.extend_from_slice(&(v as u32).to_le_bytes());
            }
        }
        thunks_ilt.extend(std::iter::repeat_n(0u8, thunk));
        let dll_rva = rva + (names_base + names.len()) as u32;
        names.extend_from_slice(dll.as_bytes());
        names.push(0);
        let mut d = [0u8; 20];
        d[0..4].copy_from_slice(&ilt_rva.to_le_bytes());
        d[12..16].copy_from_slice(&dll_rva.to_le_bytes());
        d[16..20].copy_from_slice(&iat_rva.to_le_bytes());
        descs.extend_from_slice(&d);
    }
    descs.extend_from_slice(&[0u8; 20]);
    let mut out = descs;
    out.extend_from_slice(&thunks_ilt);
    out.extend_from_slice(&thunks_ilt);
    out.extend_from_slice(&names);
    (out, (rva, desc_size as u32))
}

/// An export section at `rva`: named exports (name, function rva) plus `extra_unnamed`
/// functions without names; a function rva inside the directory makes a forwarder.
pub fn export_section(
    rva: u32,
    dll_name: &str,
    base: u32,
    named: &[(&str, u32)],
    unnamed: &[u32],
) -> (Vec<u8>, (u32, u32)) {
    let nfuncs = named.len() + unnamed.len();
    let dir = 40usize;
    let funcs_at = dir;
    let names_at = funcs_at + nfuncs * 4;
    let ords_at = names_at + named.len() * 4;
    let strings_at = ords_at + named.len() * 2;
    let mut strings: Vec<u8> = Vec::new();
    let dll_rva = rva + strings_at as u32;
    strings.extend_from_slice(dll_name.as_bytes());
    strings.push(0);
    let mut name_rvas = Vec::new();
    for (n, _) in named {
        name_rvas.push(rva + (strings_at + strings.len()) as u32);
        strings.extend_from_slice(n.as_bytes());
        strings.push(0);
    }
    let mut out = vec![0u8; strings_at];
    out.extend_from_slice(&strings);
    let total = out.len() as u32;
    let w32 = |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    w32(&mut out, 12, dll_rva);
    w32(&mut out, 16, base);
    w32(&mut out, 20, nfuncs as u32);
    w32(&mut out, 24, named.len() as u32);
    w32(&mut out, 28, rva + funcs_at as u32);
    w32(&mut out, 32, rva + names_at as u32);
    w32(&mut out, 36, rva + ords_at as u32);
    for (i, (_, f)) in named.iter().enumerate() {
        w32(&mut out, funcs_at + i * 4, *f);
        w32(&mut out, names_at + i * 4, name_rvas[i]);
        out[ords_at + i * 2..ords_at + i * 2 + 2].copy_from_slice(&(i as u16).to_le_bytes());
    }
    for (j, f) in unnamed.iter().enumerate() {
        w32(&mut out, funcs_at + (named.len() + j) * 4, *f);
    }
    (out, (rva, total))
}

/// Base relocation blocks: (page rva, entries as (type, offset)).
pub fn reloc_section(blocks: &[(u32, Vec<(u16, u16)>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (page, entries) in blocks {
        let size = 8 + entries.len() * 2;
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&(size as u32).to_le_bytes());
        for (t, off) in entries {
            out.extend_from_slice(&((t << 12) | (off & 0xFFF)).to_le_bytes());
        }
    }
    out
}

/// Code with a few printable strings the string regexes look for.
pub fn code_with_strings() -> Vec<u8> {
    let mut c = vec![0x55, 0x8B, 0xEC, 0x33, 0xC0, 0x5D, 0xC3, 0x90];
    for s in [
        "http://update.example.invalid/get?id=1",
        "192.168.10.20",
        "fe80::1:2:3:4",
        "00:1A:2B:3C:4D:5E",
        "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
        "C:/Windows/Temp",
        "HKCU\\Software\\Example",
        "/proc/self/maps",
        "powershell -enc Invoke-Expression",
        "User-Agent: Mozilla",
        "CreateMutex password token wallet",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz012345678999/",
        "<script>javascript:void(0)</script> x.click(",
    ] {
        c.extend_from_slice(s.as_bytes());
        c.push(0);
    }
    c
}

/// A small, valid PE with code, imports, exports, relocations and a Rich header.
pub fn rich_pe(pe64: bool) -> PeSpec {
    let mut spec = PeSpec::new(pe64);
    spec.rich = rich_header(
        &[(0x0101_7A3D, 12), (0x0103_7A3D, 3), (0x0001_0000, 165)],
        0x1234_5678,
        false,
    );
    let text = Sec::new(b".text", 0x1000, code_with_strings(), CODE);
    let (idata, imp_dir) = import_section(
        0x2000,
        pe64,
        &[
            (
                "KERNEL32.dll",
                vec![
                    Ok("CreateFileA"),
                    Ok("GetProcAddress"),
                    Ok("LoadLibraryA"),
                    Ok("ExitProcess"),
                ],
            ),
            ("WS2_32.dll", vec![Err(3), Err(23), Err(500)]),
            ("OLEAUT32.dll", vec![Err(2), Err(9)]),
            ("USER32.dll", vec![Ok("MessageBoxW"), Err(77)]),
        ],
    );
    let (edata, exp_dir) = export_section(
        0x3000,
        "sample.dll",
        1,
        &[("Alpha", 0x1000), ("Beta", 0x1004), ("Gamma", 0x1008)],
        &[0x100C, 0],
    );
    let reloc = reloc_section(&[(0x1000, vec![(3, 0x10), (3, 0x20), (0, 0)])]);
    let reloc_len = reloc.len() as u32;
    spec.sections = vec![
        text,
        Sec::new(b".idata", 0x2000, idata, IDATA),
        Sec::new(b".edata", 0x3000, edata, RDATA),
        Sec::new(b".reloc", 0x4000, reloc, 0x4200_0040),
    ];
    spec.dirs[1] = imp_dir;
    spec.dirs[0] = exp_dir;
    spec.dirs[5] = (0x4000, reloc_len);
    spec
}

/// An x64 exception directory at `rva`: RUNTIME_FUNCTIONs (begin, end, index into `unwinds`)
/// followed by the UNWIND_INFO blobs. Returns (section bytes, directory (rva, size)).
pub fn pdata_section(
    rva: u32,
    funcs: &[(u32, u32, usize)],
    unwinds: &[Vec<u8>],
) -> (Vec<u8>, (u32, u32)) {
    let table = funcs.len() * 12;
    let mut offsets = Vec::new();
    let mut blob = Vec::new();
    for u in unwinds {
        while !(table + blob.len()).is_multiple_of(4) {
            blob.push(0);
        }
        offsets.push(rva + (table + blob.len()) as u32);
        blob.extend_from_slice(u);
    }
    let mut out = Vec::new();
    for (begin, end, ui) in funcs {
        out.extend_from_slice(&begin.to_le_bytes());
        out.extend_from_slice(&end.to_le_bytes());
        out.extend_from_slice(&offsets[*ui].to_le_bytes());
    }
    out.extend_from_slice(&blob);
    (out, (rva, table as u32))
}

/// An UNWIND_INFO: version/flags byte, prolog size, the codes (2 bytes each, as given) and
/// an optional trailing handler / chained function entry.
pub fn unwind_info(version: u8, flags: u8, codes: &[[u8; 2]], tail: Option<u32>) -> Vec<u8> {
    let mut v = vec![version | (flags << 3), 0x10, codes.len() as u8, 0];
    for c in codes {
        v.extend_from_slice(c);
    }
    if codes.len() % 2 == 1 {
        v.extend_from_slice(&[0, 0]);
    }
    if let Some(t) = tail {
        v.extend_from_slice(&t.to_le_bytes());
    }
    v
}

/// [`rich_pe`] (x64) with an exception directory.
pub fn pdata_pe(funcs: &[(u32, u32, usize)], unwinds: &[Vec<u8>]) -> PeSpec {
    let mut s = rich_pe(true);
    let (pdata, dir) = pdata_section(0x5000, funcs, unwinds);
    s.sections.push(Sec::new(b".pdata", 0x5000, pdata, RDATA));
    s.dirs[3] = dir;
    s
}

// ------------------------------------------------------------------------------ DER builder

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let b = n.to_be_bytes();
        let skip = b.iter().position(|x| *x != 0).unwrap();
        let mut v = vec![0x80 | (b.len() - skip) as u8];
        v.extend_from_slice(&b[skip..]);
        v
    }
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}

pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

pub fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}

pub fn oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}

pub const SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
pub const SPC_INDIRECT: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
pub const SPC_PE_IMAGE: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0F];
pub const SPC_OPUS: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0C];
pub const NESTED: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];
pub const MS_TIMESTAMP: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01];
pub const CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
pub const MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
pub const SIGNING_TIME: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05];
pub const COUNTER_SIGNATURE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06];
pub const TST_INFO: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
];
pub const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
pub const RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
pub const CN: &[u8] = &[0x55, 0x04, 0x03];

fn alg(o: &[u8]) -> Vec<u8> {
    seq(&[oid(o), tlv(0x05, &[])])
}

pub fn name(cn: &str) -> Vec<u8> {
    seq(&[set(&[seq(&[oid(CN), tlv(0x0C, cn.as_bytes())])])])
}

/// A structurally valid (cryptographically meaningless) X.509 certificate.
pub fn certificate(subject: &str, issuer: &str, serial: u8) -> Vec<u8> {
    let tbs = seq(&[
        tlv(0xA0, &tlv(0x02, &[2])),
        tlv(0x02, &[serial]),
        alg(RSA),
        name(issuer),
        seq(&[tlv(0x17, b"230101000000Z"), tlv(0x17, b"330101000000Z")]),
        name(subject),
        seq(&[alg(RSA), tlv(0x03, &[0, 0x30, 0x03, 0x02, 0x01, 0x01])]),
    ]);
    seq(&[tbs, alg(RSA), tlv(0x03, &[0, 1, 2, 3, 4])])
}

fn attribute(o: &[u8], values: &[Vec<u8>]) -> Vec<u8> {
    seq(&[oid(o), set(values)])
}

/// A SignerInfo; `signed`/`unsigned` are complete attributes.
pub fn signer_info(issuer: &str, signed: &[Vec<u8>], unsigned: &[Vec<u8>]) -> Vec<u8> {
    let mut parts = vec![
        tlv(0x02, &[1]),
        seq(&[name(issuer), tlv(0x02, &[7])]),
        alg(SHA256),
    ];
    if !signed.is_empty() {
        parts.push(tlv(0xA0, &signed.concat()));
    }
    parts.push(alg(RSA));
    parts.push(tlv(0x04, &[0x11; 16]));
    if !unsigned.is_empty() {
        parts.push(tlv(0xA1, &unsigned.concat()));
    }
    seq(&parts)
}

/// Options of a hand-built Authenticode signature.
#[derive(Debug, Clone, Default)]
pub struct Sig {
    pub program_name: Option<&'static str>,
    /// PKCS#9 countersignature with this UTCTime signing time.
    pub countersignature: Option<&'static [u8]>,
    /// RFC 3161 timestamp with this GeneralizedTime.
    pub timestamp: Option<&'static [u8]>,
    /// Nested signatures (unsigned attribute 1.3.6.1.4.1.311.2.4.1).
    pub nested: Vec<Sig>,
    /// Certificates as (subject, issuer).
    pub certs: Vec<(&'static str, &'static str)>,
    /// Make the SignedData invalid for signify (two digest algorithms).
    pub broken: bool,
}

/// Authenticode uses SignedData version 1 (PKCS#7 ContentInfo), RFC 3161 tokens version 3
/// (CMS EncapsulatedContentInfo with an OCTET STRING); asn1crypto picks the content spec by it.
fn signed_data(
    version: u8,
    content_type: &[u8],
    econtent: Vec<u8>,
    certs: &[Vec<u8>],
    signers: &[Vec<u8>],
    algs: usize,
) -> Vec<u8> {
    let mut parts = vec![
        tlv(0x02, &[version]),
        set(&vec![alg(SHA256); algs]),
        seq(&[oid(content_type), tlv(0xA0, &econtent)]),
    ];
    if !certs.is_empty() {
        parts.push(tlv(0xA0, &certs.concat()));
    }
    parts.push(set(signers));
    seq(&[oid(SIGNED_DATA), tlv(0xA0, &seq(&parts))])
}

/// The ContentInfo DER of a hand-built Authenticode signature.
pub fn authenticode(sig: &Sig) -> Vec<u8> {
    let spc = seq(&[
        seq(&[
            oid(SPC_PE_IMAGE),
            seq(&[tlv(0x03, &[0]), tlv(0xA0, &tlv(0xA2, &tlv(0x80, &[])))]),
        ]),
        seq(&[alg(SHA256), tlv(0x04, &[0x22; 32])]),
    ]);
    let mut signed = vec![
        attribute(CONTENT_TYPE, &[oid(SPC_INDIRECT)]),
        attribute(MESSAGE_DIGEST, &[tlv(0x04, &[0x33; 32])]),
    ];
    let opus = match sig.program_name {
        Some(p) => {
            let utf16: Vec<u8> = p.encode_utf16().flat_map(u16::to_be_bytes).collect();
            seq(&[tlv(0xA0, &tlv(0x80, &utf16))])
        }
        None => seq(&[]),
    };
    signed.push(attribute(SPC_OPUS, &[opus]));
    let mut unsigned = Vec::new();
    if let Some(t) = sig.countersignature {
        let cs = signer_info(
            "Example Timestamp CA",
            &[
                attribute(
                    CONTENT_TYPE,
                    &[oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01])],
                ),
                attribute(SIGNING_TIME, &[tlv(0x17, t)]),
                attribute(MESSAGE_DIGEST, &[tlv(0x04, &[0x44; 32])]),
            ],
            &[],
        );
        unsigned.push(attribute(COUNTER_SIGNATURE, &[cs]));
    }
    if let Some(t) = sig.timestamp {
        let tst = seq(&[
            tlv(0x02, &[1]),
            oid(&[0x2A, 0x03, 0x04]),
            seq(&[alg(SHA256), tlv(0x04, &[0x55; 32])]),
            tlv(0x02, &[9]),
            tlv(0x18, t),
        ]);
        let ts_signer = signer_info(
            "Example TSA",
            &[
                attribute(CONTENT_TYPE, &[oid(TST_INFO)]),
                attribute(MESSAGE_DIGEST, &[tlv(0x04, &[0x66; 32])]),
            ],
            &[],
        );
        let token = signed_data(
            3,
            TST_INFO,
            tlv(0x04, &tst),
            &[certificate("Example TSA", "Example TSA Root", 3)],
            &[ts_signer],
            1,
        );
        unsigned.push(attribute(MS_TIMESTAMP, &[token]));
    }
    if !sig.nested.is_empty() {
        let nested: Vec<Vec<u8>> = sig.nested.iter().map(authenticode).collect();
        unsigned.push(attribute(NESTED, &nested));
    }
    let certs: Vec<Vec<u8>> = sig
        .certs
        .iter()
        .enumerate()
        .map(|(i, (s, iss))| certificate(s, iss, i as u8 + 1))
        .collect();
    let signer = signer_info("Example Code Signing CA", &signed, &unsigned);
    signed_data(
        1,
        SPC_INDIRECT,
        spc,
        &certs,
        &[signer],
        if sig.broken { 2 } else { 1 },
    )
}

/// Appends a certificate table holding `blobs` (WIN_CERTIFICATE revision 0x200, type 2) to a
/// PE built by [`PeSpec`] (security directory updated in place).
pub fn with_signatures(mut image: Vec<u8>, pe64: bool, entries: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
    while !image.len().is_multiple_of(8) {
        image.push(0);
    }
    let start = image.len();
    for (revision, kind, blob) in entries {
        let len = 8 + blob.len();
        image.extend_from_slice(&(len as u32).to_le_bytes());
        image.extend_from_slice(&revision.to_le_bytes());
        image.extend_from_slice(&kind.to_le_bytes());
        image.extend_from_slice(blob);
        while !image.len().is_multiple_of(8) {
            image.push(0);
        }
    }
    let size = image.len() - start;
    let e_lfanew = u32::from_le_bytes(image[0x3C..0x40].try_into().unwrap()) as usize;
    let dirs = e_lfanew + 24 + if pe64 { 112 } else { 96 };
    image[dirs + 32..dirs + 36].copy_from_slice(&(start as u32).to_le_bytes());
    image[dirs + 36..dirs + 40].copy_from_slice(&(size as u32).to_le_bytes());
    image
}

// ------------------------------------------------------------------------------ the corpus

fn lcg_bytes(n: usize, mut seed: u64) -> Vec<u8> {
    (0..n)
        .map(|_| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as u8
        })
        .collect()
}

/// All corpus files as (name, bytes), in a fixed order.
pub fn corpus() -> Vec<(String, Vec<u8>)> {
    let mut c: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, data: Vec<u8>| c.push((name.to_owned(), data));

    // Non-PE inputs.
    add("eicar.com", av_testkit::eicar());
    add("text.txt", code_with_strings());
    add("tiny.bin", vec![0x4D]);
    add("random_4k.bin", lcg_bytes(4096, 1));
    add("random_3000.bin", lcg_bytes(3000, 2));
    add("zm.exe", {
        let mut d = rich_pe(false).build();
        d[0] = b'Z';
        d[1] = b'M';
        d
    });
    add("ne_signature.exe", {
        let mut d = rich_pe(false).build();
        let nt = u32::from_le_bytes(d[0x3C..0x40].try_into().unwrap()) as usize;
        d[nt..nt + 4].copy_from_slice(b"NE\0\0");
        d
    });
    add("lfanew_beyond.exe", {
        let mut d = rich_pe(false).build();
        d[0x3C..0x40].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        d
    });

    // av-testkit images.
    add("testkit_pe.exe", av_testkit::pe(b"overlay bytes here"));
    add(
        "testkit_pe_section.exe",
        av_testkit::pe_with_section(&code_with_strings(), &[]),
    );
    add("testkit_minimal32.exe", ak::minimal_pe(Bits::Pe32));
    add("testkit_minimal64.exe", ak::minimal_pe(Bits::Pe64));
    add(
        "testkit_signed32_sha1.exe",
        ak::signed_pe(Bits::Pe32, Alg::Sha1, true),
    );
    add(
        "testkit_signed64_sha256.exe",
        ak::signed_pe(Bits::Pe64, Alg::Sha256, true),
    );
    add(
        "testkit_signed_nocert.exe",
        ak::signed_pe(Bits::Pe32, Alg::Sha256, false),
    );
    add("testkit_signed_multi.exe", {
        let a = SignerSpec::default();
        let b = SignerSpec {
            subject: "CN=Self Signed".to_owned(),
            issuer: "CN=Self Signed".to_owned(),
            serial: vec![9],
            ..SignerSpec::default()
        };
        ak::pe_authenticode_multi(Bits::Pe32, &[a, b]).0
    });
    add("testkit_signed_padded.exe", {
        let s = ak::signed_pe(Bits::Pe64, Alg::Sha256, true);
        ak::pad_certificate_table(Bits::Pe64, &s, 64, 0)
    });
    add(
        "testkit_write_execute32.exe",
        av_testkit::emu::write_execute_pe(Bits::Pe32),
    );
    add(
        "testkit_write_execute64.exe",
        av_testkit::emu::write_execute_pe(Bits::Pe64),
    );
    add(
        "testkit_infected_ep.exe",
        av_testkit::emu::infected_host(Bits::Pe32, av_testkit::emu::Infection::EntryPoint),
    );
    add(
        "testkit_infected_epo64.exe",
        av_testkit::emu::infected_host(Bits::Pe64, av_testkit::emu::Infection::Epo),
    );
    add(
        "testkit_host_reloc.exe",
        av_testkit::emu::host_pe(Bits::Pe32, av_testkit::emu::HostTail::Relocations),
    );
    add(
        "testkit_icon.exe",
        av_testkit::icons::pe_with_icon(
            &av_testkit::icons::dib(&av_testkit::icons::folder(16), 32),
            16,
            16,
            32,
        ),
    );

    // Builder images: well-formed.
    add("rich32.exe", rich_pe(false).build());
    add("rich64.dll", {
        let mut s = rich_pe(true);
        s.characteristics |= 0x2000;
        s.build()
    });
    add("rich32_overlay.exe", {
        let mut s = rich_pe(false);
        s.overlay = lcg_bytes(5000, 3);
        s.build()
    });

    // Builder images: pefile quirks and warnings.
    add("rich_malformed.exe", {
        let mut s = rich_pe(false);
        s.rich = rich_header(&[(0x0101_7A3D, 12)], 0x0BAD_F00D, true);
        s.build()
    });
    add("sections_wx_misaligned.exe", {
        let mut s = rich_pe(false);
        s.sections[0].chars |= 0x8000_0000;
        s.sections[1].raw_ptr = Some(0x611);
        s.sections[1].raw_size = Some(0x400);
        s.build()
    });
    add("sections_weird_names.exe", {
        let mut s = rich_pe(false);
        s.sections[0].name = *b"\0.Te\xffXT\0";
        s.sections[1].name = [0; 8];
        s.sections[2].name = *b"ABCDEFGH";
        s.build()
    });
    add("sections_unsorted_dup_va.exe", {
        let mut s = rich_pe(false);
        s.sections.swap(0, 2);
        s.sections[3].va = 0x3000;
        s.build()
    });
    add("section_beyond_file.exe", {
        let mut s = rich_pe(false);
        s.sections[2].raw_ptr = Some(0x0100_0000);
        s.sections[2].vsize = 0x2000_0000;
        s.sections[2].va = 0x2000_0000;
        s.build()
    });
    add("entry_outside.exe", {
        let mut s = rich_pe(false);
        s.entry = 0x0090_0000;
        s.build()
    });
    add("entry_in_header.exe", {
        let mut s = rich_pe(false);
        s.entry = 0x100;
        s.build()
    });
    add("small_alignment.exe", {
        let mut s = rich_pe(false);
        s.section_alignment = 0x200;
        s.file_alignment = 0x400;
        s.build()
    });
    add("file_alignment_not_pow2.exe", {
        let mut s = rich_pe(false);
        s.file_alignment = 0x300;
        s.build()
    });
    add("rva_count_big.exe", {
        let mut s = rich_pe(false);
        s.number_of_rva = 0x40;
        s.build()
    });
    add("rva_count_small.exe", {
        let mut s = rich_pe(false);
        s.number_of_rva = 6;
        s.build()
    });
    add("invalid_magic.exe", {
        let mut d = rich_pe(false).build();
        let nt = u32::from_le_bytes(d[0x3C..0x40].try_into().unwrap()) as usize;
        d[nt + 24..nt + 26].copy_from_slice(&0x0107u16.to_le_bytes());
        d
    });
    add("section_table_truncated.exe", {
        let mut s = PeSpec::new(false);
        s.size_of_headers = 0x200;
        s.sections = vec![Sec::new(b".text", 0x1000, vec![0xC3], CODE)];
        let mut d = s.build();
        let nt = u32::from_le_bytes(d[0x3C..0x40].try_into().unwrap()) as usize;
        d.truncate(nt + 24 + 224 + 20);
        d
    });
    add("optional_header_short.exe", {
        let mut s = PeSpec::new(false);
        s.size_of_headers = 0x200;
        let d = s.build();
        let nt = u32::from_le_bytes(d[0x3C..0x40].try_into().unwrap()) as usize;
        d[..nt + 24 + 80].to_vec()
    });
    add("zero_null_section.exe", {
        let mut s = rich_pe(false);
        s.number_of_sections = Some(6);
        s.build()
    });
    add("page_wx_with_imports.sys", {
        let mut s = rich_pe(false);
        s.sections[0].name = name8(b"PAGE");
        s.sections[0].chars |= 0x8000_0000;
        s.build()
    });
    add("page_wx_no_imports.sys", {
        let mut s = rich_pe(false);
        s.sections[0].name = name8(b"PAGE");
        s.sections[0].chars |= 0x8000_0000;
        s.dirs[1] = (0, 0);
        s.build()
    });
    add("packed_imports.exe", {
        let mut s = rich_pe(false);
        let (idata, dir) = import_section(
            0x2000,
            false,
            &[(
                "kernel32.dll",
                vec![Ok("LoadLibraryA"), Ok("GetProcAddress")],
            )],
        );
        s.sections[1].data = idata;
        s.dirs[1] = dir;
        s.build()
    });
    add("imports_invalid_names.exe", {
        let mut s = rich_pe(false);
        let (idata, dir) = import_section(
            0x2000,
            false,
            &[
                ("bad name.dll", vec![Ok("Fine"), Ok("bad-name"), Ok("x y")]),
                ("KERNEL32.dll", vec![Ok("Sleep")]),
                ("KERNEL32.dll", vec![Ok("GetTickCount"), Err(0)]),
            ],
        );
        s.sections[1].data = idata;
        s.dirs[1] = dir;
        s.build()
    });
    add("imports_bad_rva.exe", {
        let mut s = rich_pe(false);
        s.dirs[1] = (0x0070_0000, 40);
        s.build()
    });
    add("exports_bad_names.exe", {
        let mut s = rich_pe(false);
        let (edata, dir) = export_section(
            0x3000,
            "x.dll",
            5,
            &[("ok_name", 0x1000), ("bad name", 0x1004)],
            &[],
        );
        s.sections[2].data = edata;
        s.dirs[0] = dir;
        s.build()
    });
    add("exports_forwarder.dll", {
        let mut s = rich_pe(false);
        let (edata, dir) = export_section(
            0x3000,
            "fwd.dll",
            1,
            &[("Fwd", 0x3030), ("Real", 0x1000)],
            &[0x3030, 0x1010],
        );
        s.sections[2].data = edata;
        s.dirs[0] = (dir.0, dir.1 + 0x40);
        s.build()
    });
    add("relocs_overlapping.exe", {
        let mut s = rich_pe(false);
        let reloc = reloc_section(&[(0x1000, vec![(3, 0x10), (3, 0x10)]), (0x2000, vec![(3, 4)])]);
        s.dirs[5] = (0x4000, reloc.len() as u32);
        s.sections[3].data = reloc;
        s.build()
    });
    add("relocs_bad_block.exe", {
        let mut s = rich_pe(false);
        let reloc = reloc_section(&[(0x7FFF_0000, vec![(3, 0x10)])]);
        s.dirs[5] = (0x4000, reloc.len() as u32);
        s.sections[3].data = reloc;
        s.build()
    });
    add("mostly_zero.exe", {
        let mut s = rich_pe(false);
        s.overlay = vec![0; 20_000];
        s.build()
    });
    add("mostly_ff.exe", {
        let mut s = rich_pe(false);
        s.overlay = vec![0xFF; 20_000];
        s.build()
    });
    add("pe64_big_image_base.exe", {
        let mut s = rich_pe(true);
        s.image_base = 0xFFFF_8000_0000_0000;
        s.build()
    });
    add("unknown_machine.exe", {
        let mut s = rich_pe(false);
        s.machine = 0x1234;
        s.subsystem = 4;
        s.build()
    });
    add("no_sections.exe", {
        let mut s = PeSpec::new(false);
        s.size_of_headers = 0x200;
        s.overlay = code_with_strings();
        s.build()
    });

    // x64 exception directories (pefile's UNWIND_INFO warnings).
    add("pdata_valid.exe", {
        let codes = [[0x04, 0x32], [0x01, 0x50]]; // ALLOC_SMALL, PUSH_NONVOL
        pdata_pe(
            &[(0x1000, 0x1010, 0), (0x1010, 0x1020, 1)],
            &[
                unwind_info(1, 0, &codes, None),
                unwind_info(1, 1, &[], Some(0x1234)),
            ],
        )
        .build()
    });
    add("pdata_chained_shared.exe", {
        let codes = [[0x04, 0x32], [0x08, 0x01], [0x10, 0x00]]; // ALLOC_SMALL, ALLOC_LARGE (2 slots)
        pdata_pe(
            &[
                (0x1000, 0x1010, 0),
                (0x1010, 0x1020, 1),
                (0x1020, 0x1030, 1),
                (0x1030, 0x1040, 2),
            ],
            &[
                unwind_info(1, 0, &codes, None),
                unwind_info(1, 4, &[], Some(0x1000)),
                unwind_info(1, 4, &[], Some(0x7777)),
            ],
        )
        .build()
    });
    add("pdata_epilog_v2.exe", {
        let codes = [[0x01, 0x06], [0x00, 0x00], [0x02, 0x06], [0x04, 0x32]]; // EPILOG (long), EPILOG, ALLOC_SMALL
        pdata_pe(&[(0x1000, 0x1010, 0)], &[unwind_info(2, 0, &codes, None)]).build()
    });
    add("pdata_bad_version.exe", {
        pdata_pe(
            &[(0x1000, 0x1010, 0), (0x1010, 0x1020, 1)],
            &[unwind_info(1, 0, &[], None), unwind_info(3, 0, &[], None)],
        )
        .build()
    });
    add("pdata_unknown_code.exe", {
        pdata_pe(
            &[(0x1000, 0x1010, 0)],
            &[unwind_info(1, 0, &[[0x02, 0x07]], None)],
        )
        .build()
    });
    add("pdata_code_overrun.exe", {
        pdata_pe(
            &[(0x1000, 0x1010, 0)],
            &[unwind_info(1, 0, &[[0x02, 0x05]], None)],
        )
        .build()
    });

    // Directories this reader does not parse (listed deviations, docs/PHASE7_FEATURES.md).
    add("resource_invalid.exe", {
        let mut s = rich_pe(false);
        s.dirs[2] = (0x0070_0000, 0x100);
        s.build()
    });
    add("tls_invalid.exe", {
        let mut s = rich_pe(false);
        s.dirs[9] = (0x0070_0000, 0x18);
        s.build()
    });

    // Hand-built Authenticode signatures.
    let base = || rich_pe(false).build();
    let sign = |entries: Vec<(u16, u16, Vec<u8>)>| with_signatures(base(), false, &entries);
    add(
        "sig_plain.exe",
        sign(vec![(
            0x200,
            2,
            authenticode(&Sig {
                program_name: Some("Example App"),
                certs: vec![
                    ("Example Signer", "Example Code Signing CA"),
                    ("Example Code Signing CA", "Example Root"),
                ],
                ..Sig::default()
            }),
        )]),
    );
    add(
        "sig_countersigned.exe",
        sign(vec![(
            0x200,
            2,
            authenticode(&Sig {
                program_name: Some(""),
                countersignature: Some(b"230810072050Z"),
                certs: vec![("Self", "Self"), ("Leaf", "Self")],
                ..Sig::default()
            }),
        )]),
    );
    add(
        "sig_rfc3161_nested.exe",
        sign(vec![(
            0x200,
            2,
            authenticode(&Sig {
                timestamp: Some(b"20240102030405.678Z"),
                certs: vec![("Leaf", "CA")],
                nested: vec![
                    Sig {
                        countersignature: Some(b"991231235959Z"),
                        program_name: Some("Nested"),
                        ..Sig::default()
                    },
                    Sig {
                        timestamp: Some(b"20200229120000Z"),
                        certs: vec![("A", "A"), ("B", "A"), ("C", "B")],
                        ..Sig::default()
                    },
                ],
                ..Sig::default()
            }),
        )]),
    );
    add(
        "sig_two_entries.exe",
        sign(vec![
            (
                0x200,
                2,
                authenticode(&Sig {
                    countersignature: Some(b"240601000000Z"),
                    ..Sig::default()
                }),
            ),
            (0x200, 1, vec![0xAB; 24]),
            (
                0x200,
                2,
                authenticode(&Sig {
                    countersignature: Some(b"240301000000Z"),
                    program_name: Some("Two"),
                    ..Sig::default()
                }),
            ),
        ]),
    );
    add(
        "sig_parse_error.exe",
        sign(vec![
            (0x200, 2, authenticode(&Sig::default())),
            (
                0x200,
                2,
                authenticode(&Sig {
                    broken: true,
                    ..Sig::default()
                }),
            ),
        ]),
    );
    add(
        "sig_garbage.exe",
        sign(vec![(0x200, 2, b"\x30\x03\x02\x01".to_vec())]),
    );
    add(
        "sig_bad_revision.exe",
        sign(vec![(0x100, 2, authenticode(&Sig::default()))]),
    );

    // A file whose byte counts exceed 2^24 (float32 rounding in the histogram normalisation).
    add("large_17mib.bin", {
        let mut d = lcg_bytes(1 << 20, 4);
        d.resize(17 << 20, 0x41);
        d
    });
    c
}
