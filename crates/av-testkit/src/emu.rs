// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Synthetic write → execute stubs for the emulator tests (Phase 6.5, D-109) and "infected"
//! host PEs for the file-infector tests (Phase 6.5 WP E, [`host_pe`]).
//!
//! A stub is hand-assembled, position-independent machine code that XOR-decodes the EICAR test
//! string (assembled at run time by [`crate::eicar`], stored only XOR-encoded, never in one
//! piece) into a zero-filled region of its own image and then jumps into that region. Raw code
//! has no operating system to ask for memory, so the generator reserves the region inside the
//! stub (the bytes the stub writes are still never executed before they are written). The
//! stubs are harmless test data: they are only ever **emulated**, never executed on the host.
//!
//! Layout ([`STUB_LEN`] bytes): decoder at 0, encoded payload right after it, the zero region
//! at [`STUB_TARGET`].

use crate::authenticode::{Bits, SECTION_OFFSET, minimal_pe};

/// XOR key of the encoded payload.
pub const STUB_KEY: u8 = 0x5a;
/// Offset of the zero-filled region the stub decodes into and jumps to.
pub const STUB_TARGET: usize = 0x80;
/// Total length of a stub.
pub const STUB_LEN: usize = 0x100;
/// Length of the decoded payload (the EICAR string).
pub const PAYLOAD_LEN: usize = 68;

/// Architecture of a stub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StubArch {
    /// 32-bit x86.
    X86,
    /// x86-64.
    X64,
}

fn rel32(from_end: usize, to: usize) -> [u8; 4] {
    let delta = i64::try_from(to).unwrap() - i64::try_from(from_end).unwrap();
    i32::try_from(delta).unwrap().to_le_bytes()
}

/// The decoder of `arch`, ending in a `jmp` to [`STUB_TARGET`]; returns (code, payload offset).
fn decoder(arch: StubArch) -> (Vec<u8>, usize) {
    let len = u8::try_from(PAYLOAD_LEN).unwrap();
    match arch {
        StubArch::X64 => {
            // Decoder is 40 bytes; the payload follows at 40.
            let enc = 40;
            let mut c = Vec::new();
            c.extend_from_slice(&[0x48, 0x8d, 0x35]); // lea rsi, [rip + enc]
            c.extend_from_slice(&rel32(7, enc));
            c.extend_from_slice(&[0x48, 0x8d, 0x3d]); // lea rdi, [rip + target]
            c.extend_from_slice(&rel32(14, STUB_TARGET));
            c.extend_from_slice(&[0xb9, len, 0, 0, 0]); // mov ecx, 68
            // loop (offset 19):
            c.extend_from_slice(&[0x8a, 0x06]); // mov al, [rsi]
            c.extend_from_slice(&[0x34, STUB_KEY]); // xor al, key
            c.extend_from_slice(&[0x88, 0x07]); // mov [rdi], al
            c.extend_from_slice(&[0x48, 0xff, 0xc6]); // inc rsi
            c.extend_from_slice(&[0x48, 0xff, 0xc7]); // inc rdi
            c.extend_from_slice(&[0xff, 0xc9]); // dec ecx
            c.extend_from_slice(&[0x75, 0xf0]); // jnz loop (19 - 35)
            c.push(0xe9); // jmp target
            c.extend_from_slice(&rel32(40, STUB_TARGET));
            assert_eq!(c.len(), enc);
            (c, enc)
        }
        StubArch::X86 => {
            // Decoder is 39 bytes; the payload follows at 39. `call`/`pop` gives the base.
            let enc = 39;
            let mut c = Vec::new();
            c.extend_from_slice(&[0xe8, 0, 0, 0, 0]); // call next
            c.push(0x5b); // next (offset 5): pop ebx
            c.extend_from_slice(&[0x8d, 0xb3]); // lea esi, [ebx + enc - 5]
            c.extend_from_slice(&u32::try_from(enc - 5).unwrap().to_le_bytes());
            c.extend_from_slice(&[0x8d, 0xbb]); // lea edi, [ebx + target - 5]
            c.extend_from_slice(&u32::try_from(STUB_TARGET - 5).unwrap().to_le_bytes());
            c.extend_from_slice(&[0xb9, len, 0, 0, 0]); // mov ecx, 68
            // loop (offset 23):
            c.extend_from_slice(&[0x8a, 0x06]); // mov al, [esi]
            c.extend_from_slice(&[0x34, STUB_KEY]); // xor al, key
            c.extend_from_slice(&[0x88, 0x07]); // mov [edi], al
            c.push(0x46); // inc esi
            c.push(0x47); // inc edi
            c.push(0x49); // dec ecx
            c.extend_from_slice(&[0x75, 0xf5]); // jnz loop (23 - 34)
            c.push(0xe9); // jmp target
            c.extend_from_slice(&rel32(39, STUB_TARGET));
            assert_eq!(c.len(), enc);
            (c, enc)
        }
    }
}

/// A raw-code write → execute stub for `arch` ([`STUB_LEN`] bytes, starts at its first byte).
#[must_use]
pub fn write_execute_stub(arch: StubArch) -> Vec<u8> {
    let (code, enc) = decoder(arch);
    let mut stub = vec![0_u8; STUB_LEN];
    stub[..code.len()].copy_from_slice(&code);
    let payload: Vec<u8> = crate::eicar().iter().map(|b| b ^ STUB_KEY).collect();
    assert_eq!(payload.len(), PAYLOAD_LEN);
    stub[enc..enc + PAYLOAD_LEN].copy_from_slice(&payload);
    assert!(enc + PAYLOAD_LEN <= STUB_TARGET);
    const { assert!(STUB_TARGET + PAYLOAD_LEN <= STUB_LEN) };
    stub
}

/// A minimal PE whose entry point runs [`write_execute_stub`] (its only section is readable,
/// writable and executable; no imports).
#[must_use]
pub fn write_execute_pe(bits: Bits) -> Vec<u8> {
    let arch = match bits {
        Bits::Pe32 => StubArch::X86,
        Bits::Pe64 => StubArch::X64,
    };
    let mut pe = minimal_pe(bits);
    let stub = write_execute_stub(arch);
    pe[SECTION_OFFSET..SECTION_OFFSET + STUB_LEN].copy_from_slice(&stub);
    for b in &mut pe[SECTION_OFFSET + STUB_LEN..] {
        *b = 0;
    }
    // Section characteristics: code | execute | read | write.
    let lfanew = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(pe[lfanew + 20..lfanew + 22].try_into().unwrap()) as usize;
    let section = lfanew + 24 + opt_size;
    pe[section + 36..section + 40].copy_from_slice(&0xe000_0020_u32.to_le_bytes());
    pe
}

// ---------------------------------------------------------------------------------------------
// "Infected" hosts (Phase 6.5 WP E, D-117..D-119)
// ---------------------------------------------------------------------------------------------

/// RVA of the host's code section `.text`.
pub const HOST_TEXT_RVA: u32 = 0x1000;
/// RVA of the host's own function that its entry code calls (`xor eax, eax; ret`).
pub const HOST_FUNCTION_RVA: u32 = 0x1020;
/// RVA of the host's last section (the infection, or `.rsrc` / `.reloc` in a clean host).
pub const HOST_LAST_RVA: u32 = 0x3000;
/// RVA of the decoder in the infected last section: the entry point of
/// [`Infection::EntryPoint`], the redirected call target of [`Infection::Epo`].
pub const INFECTED_DECODER_RVA: u32 = HOST_LAST_RVA + 0x40;
/// RVA at which the decoder writes the EICAR string and then executes it.
pub const INFECTED_PAYLOAD_RVA: u32 = INFECTED_DECODER_RVA + STUB_TARGET as u32;

const HOST_HEADERS: usize = 0x400;
const HOST_TEXT_RAW: usize = 0x400;
const HOST_RDATA_RVA: u32 = 0x2000;
const HOST_RDATA_RAW: usize = 0x600;
const HOST_LAST_RAW: usize = 0x800;
const HOST_SECTION_LEN: usize = 0x200;
const HOST_PE_OFFSET: usize = 0x80;

/// How the infection of [`infected_host`] is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Infection {
    /// The entry point is moved into the added last section.
    EntryPoint,
    /// Entry-point obscuring: the host entry stays, the host's `call rel32` to its own function
    /// is redirected into the last section.
    Epo,
}

/// The last section of a [`host_pe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostTail {
    /// An added, readable, writable and executable section holding the write → execute
    /// decoder of [`write_execute_stub`] at [`INFECTED_DECODER_RVA`], reached as given.
    Infected(Infection),
    /// A `.rsrc` data section (nothing branches into it).
    Resources,
    /// A discardable `.reloc` data section (nothing branches into it).
    Relocations,
}

fn host_put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn host_put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// The host's entry code and function at [`HOST_TEXT_RVA`]: `call` its function (to `call_to`),
/// then `ExitProcess(0)` through the import address table, then the function itself
/// (`xor eax, eax; ret`). The rest of the section is `int3` padding.
fn host_code(bits: Bits, call_to: u32, iat: u32) -> Vec<u8> {
    let rva = |offset: usize| HOST_TEXT_RVA + u32::try_from(offset).unwrap();
    let rel = |next: u32, to: u32| (i64::from(to) - i64::from(next)) as i32;
    let mut c = Vec::new();
    match bits {
        Bits::Pe64 => {
            c.extend_from_slice(&[0x48, 0x83, 0xec, 0x28]); // sub rsp, 0x28
            c.push(0xe8); // call host function (rel32)
            c.extend_from_slice(&rel(rva(c.len() + 4), call_to).to_le_bytes());
            c.extend_from_slice(&[0x31, 0xc9]); // xor ecx, ecx
            c.extend_from_slice(&[0xff, 0x15]); // call [rip + IAT]
            c.extend_from_slice(&rel(rva(c.len() + 4), iat).to_le_bytes());
            c.push(0xcc); // int3
        }
        Bits::Pe32 => {
            c.push(0xe8); // call host function (rel32)
            c.extend_from_slice(&rel(rva(c.len() + 4), call_to).to_le_bytes());
            c.extend_from_slice(&[0x6a, 0x00]); // push 0
            c.extend_from_slice(&[0xff, 0x15]); // call [IAT] (absolute; relocations stripped)
            c.extend_from_slice(&(0x0040_0000 + iat).to_le_bytes());
            c.push(0xcc); // int3
        }
    }
    let function = usize::try_from(HOST_FUNCTION_RVA - HOST_TEXT_RVA).unwrap();
    assert!(c.len() <= function);
    c.resize(function, 0xcc);
    c.extend_from_slice(&[0x31, 0xc0, 0xc3]); // xor eax, eax; ret
    c.resize(HOST_SECTION_LEN, 0xcc);
    c
}

/// A small, plain PE "host" for the file-infector tests (Phase 6.5 WP E): a `.text` code section
/// whose entry code calls its own function and imports `kernel32.dll!ExitProcess` (a real import
/// table in `.rdata`), and a last section as `tail` says. Image base `0x400000` (PE32) or
/// `0x140000000` (PE32+), relocations stripped, sections at [`HOST_TEXT_RVA`], `0x2000` and
/// [`HOST_LAST_RVA`]. Harmless test data: only ever parsed or **emulated**, never executed on
/// the host; the infected variant only decodes the EICAR test string in its own memory.
#[must_use]
pub fn host_pe(bits: Bits, tail: HostTail) -> Vec<u8> {
    let mut pe = vec![0_u8; HOST_LAST_RAW + HOST_SECTION_LEN];
    pe[0..2].copy_from_slice(b"MZ");
    host_put32(&mut pe, 0x3c, HOST_PE_OFFSET as u32);
    pe[HOST_PE_OFFSET..HOST_PE_OFFSET + 4].copy_from_slice(b"PE\0\0");
    let coff = HOST_PE_OFFSET + 4;
    let (machine, opt_size, characteristics, magic, thunk) = match bits {
        Bits::Pe32 => (0x014c_u16, 224_u16, 0x0103_u16, 0x010b_u16, 4_usize),
        Bits::Pe64 => (0x8664, 240, 0x0023, 0x020b, 8),
    };
    host_put16(&mut pe, coff, machine);
    host_put16(&mut pe, coff + 2, 3); // NumberOfSections
    host_put16(&mut pe, coff + 16, opt_size);
    host_put16(&mut pe, coff + 18, characteristics);
    let opt = coff + 20;
    host_put16(&mut pe, opt, magic);
    host_put32(&mut pe, opt + 4, HOST_SECTION_LEN as u32); // SizeOfCode
    let entry = match tail {
        HostTail::Infected(Infection::EntryPoint) => INFECTED_DECODER_RVA,
        _ => HOST_TEXT_RVA,
    };
    host_put32(&mut pe, opt + 16, entry); // AddressOfEntryPoint
    host_put32(&mut pe, opt + 20, HOST_TEXT_RVA); // BaseOfCode
    match bits {
        Bits::Pe32 => host_put32(&mut pe, opt + 28, 0x0040_0000),
        Bits::Pe64 => pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000_u64.to_le_bytes()),
    }
    host_put32(&mut pe, opt + 32, 0x1000); // SectionAlignment
    host_put32(&mut pe, opt + 36, 0x200); // FileAlignment
    host_put16(&mut pe, opt + 40, 6); // MajorOperatingSystemVersion
    host_put16(&mut pe, opt + 48, 6); // MajorSubsystemVersion
    host_put32(&mut pe, opt + 56, HOST_LAST_RVA + 0x1000); // SizeOfImage
    host_put32(&mut pe, opt + 60, HOST_HEADERS as u32); // SizeOfHeaders
    host_put16(&mut pe, opt + 68, 3); // Subsystem: console
    let (stack, dirs) = match bits {
        Bits::Pe32 => (opt + 72, opt + 96),
        Bits::Pe64 => (opt + 72, opt + 112),
    };
    // Stack and heap reserve/commit (1 MiB / 4 KiB each).
    match bits {
        Bits::Pe32 => {
            for (i, v) in [0x0010_0000_u32, 0x1000, 0x0010_0000, 0x1000]
                .into_iter()
                .enumerate()
            {
                host_put32(&mut pe, stack + 4 * i, v);
            }
        }
        Bits::Pe64 => {
            for (i, v) in [0x0010_0000_u64, 0x1000, 0x0010_0000, 0x1000]
                .into_iter()
                .enumerate()
            {
                pe[stack + 8 * i..stack + 8 * i + 8].copy_from_slice(&v.to_le_bytes());
            }
        }
    }
    host_put32(&mut pe, dirs - 4, 16); // NumberOfRvaAndSizes
    // Import table in `.rdata`: one descriptor (kernel32.dll), its lookup and address tables
    // (one name thunk each), the hint/name entry and the DLL name.
    let ilt = HOST_RDATA_RVA + 0x40;
    let iat = HOST_RDATA_RVA + 0x60;
    let hint_name = HOST_RDATA_RVA + 0x80;
    let dll_name = HOST_RDATA_RVA + 0xa0;
    host_put32(&mut pe, dirs + 8, HOST_RDATA_RVA); // import directory
    host_put32(&mut pe, dirs + 12, 40);
    host_put32(&mut pe, dirs + 12 * 8, iat); // IAT directory
    host_put32(
        &mut pe,
        dirs + 12 * 8 + 4,
        u32::try_from(2 * thunk).unwrap(),
    );
    let raw = |rva: u32| HOST_RDATA_RAW + usize::try_from(rva - HOST_RDATA_RVA).unwrap();
    let descriptor = raw(HOST_RDATA_RVA);
    host_put32(&mut pe, descriptor, ilt); // OriginalFirstThunk
    host_put32(&mut pe, descriptor + 12, dll_name); // Name
    host_put32(&mut pe, descriptor + 16, iat); // FirstThunk
    host_put32(&mut pe, raw(ilt), hint_name);
    host_put32(&mut pe, raw(iat), hint_name);
    let name_at = raw(hint_name) + 2;
    pe[name_at..name_at + 12].copy_from_slice(b"ExitProcess\0");
    let dll_at = raw(dll_name);
    pe[dll_at..dll_at + 13].copy_from_slice(b"kernel32.dll\0");
    // Section headers.
    let call_to = match tail {
        HostTail::Infected(Infection::Epo) => INFECTED_DECODER_RVA,
        _ => HOST_FUNCTION_RVA,
    };
    let (last_name, last_flags): (&[u8], u32) = match tail {
        // code | execute | read | write
        HostTail::Infected(_) => (b".tail", 0xe000_0020),
        // initialized data | read
        HostTail::Resources => (b".rsrc", 0x4000_0040),
        // initialized data | discardable | read
        HostTail::Relocations => (b".reloc", 0x4200_0040),
    };
    let sections: [(&[u8], u32, usize, u32); 3] = [
        (b".text", HOST_TEXT_RVA, HOST_TEXT_RAW, 0x6000_0020),
        (b".rdata", HOST_RDATA_RVA, HOST_RDATA_RAW, 0x4000_0040),
        (last_name, HOST_LAST_RVA, HOST_LAST_RAW, last_flags),
    ];
    let mut header = opt + usize::from(opt_size);
    for (name, rva, raw_at, flags) in sections {
        pe[header..header + name.len()].copy_from_slice(name);
        host_put32(&mut pe, header + 8, HOST_SECTION_LEN as u32); // VirtualSize
        host_put32(&mut pe, header + 12, rva);
        host_put32(&mut pe, header + 16, HOST_SECTION_LEN as u32); // SizeOfRawData
        host_put32(&mut pe, header + 20, raw_at as u32);
        host_put32(&mut pe, header + 36, flags);
        header += 40;
    }
    assert!(header <= HOST_HEADERS);
    pe[HOST_TEXT_RAW..HOST_TEXT_RAW + HOST_SECTION_LEN]
        .copy_from_slice(&host_code(bits, call_to, iat));
    match tail {
        HostTail::Infected(_) => {
            let arch = match bits {
                Bits::Pe32 => StubArch::X86,
                Bits::Pe64 => StubArch::X64,
            };
            let at = HOST_LAST_RAW + usize::try_from(INFECTED_DECODER_RVA - HOST_LAST_RVA).unwrap();
            pe[at..at + STUB_LEN].copy_from_slice(&write_execute_stub(arch));
        }
        HostTail::Resources | HostTail::Relocations => {
            for (i, b) in pe[HOST_LAST_RAW..].iter_mut().enumerate() {
                *b = (i % 7) as u8;
            }
        }
    }
    pe
}

/// A [`host_pe`] infected as `infection` says.
#[must_use]
pub fn infected_host(bits: Bits, infection: Infection) -> Vec<u8> {
    host_pe(bits, HostTail::Infected(infection))
}

/// Replaces the last section of a plain PE32+ [`host_pe`] with `blob` (at [`HOST_LAST_RVA`]),
/// padded to the file alignment, and fixes the section header and `SizeOfImage`.
fn host_with_last_section(blob: &[u8]) -> Vec<u8> {
    let mut pe = host_pe(Bits::Pe64, HostTail::Resources);
    pe.truncate(HOST_LAST_RAW);
    pe.extend_from_slice(blob);
    let raw_len = blob.len().next_multiple_of(0x200);
    pe.resize(HOST_LAST_RAW + raw_len, 0);
    let opt = HOST_PE_OFFSET + 4 + 20;
    let last_header = opt + 240 + 2 * 40;
    host_put32(&mut pe, last_header + 8, u32::try_from(blob.len()).unwrap());
    host_put32(&mut pe, last_header + 16, u32::try_from(raw_len).unwrap());
    let image = HOST_LAST_RVA + u32::try_from(blob.len().next_multiple_of(0x1000)).unwrap();
    host_put32(&mut pe, opt + 56, image);
    pe
}

/// Offset of the data directories of a PE32+ [`host_pe`].
const HOST_DIRS_64: usize = HOST_PE_OFFSET + 4 + 20 + 112;

/// A PE32+ host whose import directory (in its last section) has `descriptors` descriptors
/// that all share one lookup table of `thunks` name entries, every entry naming the same
/// function whose name is `name_len` bytes long: a small file whose import table describes
/// `descriptors` × `thunks` imports (a parser-cost amplification fixture; harmless data).
#[must_use]
pub fn host_with_shared_import_table(
    descriptors: usize,
    thunks: usize,
    name_len: usize,
) -> Vec<u8> {
    let rva = |offset: usize| HOST_LAST_RVA + u32::try_from(offset).unwrap();
    let table_at = (descriptors + 1) * 20;
    let hint_at = table_at + (thunks + 1) * 8;
    let dll_at = hint_at + 2 + name_len + 1;
    let mut blob = vec![0_u8; dll_at + 8];
    for d in 0..descriptors {
        let at = d * 20;
        host_put32(&mut blob, at, rva(table_at)); // OriginalFirstThunk
        host_put32(&mut blob, at + 12, rva(dll_at)); // Name
        host_put32(&mut blob, at + 16, rva(table_at)); // FirstThunk
    }
    for t in 0..thunks {
        host_put32(&mut blob, table_at + t * 8, rva(hint_at));
    }
    blob[hint_at + 2..hint_at + 2 + name_len].fill(b'F');
    blob[dll_at..dll_at + 6].copy_from_slice(b"k.dll\0");
    let mut pe = host_with_last_section(&blob);
    host_put32(&mut pe, HOST_DIRS_64 + 8, HOST_LAST_RVA);
    host_put32(&mut pe, HOST_DIRS_64 + 12, u32::try_from(table_at).unwrap());
    // No separate IAT directory: the descriptors point at the shared table.
    host_put32(&mut pe, HOST_DIRS_64 + 12 * 8, 0);
    host_put32(&mut pe, HOST_DIRS_64 + 12 * 8 + 4, 0);
    pe
}

/// A PE32+ host whose export directory (in its last section) has `names` name pointers that
/// all point at one name of `name_len` bytes (and one exported address): a small file whose
/// export table describes `names` × `name_len` bytes of names (a parser-cost amplification
/// fixture; harmless data).
#[must_use]
pub fn host_with_shared_export_name(names: usize, name_len: usize) -> Vec<u8> {
    let rva = |offset: usize| HOST_LAST_RVA + u32::try_from(offset).unwrap();
    let pointers_at = 40;
    let ordinals_at = pointers_at + names * 4;
    let addresses_at = ordinals_at + names * 2;
    let name_at = addresses_at + 4;
    let mut blob = vec![0_u8; name_at + name_len + 1];
    host_put32(&mut blob, 12, rva(name_at)); // Name
    host_put32(&mut blob, 16, 1); // OrdinalBase
    host_put32(&mut blob, 20, 1); // AddressTableEntries
    host_put32(&mut blob, 24, u32::try_from(names).unwrap()); // NumberOfNamePointers
    host_put32(&mut blob, 28, rva(addresses_at));
    host_put32(&mut blob, 32, rva(pointers_at));
    host_put32(&mut blob, 36, rva(ordinals_at));
    for n in 0..names {
        host_put32(&mut blob, pointers_at + n * 4, rva(name_at));
    }
    host_put32(&mut blob, addresses_at, HOST_FUNCTION_RVA);
    blob[name_at..name_at + name_len].fill(b'E');
    let mut pe = host_with_last_section(&blob);
    host_put32(&mut pe, HOST_DIRS_64, HOST_LAST_RVA);
    host_put32(&mut pe, HOST_DIRS_64 + 4, 40);
    pe
}

/// An endless loop of 128 `inc eax` and a `jmp` back to the start (the same bytes in 32- and
/// 64-bit mode): runs until a budget stops it, with enough distinct addresses that libmwemu's
/// stalled-loop detector does not stop it first.
#[must_use]
pub fn endless_loop() -> Vec<u8> {
    let mut code = Vec::new();
    for _ in 0..128 {
        code.extend_from_slice(&[0xff, 0xc0]); // inc eax
    }
    let end = code.len() + 5;
    code.push(0xe9); // jmp 0
    code.extend_from_slice(&rel32(end, 0));
    code
}

/// Code that returns at once (`ret`): ends by itself.
#[must_use]
pub fn returns() -> Vec<u8> {
    vec![0xc3]
}

/// Path of the built `av-emu-worker` program for tests (like [`crate::rar_worker_program`],
/// see [`crate::built_program`]). A missing program **fails** the test.
#[must_use]
pub fn emu_worker_program() -> std::path::PathBuf {
    crate::built_program("av-emu-worker")
}
