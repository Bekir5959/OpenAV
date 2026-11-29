// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Synthetic write → execute stubs for the emulator tests (Phase 6.5, D-109).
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

/// Path of the built `av-emu-worker` program for tests (like [`crate::rar_worker_program`]):
/// `target/<profile>/av-emu-worker`. A missing program **fails** the test.
#[must_use]
pub fn emu_worker_program() -> std::path::PathBuf {
    let exe = std::env::current_exe().expect("path of the test binary");
    let profile_dir = exe
        .parent()
        .and_then(std::path::Path::parent)
        .expect("test binaries live in target/<profile>/deps");
    let path = profile_dir.join(format!("av-emu-worker{}", std::env::consts::EXE_SUFFIX));
    assert!(
        path.is_file(),
        "the emulator worker program {} is missing: build it with `cargo build -p av-emu-worker` \
         (`cargo test --workspace` does)",
        path.display()
    );
    path
}
