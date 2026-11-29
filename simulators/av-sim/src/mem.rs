// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `mem-decrypt`: the Phase 6 memory-scanner simulator.
//!
//! The EICAR test string exists in this source and in the executable **only XOR-encrypted**
//! ([`CIPHERTEXT`] with [`KEY`]); it is decrypted byte by byte directly into two freshly allocated
//! pages — one private read/write page, and one private page that is switched to read/execute
//! after the copy (to trigger the "private executable memory" heuristic). The buffers are **never
//! executed**: no pointer into them is ever called or jumped to. On exit both are overwritten with
//! zeros (volatile writes) and released.
//!
//! Protocol on stdout (one line per stage; the test drives it over stdin):
//! 1. `mem-decrypt: pid=<pid> stage=encrypted` — then waits for a stdin line;
//! 2. `mem-decrypt: pid=<pid> stage=decrypted rw=0x<addr>+<len> rx=0x<addr>+<len>` — waits again;
//! 3. the buffers are wiped and freed; `run` returns the final line.
//!
//! Every wait ends after [`STAGE_TIMEOUT`] or when stdin closes, so the simulator never hangs.

use std::io::Write;
use std::time::Duration;

/// XOR key.
pub const KEY: [u8; 16] = [
    0x5A, 0xC3, 0x17, 0x8E, 0x21, 0x9F, 0x64, 0xB2, 0x3D, 0xE8, 0x71, 0x06, 0xAB, 0x4C, 0xF0, 0x95,
];

/// The 68-byte EICAR test string XOR-encrypted with [`KEY`] (repeating).
pub const CIPHERTEXT: [u8; 68] = [
    0x02, 0xF6, 0x58, 0xAF, 0x71, 0xBA, 0x24, 0xF3, 0x6D, 0xB3, 0x45, 0x5A, 0xFB, 0x16, 0xA8, 0xA0,
    0x6E, 0xEB, 0x47, 0xD0, 0x08, 0xA8, 0x27, 0xF1, 0x14, 0xDF, 0x0C, 0x22, 0xEE, 0x05, 0xB3, 0xD4,
    0x08, 0xEE, 0x44, 0xDA, 0x60, 0xD1, 0x20, 0xF3, 0x6F, 0xAC, 0x5C, 0x47, 0xE5, 0x18, 0xB9, 0xC3,
    0x13, 0x91, 0x42, 0xDD, 0x0C, 0xCB, 0x21, 0xE1, 0x69, 0xC5, 0x37, 0x4F, 0xE7, 0x09, 0xD1, 0xB1,
    0x12, 0xE8, 0x5F, 0xA4,
];

/// Size of each allocated buffer (one page).
pub const BUFFER_LEN: usize = 4096;
/// Longest wait for a stdin line per stage.
pub const STAGE_TIMEOUT: Duration = Duration::from_secs(120);

/// Decrypts the payload into the start of `out`; returns the number of bytes written (0 if `out`
/// is too small). No intermediate plaintext copy is made.
pub fn decrypt_into(out: &mut [u8]) -> usize {
    if out.len() < CIPHERTEXT.len() {
        return 0;
    }
    for ((dst, c), k) in out.iter_mut().zip(CIPHERTEXT).zip(KEY.iter().cycle()) {
        *dst = c ^ k;
    }
    CIPHERTEXT.len()
}

/// Runs the three stages. `wait` blocks until the driver asks for the next stage (or times out).
///
/// # Errors
/// Allocation, protection or output failures.
pub fn session(out: &mut dyn Write, wait: &mut dyn FnMut()) -> Result<String, String> {
    let pid = std::process::id();
    let io = |e: std::io::Error| format!("mem-decrypt: writing stdout: {e}");
    writeln!(out, "mem-decrypt: pid={pid} stage=encrypted").map_err(io)?;
    out.flush().map_err(io)?;
    wait();

    let mut rw = platform::Page::new(BUFFER_LEN)?;
    let mut rx = platform::Page::new(BUFFER_LEN)?;
    let n = decrypt_into(rw.bytes_mut());
    let m = decrypt_into(rx.bytes_mut());
    rx.make_read_execute()?;
    writeln!(
        out,
        "mem-decrypt: pid={pid} stage=decrypted rw={:#x}+{n} rx={:#x}+{m}",
        rw.address(),
        rx.address()
    )
    .map_err(io)?;
    out.flush().map_err(io)?;
    wait();

    rw.wipe_and_free()?;
    rx.wipe_and_free()?;
    Ok("mem-decrypt: both buffers wiped and freed (never executed)".to_owned())
}

/// Runs the simulator on the real stdin/stdout.
///
/// # Errors
/// See [`session`].
pub fn run_interactive() -> Result<String, String> {
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let mut line = String::new();
        while std::io::stdin().read_line(&mut line).is_ok_and(|n| n > 0) {
            line.clear();
            if tx.send(()).is_err() {
                break;
            }
        }
    });
    let mut wait = || {
        // A line, a closed stdin or the timeout all advance to the next stage.
        let _ = rx.recv_timeout(STAGE_TIMEOUT);
    };
    session(&mut std::io::stdout().lock(), &mut wait)
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;

    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_PROTECTION_FLAGS,
        PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualProtect,
    };

    /// A private committed allocation owned by this value.
    #[derive(Debug)]
    pub(super) struct Page {
        ptr: *mut u8,
        len: usize,
        writable: bool,
    }

    impl Page {
        pub(super) fn new(len: usize) -> Result<Self, String> {
            // SAFETY: a fresh private allocation chosen by the system; no existing memory is
            // affected. The result is checked for null.
            let ptr = unsafe {
                VirtualAlloc(
                    std::ptr::null(),
                    len,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_READWRITE,
                )
            };
            if ptr.is_null() {
                return Err("mem-decrypt: VirtualAlloc failed".to_owned());
            }
            Ok(Self {
                ptr: ptr.cast::<u8>(),
                len,
                writable: true,
            })
        }

        pub(super) fn address(&self) -> usize {
            self.ptr as usize
        }

        pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
            if !self.writable {
                return &mut [];
            }
            // SAFETY: `ptr` points to `len` committed read/write bytes owned exclusively by this
            // value; the borrow of `self` prevents aliasing.
            unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
        }

        fn protect(&mut self, prot: PAGE_PROTECTION_FLAGS) -> Result<(), String> {
            let mut old: PAGE_PROTECTION_FLAGS = 0;
            // SAFETY: the range is exactly this value's own allocation; `old` is a valid out
            // pointer.
            let ok =
                unsafe { VirtualProtect(self.ptr.cast::<c_void>(), self.len, prot, &raw mut old) };
            if ok == 0 {
                return Err("mem-decrypt: VirtualProtect failed".to_owned());
            }
            self.writable = prot == PAGE_READWRITE;
            Ok(())
        }

        pub(super) fn make_read_execute(&mut self) -> Result<(), String> {
            self.protect(PAGE_EXECUTE_READ)
        }

        pub(super) fn wipe_and_free(mut self) -> Result<(), String> {
            self.release()
        }

        /// Wipes and frees the allocation once; later calls do nothing. The allocation is freed
        /// even if it cannot be made writable for the wipe (freeing removes the plaintext too).
        fn release(&mut self) -> Result<(), String> {
            if self.ptr.is_null() {
                return Ok(());
            }
            let writable = if self.writable {
                Ok(())
            } else {
                self.protect(PAGE_READWRITE)
            };
            if writable.is_ok() {
                for i in 0..self.len {
                    // SAFETY: `i < len` and the page is read/write (ensured above).
                    unsafe { self.ptr.add(i).write_volatile(0) };
                }
            }
            // SAFETY: releases this value's own allocation (size 0 with MEM_RELEASE as required);
            // the pointer is cleared right after, so it is never used or freed again.
            let ok = unsafe { VirtualFree(self.ptr.cast::<c_void>(), 0, MEM_RELEASE) };
            self.ptr = std::ptr::null_mut();
            self.writable = false;
            writable?;
            if ok == 0 {
                return Err("mem-decrypt: VirtualFree failed".to_owned());
            }
            Ok(())
        }
    }

    impl Drop for Page {
        /// Error paths never leave the decrypted test string mapped.
        fn drop(&mut self) {
            let _ = self.release();
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::ffi::c_void;

    use rustix::mm::{MapFlags, MprotectFlags, ProtFlags, mmap_anonymous, mprotect, munmap};

    /// A private anonymous mapping owned by this value.
    #[derive(Debug)]
    pub(super) struct Page {
        ptr: *mut u8,
        len: usize,
        writable: bool,
    }

    impl Page {
        pub(super) fn new(len: usize) -> Result<Self, String> {
            // SAFETY: a fresh private anonymous mapping at an address chosen by the kernel; no
            // existing memory is affected. Errors are returned, never a dangling pointer.
            let ptr = unsafe {
                mmap_anonymous(
                    std::ptr::null_mut(),
                    len,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::PRIVATE,
                )
            }
            .map_err(|e| format!("mem-decrypt: mmap failed: {e}"))?;
            Ok(Self {
                ptr: ptr.cast::<u8>(),
                len,
                writable: true,
            })
        }

        pub(super) fn address(&self) -> usize {
            self.ptr as usize
        }

        pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
            if !self.writable {
                return &mut [];
            }
            // SAFETY: `ptr` points to `len` mapped read/write bytes owned exclusively by this
            // value; the borrow of `self` prevents aliasing.
            unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
        }

        fn protect(&mut self, flags: MprotectFlags, writable: bool) -> Result<(), String> {
            // SAFETY: the range is exactly this value's own mapping.
            unsafe { mprotect(self.ptr.cast::<c_void>(), self.len, flags) }
                .map_err(|e| format!("mem-decrypt: mprotect failed: {e}"))?;
            self.writable = writable;
            Ok(())
        }

        pub(super) fn make_read_execute(&mut self) -> Result<(), String> {
            self.protect(MprotectFlags::READ | MprotectFlags::EXEC, false)
        }

        pub(super) fn wipe_and_free(mut self) -> Result<(), String> {
            self.release()
        }

        /// Wipes and unmaps the mapping once; later calls do nothing. The mapping is removed
        /// even if it cannot be made writable for the wipe (unmapping removes the plaintext too).
        fn release(&mut self) -> Result<(), String> {
            if self.ptr.is_null() {
                return Ok(());
            }
            let writable = if self.writable {
                Ok(())
            } else {
                self.protect(MprotectFlags::READ | MprotectFlags::WRITE, true)
            };
            if writable.is_ok() {
                for i in 0..self.len {
                    // SAFETY: `i < len` and the mapping is read/write (ensured above).
                    unsafe { self.ptr.add(i).write_volatile(0) };
                }
            }
            // SAFETY: unmaps exactly this value's own mapping; the pointer is cleared right
            // after, so it is never used or unmapped again.
            let unmapped = unsafe { munmap(self.ptr.cast::<c_void>(), self.len) }
                .map_err(|e| format!("mem-decrypt: munmap failed: {e}"));
            self.ptr = std::ptr::null_mut();
            self.writable = false;
            writable?;
            unmapped
        }
    }

    impl Drop for Page {
        /// Error paths never leave the decrypted test string mapped.
        fn drop(&mut self) {
            let _ = self.release();
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    /// Unsupported platform placeholder.
    #[derive(Debug)]
    pub(super) struct Page;

    impl Page {
        pub(super) fn new(_len: usize) -> Result<Self, String> {
            Err("mem-decrypt: Windows and Linux only".to_owned())
        }
        pub(super) fn address(&self) -> usize {
            0
        }
        pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
            &mut []
        }
        pub(super) fn make_read_execute(&mut self) -> Result<(), String> {
            Ok(())
        }
        pub(super) fn wipe_and_free(self) -> Result<(), String> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ciphertext_decrypts_to_eicar_and_is_not_plaintext() {
        let mut buf = [0u8; 80];
        assert_eq!(decrypt_into(&mut buf), 68);
        assert_eq!(&buf[..68], av_testkit::eicar().as_slice());
        assert_eq!(&buf[68..], &[0u8; 12]);
        assert_eq!(decrypt_into(&mut [0u8; 67]), 0);
        // No 8-byte window of the plaintext appears in the stored ciphertext.
        let e = av_testkit::eicar();
        assert!(!e.windows(8).any(|w| CIPHERTEXT.windows(8).any(|c| c == w)));
    }

    #[test]
    fn mem_decrypt_requires_the_vm_flag_and_a_dir() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(crate::parse_args(a(&["mem-decrypt", "--dir", "x"])).is_err());
        assert!(crate::parse_args(a(&["mem-decrypt", "--i-am-in-a-vm"])).is_err());
        let inv = crate::parse_args(a(&["mem-decrypt", "--i-am-in-a-vm", "--dir", "x"])).unwrap();
        assert_eq!(inv.command, crate::Command::MemDecrypt);
        assert!(!crate::Command::ALL.contains(&crate::Command::MemDecrypt));
    }

    #[test]
    fn session_runs_all_stages() {
        let mut out = Vec::new();
        let mut waits = 0;
        let r = session(&mut out, &mut || waits += 1).unwrap();
        assert_eq!(waits, 2);
        assert!(r.contains("wiped and freed"));
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].ends_with("stage=encrypted"));
        assert!(lines[1].contains("stage=decrypted rw=0x") && lines[1].contains("+68"));
    }
}
