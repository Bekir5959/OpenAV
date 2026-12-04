// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Shared Win32 plumbing for the sensors: wide strings, stop-aware overlapped I/O and
//! `DeviceIoControl` wrappers.
//!
//! All FFI buffers are owned by the caller as `&mut [u64]` / `&mut [u32]` slices so that their
//! alignment is guaranteed and their length is passed explicitly; results are copied out as
//! bytes and handed to the platform-neutral, bounds-checked parsers.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::ReadDirectoryChangesW;
use windows_sys::Win32::System::IO::{
    CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

/// `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`: a sensor must never block other
/// programs from using, renaming or deleting what it observes.
pub(crate) const SHARE_ALL: u32 = 0x7;

/// NUL-terminated UTF-16 copy of `s`. An interior NUL would silently truncate the string at the
/// API boundary, so it is rejected.
pub(crate) fn to_wide_nul(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = s.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains NUL",
        ));
    }
    wide.push(0);
    Ok(wide)
}

/// Whether `e` carries the given Win32 error code.
pub(crate) fn is_os_error(e: &io::Error, code: u32) -> bool {
    e.raw_os_error()
        .is_some_and(|raw| u32::try_from(raw).is_ok_and(|raw| raw == code))
}

/// Byte length of a buffer as the `u32` the Win32 APIs take. Buffers in this crate are at most
/// a few hundred KiB; anything larger is clamped (the API then simply uses less of it).
fn byte_len_u32<T>(buf: &[T]) -> u32 {
    u32::try_from(size_of_val(buf)).unwrap_or(u32::MAX)
}

/// Size of an input structure as `u32`.
fn size_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

/// Copies the first `n` bytes of a word buffer filled by the kernel into `out`.
pub(crate) fn copy_bytes_u64(words: &[u64], n: usize, out: &mut Vec<u8>) {
    out.clear();
    out.extend(words.iter().flat_map(|w| w.to_ne_bytes()).take(n));
}

/// Copies the first `n` bytes of a DWORD buffer filled by the kernel into `out`.
pub(crate) fn copy_bytes_u32(words: &[u32], n: usize, out: &mut Vec<u8>) {
    out.clear();
    out.extend(words.iter().flat_map(|w| w.to_ne_bytes()).take(n));
}

/// How an overlapped operation ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Completion {
    /// The operation completed and transferred this many bytes.
    Done(usize),
    /// The stop flag was raised; the operation was cancelled and has fully terminated.
    Stopped,
}

/// One reusable overlapped-I/O slot: an event and an `OVERLAPPED` block.
///
/// Every operation started through this type is **finished before the method returns** — either
/// completed, failed, or cancelled *and drained* — so the kernel never writes to the
/// `OVERLAPPED` block or to a caller's buffer after the borrow that lent it has ended.
pub(crate) struct OverlappedIo {
    /// Manual-reset event signalled by the kernel when the operation completes.
    event: OwnedHandle,
    overlapped: OVERLAPPED,
}

impl std::fmt::Debug for OverlappedIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OverlappedIo").finish_non_exhaustive()
    }
}

impl OverlappedIo {
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: all pointer arguments are null, which CreateEventW documents as "default
        // security, unnamed"; manual reset = TRUE, initial state = non-signalled.
        let raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a valid event handle that we exclusively own (just created, checked
        // for null); OwnedHandle closes it exactly once.
        let event = unsafe { OwnedHandle::from_raw_handle(raw) };
        Ok(Self {
            event,
            overlapped: OVERLAPPED::default(),
        })
    }

    /// Starts an operation with `start` and waits for it, polling `stop` every `poll`.
    ///
    /// `start` receives the `OVERLAPPED` pointer to pass to the API and returns the API's BOOL.
    /// Any buffer `start` hands to the kernel must stay valid until this function returns; this
    /// function guarantees the operation has terminated by then (see the type documentation).
    fn run(
        &mut self,
        file: &File,
        stop: &AtomicBool,
        poll: Duration,
        start: impl FnOnce(*mut OVERLAPPED) -> i32,
        started: &mut dyn FnMut(),
    ) -> io::Result<Completion> {
        self.overlapped = OVERLAPPED::default();
        self.overlapped.hEvent = self.event.as_raw_handle();
        let overlapped: *mut OVERLAPPED = &raw mut self.overlapped;

        if start(overlapped) == 0 {
            let e = io::Error::last_os_error();
            if !is_os_error(&e, ERROR_IO_PENDING) {
                // The operation was not started: nothing is pending.
                return Err(e);
            }
        }
        started();
        // From here on an operation is (or was) in flight; every path below ends in `finish`,
        // which only returns once the kernel is done with `overlapped` and the buffers.
        let poll_ms = u32::try_from(poll.as_millis()).unwrap_or(u32::MAX).max(1);
        loop {
            // SAFETY: the event handle is owned by `self` and valid for the call.
            let wait = unsafe { WaitForSingleObject(self.event.as_raw_handle(), poll_ms) };
            match wait {
                WAIT_OBJECT_0 => return self.finish(file, false).map(Completion::Done),
                WAIT_TIMEOUT if !stop.load(Ordering::Relaxed) => {}
                WAIT_TIMEOUT => {
                    self.cancel(file);
                    return match self.finish(file, true) {
                        // Completed just before the cancel: do not lose the data.
                        Ok(n) => Ok(Completion::Done(n)),
                        Err(e) if is_os_error(&e, ERROR_OPERATION_ABORTED) => {
                            Ok(Completion::Stopped)
                        }
                        Err(e) => Err(e),
                    };
                }
                _ => {
                    let e = io::Error::last_os_error();
                    self.cancel(file);
                    // Drain the operation; its own result no longer matters.
                    let _ = self.finish(file, true);
                    return Err(e);
                }
            }
        }
    }

    /// Requests cancellation of the in-flight operation. Failure (`ERROR_NOT_FOUND`: already
    /// completed) is fine — `finish(wait = true)` observes the final state either way.
    fn cancel(&self, file: &File) {
        // SAFETY: `file` is a live handle and `self.overlapped` is the block the operation was
        // started with; CancelIoEx only reads it to identify the operation.
        unsafe {
            CancelIoEx(file.as_raw_handle(), &raw const self.overlapped);
        }
    }

    /// Collects the result of the operation; with `wait` it blocks until the operation has
    /// terminated (used after a cancel).
    fn finish(&mut self, file: &File, wait: bool) -> io::Result<usize> {
        let mut transferred = 0u32;
        // SAFETY: `file` is the handle the operation was started on, `self.overlapped` is its
        // OVERLAPPED block and `transferred` is a valid out-pointer for the call.
        let ok = unsafe {
            GetOverlappedResult(
                file.as_raw_handle(),
                &raw const self.overlapped,
                &raw mut transferred,
                i32::from(wait),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(usize::try_from(transferred).unwrap_or(usize::MAX))
    }

    /// `DeviceIoControl` on a handle opened with `FILE_FLAG_OVERLAPPED`. Returns the number of
    /// bytes written to `output` (never more than its byte length).
    pub(crate) fn ioctl<I: Copy>(
        &mut self,
        file: &File,
        code: u32,
        input: Option<&I>,
        output: &mut [u64],
        stop: &AtomicBool,
        poll: Duration,
    ) -> io::Result<Completion> {
        let (in_ptr, in_len) = input_parts(input);
        let out_len = byte_len_u32(output);
        let out_cap = size_of_val(output);
        let out_ptr = output.as_mut_ptr().cast::<c_void>();
        let done = self.run(
            file,
            stop,
            poll,
            |overlapped| {
                // SAFETY: `file` is a live handle. `in_ptr`/`in_len` describe the caller's `&I`
                // (or null/0); `out_ptr`/`out_len` describe the caller's exclusively borrowed,
                // 8-byte aligned `output` slice. Both borrows outlive `run`, which does not return
                // before the operation has terminated. lpBytesReturned must be null for overlapped
                // calls; `overlapped` is the live block owned by `self`.
                unsafe {
                    DeviceIoControl(
                        file.as_raw_handle(),
                        code,
                        in_ptr,
                        in_len,
                        out_ptr,
                        out_len,
                        std::ptr::null_mut(),
                        overlapped,
                    )
                }
            },
            &mut || {},
        )?;
        Ok(clamp(done, out_cap))
    }

    /// `ReadDirectoryChangesW` on a directory handle opened with `FILE_FLAG_OVERLAPPED`.
    /// `Done(0)` means the kernel's buffer overflowed and the changes were lost. `started` runs
    /// once the request is in flight (the kernel queues changes on the handle from then on).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn read_dir_changes(
        &mut self,
        dir: &File,
        output: &mut [u32],
        subtree: bool,
        filter: u32,
        stop: &AtomicBool,
        poll: Duration,
        started: &mut dyn FnMut(),
    ) -> io::Result<Completion> {
        let out_len = byte_len_u32(output);
        let out_cap = size_of_val(output);
        let out_ptr = output.as_mut_ptr().cast::<c_void>();
        let done = self.run(
            dir,
            stop,
            poll,
            |overlapped| {
                // SAFETY: `dir` is a live directory handle. `out_ptr`/`out_len` describe the
                // caller's exclusively borrowed, DWORD-aligned `output` slice, which outlives `run`
                // (and `run` does not return before the operation has terminated). lpBytesReturned
                // is unused for overlapped calls; no completion routine is installed.
                unsafe {
                    ReadDirectoryChangesW(
                        dir.as_raw_handle(),
                        out_ptr,
                        out_len,
                        i32::from(subtree),
                        filter,
                        std::ptr::null_mut(),
                        overlapped,
                        None,
                    )
                }
            },
            started,
        )?;
        Ok(clamp(done, out_cap))
    }
}

/// Never report more bytes than the buffer holds, whatever the driver claims.
fn clamp(done: Completion, cap: usize) -> Completion {
    match done {
        Completion::Done(n) => Completion::Done(n.min(cap)),
        Completion::Stopped => Completion::Stopped,
    }
}

fn input_parts<I: Copy>(input: Option<&I>) -> (*const c_void, u32) {
    match input {
        Some(i) => (std::ptr::from_ref(i).cast::<c_void>(), size_u32::<I>()),
        None => (std::ptr::null(), 0),
    }
}

/// Synchronous `DeviceIoControl` on a handle opened *without* `FILE_FLAG_OVERLAPPED`. Returns
/// the number of bytes written to `output`.
pub(crate) fn ioctl_sync<I: Copy>(
    file: &File,
    code: u32,
    input: Option<&I>,
    output: &mut [u64],
) -> io::Result<usize> {
    let (in_ptr, in_len) = input_parts(input);
    let mut returned = 0u32;
    // SAFETY: `file` is a live, non-overlapped handle, so the call completes before it returns.
    // `in_ptr`/`in_len` describe the caller's `&I` (or null/0); the output pointer and length
    // describe the caller's exclusively borrowed `output` slice; `returned` is a valid
    // out-pointer; lpOverlapped is null for a synchronous handle.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            code,
            in_ptr,
            in_len,
            output.as_mut_ptr().cast::<c_void>(),
            byte_len_u32(output),
            &raw mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(usize::try_from(returned)
        .unwrap_or(usize::MAX)
        .min(size_of_val(output)))
}

/// Sleeps for `total`, waking early when `stop` is raised. Returns `true` when stopped.
pub(crate) fn sleep_unless_stopped(stop: &AtomicBool, total: Duration) -> bool {
    const STEP: Duration = Duration::from_millis(50);
    let mut left = total;
    while !left.is_zero() {
        if stop.load(Ordering::Relaxed) {
            return true;
        }
        let step = left.min(STEP);
        std::thread::sleep(step);
        left = left.saturating_sub(step);
    }
    stop.load(Ordering::Relaxed)
}
