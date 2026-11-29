// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Keeps the protocol pipes away from libmwemu (D-98 (a), D-107).
//!
//! libmwemu 1.0.2 still has unconditional `println!`/`eprintln!` calls and an interactive
//! console that reads standard input. Before anything else the program duplicates its standard
//! input and output into private handles that only the protocol uses, then points the process's
//! own standard input, output and error at the null device. Whatever the emulator prints goes
//! nowhere and can neither leak nor corrupt a frame, and nothing it reads can consume protocol
//! bytes.

use std::fs::File;
use std::io::{self, Write};

/// The private protocol pipes (the former standard input and output).
#[derive(Debug)]
pub struct ProtocolPipes {
    /// Frames from the client.
    pub input: File,
    /// Frames to the client.
    pub output: File,
}

/// Duplicates standard input/output for the protocol and redirects the process's standard
/// input, output and error to the null device. Call once, before any emulation.
///
/// # Errors
/// When a handle cannot be duplicated or redirected; the program must then not speak the
/// protocol at all (the client reports a failed handshake).
pub fn isolate() -> io::Result<ProtocolPipes> {
    // Anything buffered so far belongs to the old standard output; there should be nothing.
    io::stdout().flush()?;
    let pipes = duplicate()?;
    redirect_to_null()?;
    Ok(pipes)
}

#[cfg(unix)]
fn duplicate() -> io::Result<ProtocolPipes> {
    use std::os::fd::AsFd;
    let input = io::stdin().as_fd().try_clone_to_owned()?;
    let output = io::stdout().as_fd().try_clone_to_owned()?;
    Ok(ProtocolPipes {
        input: File::from(input),
        output: File::from(output),
    })
}

#[cfg(unix)]
fn redirect_to_null() -> io::Result<()> {
    let null = File::options().read(true).write(true).open("/dev/null")?;
    rustix::stdio::dup2_stdin(&null)?;
    rustix::stdio::dup2_stdout(&null)?;
    rustix::stdio::dup2_stderr(&null)?;
    Ok(())
}

#[cfg(windows)]
fn duplicate() -> io::Result<ProtocolPipes> {
    use std::os::windows::io::AsHandle;
    let input = io::stdin().as_handle().try_clone_to_owned()?;
    let output = io::stdout().as_handle().try_clone_to_owned()?;
    Ok(ProtocolPipes {
        input: File::from(input),
        output: File::from(output),
    })
}

#[cfg(windows)]
fn redirect_to_null() -> io::Result<()> {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{
        STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
    };
    let handles: [STD_HANDLE; 3] = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];
    for which in handles {
        let null = File::options().read(true).write(true).open("NUL")?;
        // The standard handle keeps this NUL handle for the life of the process.
        let raw = null.into_raw_handle();
        // SAFETY: `raw` is a valid, open file handle owned by nobody else from here on (it was
        // released from its `File` above); `SetStdHandle` only stores it. The previous standard
        // handle is not closed: the protocol uses its duplicate.
        if unsafe { SetStdHandle(which, raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
