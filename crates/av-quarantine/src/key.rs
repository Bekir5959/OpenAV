// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The store master key and how it is kept on disk.
//!
//! The master key is 32 random bytes from the OS CSPRNG. It is never used to encrypt directly:
//! every item gets its own key derived with HKDF-SHA256 (see [`crate::format`]). In memory it
//! lives in a [`Zeroizing`] buffer and is wiped on drop.
//!
//! On disk (`<root>/store.key`):
//!
//! * **Unix:** the raw 32 bytes in a file created with mode `0600`; a key file with another
//!   owner or with group/other permission bits is refused when the store is opened.
//! * **Windows:** a short magic followed by the key wrapped with DPAPI (`CryptProtectData`,
//!   `CRYPTPROTECT_LOCAL_MACHINE`). Machine scope means the wrapped key can only be unwrapped
//!   on the same Windows installation: copying the store directory (or imaging the disk without
//!   the system's DPAPI secrets) does not yield the samples. It does **not** protect against a
//!   local administrator, or indeed any process on the machine that can read the file — machine
//!   scope is deliberately not tied to a user so that the future service and the CLI can share
//!   a store. Who can read the file is restricted by the owner-only DACL the store puts on its
//!   directory and key file at creation (current user, SYSTEM, Administrators); service-owned
//!   ACLs follow in Phase 9.
//!
//! In both cases the purpose of the encryption is neutralisation and integrity, not secrecy
//! from the machine's administrator.

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::format::KEY_LEN;

/// The master key, wiped from memory when dropped.
pub(crate) type MasterKey = Zeroizing<[u8; KEY_LEN]>;

/// Upper bound for the key file (a DPAPI blob for 32 bytes is a few hundred bytes).
pub(crate) const MAX_KEY_FILE_LEN: u64 = 16 * 1024;

/// Marks a DPAPI-wrapped key file and its format version.
#[cfg(any(windows, test))]
const DPAPI_MAGIC: &[u8] = b"AVQK-DPAPI-1\n";

fn from_raw(bytes: &[u8]) -> Result<MasterKey> {
    let key: [u8; KEY_LEN] = bytes
        .try_into()
        .map_err(|_| Error::Key("key has the wrong size"))?;
    Ok(Zeroizing::new(key))
}

/// The bytes to store in the key file.
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // same signature as the Windows version, which can fail
pub(crate) fn encode(key: &MasterKey) -> Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(key.to_vec()))
}

/// Recovers the master key from the key file's content.
#[cfg(unix)]
pub(crate) fn decode(file: &[u8]) -> Result<MasterKey> {
    from_raw(file)
}

/// The bytes to store in the key file: magic + DPAPI blob (machine scope).
#[cfg(windows)]
pub(crate) fn encode(key: &MasterKey) -> Result<Zeroizing<Vec<u8>>> {
    let blob = dpapi::protect(key.as_slice())
        .map_err(|e| Error::Io(std::io::Error::new(e.kind(), format!("DPAPI protect: {e}"))))?;
    let mut out = DPAPI_MAGIC.to_vec();
    out.extend_from_slice(&blob);
    Ok(Zeroizing::new(out))
}

/// Recovers the master key from the key file's content (magic + DPAPI blob).
#[cfg(windows)]
pub(crate) fn decode(file: &[u8]) -> Result<MasterKey> {
    let blob = file
        .strip_prefix(DPAPI_MAGIC)
        .ok_or(Error::Key("not a DPAPI-wrapped key file"))?;
    let plain = dpapi::unprotect(blob).map_err(|_| {
        Error::Key("DPAPI could not unwrap the key (damaged, or wrapped on another machine)")
    })?;
    from_raw(plain.as_slice())
}

/// DPAPI wrappers. The only `unsafe` code in this crate.
///
/// FFI rules (CLAUDE.md §5): input blobs borrow Rust slices with explicit lengths and are only
/// read by the API; the output blob is allocated by the OS with `LocalAlloc` and owned by
/// [`dpapi::OutBlob`], which wipes and `LocalFree`s it exactly once; null output pointers are
/// checked; both calls' return values are checked; `CRYPTPROTECT_UI_FORBIDDEN` guarantees no
/// prompt (and no callback), so nothing can unwind across the boundary.
#[cfg(windows)]
#[allow(unsafe_code)]
mod dpapi {
    use std::io;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
        CryptProtectData, CryptUnprotectData,
    };
    use zeroize::Zeroizing;

    /// Additional entropy mixed into the wrapping: domain separation from other DPAPI users on
    /// the machine (not a secret).
    const ENTROPY: &[u8] = b"av-quarantine v1 master key";

    /// A blob returned by DPAPI. Wiped and released on drop.
    struct OutBlob(CRYPT_INTEGER_BLOB);

    impl OutBlob {
        fn empty() -> Self {
            Self(CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            })
        }

        fn len(&self) -> usize {
            usize::try_from(self.0.cbData).unwrap_or(0)
        }

        fn as_slice(&self) -> &[u8] {
            if self.0.pbData.is_null() {
                return &[];
            }
            // SAFETY: after a successful DPAPI call `pbData` points to `cbData` initialized
            // bytes allocated by the OS; they stay valid and unaliased until `drop` frees them,
            // and the returned slice borrows `self`.
            unsafe { std::slice::from_raw_parts(self.0.pbData, self.len()) }
        }
    }

    impl Drop for OutBlob {
        fn drop(&mut self) {
            if self.0.pbData.is_null() {
                return;
            }
            // SAFETY: `pbData` points to `cbData` writable bytes owned by this value (see
            // `as_slice`); nothing else references them once we are being dropped.
            unsafe { std::ptr::write_bytes(self.0.pbData, 0, self.len()) };
            // SAFETY: the buffer was allocated by DPAPI with LocalAlloc, as documented for
            // CryptProtectData/CryptUnprotectData, and is freed exactly once, here. LocalFree
            // returns null on success; a failure cannot be handled in a destructor and would
            // only leak the (already wiped) buffer.
            unsafe { LocalFree(self.0.pbData.cast()) };
        }
    }

    /// A read-only view of a Rust slice as the blob structure the API takes.
    fn in_blob(data: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
        let len = u32::try_from(data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "blob too large"))?;
        Ok(CRYPT_INTEGER_BLOB {
            cbData: len,
            // The API declares the pointer mutable but only reads input blobs.
            pbData: data.as_ptr().cast_mut(),
        })
    }

    /// Wraps `plain` with the machine's DPAPI key.
    pub(super) fn protect(plain: &[u8]) -> io::Result<Vec<u8>> {
        let input = in_blob(plain)?;
        let entropy = in_blob(ENTROPY)?;
        let mut out = OutBlob::empty();
        // SAFETY: `input` and `entropy` point to live slices with their exact lengths and are
        // only read; the description, reserved and prompt parameters are optional and null;
        // `out.0` is a valid, writable blob structure that receives an OS-allocated buffer,
        // which `OutBlob` then owns.
        let ok = unsafe {
            CryptProtectData(
                &raw const input,
                std::ptr::null(),
                &raw const entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out.0,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if out.0.pbData.is_null() {
            return Err(io::Error::other("DPAPI returned no data"));
        }
        Ok(out.as_slice().to_vec())
    }

    /// Unwraps a blob produced by [`protect`] on this machine. Fails for a modified blob (DPAPI
    /// blobs are integrity protected) or one from another machine.
    pub(super) fn unprotect(blob: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let input = in_blob(blob)?;
        let entropy = in_blob(ENTROPY)?;
        let mut out = OutBlob::empty();
        // SAFETY: as in `protect`; the optional description output pointer is null, so no
        // second buffer is allocated.
        let ok = unsafe {
            CryptUnprotectData(
                &raw const input,
                std::ptr::null_mut(),
                &raw const entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &raw mut out.0,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        if out.0.pbData.is_null() {
            return Err(io::Error::other("DPAPI returned no data"));
        }
        Ok(Zeroizing::new(out.as_slice().to_vec()))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn round_trip_and_tamper_detection() {
            let wrapped = protect(b"0123456789abcdef0123456789abcdef").unwrap();
            assert!(!wrapped.windows(16).any(|w| w == b"0123456789abcdef"));
            assert_eq!(
                unprotect(&wrapped).unwrap().as_slice(),
                b"0123456789abcdef0123456789abcdef"
            );
            let mut bad = wrapped.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(unprotect(&bad).is_err());
            assert!(unprotect(b"").is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_file_round_trip() {
        let key: MasterKey = Zeroizing::new([0x11; KEY_LEN]);
        let file = encode(&key).unwrap();
        assert_eq!(*decode(&file).unwrap(), *key);
        #[cfg(unix)]
        assert_eq!(file.len(), KEY_LEN);
        #[cfg(windows)]
        {
            assert!(file.starts_with(DPAPI_MAGIC));
            assert!(!file.windows(KEY_LEN).any(|w| w == key.as_slice()));
        }
    }

    #[test]
    fn malformed_key_files_are_rejected() {
        for bad in [&b""[..], &[1u8; 31], &[1u8; 33], DPAPI_MAGIC] {
            assert!(matches!(decode(bad), Err(Error::Key(_))), "{bad:?}");
        }
    }
}
