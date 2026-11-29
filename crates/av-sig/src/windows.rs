// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Windows adapter: the trust decision of the operating system.
//!
//! `WinVerifyTrust` evaluates the embedded signature; when the file has none, the system catalog
//! database is searched for the file's hash and the catalog is verified instead. No UI, no
//! network: revocation is not checked and URL retrieval is cache-only, so a scan never waits on
//! the network (docs/PHASE1_PLAN.md §2.3).
//!
//! FFI rules followed here (CLAUDE.md §5): every handle/context is owned by an RAII guard, every
//! pointer returned by the OS is null-checked, buffer lengths are passed explicitly, and every
//! return code is checked. No callbacks are registered and nothing is exported, so no panic can
//! cross the FFI boundary.

use std::ffi::c_void;
use std::fs::File;
use std::marker::PhantomData;
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    E_INVALIDARG, GetLastError, HANDLE, INVALID_HANDLE_VALUE, TRUST_E_NOSIGNATURE,
    TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows_sys::Win32::Security::Cryptography::{
    CERT_CHAIN_CONTEXT, CERT_CHAIN_POLICY_MICROSOFT_ROOT, CERT_CHAIN_POLICY_PARA,
    CERT_CHAIN_POLICY_STATUS, CERT_CONTEXT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
    CertVerifyCertificateChainPolicy, MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
};
use windows_sys::Win32::Security::WinTrust::{
    CRYPT_PROVIDER_CERT, CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2,
    WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};

use crate::signals::OsTrust;

/// Trust decision of the operating system for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustResult {
    /// The OS verified an embedded or catalog signature.
    Signed {
        /// Display name of the signer certificate, if it could be read.
        signer: Option<String>,
        /// The signature comes from the system catalog database, not from the file itself.
        catalog: bool,
        /// The signer chain ends in a Microsoft root (`CERT_CHAIN_POLICY_MICROSOFT_ROOT`).
        ///
        /// Note that Microsoft also signs third-party code under these roots (WHQL drivers,
        /// Store components); this is "vouched for by Microsoft", not "written by Microsoft".
        microsoft_root: bool,
    },
    /// No embedded signature and no (verifiable) catalog entry.
    Unsigned,
    /// An embedded signature exists but the OS rejected it.
    Invalid {
        /// The `WinVerifyTrust` status (an `HRESULT`), e.g. `TRUST_E_BAD_DIGEST`.
        hresult: i32,
    },
    /// The OS check itself failed (not a trust verdict); see [`crate::OsTrust::Error`].
    Error {
        /// The failing status (an `HRESULT`).
        hresult: i32,
    },
}

impl From<&TrustResult> for OsTrust {
    fn from(result: &TrustResult) -> Self {
        match result {
            TrustResult::Signed {
                signer,
                catalog,
                microsoft_root,
            } => Self::Signed {
                signer: signer.clone(),
                catalog: *catalog,
                microsoft_root: *microsoft_root,
            },
            TrustResult::Unsigned => Self::Unsigned,
            TrustResult::Invalid { hresult } => Self::Invalid { hresult: *hresult },
            TrustResult::Error { hresult } => Self::Error { hresult: *hresult },
        }
    }
}

impl From<TrustResult> for OsTrust {
    fn from(result: TrustResult) -> Self {
        Self::from(&result)
    }
}

/// Asks Windows whether `file` carries a valid Authenticode signature (embedded, or through the
/// system catalog database).
///
/// `file` is the handle that is verified (it must be readable; its file position may be moved);
/// `path` is only passed along so that Windows can pick the subject interface package by file
/// extension and name the catalog member — the content is always read through the handle, so the
/// result describes the same object the caller scans.
///
/// Policy: `WINTRUST_ACTION_GENERIC_VERIFY_V2`, no UI, no revocation check, cache-only URL
/// retrieval. Never panics. Non-trust failures (bad path, access denied, catalog machinery
/// errors) are reported as [`TrustResult::Error`], never as "unsigned" or "invalid".
#[must_use]
pub fn verify_os(file: &File, path: &Path) -> TrustResult {
    let Some(wide_path) = to_wide(path) else {
        return TrustResult::Error {
            hresult: E_INVALIDARG,
        };
    };
    let handle: HANDLE = file.as_raw_handle();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: cb::<WINTRUST_FILE_INFO>(),
        pcwszFilePath: wide_path.as_ptr(),
        hFile: handle,
        pgKnownSubject: null_mut(),
    };
    let (session, status) = Session::verify_file(&mut file_info);
    match status {
        0 => {
            let (signer, microsoft_root) = session.signer_details();
            TrustResult::Signed {
                signer,
                catalog: false,
                microsoft_root,
            }
        }
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            // Close the embedded-signature state before starting the catalog verification.
            drop(session);
            match verify_catalog(handle, &wide_path) {
                Ok(Some(result)) => result,
                Ok(None) => TrustResult::Unsigned,
                Err(hresult) => TrustResult::Error { hresult },
            }
        }
        hresult if crate::is_trust_hresult(hresult) => TrustResult::Invalid { hresult },
        hresult => TrustResult::Error { hresult },
    }
}

/// `size_of::<T>()` as the `cbStruct`/`cbSize` value of a Win32 structure.
fn cb<T>() -> u32 {
    // Win32 structures are a few hundred bytes; 0 (never produced) would make the API reject
    // the structure instead of reading out of bounds.
    u32::try_from(size_of::<T>()).unwrap_or(0)
}

/// NUL-terminated UTF-16 form of `path`; `None` if it contains an interior NUL (which would
/// silently truncate the string on the C side).
fn to_wide(path: &Path) -> Option<Vec<u16>> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return None;
    }
    wide.push(0);
    Some(wide)
}

/// One `WinVerifyTrust` verification with its provider state. Dropping it runs
/// `WTD_STATEACTION_CLOSE`, which frees everything the provider allocated.
struct Session<'a> {
    data: WINTRUST_DATA,
    /// The structure `data.Anonymous` points to (and the buffers that structure points to) stay
    /// mutably borrowed for the whole session.
    _subject: PhantomData<&'a mut ()>,
}

impl<'a> Session<'a> {
    /// Verifies the embedded signature of the file described by `subject`.
    fn verify_file(subject: &'a mut WINTRUST_FILE_INFO) -> (Self, i32) {
        Self::verify(
            WTD_CHOICE_FILE,
            WINTRUST_DATA_0 {
                pFile: std::ptr::from_mut(subject),
            },
        )
    }

    /// Verifies the catalog member described by `subject`.
    fn verify_catalog(subject: &'a mut WINTRUST_CATALOG_INFO) -> (Self, i32) {
        Self::verify(
            WTD_CHOICE_CATALOG,
            WINTRUST_DATA_0 {
                pCatalog: std::ptr::from_mut(subject),
            },
        )
    }

    /// Runs `WTD_STATEACTION_VERIFY` and returns the session together with the status.
    ///
    /// Private to the two constructors above: `union_value` must be derived from a `&'a mut`
    /// borrow of the structure selected by `union_choice`, so that the structure stays alive and
    /// unaliased until the session is closed.
    fn verify(union_choice: u32, union_value: WINTRUST_DATA_0) -> (Self, i32) {
        let mut session = Self {
            data: WINTRUST_DATA {
                cbStruct: cb::<WINTRUST_DATA>(),
                pPolicyCallbackData: null_mut(),
                pSIPClientData: null_mut(),
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: union_choice,
                Anonymous: union_value,
                dwStateAction: WTD_STATEACTION_VERIFY,
                hWVTStateData: null_mut(),
                pwszURLReference: null_mut(),
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                dwUIContext: 0,
                pSignatureSettings: null_mut(),
            },
            _subject: PhantomData,
        };
        let status = session.call();
        (session, status)
    }

    fn call(&mut self) -> i32 {
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `action` and `self.data` are valid, initialized and exclusively borrowed for
        // the duration of the call; `data.cbStruct` is the real size of `WINTRUST_DATA`; the
        // union member selected by `dwUnionChoice` points to a live structure (guaranteed by the
        // `'a` borrow taken in `verify`). `INVALID_HANDLE_VALUE` as the window means "no
        // interactive user", and `WTD_UI_NONE` forbids any UI.
        unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &raw mut action,
                (&raw mut self.data).cast::<c_void>(),
            )
        }
    }

    /// Display name of the signer certificate and whether its chain ends in a Microsoft root.
    /// Only meaningful after a successful verification.
    fn signer_details(&self) -> (Option<String>, bool) {
        if self.data.hWVTStateData.is_null() {
            return (None, false);
        }
        // SAFETY: `hWVTStateData` is the non-null state handle filled in by a
        // `WTD_STATEACTION_VERIFY` call and not yet closed (closing happens in `drop`).
        let provider = unsafe { WTHelperProvDataFromStateData(self.data.hWVTStateData) };
        if provider.is_null() {
            return (None, false);
        }
        // SAFETY: `provider` is the non-null provider data of the open state; index 0 with
        // `fCounterSigner == FALSE` asks for the primary signer and returns null if there is none.
        let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, 0, 0) };
        if signer.is_null() {
            return (None, false);
        }

        // SAFETY: `signer` is non-null and points to a `CRYPT_PROVIDER_SGNR` owned by the open
        // state; `cbStruct` is its first field and always present.
        let signer_size = unsafe { (*signer).cbStruct } as usize;
        let chain_end = offset_of!(CRYPT_PROVIDER_SGNR, pChainContext)
            .saturating_add(size_of::<*mut CERT_CHAIN_CONTEXT>());
        let microsoft_root = if signer_size >= chain_end {
            // SAFETY: `cbStruct` says the structure is large enough to contain `pChainContext`.
            let chain = unsafe { (*signer).pChainContext };
            chain_has_microsoft_root(chain)
        } else {
            false
        };

        // SAFETY: `signer` is a valid signer of the open state; index 0 is the signing
        // certificate; null is returned if the chain is empty.
        let provider_cert = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
        let name = if provider_cert.is_null() {
            None
        } else {
            // SAFETY: `provider_cert` is non-null and points to a `CRYPT_PROVIDER_CERT` owned by
            // the open state; `cbStruct` is its first field.
            let cert_size = unsafe { (*provider_cert).cbStruct } as usize;
            let cert_end = offset_of!(CRYPT_PROVIDER_CERT, pCert)
                .saturating_add(size_of::<*const CERT_CONTEXT>());
            if cert_size >= cert_end {
                // SAFETY: `cbStruct` says the structure is large enough to contain `pCert`.
                let cert = unsafe { (*provider_cert).pCert };
                certificate_display_name(cert)
            } else {
                None
            }
        };
        (name, microsoft_root)
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.data.dwStateAction = WTD_STATEACTION_CLOSE;
        // The status of a close action carries no information; there is nothing to recover.
        let _ = self.call();
    }
}

/// `CERT_CHAIN_POLICY_MICROSOFT_ROOT` on a verified signer chain (product roots first, then the
/// Microsoft application root). Test roots are never accepted.
fn chain_has_microsoft_root(chain: *const CERT_CHAIN_CONTEXT) -> bool {
    if chain.is_null() {
        return false;
    }
    [
        0,
        MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG,
    ]
    .into_iter()
    .any(|flags| {
        let para = CERT_CHAIN_POLICY_PARA {
            cbSize: cb::<CERT_CHAIN_POLICY_PARA>(),
            dwFlags: flags,
            pvExtraPolicyPara: null_mut(),
        };
        let mut status = CERT_CHAIN_POLICY_STATUS {
            cbSize: cb::<CERT_CHAIN_POLICY_STATUS>(),
            // Pessimistic default in case the call returns without writing it.
            dwError: u32::MAX,
            lChainIndex: 0,
            lElementIndex: 0,
            pvExtraPolicyStatus: null_mut(),
        };
        // SAFETY: `chain` is a non-null chain context owned by the still-open WinVerifyTrust
        // state of the caller; `para` and `status` are valid for the call and carry their
        // real sizes; the policy OID is the predefined integer constant.
        let ok = unsafe {
            CertVerifyCertificateChainPolicy(
                CERT_CHAIN_POLICY_MICROSOFT_ROOT,
                chain,
                &raw const para,
                &raw mut status,
            )
        };
        // FALSE: the policy could not be evaluated. Otherwise `dwError` holds the result.
        ok != 0 && status.dwError == 0
    })
}

/// Simple display name ("Microsoft Windows") of a certificate.
fn certificate_display_name(cert: *const CERT_CONTEXT) -> Option<String> {
    if cert.is_null() {
        return None;
    }
    let mut buffer = [0_u16; 256];
    // SAFETY: `cert` is a non-null certificate context owned by the still-open WinVerifyTrust
    // state of the caller; `buffer` is writable for exactly the number of characters passed.
    let written = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            null(),
            buffer.as_mut_ptr(),
            cb_len(buffer.len()),
        )
    };
    // The count includes the terminating NUL; 1 means "empty string" (name not found).
    let chars = (written as usize).checked_sub(1).filter(|n| *n > 0)?;
    buffer.get(..chars).map(String::from_utf16_lossy)
}

/// A buffer length as `u32` (never larger than the real length).
fn cb_len(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Owned catalog administrator context (`HCATADMIN`).
struct CatAdmin(isize);

impl CatAdmin {
    /// Acquires a context that hashes with `algorithm` ("SHA256" or "SHA1", NUL-terminated
    /// UTF-16) and searches all catalog subsystems.
    fn acquire(algorithm: &[u16]) -> Option<Self> {
        if algorithm.last() != Some(&0) {
            return None;
        }
        let mut handle: isize = 0;
        // SAFETY: `handle` is a valid out-pointer; `algorithm` is NUL-terminated (checked above)
        // and outlives the call; the optional subsystem GUID and strong-hash policy are null.
        let ok = unsafe {
            CryptCATAdminAcquireContext2(&raw mut handle, null(), algorithm.as_ptr(), null(), 0)
        };
        (ok != 0 && handle != 0).then_some(Self(handle))
    }
}

impl Drop for CatAdmin {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a context acquired by `CryptCATAdminAcquireContext2` and released
        // exactly once, here. A failure cannot be handled in a destructor.
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

/// Owned catalog context (`HCATINFO`); borrows the administrator context it came from.
struct CatInfo<'a> {
    admin: &'a CatAdmin,
    handle: isize,
}

impl Drop for CatInfo<'_> {
    fn drop(&mut self) {
        // SAFETY: `handle` was returned by `CryptCATAdminEnumCatalogFromHash` for `admin`, which
        // is still alive (borrowed), and is released exactly once, here.
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.admin.0, self.handle, 0) };
    }
}

/// `HRESULT_FROM_WIN32(GetLastError())`, or `E_FAIL` if no error code was set.
fn last_error_hresult() -> i32 {
    // SAFETY: GetLastError has no preconditions.
    let code = unsafe { GetLastError() };
    if code == 0 {
        0x8000_4005_u32.cast_signed() // E_FAIL
    } else {
        ((code & 0xFFFF) | 0x8007_0000).cast_signed()
    }
}

/// Looks the file up in the system catalog database and verifies the catalog that lists it.
/// `Ok(None)`: no catalog lists the file. `Err(hresult)`: the catalog machinery failed (an
/// operational problem, never reported as "unsigned").
fn verify_catalog(file: HANDLE, wide_path: &[u16]) -> Result<Option<TrustResult>, i32> {
    // SHA-256 first; catalogs written for older systems only carry SHA-1 member hashes (this is
    // what the Windows SDK catalog sample does). Finding the hash is not trust yet: the catalog
    // itself is verified by WinVerifyTrust below.
    const SHA256: [u16; 7] = [0x53, 0x48, 0x41, 0x32, 0x35, 0x36, 0];
    const SHA1: [u16; 5] = [0x53, 0x48, 0x41, 0x31, 0];
    match verify_catalog_with(file, wide_path, &SHA256) {
        Ok(Some(result)) => Ok(Some(result)),
        first => match verify_catalog_with(file, wide_path, &SHA1) {
            Ok(Some(result)) => Ok(Some(result)),
            // Report the SHA-256 error if that lookup failed; otherwise SHA-1's outcome.
            second => first.and(second),
        },
    }
}

fn verify_catalog_with(
    file: HANDLE,
    wide_path: &[u16],
    algorithm: &[u16],
) -> Result<Option<TrustResult>, i32> {
    let Some(admin) = CatAdmin::acquire(algorithm) else {
        return Err(last_error_hresult());
    };

    // Large enough for every supported algorithm (SHA-256: 32 bytes, SHA-1: 20 bytes).
    let mut hash = [0_u8; 64];
    let mut hash_len = cb_len(hash.len());
    // SAFETY: `admin.0` is a live context; `file` is a readable file handle kept open by the
    // caller of `verify_os`; `hash` is writable for `hash_len` bytes and `hash_len` is a valid
    // in/out pointer.
    let ok = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &raw mut hash_len, hash.as_mut_ptr(), 0)
    };
    if ok == 0 {
        return Err(last_error_hresult());
    }
    let Some(hash_bytes) = hash.get(..hash_len as usize).filter(|h| !h.is_empty()) else {
        return Err(0x8000_4005_u32.cast_signed()); // E_FAIL: empty/oversized hash
    };

    // The member tag of a file in a catalog is its hash as uppercase hex.
    let member_tag: Vec<u16> = hash_bytes
        .iter()
        .flat_map(|b| format!("{b:02X}").encode_utf16().collect::<Vec<u16>>())
        .chain(std::iter::once(0))
        .collect();

    let mut previous: isize = 0;
    // SAFETY: `admin.0` is a live context; `hash_bytes` is readable for `hash_len` bytes;
    // `previous` is a valid in/out pointer holding 0 ("start the enumeration").
    let handle = unsafe {
        CryptCATAdminEnumCatalogFromHash(
            admin.0,
            hash_bytes.as_ptr(),
            hash_len,
            0,
            &raw mut previous,
        )
    };
    if handle == 0 {
        // No catalog lists this hash.
        return Ok(None);
    }
    let catalog = CatInfo {
        admin: &admin,
        handle,
    };

    let mut catalog_file = CATALOG_INFO {
        cbStruct: cb::<CATALOG_INFO>(),
        wszCatalogFile: [0; 260],
    };
    // SAFETY: `catalog.handle` is a live catalog context; `catalog_file` is a valid out-structure
    // carrying its real size.
    let ok = unsafe { CryptCATCatalogInfoFromContext(catalog.handle, &raw mut catalog_file, 0) };
    if ok == 0 {
        return Err(last_error_hresult());
    }
    // Never trust the callee for termination: the path is read as a NUL-terminated string below.
    if let Some(last) = catalog_file.wszCatalogFile.last_mut() {
        *last = 0;
    }

    // WinVerifyTrust wants a mutable hash pointer; give it a private copy.
    let mut calculated_hash = hash;
    let mut catalog_info = WINTRUST_CATALOG_INFO {
        cbStruct: cb::<WINTRUST_CATALOG_INFO>(),
        dwCatalogVersion: 0,
        pcwszCatalogFilePath: catalog_file.wszCatalogFile.as_ptr(),
        pcwszMemberTag: member_tag.as_ptr(),
        pcwszMemberFilePath: wide_path.as_ptr(),
        hMemberFile: file,
        pbCalculatedFileHash: calculated_hash.as_mut_ptr(),
        cbCalculatedFileHash: hash_len,
        pcCatalogContext: null_mut(),
        hCatAdmin: admin.0,
    };
    // `catalog_info` points into `catalog_file`, `member_tag`, `wide_path`, `calculated_hash`
    // and `admin`; all of them are declared before `session` and therefore outlive it (locals
    // are dropped in reverse declaration order).
    let (session, status) = Session::verify_catalog(&mut catalog_info);
    if status != 0 {
        // The file is listed but its catalog did not verify.
        return if crate::is_trust_hresult(status) {
            Ok(Some(TrustResult::Invalid { hresult: status }))
        } else {
            Err(status)
        };
    }
    let (signer, microsoft_root) = session.signer_details();
    Ok(Some(TrustResult::Signed {
        signer,
        catalog: true,
        microsoft_root,
    }))
}

#[cfg(test)]
// Test code: plain arithmetic and casts on small constants keep the builders readable.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use std::path::PathBuf;

    use av_core::Direction;

    use super::*;
    use crate::{SIG_VALID_MICROSOFT, inspect_embedded, to_signals};

    fn notepad() -> PathBuf {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join("notepad.exe")
    }

    #[test]
    fn notepad_is_signed_and_benign() {
        let path = notepad();
        let file = File::open(&path).unwrap();
        let result = verify_os(&file, &path);
        let TrustResult::Signed {
            signer,
            microsoft_root,
            ..
        } = &result
        else {
            panic!("notepad.exe is not signed according to the OS: {result:?}");
        };
        assert!(signer.is_some());
        assert!(*microsoft_root, "{result:?}");

        let info = inspect_embedded(&std::fs::read(&path).unwrap());
        let signals = to_signals(&info, Some(&OsTrust::from(&result)));
        assert_eq!(signals.len(), 1, "{signals:?}");
        assert_eq!(signals[0].id, SIG_VALID_MICROSOFT);
        assert_eq!(signals[0].direction, Direction::Benign);
        assert_eq!(signals[0].score, -30);
    }

    #[test]
    fn modified_copy_of_notepad_is_not_signed() {
        let mut data = std::fs::read(notepad()).unwrap();
        // Flip one byte in the middle of the first section (covered by every signature kind,
        // far away from the headers and from an embedded certificate table).
        let (start, size) = {
            use object::read::pe::PeFile64;
            let pe = PeFile64::parse(&*data).unwrap();
            let section = pe.section_table().iter().next().unwrap();
            section.pe_file_range()
        };
        data[(start + size / 2) as usize] ^= 0x01;

        let dir = std::env::temp_dir().join(format!("av-sig-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notepad-modified.exe");
        std::fs::write(&path, &data).unwrap();

        let file = File::open(&path).unwrap();
        let result = verify_os(&file, &path);
        drop(file);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            !matches!(result, TrustResult::Signed { .. }),
            "a modified binary must not verify: {result:?}"
        );
        let info = inspect_embedded(&data);
        let signals = to_signals(&info, Some(&OsTrust::from(&result)));
        assert!(signals.iter().all(|s| s.direction != Direction::Benign));
    }

    #[test]
    fn interior_nul_in_path_is_rejected() {
        use std::os::windows::ffi::OsStringExt;
        let path = notepad();
        let file = File::open(&path).unwrap();
        let bad = PathBuf::from(std::ffi::OsString::from_wide(&[0x61, 0, 0x62]));
        assert_eq!(
            verify_os(&file, &bad),
            TrustResult::Error {
                hresult: E_INVALIDARG
            }
        );
    }
}
