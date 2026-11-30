// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Release side: key generation, artefact description, manifest signing (D-163, D-164).
//!
//! Used by the `openav-release` tool and by tests. The product itself never signs. Secret keys
//! are 32 random bytes from the OS CSPRNG written to a new file with mode `0600` (the file must
//! not exist); they are never part of the repository.

use std::io::{self, Read, Write};
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::keyset::key_id;
use crate::manifest::{
    Artefact, ArtefactKind, MAX_ARTEFACT_LEN, Manifest, ManifestError, SignedManifest,
};

/// A fresh signing key from the OS CSPRNG.
///
/// # Errors
/// The random number generator failed.
pub fn generate_signing_key() -> io::Result<SigningKey> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Writes `key` to a new file (`create_new`, Unix mode `0600`).
///
/// # Errors
/// The file exists or cannot be written.
pub fn write_secret_key(path: &Path, key: &SigningKey) -> io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path)?;
    f.write_all(Zeroizing::new(key.to_bytes()).as_ref())?;
    f.sync_all()
}

/// Reads a secret key file (exactly 32 bytes).
///
/// # Errors
/// I/O errors or a file of the wrong size.
pub fn read_secret_key(path: &Path) -> io::Result<SigningKey> {
    let mut buf = Zeroizing::new(Vec::new());
    std::fs::File::open(path)?.take(33).read_to_end(&mut buf)?;
    let seed: [u8; 32] = buf.as_slice().try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "secret key file must be 32 bytes",
        )
    })?;
    let seed = Zeroizing::new(seed);
    Ok(SigningKey::from_bytes(&seed))
}

/// Describes the file at `path` as an artefact named `name`.
///
/// # Errors
/// I/O errors or a file larger than the format allows.
pub fn describe_artefact(kind: ArtefactKind, name: &str, path: &Path) -> io::Result<Artefact> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let length = io::copy(&mut f, &mut h)?;
    if length > MAX_ARTEFACT_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "artefact too large",
        ));
    }
    Ok(Artefact {
        kind,
        name: name.to_string(),
        length,
        sha256: h.finalize().into(),
    })
}

/// Encodes `manifest` and signs it with every key (domain-separated, see
/// [`crate::manifest::SIGNING_CONTEXT`]); returns the manifest file.
///
/// # Errors
/// The manifest violates a field rule, or there are no / too many keys.
pub fn sign_manifest(manifest: &Manifest, keys: &[&SigningKey]) -> Result<Vec<u8>, ManifestError> {
    let body = manifest.encode()?;
    let message = SignedManifest::signed_message(&body);
    let signatures = keys
        .iter()
        .map(|k| (key_id(&k.verifying_key()), k.sign(&message).to_bytes()))
        .collect();
    SignedManifest {
        manifest: manifest.clone(),
        body,
        signatures,
    }
    .encode()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip_and_are_private() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("k.secret");
        let k = generate_signing_key().unwrap();
        write_secret_key(&path, &k).unwrap();
        assert!(write_secret_key(&path, &k).is_err(), "never overwrites");
        assert_eq!(read_secret_key(&path).unwrap().to_bytes(), k.to_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let a = d.path().join("a.yar");
        std::fs::write(&a, b"abc").unwrap();
        let art = describe_artefact(ArtefactKind::Yara, "a.yar", &a).unwrap();
        assert_eq!(art.length, 3);
        assert_eq!(
            crate::hex(&art.sha256),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
