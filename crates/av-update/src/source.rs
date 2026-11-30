// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Where updates come from (D-167): a trait, and a local directory as the only source.
//!
//! There is no network code (`docs/PRIVACY.md`: nothing leaves the device, no update check). An
//! offline update is a directory holding `manifest.bin` and the artefacts it names, e.g. copied
//! from a release archive. A network source is a later, consent-gated decision; it would
//! implement the same trait and gain nothing in trust — every byte is verified against the
//! signed manifest whatever its source.

use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::manifest::{MAX_MANIFEST_LEN, valid_name};

/// File name of the manifest in an update directory and in an installed set.
pub const MANIFEST_FILE: &str = "manifest.bin";

/// A provider of one update (manifest + artefacts). Everything it returns is untrusted.
pub trait UpdateSource: fmt::Debug {
    /// The manifest file (at most [`MAX_MANIFEST_LEN`] bytes are read; a larger one is an
    /// error).
    ///
    /// # Errors
    /// I/O errors, an oversized manifest.
    fn manifest(&self) -> io::Result<Vec<u8>>;
    /// Opens the artefact `name` (a name the manifest lists).
    ///
    /// # Errors
    /// I/O errors, an invalid name.
    fn open(&self, name: &str) -> io::Result<Box<dyn Read + '_>>;
    /// A description for logs (bounded, may contain a path).
    fn describe(&self) -> String;
}

/// An update directory on a local or removable drive. Files are opened without following links.
#[derive(Debug, Clone)]
pub struct DirSource {
    dir: PathBuf,
}

impl DirSource {
    /// A source reading from `dir`.
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }
}

fn open_no_follow(path: &Path) -> io::Result<std::fs::File> {
    let f = av_fs::open_file_no_follow(path, false).map_err(|e| match e {
        av_fs::OpenError::Io(e) => e,
        other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
    })?;
    f.file().try_clone()
}

impl UpdateSource for DirSource {
    fn manifest(&self) -> io::Result<Vec<u8>> {
        let f = open_no_follow(&self.dir.join(MANIFEST_FILE))?;
        let mut buf = Vec::new();
        f.take(
            u64::try_from(MAX_MANIFEST_LEN)
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        )
        .read_to_end(&mut buf)?;
        if buf.len() > MAX_MANIFEST_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "manifest larger than the limit",
            ));
        }
        Ok(buf)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn Read + '_>> {
        if !valid_name(name.as_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid artefact name",
            ));
        }
        Ok(Box::new(open_no_follow(&self.dir.join(name))?))
    }

    fn describe(&self) -> String {
        format!("directory {}", self.dir.display())
    }
}
