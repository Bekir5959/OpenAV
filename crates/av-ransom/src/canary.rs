// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Canary files (Phase 8 WP A, D-141).
//!
//! A canary is a decoy document planted in a protected folder. Nobody has a reason to change it,
//! so any process other than the guard that modifies, renames or deletes one raises
//! [`crate::detect::CANARY_ID`]. Canaries are opt-in (planting files in a user's folders is a
//! visible change), created create-new without following links, named like an Office lock file
//! (`~$openav-canary-<random>.docx`) and hidden on Windows. Their content is a ZIP signature
//! followed by random bytes: plausible enough to be encrypted, and it carries no information
//! about the user or the machine (a leaked canary reveals nothing). [`CanarySet::remove_all`]
//! deletes only canaries whose file id is still the one we created.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use av_core::FileRef;
use av_fs::{FileId, open_dir_no_follow};
use sha2::{Digest, Sha256};

use crate::detect::FileIdentity;

/// File-name prefix of every canary.
pub const CANARY_PREFIX: &str = "~$openav-canary-";
/// Size of a canary file.
pub const CANARY_SIZE: usize = 8 * 1024;

/// One planted canary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canary {
    /// Path of the file.
    pub path: PathBuf,
    /// Identity at creation time.
    pub id: FileId,
    /// SHA-256 of the content we wrote (file ids can be reused on Unix file systems, so removal
    /// also checks the content).
    pub sha256: [u8; 32],
}

/// The canaries of one guard run.
#[derive(Debug, Default)]
pub struct CanarySet {
    canaries: Vec<Canary>,
}

fn random_hex(n: usize) -> io::Result<String> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

impl CanarySet {
    /// Plants one canary in each of `dirs` (directories opened without following links).
    ///
    /// # Errors
    /// The first I/O error; canaries planted before it are removed again.
    pub fn plant(dirs: &[PathBuf]) -> io::Result<Self> {
        let mut set = Self::default();
        for d in dirs {
            match set.plant_one(d) {
                Ok(c) => set.canaries.push(c),
                Err(e) => {
                    let _ = set.remove_all();
                    return Err(e);
                }
            }
        }
        Ok(set)
    }

    fn plant_one(&self, dir: &Path) -> io::Result<Canary> {
        let safe = open_dir_no_follow(dir).map_err(|e| io::Error::other(e.to_string()))?;
        let name = OsString::from(format!("{CANARY_PREFIX}{}.docx", random_hex(4)?));
        let file = safe.create_new(&name)?;
        let mut body = vec![0u8; CANARY_SIZE];
        getrandom::fill(&mut body).map_err(|e| io::Error::other(e.to_string()))?;
        if let Some(head) = body.get_mut(..4) {
            head.copy_from_slice(b"PK\x03\x04");
        }
        let mut f = file.file();
        f.write_all(&body)?;
        f.sync_all()?;
        let path = file.path().to_path_buf();
        hide(&path);
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&Sha256::digest(&body));
        Ok(Canary {
            path,
            id: file.id(),
            sha256,
        })
    }

    /// The planted canaries.
    #[must_use]
    pub fn canaries(&self) -> &[Canary] {
        &self.canaries
    }

    /// Whether `file` (identity) or `path` is one of the canaries.
    #[must_use]
    pub fn contains(&self, file: Option<&FileIdentity>, path: &str) -> bool {
        self.canaries.iter().any(|c| {
            file.is_some_and(|f| {
                *f == FileIdentity::id(FileRef {
                    volume: c.id.volume,
                    index: c.id.index,
                })
            }) || path_eq(&c.path, path)
        })
    }

    /// Removes every canary that still has the identity it was created with; returns how many
    /// were removed and the canaries that were not (changed, replaced or already gone).
    ///
    /// # Errors
    /// None: problems are returned in the list.
    pub fn remove_all(&mut self) -> io::Result<(usize, Vec<(PathBuf, String)>)> {
        let mut removed = 0usize;
        let mut left = Vec::new();
        for c in self.canaries.drain(..) {
            let (Some(parent), Some(name)) = (c.path.parent(), c.path.file_name()) else {
                continue;
            };
            let result = open_dir_no_follow(parent)
                .map_err(|e| e.to_string())
                .and_then(|d| {
                    let f = d.open_child(name, false).map_err(|e| e.to_string())?;
                    let mut body = Vec::new();
                    f.file()
                        .take(u64::try_from(CANARY_SIZE).unwrap_or(0).saturating_add(1))
                        .read_to_end(&mut body)
                        .map_err(|e| e.to_string())?;
                    if Sha256::digest(&body).as_slice() != c.sha256 {
                        return Err("content changed; not ours any more".to_owned());
                    }
                    d.remove_child_if_same(name, &c.id)
                        .map_err(|e| e.to_string())
                });
            match result {
                Ok(()) => removed = removed.saturating_add(1),
                Err(e) => left.push((c.path, e)),
            }
        }
        Ok((removed, left))
    }
}

/// Whether the event path `b` names canary `a`: the same normalized path, or (event paths can use
/// another form of the same location, e.g. an NT device path) the same file name — canary names
/// carry 32 random bits, so a name match is specific. An empty path never matches.
fn path_eq(a: &Path, b: &str) -> bool {
    let norm = |s: &str| s.to_lowercase().replace('/', "\\");
    let b = norm(b);
    if b.is_empty() {
        return false;
    }
    let a = norm(&a.to_string_lossy());
    let name = |s: &str| s.rsplit('\\').next().map(str::to_owned).unwrap_or_default();
    a == b || (!name(&a).is_empty() && name(&a) == name(&b))
}

#[cfg(windows)]
fn hide(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, SetFileAttributesW,
    };
    let w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: NUL-terminated path; the call only changes attributes of our own new file. A
    // failure leaves a visible canary, which still works.
    unsafe {
        SetFileAttributesW(
            w.as_ptr(),
            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
        )
    };
}

#[cfg(not(windows))]
fn hide(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plant_detect_and_remove() {
        let t = tempfile::tempdir().unwrap();
        let a = t.path().join("a");
        let b = t.path().join("b");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        let mut set = CanarySet::plant(&[a.clone(), b.clone()]).unwrap();
        assert_eq!(set.canaries().len(), 2);
        let c = set.canaries()[0].clone();
        let data = std::fs::read(&c.path).unwrap();
        assert_eq!(data.len(), CANARY_SIZE);
        assert!(data.starts_with(b"PK\x03\x04"));
        let name = c.path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with(CANARY_PREFIX) && name.ends_with(".docx"));
        let id = FileIdentity::id(FileRef {
            volume: c.id.volume,
            index: c.id.index,
        });
        assert!(set.contains(Some(&id), "unrelated"));
        assert!(set.contains(None, &c.path.to_string_lossy()));
        assert!(!set.contains(None, &a.join("report.docx").to_string_lossy()));
        assert!(!set.contains(None, ""), "an empty event path never matches");
        let name = c.path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(set.contains(None, &format!(r"\Device\HarddiskVolume3\x\{name}")));
        // The second canary is replaced by another file: it is left alone and reported.
        let second = set.canaries()[1].path.clone();
        std::fs::remove_file(&second).unwrap();
        std::fs::write(&second, b"user file").unwrap();
        let (removed, left) = set.remove_all().unwrap();
        assert_eq!(removed, 1);
        assert_eq!(left.len(), 1);
        assert!(!c.path.exists());
        assert_eq!(std::fs::read(&second).unwrap(), b"user file");
    }

    #[test]
    fn planting_refuses_links() {
        let t = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            let real = t.path().join("real");
            std::fs::create_dir(&real).unwrap();
            let link = t.path().join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(CanarySet::plant(&[link]).is_err());
            assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
        }
        assert!(CanarySet::plant(&[t.path().join("missing")]).is_err());
    }
}
