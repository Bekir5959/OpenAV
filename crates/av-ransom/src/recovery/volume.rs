// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Read-only positional access to a volume: an image file during development and tests, the raw
//! volume (`\\.\C:`) on Windows.
//!
//! The raw-volume handle is opened **read-only** (std opens with `GENERIC_READ` and full
//! sharing, so the mounted file system keeps working); raw volume reads must be sector-aligned,
//! so every read goes through an aligned bounce buffer. Nothing in this module can write.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// Positional, read-only access.
pub trait ReadAt {
    /// Fills `buf` from `offset`.
    ///
    /// # Errors
    /// I/O errors, or `UnexpectedEof` if the range ends beyond the source.
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

impl ReadAt for io::Cursor<Vec<u8>> {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.seek(SeekFrom::Start(offset))?;
        self.read_exact(buf)
    }
}

impl<T: ReadAt + ?Sized> ReadAt for &mut T {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        (**self).read_exact_at(offset, buf)
    }
}

/// Largest single aligned read.
const MAX_CHUNK: usize = 1024 * 1024;

/// A file or raw volume read with aligned reads.
#[derive(Debug)]
pub struct FileVolume {
    file: File,
    align: u64,
}

impl FileVolume {
    /// Opens an image file (no alignment needed).
    ///
    /// # Errors
    /// If the file cannot be opened.
    pub fn open_image(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: File::open(path)?,
            align: 1,
        })
    }

    /// Opens a raw volume or device read-only (`\\.\C:`); reads are aligned to 4096 bytes,
    /// a multiple of every sector size in use.
    ///
    /// # Errors
    /// If the device cannot be opened (raw volumes need an elevated administrator).
    pub fn open_device(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: File::open(path)?,
            align: 4096,
        })
    }
}

impl ReadAt for FileVolume {
    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        if self.align <= 1 {
            self.file.seek(SeekFrom::Start(offset))?;
            return self.file.read_exact(buf);
        }
        let mut done = 0_usize;
        while done < buf.len() {
            let pos = offset
                .checked_add(u64::try_from(done).map_err(io::Error::other)?)
                .ok_or_else(|| io::Error::other("offset overflow"))?;
            let rem = pos.checked_rem(self.align).unwrap_or(0);
            let start = pos.saturating_sub(rem);
            let skip = usize::try_from(rem).map_err(io::Error::other)?;
            let want = buf.len().saturating_sub(done).min(MAX_CHUNK);
            let span = skip.saturating_add(want);
            let align = usize::try_from(self.align).map_err(io::Error::other)?;
            let span = span.div_ceil(align).saturating_mul(align);
            let mut bounce = vec![0_u8; span];
            self.file.seek(SeekFrom::Start(start))?;
            self.file.read_exact(&mut bounce)?;
            let src = bounce
                .get(skip..skip.saturating_add(want))
                .ok_or_else(|| io::Error::other("aligned read"))?;
            let dst = buf
                .get_mut(done..done.saturating_add(want))
                .ok_or_else(|| io::Error::other("aligned read"))?;
            dst.copy_from_slice(src);
            done = done.saturating_add(want);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_reads_match_plain_reads() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("img");
        let data: Vec<u8> = (0..20_000_u32).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        let mut dev = FileVolume::open_device(&p).unwrap();
        // The file is not a multiple of 4096: only reads inside whole aligned blocks work,
        // which is how raw volumes behave too.
        let mut buf = vec![0_u8; 5000];
        dev.read_exact_at(3, &mut buf).unwrap();
        assert_eq!(buf, data[3..5003]);
        let mut img = FileVolume::open_image(&p).unwrap();
        img.read_exact_at(19_000, &mut buf[..1000]).unwrap();
        assert_eq!(&buf[..1000], &data[19_000..20_000]);
        assert!(img.read_exact_at(19_999, &mut buf[..2]).is_err());
    }
}
