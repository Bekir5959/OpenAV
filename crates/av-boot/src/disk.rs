// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Disk access: a read-only trait with two backends — disk image files (development, tests and
//! the only restore target) and `\\.\PhysicalDriveN` on Windows (read-only, sector size from
//! `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`).
//!
//! There is deliberately **no writable physical-disk backend** (D-157): writing boot sectors of
//! a live disk is left to the Phase 10 driver work and offline media; [`ImageDisk`] is the only
//! type that implements [`WritableDisk`].

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// Read-only sector access.
pub trait Disk {
    /// Logical sector size in bytes (512 or 4096).
    fn sector_size(&self) -> u32;
    /// Disk size in bytes.
    fn size_bytes(&self) -> u64;
    /// Fills `buf` from byte `offset`.
    ///
    /// # Errors
    /// I/O errors; `UnexpectedEof` beyond the end of the disk.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()>;

    /// Sectors on the disk.
    fn sector_count(&self) -> u64 {
        self.size_bytes()
            .checked_div(u64::from(self.sector_size()))
            .unwrap_or(0)
    }

    /// Reads `count` sectors from `lba`.
    ///
    /// # Errors
    /// Out-of-range sectors and I/O errors.
    fn read_sectors(&mut self, lba: u64, count: u64) -> io::Result<Vec<u8>> {
        let ss = u64::from(self.sector_size());
        if lba
            .checked_add(count)
            .is_none_or(|e| e > self.sector_count())
        {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sectors beyond the disk",
            ));
        }
        let len = count
            .checked_mul(ss)
            .and_then(|l| usize::try_from(l).ok())
            .ok_or_else(|| io::Error::other("read too large"))?;
        let mut buf = vec![0_u8; len];
        let off = lba
            .checked_mul(ss)
            .ok_or_else(|| io::Error::other("offset overflows"))?;
        self.read_at(off, &mut buf)?;
        Ok(buf)
    }
}

/// Sector writes (image files only).
pub trait WritableDisk: Disk {
    /// Writes `data` at byte `offset` and makes it durable.
    ///
    /// # Errors
    /// I/O errors.
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;
}

/// A disk image file.
#[derive(Debug)]
pub struct ImageDisk {
    file: File,
    sector_size: u32,
    size: u64,
}

impl ImageDisk {
    fn check(sector_size: u32) -> io::Result<()> {
        if sector_size == 512 || sector_size == 4096 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sector size must be 512 or 4096",
            ))
        }
    }

    /// Opens an image read-only.
    ///
    /// # Errors
    /// If the file cannot be opened or the sector size is not 512/4096.
    pub fn open(path: &Path, sector_size: u32) -> io::Result<Self> {
        Self::check(sector_size)?;
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            file,
            sector_size,
            size,
        })
    }

    /// Opens an image for restore (read + write; never creates or truncates).
    ///
    /// # Errors
    /// As [`ImageDisk::open`].
    pub fn open_writable(path: &Path, sector_size: u32) -> io::Result<Self> {
        Self::check(sector_size)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            file,
            sector_size,
            size,
        })
    }
}

impl Disk for ImageDisk {
    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn size_bytes(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)
    }
}

impl WritableDisk for ImageDisk {
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let end = offset
            .checked_add(u64::try_from(data.len()).map_err(io::Error::other)?)
            .ok_or_else(|| io::Error::other("offset overflows"))?;
        if end > self.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write beyond the image",
            ));
        }
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(data)?;
        self.file.sync_all()
    }
}

/// An in-memory disk (tests and fuzzing).
#[derive(Debug, Clone)]
pub struct MemDisk {
    /// The bytes.
    pub data: Vec<u8>,
    /// Sector size.
    pub sector_size: u32,
}

impl Disk for MemDisk {
    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn size_bytes(&self) -> u64 {
        u64::try_from(self.data.len()).unwrap_or(0)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let start = usize::try_from(offset).map_err(io::Error::other)?;
        let src = start
            .checked_add(buf.len())
            .and_then(|end| self.data.get(start..end))
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "beyond the disk"))?;
        buf.copy_from_slice(src);
        Ok(())
    }
}

#[cfg(windows)]
pub use physical::PhysicalDrive;

#[cfg(windows)]
mod physical {
    use std::fs::File;
    use std::io::{self, Read, Seek, SeekFrom};
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX};

    use super::Disk;

    /// `\\.\PhysicalDriveN`, opened read-only (elevated administrator).
    #[derive(Debug)]
    pub struct PhysicalDrive {
        file: File,
        sector_size: u32,
        size: u64,
    }

    impl PhysicalDrive {
        /// Opens drive `n` read-only and queries its geometry.
        ///
        /// # Errors
        /// If the drive cannot be opened (needs an elevated administrator) or the geometry
        /// query fails or reports an unsupported sector size.
        pub fn open(n: u32) -> io::Result<Self> {
            let file = File::open(format!(r"\\.\PhysicalDrive{n}"))?;
            // SAFETY: DISK_GEOMETRY_EX is plain old data; all-zero is a valid value.
            let mut geo: DISK_GEOMETRY_EX = unsafe { std::mem::zeroed() };
            let mut returned = 0_u32;
            let size =
                u32::try_from(std::mem::size_of::<DISK_GEOMETRY_EX>()).map_err(io::Error::other)?;
            // SAFETY: valid open handle; the output buffer is `geo` with its exact size; no
            // input buffer; synchronous call (no OVERLAPPED).
            let ok = unsafe {
                DeviceIoControl(
                    file.as_raw_handle(),
                    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                    std::ptr::null(),
                    0,
                    std::ptr::from_mut(&mut geo).cast(),
                    size,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let sector_size = geo.Geometry.BytesPerSector;
            if sector_size != 512 && sector_size != 4096 {
                return Err(io::Error::other(format!(
                    "unsupported sector size {sector_size}"
                )));
            }
            let size = u64::try_from(geo.DiskSize).map_err(io::Error::other)?;
            Ok(Self {
                file,
                sector_size,
                size,
            })
        }
    }

    impl Disk for PhysicalDrive {
        fn sector_size(&self) -> u32 {
            self.sector_size
        }

        fn size_bytes(&self) -> u64 {
            self.size
        }

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            // Raw disk reads must be sector-aligned: read through an aligned bounce buffer.
            let ss = u64::from(self.sector_size);
            let rem = offset.checked_rem(ss).unwrap_or(0);
            let start = offset.saturating_sub(rem);
            let skip = usize::try_from(rem).map_err(io::Error::other)?;
            let span = skip
                .checked_add(buf.len())
                .ok_or_else(|| io::Error::other("read size"))?;
            let ssz = usize::try_from(ss).map_err(io::Error::other)?;
            let span = span.div_ceil(ssz).saturating_mul(ssz);
            let mut bounce = vec![0_u8; span];
            self.file.seek(SeekFrom::Start(start))?;
            self.file.read_exact(&mut bounce)?;
            let src = bounce
                .get(skip..skip.saturating_add(buf.len()))
                .ok_or_else(|| io::Error::other("aligned read"))?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }
}
