// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded PE resource walker for the main icon (H-8, D-76). goblin's resource parsing stays
//! disabled (resource trees are a classic parser-stress vector); this module reads only what
//! the icon check needs, directly from the headers, with checked arithmetic and `get` only.
//!
//! - The resource directory is data directory 2; its RVA is mapped to a file offset through
//!   the section table (only bytes that exist in a section's raw data are read). Every
//!   directory, entry and data entry must lie inside the resource directory range (the
//!   directory's size, clamped to its section's raw data and the file).
//! - Exactly three levels: type → name → language. At most [`MAX_DIR_ENTRIES`] entries are
//!   inspected per directory (a count that claims more, or entries that leave the range, end
//!   the search), at most [`MAX_DIRECTORIES`] directories are opened per file, and a directory
//!   offset is never opened twice (loops and aliased subdirectories are rejected).
//! - Resource data is at most [`MAX_RESOURCE_DATA`] bytes.
//!
//! **Main icon** ([`main_icon`]): the first `RT_GROUP_ICON` resource in directory order (named
//! entries first, then ids, as stored), its first language — the icon Explorer shows. Later
//! groups (document-type icons of real applications) are never looked at. In the group's
//! `GRPICONDIR` (≤ [`MAX_GROUP_ENTRIES`] entries) the image with the largest area (width or
//! height 0 = 256), then the highest bit count, then the first wins; its `RT_ICON` resource
//! with that id (first language) is the icon. Anything missing or malformed is reported as an
//! [`IconError`]; the engine treats every error as "no icon" (icons are optional content).
//!
//! **Shell sizes** (audit finding L-6, D-94): Explorer shows the 32 and 48 px images in most
//! views, so a large decoy image (256 × 256) must not hide a document icon at those sizes. For
//! each of [`SHELL_SIZES`] present in the group (square, exact size; highest bit count, then
//! the first) that is not already the main image, its `RT_ICON` is located too
//! ([`MainIcon::alternates`]); at most [`MAX_ICON_IMAGES`] images per group in all. An
//! alternate that is missing or malformed is skipped (the main image decides what is reported).
//!
//! Parser of untrusted input: fuzz targets `pe_icon_extract` and `engine_carve`.

use std::collections::BTreeSet;
use std::ops::Range;

use super::{MAX_SECTIONS, le_u16, le_u32, to_usize};

/// Resource type id of an icon image.
pub const RT_ICON: u32 = 3;
/// Resource type id of an icon group (`GRPICONDIR`).
pub const RT_GROUP_ICON: u32 = 14;
/// Most entries inspected per resource directory.
pub const MAX_DIR_ENTRIES: usize = 4096;
/// Most resource directories opened per file.
pub const MAX_DIRECTORIES: u32 = 512;
/// Largest resource data accepted, in bytes.
pub const MAX_RESOURCE_DATA: usize = 1024 * 1024;
/// Most entries of a `GRPICONDIR`.
pub const MAX_GROUP_ENTRIES: u16 = 64;
/// Shell icon sizes (pixels, square) whose images are hashed besides the largest (D-94).
pub const SHELL_SIZES: [u32; 2] = [48, 32];
/// Most images of one group that are located and hashed (the main image included, D-94).
pub const MAX_ICON_IMAGES: usize = 4;

/// `IMAGE_FILE_DLL` in the COFF characteristics.
const IMAGE_FILE_DLL: u16 = 0x2000;
/// Index of the resource table in the data directories.
const RESOURCE_DIRECTORY: usize = 2;
/// Size of `IMAGE_RESOURCE_DIRECTORY`.
const DIR_HEADER: usize = 16;
/// Size of `IMAGE_RESOURCE_DIRECTORY_ENTRY`.
const DIR_ENTRY: usize = 8;
/// Size of `IMAGE_RESOURCE_DATA_ENTRY`.
const DATA_ENTRY: usize = 16;
/// High bit of `Name` (string name) and `OffsetToData` (subdirectory).
const HIGH_BIT: u32 = 0x8000_0000;
/// Size of `GRPICONDIR` and of one `GRPICONDIRENTRY`.
const GROUP_HEADER: usize = 6;
const GROUP_ENTRY: usize = 14;

/// Why no main icon was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconError {
    /// Not a PE image with readable headers.
    NotPe,
    /// The image has no resource directory, or it is not inside a section's raw data.
    NoResources,
    /// There is no `RT_GROUP_ICON` resource.
    NoGroup,
    /// The group names an icon id that has no `RT_ICON` resource.
    NoIcon,
    /// A structure is out of range or inconsistent (the text says which).
    Malformed(&'static str),
    /// A directory offset was reached twice (a loop or an aliased subdirectory).
    Loop,
    /// More than [`MAX_DIRECTORIES`] directories would be opened.
    TooManyDirectories,
    /// A resource is larger than [`MAX_RESOURCE_DATA`].
    Oversize,
}

impl std::fmt::Display for IconError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPe => f.write_str("not a PE image"),
            Self::NoResources => f.write_str("no resource directory"),
            Self::NoGroup => f.write_str("no RT_GROUP_ICON resource"),
            Self::NoIcon => f.write_str("the icon group names a missing RT_ICON resource"),
            Self::Malformed(what) => write!(f, "malformed resources: {what}"),
            Self::Loop => f.write_str("resource directory loop"),
            Self::TooManyDirectories => {
                write!(f, "more than {MAX_DIRECTORIES} resource directories")
            }
            Self::Oversize => write!(f, "resource larger than {MAX_RESOURCE_DATA} bytes"),
        }
    }
}

impl std::error::Error for IconError {}

/// The main icon of an image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainIcon {
    /// File range of the chosen `RT_ICON` resource data (a DIB or a PNG).
    pub data: Range<usize>,
    /// Its `RT_ICON` id (`nID` in the group).
    pub icon_id: u16,
    /// Width and height from the group entry (0 in the entry = 256).
    pub width: u32,
    /// See `width`.
    pub height: u32,
    /// Bit count from the group entry.
    pub bit_count: u16,
    /// Further images of the same group at the [`SHELL_SIZES`] (not the main image), in that
    /// order; at most [`MAX_ICON_IMAGES`] − 1 (D-94).
    pub alternates: Vec<IconImage>,
}

/// One more image of the main icon group (see [`MainIcon::alternates`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconImage {
    /// File range of its `RT_ICON` resource data.
    pub data: Range<usize>,
    /// Its `RT_ICON` id.
    pub icon_id: u16,
    /// Width and height from the group entry.
    pub width: u32,
    /// See `width`.
    pub height: u32,
    /// Bit count from the group entry.
    pub bit_count: u16,
}

/// Result of [`main_icon`]: the icon or why there is none, and what the walk cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extraction {
    /// The main icon.
    pub icon: Result<MainIcon, IconError>,
    /// Whether the image is a DLL (`IMAGE_FILE_DLL`); `false` when the headers are unreadable.
    pub is_dll: bool,
    /// Resource directories opened (≤ [`MAX_DIRECTORIES`]).
    pub directories: u32,
}

/// One section's mapping: RVA range and raw data in the file.
#[derive(Debug, Clone, Copy)]
struct SectionMap {
    virtual_address: u32,
    raw_offset: usize,
    raw_size: usize,
}

/// The headers the walk needs.
#[derive(Debug)]
struct Headers {
    is_dll: bool,
    resources: Option<(u32, u32)>,
    sections: Vec<SectionMap>,
}

/// Reads the COFF and optional headers, the resource data directory and the section table.
fn headers(data: &[u8]) -> Option<Headers> {
    if !data.starts_with(b"MZ") {
        return None;
    }
    let lfanew = to_usize(le_u32(data, 0x3c)?);
    if data.get(lfanew..lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff = lfanew.checked_add(4)?;
    let count = usize::from(le_u16(data, coff.checked_add(2)?)?).min(MAX_SECTIONS);
    let optional_size = usize::from(le_u16(data, coff.checked_add(16)?)?);
    let characteristics = le_u16(data, coff.checked_add(18)?)?;
    let opt = coff.checked_add(20)?;
    let (rva_count_at, dirs_at) = match le_u16(data, opt)? {
        0x10b => (92usize, 96usize),
        0x20b => (108, 112),
        _ => return None,
    };
    let rva_count = to_usize(le_u32(data, opt.checked_add(rva_count_at)?)?);
    let dir_end = dirs_at.checked_add(RESOURCE_DIRECTORY.checked_add(1)?.checked_mul(8)?)?;
    let resources = if rva_count > RESOURCE_DIRECTORY && dir_end <= optional_size {
        let at = opt
            .checked_add(dirs_at)?
            .checked_add(RESOURCE_DIRECTORY.checked_mul(8)?)?;
        Some((le_u32(data, at)?, le_u32(data, at.checked_add(4)?)?))
            .filter(|(rva, size)| *rva != 0 && *size != 0)
    } else {
        None
    };
    let table = opt.checked_add(optional_size)?;
    let mut sections = Vec::with_capacity(count);
    for i in 0..count {
        let s = table.checked_add(i.checked_mul(40)?)?;
        let Some(raw_offset) = le_u32(data, s.checked_add(20)?) else {
            break;
        };
        sections.push(SectionMap {
            virtual_address: le_u32(data, s.checked_add(12)?)?,
            raw_size: to_usize(le_u32(data, s.checked_add(16)?)?),
            raw_offset: to_usize(raw_offset),
        });
    }
    Some(Headers {
        is_dll: characteristics & IMAGE_FILE_DLL != 0,
        resources,
        sections,
    })
}

impl Headers {
    /// File offset of `rva` and the number of bytes from there to the end of its section's raw
    /// data (clamped to the file), for the first section whose raw data holds `rva`.
    fn locate(&self, rva: u32, file_len: usize) -> Option<(usize, usize)> {
        self.sections.iter().find_map(|s| {
            let inside = to_usize(rva.checked_sub(s.virtual_address)?);
            if inside >= s.raw_size {
                return None;
            }
            let offset = s.raw_offset.checked_add(inside)?;
            let end = s.raw_offset.checked_add(s.raw_size)?.min(file_len);
            (offset < end).then(|| (offset, end.saturating_sub(offset)))
        })
    }

    /// File range of `len` bytes at `rva`, when all of them lie in one section's raw data.
    fn range(&self, rva: u32, len: usize, file_len: usize) -> Option<Range<usize>> {
        let (offset, available) = self.locate(rva, file_len)?;
        (len <= available).then(|| offset..offset.saturating_add(len))
    }
}

/// One directory entry.
#[derive(Debug, Clone, Copy)]
struct Entry {
    /// `Name` names a string (high bit set) rather than an id.
    named: bool,
    /// The id (low 31 bits of `Name`).
    id: u32,
    /// `OffsetToData` points at a subdirectory (high bit set).
    subdirectory: bool,
    /// The low 31 bits of `OffsetToData`: relative to the resource root.
    target: u32,
}

/// An opened directory.
#[derive(Debug, Clone, Copy)]
struct Dir {
    /// Offset of the first entry, relative to the resource root.
    entries: usize,
    /// Entries inspected (≤ [`MAX_DIR_ENTRIES`]).
    count: usize,
}

/// The walk over one resource tree.
struct Walker<'a> {
    /// The resource directory range.
    tree: &'a [u8],
    visited: BTreeSet<u32>,
    directories: u32,
}

impl Walker<'_> {
    fn bytes(&self, rel: usize, len: usize) -> Option<&[u8]> {
        self.tree.get(rel..rel.checked_add(len)?)
    }

    fn u16_at(&self, rel: usize) -> Option<u16> {
        le_u16(self.bytes(rel, 2)?, 0)
    }

    fn u32_at(&self, rel: usize) -> Option<u32> {
        le_u32(self.bytes(rel, 4)?, 0)
    }

    /// Opens the directory at `rel` (once per walk, at most [`MAX_DIRECTORIES`]).
    fn dir(&mut self, rel: u32) -> Result<Dir, IconError> {
        if !self.visited.insert(rel) {
            return Err(IconError::Loop);
        }
        if self.directories >= MAX_DIRECTORIES {
            return Err(IconError::TooManyDirectories);
        }
        self.directories = self.directories.saturating_add(1);
        let at = to_usize(rel);
        let malformed = IconError::Malformed("directory outside the resource range");
        self.bytes(at, DIR_HEADER).ok_or(malformed)?;
        let named = usize::from(self.u16_at(at.saturating_add(12)).ok_or(malformed)?);
        let ids = usize::from(self.u16_at(at.saturating_add(14)).ok_or(malformed)?);
        Ok(Dir {
            entries: at.saturating_add(DIR_HEADER),
            count: named.saturating_add(ids).min(MAX_DIR_ENTRIES),
        })
    }

    /// Entry `i` of `dir`; `None` when it lies outside the resource range (a lying count).
    fn entry(&self, dir: Dir, i: usize) -> Option<Entry> {
        if i >= dir.count {
            return None;
        }
        let at = dir.entries.checked_add(i.checked_mul(DIR_ENTRY)?)?;
        let name = self.u32_at(at)?;
        let offset = self.u32_at(at.checked_add(4)?)?;
        Some(Entry {
            named: name & HIGH_BIT != 0,
            id: name & !HIGH_BIT,
            subdirectory: offset & HIGH_BIT != 0,
            target: offset & !HIGH_BIT,
        })
    }

    /// The first entry of `dir` with id `id` (string-named entries never match).
    fn find_id(&self, dir: Dir, id: u32) -> Option<Entry> {
        (0..dir.count)
            .map_while(|i| self.entry(dir, i))
            .find(|e| !e.named && e.id == id)
    }

    /// The subdirectory an entry points to.
    fn descend(&mut self, entry: Entry) -> Result<Dir, IconError> {
        if !entry.subdirectory {
            return Err(IconError::Malformed("data entry where a directory belongs"));
        }
        self.dir(entry.target)
    }

    /// The data entry of the first language of `entry`'s name-level directory: `(rva, size)`.
    fn first_language_data(&mut self, entry: Entry) -> Result<(u32, usize), IconError> {
        let languages = self.descend(entry)?;
        let language = self
            .entry(languages, 0)
            .ok_or(IconError::Malformed("empty language directory"))?;
        if language.subdirectory {
            return Err(IconError::Malformed("more than three directory levels"));
        }
        let at = to_usize(language.target);
        let malformed = IconError::Malformed("data entry outside the resource range");
        self.bytes(at, DATA_ENTRY).ok_or(malformed)?;
        let rva = self.u32_at(at).ok_or(malformed)?;
        let size = to_usize(self.u32_at(at.saturating_add(4)).ok_or(malformed)?);
        if size > MAX_RESOURCE_DATA {
            return Err(IconError::Oversize);
        }
        Ok((rva, size))
    }
}

/// The group entry picked from a `GRPICONDIR`: `(nID, width, height, bit count)`.
fn pick_group_entry(group: &[u8]) -> Result<(u16, u32, u32, u16), IconError> {
    let malformed = IconError::Malformed("invalid GRPICONDIR");
    let reserved = le_u16(group, 0).ok_or(malformed)?;
    let kind = le_u16(group, 2).ok_or(malformed)?;
    let count = le_u16(group, 4).ok_or(malformed)?;
    if reserved != 0 || kind != 1 || count == 0 || count > MAX_GROUP_ENTRIES {
        return Err(malformed);
    }
    let mut best: Option<(u32, u16, u16, u32, u32)> = None;
    for i in 0..usize::from(count) {
        let at = i
            .checked_mul(GROUP_ENTRY)
            .and_then(|o| o.checked_add(GROUP_HEADER))
            .ok_or(malformed)?;
        let entry = group
            .get(at..at.saturating_add(GROUP_ENTRY))
            .ok_or(malformed)?;
        let side = |b: Option<&u8>| match b.copied().unwrap_or(0) {
            0 => 256u32,
            n => u32::from(n),
        };
        let width = side(entry.first());
        let height = side(entry.get(1));
        let bit_count = le_u16(entry, 6).ok_or(malformed)?;
        let id = le_u16(entry, 12).ok_or(malformed)?;
        let area = width.saturating_mul(height);
        if best.is_none_or(|(a, b, _, _, _)| (area, bit_count) > (a, b)) {
            best = Some((area, bit_count, id, width, height));
        }
    }
    let (_, bit_count, id, width, height) = best.ok_or(malformed)?;
    Ok((id, width, height, bit_count))
}

/// The group entries at the [`SHELL_SIZES`] besides the main entry `main_id` (D-94): per size
/// the square entry of exactly that size with the highest bit count (the first on a tie), in
/// [`SHELL_SIZES`] order, never the main entry and never the same id twice. The group was
/// validated by [`pick_group_entry`].
fn pick_shell_entries(group: &[u8], main_id: u16) -> Vec<(u16, u32, u32, u16)> {
    let count = le_u16(group, 4).unwrap_or(0).min(MAX_GROUP_ENTRIES);
    let mut picked: Vec<(u16, u32, u32, u16)> = Vec::new();
    for size in SHELL_SIZES {
        if picked.len().saturating_add(1) >= MAX_ICON_IMAGES {
            break;
        }
        let mut best: Option<(u16, u16)> = None;
        for i in 0..usize::from(count) {
            let Some(entry) = i
                .checked_mul(GROUP_ENTRY)
                .and_then(|o| o.checked_add(GROUP_HEADER))
                .and_then(|at| group.get(at..at.saturating_add(GROUP_ENTRY)))
            else {
                break;
            };
            let side = |b: Option<&u8>| match b.copied().unwrap_or(0) {
                0 => 256u32,
                n => u32::from(n),
            };
            if side(entry.first()) != size || side(entry.get(1)) != size {
                continue;
            }
            let (Some(bits), Some(id)) = (le_u16(entry, 6), le_u16(entry, 12)) else {
                continue;
            };
            if id == main_id || picked.iter().any(|p| p.0 == id) {
                continue;
            }
            if best.is_none_or(|(b, _)| bits > b) {
                best = Some((bits, id));
            }
        }
        if let Some((bits, id)) = best {
            picked.push((id, size, size, bits));
        }
    }
    picked
}

/// The main icon of the PE image `data` (see the module documentation). Never panics; every
/// bound is enforced before a read.
#[must_use]
pub fn main_icon(data: &[u8]) -> Extraction {
    let Some(headers) = headers(data) else {
        return Extraction {
            icon: Err(IconError::NotPe),
            is_dll: false,
            directories: 0,
        };
    };
    let mut directories = 0;
    let icon = walk(data, &headers, &mut directories);
    Extraction {
        icon,
        is_dll: headers.is_dll,
        directories,
    }
}

fn walk(data: &[u8], headers: &Headers, directories: &mut u32) -> Result<MainIcon, IconError> {
    let (rva, size) = headers.resources.ok_or(IconError::NoResources)?;
    let (root, available) = headers
        .locate(rva, data.len())
        .ok_or(IconError::NoResources)?;
    let len = to_usize(size).min(available);
    let tree = data
        .get(root..root.saturating_add(len))
        .ok_or(IconError::NoResources)?;
    let mut w = Walker {
        tree,
        visited: BTreeSet::new(),
        directories: 0,
    };
    let result = find(data, headers, &mut w);
    *directories = w.directories;
    result
}

fn find(data: &[u8], headers: &Headers, w: &mut Walker<'_>) -> Result<MainIcon, IconError> {
    let types = w.dir(0)?;
    let group_type = w.find_id(types, RT_GROUP_ICON).ok_or(IconError::NoGroup)?;
    let groups = w.descend(group_type)?;
    let first_group = w
        .entry(groups, 0)
        .ok_or(IconError::Malformed("empty icon group directory"))?;
    let (group_rva, group_size) = w.first_language_data(first_group)?;
    let group_range = headers
        .range(group_rva, group_size, data.len())
        .ok_or(IconError::Malformed("icon group data outside the sections"))?;
    let group = data
        .get(group_range)
        .ok_or(IconError::Malformed("icon group data outside the file"))?;
    let (icon_id, width, height, bit_count) = pick_group_entry(group)?;

    let icon_type = w.find_id(types, RT_ICON).ok_or(IconError::NoIcon)?;
    let icons = w.descend(icon_type)?;
    let icon = w
        .find_id(icons, u32::from(icon_id))
        .ok_or(IconError::NoIcon)?;
    let (icon_rva, icon_size) = w.first_language_data(icon)?;
    let range = headers
        .range(icon_rva, icon_size, data.len())
        .ok_or(IconError::Malformed("icon data outside the sections"))?;
    // D-94: the shell sizes of the same group; a missing or malformed one is skipped.
    let mut alternates = Vec::new();
    for (id, width, height, bit_count) in pick_shell_entries(group, icon_id) {
        let located = w
            .find_id(icons, u32::from(id))
            .ok_or(IconError::NoIcon)
            .and_then(|entry| w.first_language_data(entry))
            .ok()
            .and_then(|(rva, size)| headers.range(rva, size, data.len()));
        if let Some(data) = located {
            alternates.push(IconImage {
                data,
                icon_id: id,
                width,
                height,
                bit_count,
            });
        }
    }
    Ok(MainIcon {
        data: range,
        icon_id,
        width,
        height,
        bit_count,
        alternates,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_entry_choice() {
        // Two entries: 32x32x32 (id 1), 0x0 (= 256x256) x 32 (id 2), 256 x 8 (id 3).
        let mut g = vec![0, 0, 1, 0, 3, 0];
        for (w, h, bits, id) in [(32u8, 32u8, 32u16, 1u16), (0, 0, 32, 2), (0, 0, 8, 3)] {
            g.extend_from_slice(&[w, h, 0, 0, 1, 0]);
            g.extend_from_slice(&bits.to_le_bytes());
            g.extend_from_slice(&100u32.to_le_bytes());
            g.extend_from_slice(&id.to_le_bytes());
        }
        assert_eq!(pick_group_entry(&g), Ok((2, 256, 256, 32)));
        // Count larger than the data, zero, over the cap, wrong type.
        let mut lying = g.clone();
        lying[4] = 4;
        assert!(pick_group_entry(&lying).is_err());
        for (at, v) in [(4usize, 0u8), (4, 65), (2, 2), (0, 1)] {
            let mut bad = g.clone();
            bad[at] = v;
            assert!(pick_group_entry(&bad).is_err(), "{at} {v}");
        }
        assert!(pick_group_entry(&[]).is_err());
    }

    /// D-94: the 48 and 32 px images besides the largest; exact square sizes only, highest bit
    /// count first, never the main entry, at most `MAX_ICON_IMAGES` in all.
    #[test]
    fn shell_size_entries() {
        let group = |entries: &[(u8, u8, u16, u16)]| {
            let mut g = vec![0, 0, 1, 0, u8::try_from(entries.len()).unwrap(), 0];
            for &(w, h, bits, id) in entries {
                g.extend_from_slice(&[w, h, 0, 0, 1, 0]);
                g.extend_from_slice(&bits.to_le_bytes());
                g.extend_from_slice(&100u32.to_le_bytes());
                g.extend_from_slice(&id.to_le_bytes());
            }
            g
        };
        let g = group(&[
            (32, 32, 8, 1),
            (0, 0, 32, 2),
            (48, 48, 32, 3),
            (32, 32, 32, 4),
            (48, 32, 32, 5),
            (48, 48, 32, 6),
        ]);
        assert_eq!(pick_group_entry(&g), Ok((2, 256, 256, 32)));
        assert_eq!(
            pick_shell_entries(&g, 2),
            [(3, 48, 48, 32), (4, 32, 32, 32)],
            "48 first, then 32; 32 bits beat 8; the first wins a tie; 48x32 is no shell size"
        );
        // The largest image is itself 48 px: only the 32 px one is added.
        let g = group(&[(48, 48, 32, 1), (32, 32, 4, 2)]);
        assert_eq!(pick_group_entry(&g), Ok((1, 48, 48, 32)));
        assert_eq!(pick_shell_entries(&g, 1), [(2, 32, 32, 4)]);
        assert!(pick_shell_entries(&group(&[(0, 0, 32, 1)]), 1).is_empty());
        assert!(SHELL_SIZES.len() < MAX_ICON_IMAGES);
    }

    #[test]
    fn non_pe_input_is_not_pe() {
        for data in [&b""[..], b"MZ", b"not a pe at all", &[0u8; 512]] {
            let x = main_icon(data);
            assert_eq!(x.icon, Err(IconError::NotPe));
            assert_eq!(x.directories, 0);
        }
    }
}
