// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounds-checked little-endian readers for the binary parsers in this crate.

/// Reads `N` bytes at `off`, or `None` when the range is out of bounds or overflows.
fn array_at<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    let end = off.checked_add(N)?;
    b.get(off..end)?.try_into().ok()
}

pub(crate) fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    array_at(b, off).map(u16::from_le_bytes)
}

pub(crate) fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    array_at(b, off).map(u32::from_le_bytes)
}

pub(crate) fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    array_at(b, off).map(u64::from_le_bytes)
}

pub(crate) fn i64_at(b: &[u8], off: usize) -> Option<i64> {
    array_at(b, off).map(i64::from_le_bytes)
}

pub(crate) fn u128_at(b: &[u8], off: usize) -> Option<u128> {
    array_at(b, off).map(u128::from_le_bytes)
}

/// Decodes little-endian UTF-16 code units; a trailing odd byte is ignored.
pub(crate) fn utf16le_units(b: &[u8]) -> Vec<u16> {
    b.chunks_exact(2)
        .filter_map(|c| <[u8; 2]>::try_from(c).ok())
        .map(u16::from_le_bytes)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_are_bounds_checked() {
        let b = [1u8, 0, 2, 0, 0, 0, 0, 0, 9];
        assert_eq!(u16_at(&b, 0), Some(1));
        assert_eq!(u32_at(&b, 2), Some(2));
        assert_eq!(u64_at(&b, 0), Some(0x0002_0001));
        assert_eq!(u64_at(&b, 2), None);
        assert_eq!(u16_at(&b, usize::MAX), None);
        assert_eq!(u128_at(&b, 0), None);
        assert_eq!(i64_at(&b, 1), Some(0x0900_0000_0000_0200));
        assert_eq!(utf16le_units(&b[..5]), vec![1, 2]);
    }
}
