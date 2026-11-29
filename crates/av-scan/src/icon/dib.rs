// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! DIB icon images (`RT_ICON` data that is not a PNG; D-77).
//!
//! `BITMAPINFOHEADER` (`biSize` 40, 108 or 124), `biHeight` = 2 × the image height (the XOR
//! bitmap followed by the 1-bpp AND mask), `BI_RGB` only, 1/4/8 bpp with a palette (`biClrUsed`
//! entries, or 2^bpp when 0; BGRA quads), 24 and 32 bpp; rows bottom-up, padded to 4 bytes.
//! Alpha comes from the 32-bpp channel when any pixel has a non-zero alpha, otherwise from the
//! AND mask (set bit = transparent); without a complete AND mask every pixel is opaque.
//! A palette index past the palette is black. Everything else is rejected.

use super::{DecodeError, MAX_DIMENSION, Rgba};

/// `BI_RGB`.
const BI_RGB: u32 = 0;

fn u16_at(d: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        d.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Bytes per row of `width` pixels at `bits` per pixel, padded to 4 bytes.
fn stride(width: usize, bits: usize) -> Option<usize> {
    (width.checked_mul(bits)?.checked_add(31)? / 32).checked_mul(4)
}

/// Decodes a DIB icon image.
///
/// # Errors
/// Unsupported formats and malformed or truncated data.
pub(super) fn decode(d: &[u8]) -> Result<Rgba, DecodeError> {
    let short = DecodeError::Malformed("truncated DIB header");
    let header = usize::try_from(u32_at(d, 0).ok_or(short)?).unwrap_or(usize::MAX);
    if !matches!(header, 40 | 108 | 124) {
        return Err(DecodeError::Unsupported("DIB header size"));
    }
    let width = i32::from_le_bytes(u32_at(d, 4).ok_or(short)?.to_le_bytes());
    let height2 = i32::from_le_bytes(u32_at(d, 8).ok_or(short)?.to_le_bytes());
    let bits = u16_at(d, 14).ok_or(short)?;
    let compression = u32_at(d, 16).ok_or(short)?;
    let colours_used = u32_at(d, 32).ok_or(short)?;
    if compression != BI_RGB {
        return Err(DecodeError::Unsupported("DIB compression"));
    }
    if width <= 0 || height2 <= 0 || height2 % 2 != 0 {
        return Err(DecodeError::Malformed("DIB dimensions"));
    }
    let width = width.unsigned_abs();
    let height = (height2 / 2).unsigned_abs();
    if width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(DecodeError::TooLarge);
    }
    if !matches!(bits, 1 | 4 | 8 | 24 | 32) {
        return Err(DecodeError::Unsupported("DIB bit count"));
    }
    let palette_len = if bits <= 8 {
        let max = 1u32 << bits;
        match colours_used {
            0 => max,
            n if n <= max => n,
            _ => return Err(DecodeError::Malformed("DIB palette larger than 2^bpp")),
        }
    } else if colours_used <= 256 {
        // An optional colour table before 24/32-bpp bits is skipped.
        colours_used
    } else {
        return Err(DecodeError::Malformed("DIB colour table"));
    };
    let (w, h, bpp) = (width as usize, height as usize, usize::from(bits));
    let malformed = DecodeError::Malformed("DIB size");
    let palette_at = header;
    let palette_bytes = (palette_len as usize).checked_mul(4).ok_or(malformed)?;
    let palette = d
        .get(palette_at..palette_at.checked_add(palette_bytes).ok_or(malformed)?)
        .ok_or(DecodeError::Malformed("truncated DIB palette"))?;
    let xor_at = palette_at.checked_add(palette_bytes).ok_or(malformed)?;
    let xor_stride = stride(w, bpp).ok_or(malformed)?;
    let xor_len = xor_stride.checked_mul(h).ok_or(malformed)?;
    let xor = d
        .get(xor_at..xor_at.checked_add(xor_len).ok_or(malformed)?)
        .ok_or(DecodeError::Malformed("truncated DIB bitmap"))?;
    let and_at = xor_at.checked_add(xor_len).ok_or(malformed)?;
    let and_stride = stride(w, 1).ok_or(malformed)?;
    let and_len = and_stride.checked_mul(h).ok_or(malformed)?;
    let mask = and_at
        .checked_add(and_len)
        .and_then(|end| d.get(and_at..end));
    let mut pixels = convert(xor, xor_stride, palette, w, h, bpp);
    apply_alpha(&mut pixels, bpp, mask, and_stride, w, h);
    Ok(Rgba {
        width,
        height,
        pixels,
    })
}

/// RGBA pixels (alpha 255) from the XOR bitmap, top row first.
// `x < w ≤ 512`, `bpp ≤ 32`: every offset is below 2^14 and is read with `get`.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
fn convert(xor: &[u8], stride: usize, palette: &[u8], w: usize, h: usize, bpp: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        let start = (h - 1 - y) * stride;
        let row = xor.get(start..start + stride).unwrap_or_default();
        for x in 0..w {
            let byte = |i: usize| row.get(i).copied().unwrap_or(0);
            let (b, g, r, a) = match bpp {
                24 => (byte(x * 3), byte(x * 3 + 1), byte(x * 3 + 2), 255),
                32 => (
                    byte(x * 4),
                    byte(x * 4 + 1),
                    byte(x * 4 + 2),
                    byte(x * 4 + 3),
                ),
                _ => {
                    let bit = x * bpp;
                    let shift = 8 - bpp - bit % 8;
                    let index = usize::from((byte(bit / 8) >> shift) & (u8::MAX >> (8 - bpp)));
                    let entry = palette.get(index * 4..index * 4 + 3).unwrap_or(&[0, 0, 0]);
                    let c = |i: usize| entry.get(i).copied().unwrap_or(0);
                    (c(0), c(1), c(2), 255)
                }
            };
            out.extend_from_slice(&[r, g, b, a]);
        }
    }
    out
}

/// Sets the alpha channel: the 32-bpp alpha when any is non-zero, otherwise the AND mask, or
/// opaque without a mask.
// `x < w ≤ 512`, `y < h ≤ 512`: offsets below 2^20, all reads and writes through `get`.
#[allow(clippy::arithmetic_side_effects)]
fn apply_alpha(
    pixels: &mut [u8],
    bpp: usize,
    mask: Option<&[u8]>,
    stride: usize,
    w: usize,
    h: usize,
) {
    if bpp == 32
        && pixels
            .chunks_exact(4)
            .any(|p| p.get(3).is_some_and(|&a| a != 0))
    {
        return;
    }
    for y in 0..h {
        let start = (h - 1 - y) * stride;
        let row = mask.and_then(|m| m.get(start..start + stride));
        for x in 0..w {
            let transparent = row
                .and_then(|r| r.get(x / 8))
                .is_some_and(|byte| (byte >> (7 - x % 8)) & 1 == 1);
            if let Some(a) = pixels.get_mut((y * w + x) * 4 + 3) {
                *a = if transparent { 0 } else { 255 };
            }
        }
    }
}
