// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! PNG icon images (D-77): our own minimal decoder, no new dependency.
//!
//! Signature, then `IHDR` (first) / `PLTE` / `tRNS` / `IDAT` / `IEND`; ancillary chunks are
//! skipped, unknown critical chunks rejected, chunk CRCs not verified (integrity is not a
//! security property here: a corrupted icon only hashes differently). At most
//! [`MAX_CHUNKS`] chunks and [`MAX_IDAT`] bytes of `IDAT` data. The zlib stream is inflated
//! with `flate2` (miniz_oxide) into a buffer of **exactly** the expected size,
//! `height × (1 + ceil(width × bits per pixel / 8))`; a stream that is shorter, longer (an
//! inflate bomb stops after one extra byte) or truncated is rejected. Filters 0–4; colour types
//! 0, 2, 3, 4, 6 with their valid bit depths 1/2/4/8/16 (16-bit samples keep the high byte;
//! a `tRNS` colour key compares full samples). Interlaced images are **unsupported** (no hash,
//! a documented blind spot). A palette index past the palette is opaque black.

use flate2::{Decompress, FlushDecompress, Status};

use super::{DecodeError, MAX_DIMENSION, Rgba};

/// PNG file signature.
pub const SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
/// Most `IDAT` bytes accepted in total.
pub const MAX_IDAT: usize = 1024 * 1024;
/// Most chunks read.
pub const MAX_CHUNKS: usize = 4096;

/// The image header.
#[derive(Debug, Clone, Copy)]
struct Header {
    width: u32,
    height: u32,
    depth: u8,
    colour: u8,
}

impl Header {
    fn channels(self) -> usize {
        match self.colour {
            2 => 3,
            4 => 2,
            6 => 4,
            _ => 1,
        }
    }

    /// Bits per pixel (≤ 64).
    fn bits(self) -> usize {
        self.channels().saturating_mul(usize::from(self.depth))
    }
}

fn be_u32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        d.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn header(data: &[u8]) -> Result<Header, DecodeError> {
    let malformed = DecodeError::Malformed("invalid IHDR");
    if data.len() != 13 {
        return Err(malformed);
    }
    let width = be_u32(data, 0).ok_or(malformed)?;
    let height = be_u32(data, 4).ok_or(malformed)?;
    let field = |i: usize| data.get(i).copied().ok_or(malformed);
    let (depth, colour) = (field(8)?, field(9)?);
    let (compression, filter, interlace) = (field(10)?, field(11)?, field(12)?);
    if width == 0 || height == 0 {
        return Err(malformed);
    }
    if width > MAX_DIMENSION || height > MAX_DIMENSION {
        return Err(DecodeError::TooLarge);
    }
    let valid = match colour {
        0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
        3 => matches!(depth, 1 | 2 | 4 | 8),
        2 | 4 | 6 => matches!(depth, 8 | 16),
        _ => false,
    };
    if !valid || compression != 0 || filter != 0 {
        return Err(malformed);
    }
    match interlace {
        0 => {}
        1 => return Err(DecodeError::Unsupported("interlaced PNG")),
        _ => return Err(malformed),
    }
    Ok(Header {
        width,
        height,
        depth,
        colour,
    })
}

/// What the chunk pass collects.
struct Chunks {
    header: Header,
    palette: Vec<[u8; 3]>,
    transparency: Vec<u8>,
    idat: Vec<u8>,
}

fn chunks(d: &[u8]) -> Result<Chunks, DecodeError> {
    let truncated = DecodeError::Malformed("truncated chunk");
    let mut pos = SIGNATURE.len();
    let mut found: Option<Header> = None;
    let mut palette = Vec::new();
    let mut transparency = Vec::new();
    let mut idat = Vec::new();
    for _ in 0..MAX_CHUNKS {
        let len = be_u32(d, pos).ok_or(truncated)?;
        if len > 0x7FFF_FFFF {
            return Err(DecodeError::Malformed("chunk length"));
        }
        let len = usize::try_from(len).map_err(|_| truncated)?;
        let kind_at = pos.checked_add(4).ok_or(truncated)?;
        let data_at = pos.checked_add(8).ok_or(truncated)?;
        let kind = d.get(kind_at..data_at).ok_or(truncated)?;
        let data_end = data_at.checked_add(len).ok_or(truncated)?;
        let data = d.get(data_at..data_end).ok_or(truncated)?;
        let next = data_end.checked_add(4).ok_or(truncated)?;
        if next > d.len() {
            return Err(truncated);
        }
        pos = next;
        if found.is_none() && kind != b"IHDR" {
            return Err(DecodeError::Malformed("IHDR is not the first chunk"));
        }
        match kind {
            b"IHDR" if found.is_none() => found = Some(header(data)?),
            b"IHDR" => return Err(DecodeError::Malformed("second IHDR")),
            b"PLTE" => {
                if data.len() % 3 != 0 || data.len() > 256 * 3 || !palette.is_empty() {
                    return Err(DecodeError::Malformed("invalid PLTE"));
                }
                palette = data
                    .chunks_exact(3)
                    .map(|c| match c {
                        &[r, g, b] => [r, g, b],
                        _ => [0, 0, 0],
                    })
                    .collect();
            }
            b"tRNS" => {
                if data.len() > 256 {
                    return Err(DecodeError::Malformed("invalid tRNS"));
                }
                transparency = data.to_vec();
            }
            b"IDAT" => {
                if idat.len().saturating_add(data.len()) > MAX_IDAT {
                    return Err(DecodeError::TooLarge);
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => {
                let header = found.ok_or(DecodeError::Malformed("no IHDR"))?;
                return Ok(Chunks {
                    header,
                    palette,
                    transparency,
                    idat,
                });
            }
            other => {
                // Bit 5 of the first byte clear: critical.
                if other.first().is_some_and(|b| b & 0x20 == 0) {
                    return Err(DecodeError::Unsupported("unknown critical PNG chunk"));
                }
            }
        }
    }
    Err(DecodeError::Malformed("too many chunks or no IEND"))
}

/// Inflates exactly `expected` bytes of filtered scanlines.
fn inflate(idat: &[u8], expected: usize) -> Result<Vec<u8>, DecodeError> {
    let mut raw = vec![0u8; expected];
    let mut z = Decompress::new(true);
    let corrupt = DecodeError::Malformed("corrupt zlib stream");
    let status = z
        .decompress(idat, &mut raw, FlushDecompress::Finish)
        .map_err(|_| corrupt)?;
    if usize::try_from(z.total_out()).ok() != Some(expected) {
        return Err(DecodeError::Malformed("less image data than expected"));
    }
    if status != Status::StreamEnd {
        // The buffer is full: the rest of the stream may hold only the checksum.
        let rest = usize::try_from(z.total_in())
            .ok()
            .and_then(|n| idat.get(n..))
            .unwrap_or_default();
        let mut extra = [0u8; 1];
        let status = z
            .decompress(rest, &mut extra, FlushDecompress::Finish)
            .map_err(|_| corrupt)?;
        if usize::try_from(z.total_out()).ok() != Some(expected) {
            return Err(DecodeError::Malformed("more image data than expected"));
        }
        if status != Status::StreamEnd {
            return Err(DecodeError::Malformed("truncated zlib stream"));
        }
    }
    Ok(raw)
}

/// Paeth predictor.
// Byte values widened to `i16`: no overflow.
#[allow(clippy::arithmetic_side_effects)]
fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let (ia, ib, ic) = (i16::from(a), i16::from(b), i16::from(c));
    let p = ia + ib - ic;
    let (pa, pb, pc) = ((p - ia).abs(), (p - ib).abs(), (p - ic).abs());
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

/// Reverses the scanline filter of `line` in place, `prev` being the previous unfiltered
/// line (zeros for the first), `step` the bytes per complete pixel (≥ 1).
fn unfilter(filter: u8, line: &mut [u8], prev: &[u8], step: usize) -> Result<(), DecodeError> {
    for i in 0..line.len() {
        let left = i
            .checked_sub(step)
            .and_then(|j| line.get(j))
            .copied()
            .unwrap_or(0);
        let up = prev.get(i).copied().unwrap_or(0);
        let up_left = i
            .checked_sub(step)
            .and_then(|j| prev.get(j))
            .copied()
            .unwrap_or(0);
        let predicted = match filter {
            0 => 0,
            1 => left,
            2 => up,
            // The sum of two bytes fits in u16; the halved value fits in u8.
            3 => u8::try_from((u16::from(left).saturating_add(u16::from(up))) / 2).unwrap_or(0),
            4 => paeth(left, up, up_left),
            _ => return Err(DecodeError::Malformed("unknown PNG filter")),
        };
        if let Some(b) = line.get_mut(i) {
            *b = b.wrapping_add(predicted);
        }
    }
    Ok(())
}

/// One sample (channel `c` of pixel `x`) of an unfiltered line: `(full value, 8-bit value)`.
// `x < 512`, `c < 4`, depth ≤ 16: offsets below 2^13, read with `get`.
#[allow(clippy::arithmetic_side_effects)]
fn sample(line: &[u8], h: Header, x: usize, c: usize) -> (u16, u8) {
    let byte = |i: usize| line.get(i).copied().unwrap_or(0);
    let index = x * h.channels() + c;
    match h.depth {
        16 => {
            let (hi, lo) = (byte(index * 2), byte(index * 2 + 1));
            (u16::from_be_bytes([hi, lo]), hi)
        }
        8 => (u16::from(byte(index)), byte(index)),
        depth => {
            let depth = usize::from(depth);
            let bit = index * depth;
            let shift = 8 - depth - bit % 8;
            let max = (1u8 << depth) - 1;
            let v = (byte(bit / 8) >> shift) & max;
            // Grey scaled to 0..=255; for palette indices the raw value is used.
            let scaled = u8::try_from(u16::from(v) * 255 / u16::from(max)).unwrap_or(255);
            (u16::from(v), scaled)
        }
    }
}

/// The colour-key sample of `tRNS` channel `c` (2 bytes per channel, big-endian).
fn key(transparency: &[u8], c: usize) -> Option<u16> {
    let at = c.checked_mul(2)?;
    Some(u16::from_be_bytes(
        transparency.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

/// RGBA of pixel `x` of an unfiltered line.
fn pixel(line: &[u8], c: &Chunks, x: usize) -> [u8; 4] {
    let h = c.header;
    let s = |ch: usize| sample(line, h, x, ch);
    match h.colour {
        0 => {
            let (full, g) = s(0);
            let alpha = if key(&c.transparency, 0) == Some(full) {
                0
            } else {
                255
            };
            [g, g, g, alpha]
        }
        2 => {
            let (r, g, b) = (s(0), s(1), s(2));
            let keyed = key(&c.transparency, 0) == Some(r.0)
                && key(&c.transparency, 1) == Some(g.0)
                && key(&c.transparency, 2) == Some(b.0);
            [r.1, g.1, b.1, if keyed { 0 } else { 255 }]
        }
        3 => {
            let index = usize::from(s(0).0);
            let [r, g, b] = c.palette.get(index).copied().unwrap_or([0, 0, 0]);
            let alpha = c.transparency.get(index).copied().unwrap_or(255);
            [r, g, b, alpha]
        }
        4 => {
            let (g, a) = (s(0).1, s(1).1);
            [g, g, g, a]
        }
        _ => [s(0).1, s(1).1, s(2).1, s(3).1],
    }
}

/// Decodes a PNG icon image.
///
/// # Errors
/// Unsupported formats (interlacing) and malformed, truncated or oversized data.
pub(super) fn decode(d: &[u8]) -> Result<Rgba, DecodeError> {
    if !d.starts_with(&SIGNATURE) {
        return Err(DecodeError::Malformed("no PNG signature"));
    }
    let c = chunks(d)?;
    let h = c.header;
    if h.colour == 3 && c.palette.is_empty() {
        return Err(DecodeError::Malformed("palette image without PLTE"));
    }
    let malformed = DecodeError::Malformed("PNG size");
    let w = usize::try_from(h.width).map_err(|_| malformed)?;
    let rows = usize::try_from(h.height).map_err(|_| malformed)?;
    let stride = w
        .checked_mul(h.bits())
        .and_then(|b| b.checked_add(7))
        .ok_or(malformed)?
        / 8;
    let line_len = stride.checked_add(1).ok_or(malformed)?;
    let expected = line_len.checked_mul(rows).ok_or(malformed)?;
    let raw = inflate(&c.idat, expected)?;
    let step = (h.bits() / 8).max(1);
    let mut prev = vec![0u8; stride];
    let mut pixels = Vec::with_capacity(w.saturating_mul(rows).saturating_mul(4));
    for filtered in raw.chunks_exact(line_len) {
        let (&filter, bytes) = filtered.split_first().ok_or(malformed)?;
        let mut line = bytes.to_vec();
        unfilter(filter, &mut line, &prev, step)?;
        for x in 0..w {
            pixels.extend_from_slice(&pixel(&line, &c, x));
        }
        prev = line;
    }
    Ok(Rgba {
        width: h.width,
        height: h.height,
        pixels,
    })
}
