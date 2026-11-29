// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: raw `RT_ICON` data straight into `av_scan::icon::decode` (DIB and PNG
//! decoders, D-77) and `av_scan::icon::phash` — more coverage than through a whole PE. No
//! panic or abort; a decoded image is at most `MAX_DIMENSION` × `MAX_DIMENSION` with exactly
//! `width × height × 4` bytes; the hash is deterministic with the DC bit clear.
//!
//! Byte 0 selects the input shape: raw bytes (even), or (odd) a well-formed PNG frame whose
//! `IHDR` fields come from the next 10 bytes (dimensions reduced to ≤ 64) and whose `IDAT` is
//! the zlib compression of the rest, so the filter and pixel conversion paths are reached.
#![no_main]

use std::io::Write;

use av_scan::icon::{self, MAX_DIMENSION, PNG_SIGNATURE};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use libfuzzer_sys::fuzz_target;

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0; 4]); // CRCs are not verified
}

fn framed_png(input: &[u8]) -> Option<Vec<u8>> {
    let (head, rest) = input.split_at_checked(10)?;
    let width = u32::from(head[0] % 64) + 1;
    let height = u32::from(head[1] % 64) + 1;
    let mut ihdr = width.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&height.to_be_bytes());
    // depth, colour type, compression, filter, interlace (mostly valid values)
    ihdr.extend_from_slice(&[
        [1, 2, 4, 8, 16][usize::from(head[2] % 5)],
        [0, 2, 3, 4, 6][usize::from(head[3] % 5)],
        0,
        0,
        head[4] % 2,
    ]);
    let mut png = PNG_SIGNATURE.to_vec();
    chunk(&mut png, b"IHDR", &ihdr);
    let palette_len = usize::from(head[5]) % 257;
    let (palette, rest) = rest.split_at_checked(palette_len.saturating_mul(3).min(rest.len()))?;
    if head[6] % 2 == 1 {
        chunk(&mut png, b"PLTE", palette);
    }
    let (trns, rest) = rest.split_at_checked(usize::from(head[7] % 8).min(rest.len()))?;
    if head[8] % 2 == 1 {
        chunk(&mut png, b"tRNS", trns);
    }
    let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
    z.write_all(rest).ok()?;
    let idat = z.finish().ok()?;
    chunk(&mut png, b"IDAT", &idat);
    chunk(&mut png, b"IEND", &[]);
    Some(png)
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let input = if mode % 2 == 0 {
        rest.to_vec()
    } else {
        match framed_png(rest) {
            Some(png) => png,
            None => return,
        }
    };
    if let Ok(img) = icon::decode(&input) {
        assert!(img.width >= 1 && img.width <= MAX_DIMENSION);
        assert!(img.height >= 1 && img.height <= MAX_DIMENSION);
        assert_eq!(
            img.pixels.len() as u64,
            u64::from(img.width) * u64::from(img.height) * 4
        );
        let hash = icon::phash(&img);
        if let Some(h) = hash {
            assert_eq!(h >> 63, 0);
        }
        assert_eq!(icon::phash(&img), hash, "deterministic");
        assert_eq!(icon::decode(&input).ok(), Some(img), "deterministic");
    }
});
