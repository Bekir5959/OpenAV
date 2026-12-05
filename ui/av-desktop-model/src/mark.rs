// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The AV mark (D-306): the one approved vector path and everything drawn from it — the app
//! tile at any size (the paper-coloured mark at 62 % on an ink square, optically 1 % high), the
//! 16 px tile as a 2 px-stroke pixel drawing (a scaled vector smears at that size) and the
//! Windows `.ico` file. No other logo source exists in the repository.

/// The merged "AV" in a 512 × 512 box (86 % of the box width). One colour, never recoloured
/// with effects.
pub const PATH: &str = "M35.84 407.21H96.2L129.88 315.15H257.93L291.61 407.21H351.97L476.16 94.55H415.8L321.79 331.23L227.77 94.55H160.47ZM241.33 269.77H146.48L193.9 140.15L241.33 269.77Z";

/// The box the path is drawn in.
pub const VIEW_BOX: f64 = 512.0;

/// Ink (`#15171A`) as RGBA.
pub const INK: [u8; 4] = [0x15, 0x17, 0x1A, 0xFF];
/// Paper (`#F2EFE8`) as RGBA.
pub const PAPER: [u8; 4] = [0xF2, 0xEF, 0xE8, 0xFF];

/// The 16 px tile's mark: 2 px strokes, `#` = paper (rows top to bottom).
pub const PIXELS_16: [&str; 16] = [
    "................",
    "................",
    "................",
    ".....###.....##.",
    ".....###.....##.",
    "....##.##...##..",
    "....##.##...##..",
    "....##.##...##..",
    "...##...##.##...",
    "...##...##.##...",
    "...######.###...",
    "..##.....###....",
    "..##.....###....",
    "................",
    "................",
    "................",
];

/// The path's subpaths as closed polygons (absolute `M`, `H`, `V`, `L`, `Z` only).
///
/// # Errors
/// A command or number the mark does not use.
pub fn polygons(path: &str) -> Result<Vec<Vec<(f64, f64)>>, String> {
    let mut out: Vec<Vec<(f64, f64)>> = Vec::new();
    let mut current: Vec<(f64, f64)> = Vec::new();
    let mut cmd = ' ';
    let mut nums: Vec<f64> = Vec::new();
    let mut tokens: Vec<String> = Vec::new();
    let mut tok = String::new();
    for c in path.chars() {
        if c.is_ascii_alphabetic() {
            if !tok.is_empty() {
                tokens.push(std::mem::take(&mut tok));
            }
            tokens.push(c.to_string());
        } else if c == ' ' || c == ',' {
            if !tok.is_empty() {
                tokens.push(std::mem::take(&mut tok));
            }
        } else {
            tok.push(c);
        }
    }
    if !tok.is_empty() {
        tokens.push(tok);
    }
    let flush = |cmd: char,
                 nums: &mut Vec<f64>,
                 current: &mut Vec<(f64, f64)>,
                 out: &mut Vec<Vec<(f64, f64)>>|
     -> Result<(), String> {
        let last = current.last().copied().unwrap_or((0.0, 0.0));
        match (cmd, nums.as_slice()) {
            (' ', []) => {}
            ('M', [x, y]) => {
                if current.len() > 2 {
                    out.push(std::mem::take(current));
                }
                current.clear();
                current.push((*x, *y));
            }
            ('L', [x, y]) => current.push((*x, *y)),
            ('H', [x]) => current.push((*x, last.1)),
            ('V', [y]) => current.push((last.0, *y)),
            ('Z', []) => {
                if current.len() > 2 {
                    out.push(std::mem::take(current));
                }
            }
            (c, n) => return Err(format!("unsupported path step {c} {n:?}")),
        }
        nums.clear();
        Ok(())
    };
    for t in tokens {
        if let Some(c) = t.chars().next().filter(char::is_ascii_alphabetic) {
            flush(cmd, &mut nums, &mut current, &mut out)?;
            cmd = c;
            if c == 'Z' {
                flush(cmd, &mut nums, &mut current, &mut out)?;
                cmd = ' ';
            }
        } else {
            nums.push(t.parse::<f64>().map_err(|e| format!("{t}: {e}"))?);
        }
    }
    flush(cmd, &mut nums, &mut current, &mut out)?;
    if current.len() > 2 {
        out.push(current);
    }
    Ok(out)
}

/// The nonzero winding number of `(x, y)` (the SVG default fill rule).
fn winding(polys: &[Vec<(f64, f64)>], x: f64, y: f64) -> i32 {
    let mut w = 0i32;
    for poly in polys {
        let n = poly.len();
        for i in 0..n {
            let next = i.saturating_add(1).checked_rem(n).unwrap_or(0);
            let (Some(&(x0, y0)), Some(&(x1, y1))) = (poly.get(i), poly.get(next)) else {
                continue;
            };
            if y0 <= y {
                if y1 > y && (x1 - x0) * (y - y0) - (x - x0) * (y1 - y0) > 0.0 {
                    w = w.saturating_add(1);
                }
            } else if y1 <= y && (x1 - x0) * (y - y0) - (x - x0) * (y1 - y0) < 0.0 {
                w = w.saturating_sub(1);
            }
        }
    }
    w
}

/// An RGBA image, rows top to bottom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rgba {
    /// Width = height in pixels.
    pub size: u32,
    /// `size * size * 4` bytes.
    pub data: Vec<u8>,
}

fn blend(dst: [u8; 4], src: [u8; 4], coverage: f64) -> [u8; 4] {
    let c = coverage.clamp(0.0, 1.0);
    let mix = |d: u8, s: u8| -> u8 {
        let v = f64::from(d) + (f64::from(s) - f64::from(d)) * c;
        // Clamped to 0..=255 before the conversion.
        let r = v.round().clamp(0.0, 255.0);
        (0u8..=255).find(|b| f64::from(*b) >= r).unwrap_or(255)
    };
    [
        mix(dst[0], src[0]),
        mix(dst[1], src[1]),
        mix(dst[2], src[2]),
        mix(dst[3], src[3]),
    ]
}

/// The app tile at `size` pixels: an ink square with the paper mark at 62 % of its width,
/// optically 1 % high; at 16 px the pixel drawing.
///
/// # Errors
/// The path does not parse (never for [`PATH`]).
pub fn tile(size: u32) -> Result<Rgba, String> {
    let n = usize::try_from(size).map_err(|e| e.to_string())?;
    let mut data = Vec::with_capacity(n.saturating_mul(n).saturating_mul(4));
    if size == 16 {
        for row in PIXELS_16 {
            for c in row.chars() {
                data.extend_from_slice(if c == '#' { &PAPER } else { &INK });
            }
        }
        return Ok(Rgba { size, data });
    }
    let polys = polygons(PATH)?;
    let s = f64::from(size);
    // The path fills 86 % of its box; the tile shows the mark at 62 %.
    let k = (0.62 / 0.86) * s / VIEW_BOX;
    let off = (s - VIEW_BOX * k) / 2.0;
    let lift = 0.01 * s;
    const SS: u32 = 4;
    for py in 0..size {
        for px in 0..size {
            let mut hits = 0u32;
            for sy in 0..SS {
                for sx in 0..SS {
                    let x = f64::from(px) + (f64::from(sx) + 0.5) / f64::from(SS);
                    let y = f64::from(py) + (f64::from(sy) + 0.5) / f64::from(SS);
                    // Back into the path's coordinates.
                    let vx = (x - off) / k;
                    let vy = (y - off + lift) / k;
                    if winding(&polys, vx, vy) != 0 {
                        hits = hits.saturating_add(1);
                    }
                }
            }
            let cov = f64::from(hits) / f64::from(SS * SS);
            data.extend_from_slice(&blend(INK, PAPER, cov));
        }
    }
    Ok(Rgba { size, data })
}

fn push_u16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn push_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// A Windows `.ico` holding the tile at `sizes` (each ≤ 256), as 32-bit BMP entries.
///
/// # Errors
/// A size out of range or the path does not parse.
pub fn ico(sizes: &[u32]) -> Result<Vec<u8>, String> {
    let mut images = Vec::new();
    for &size in sizes {
        if size == 0 || size > 256 {
            return Err(format!("icon size {size} out of range"));
        }
        let t = tile(size)?;
        let n = usize::try_from(size).map_err(|e| e.to_string())?;
        let mut bmp = Vec::new();
        push_u32(&mut bmp, 40);
        push_u32(&mut bmp, size);
        push_u32(&mut bmp, size.saturating_mul(2));
        push_u16(&mut bmp, 1);
        push_u16(&mut bmp, 32);
        push_u32(&mut bmp, 0);
        let mask_row = (n.div_ceil(32)).saturating_mul(4);
        let pixels = n.saturating_mul(n).saturating_mul(4);
        let image_size = pixels.saturating_add(mask_row.saturating_mul(n));
        push_u32(
            &mut bmp,
            u32::try_from(image_size).map_err(|e| e.to_string())?,
        );
        push_u32(&mut bmp, 0);
        push_u32(&mut bmp, 0);
        push_u32(&mut bmp, 0);
        push_u32(&mut bmp, 0);
        // Bottom-up BGRA rows.
        for row in (0..n).rev() {
            let start = row.saturating_mul(n).saturating_mul(4);
            let line = t
                .data
                .get(start..start.saturating_add(n.saturating_mul(4)))
                .ok_or("tile too small")?;
            for px in line.chunks_exact(4) {
                if let [r, g, b, a] = px {
                    bmp.extend_from_slice(&[*b, *g, *r, *a]);
                }
            }
        }
        // AND mask: all opaque.
        bmp.resize(bmp.len().saturating_add(mask_row.saturating_mul(n)), 0);
        images.push((size, bmp));
    }
    let count = u16::try_from(images.len()).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    push_u16(&mut out, 0);
    push_u16(&mut out, 1);
    push_u16(&mut out, count);
    let mut offset = 6u32.saturating_add(16u32.saturating_mul(u32::from(count)));
    for (size, bmp) in &images {
        let dim = u8::try_from(*size).unwrap_or(0); // 256 is written as 0
        out.extend_from_slice(&[dim, dim, 0, 0]);
        push_u16(&mut out, 1);
        push_u16(&mut out, 32);
        let len = u32::try_from(bmp.len()).map_err(|e| e.to_string())?;
        push_u32(&mut out, len);
        push_u32(&mut out, offset);
        offset = offset.saturating_add(len);
    }
    for (_, bmp) in images {
        out.extend_from_slice(&bmp);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn pixel(t: &Rgba, x: u32, y: u32) -> [u8; 4] {
        let i = usize::try_from((y * t.size + x) * 4).unwrap();
        [t.data[i], t.data[i + 1], t.data[i + 2], t.data[i + 3]]
    }

    #[test]
    fn the_path_parses_into_the_mark_and_its_counter() {
        let p = polygons(PATH).unwrap();
        assert_eq!(p.len(), 2, "outline and the A's counter");
        assert_eq!(p[0].len(), 11);
        assert_eq!(p[1].len(), 4);
        // Inside a stroke, inside the counter (a hole under the nonzero rule), outside.
        assert_ne!(winding(&p, 60.0, 400.0), 0, "A's left foot");
        assert_eq!(winding(&p, 193.9, 230.0), 0, "the counter is open");
        assert_eq!(winding(&p, 10.0, 10.0), 0);
        assert_ne!(winding(&p, 440.0, 110.0), 0, "V's right arm");
        assert!(polygons("M0 0Q1 1 2 2Z").is_err());
    }

    #[test]
    fn tiles_are_ink_with_a_paper_mark() {
        for size in [32, 48, 256] {
            let t = tile(size).unwrap();
            assert_eq!(t.data.len(), usize::try_from(size * size * 4).unwrap());
            assert_eq!(pixel(&t, 0, 0), INK, "corner");
            let paper = t.data.chunks_exact(4).filter(|p| *p == PAPER).count();
            assert!(paper > 0, "{size}: some pixels are fully paper");
        }
        let t = tile(256).unwrap();
        // The mark sits in the middle 62 %: the outer 19 % margin is ink.
        for x in 0..40 {
            assert_eq!(pixel(&t, x, 128), INK);
        }
        let t16 = tile(16).unwrap();
        assert_eq!(t16.data.len(), 16 * 16 * 4);
        assert_eq!(pixel(&t16, 5, 3), PAPER);
        assert_eq!(pixel(&t16, 0, 0), INK);
        for row in PIXELS_16 {
            assert_eq!(row.len(), 16);
        }
    }

    #[test]
    fn the_icon_file_is_well_formed() {
        let sizes = [16, 32, 48, 256];
        let ico = ico(&sizes).unwrap();
        assert_eq!(&ico[..6], &[0, 0, 1, 0, 4, 0]);
        let mut end = 0usize;
        for (i, size) in sizes.iter().enumerate() {
            let e = &ico[6 + i * 16..6 + (i + 1) * 16];
            assert_eq!(e[0], u8::try_from(*size % 256).unwrap());
            let len = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
            let off = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
            let header = &ico[off..off + 40];
            assert_eq!(
                u32::from_le_bytes([header[0], header[1], header[2], header[3]]),
                40
            );
            assert_eq!(
                u32::from_le_bytes([header[8], header[9], header[10], header[11]]),
                size * 2
            );
            end = end.max(off + len);
        }
        assert_eq!(end, ico.len());
        assert!(super::ico(&[0]).is_err());
        assert!(super::ico(&[257]).is_err());
    }
}
