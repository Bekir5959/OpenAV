// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Synthetic icons, icon encoders and PE images with a `.rsrc` section (H-8, D-76..D-78).
//!
//! Every icon here is drawn from simple geometry at run time — a "PDF-like" page with a folded
//! corner and a coloured band, a folder, a gear — so tests never need third-party icon files
//! (which the repository must never contain). Shapes use a handful of flat colours and fully
//! transparent pixels are `(0, 0, 0, 0)`, so the same image fits a palette and survives every
//! encoding (DIB 1/4/8/24/32 bpp, PNG colour types 0/2/3/4/6) unchanged.

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;

/// An RGBA image, top row first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// `width × height × 4` bytes.
    pub rgba: Vec<u8>,
}

impl Image {
    /// An image of `width × height` pixels from `f(x, y)`.
    pub fn from_fn(width: u32, height: u32, f: impl Fn(u32, u32) -> [u8; 4]) -> Self {
        let mut rgba = Vec::with_capacity((width * height * 4) as usize);
        for y in 0..height {
            for x in 0..width {
                rgba.extend_from_slice(&f(x, y));
            }
        }
        Self {
            width,
            height,
            rgba,
        }
    }

    /// The pixel at `(x, y)`.
    #[must_use]
    pub fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        let at = ((y * self.width + x) * 4) as usize;
        self.rgba[at..at + 4].try_into().unwrap()
    }

    /// Every pixel through `f`.
    #[must_use]
    pub fn map(&self, f: impl Fn([u8; 4]) -> [u8; 4]) -> Self {
        Self::from_fn(self.width, self.height, |x, y| f(self.pixel(x, y)))
    }

    /// The distinct colours in first-seen order.
    #[must_use]
    pub fn colours(&self) -> Vec<[u8; 4]> {
        let mut out: Vec<[u8; 4]> = Vec::new();
        for p in self.rgba.chunks_exact(4) {
            let p: [u8; 4] = p.try_into().unwrap();
            if !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }
}

const CLEAR: [u8; 4] = [0, 0, 0, 0];
const WHITE: [u8; 4] = [255, 255, 255, 255];
const OUTLINE: [u8; 4] = [64, 64, 64, 255];
const FOLD: [u8; 4] = [200, 200, 200, 255];
const TEXT: [u8; 4] = [150, 150, 150, 255];

/// Position of pixel `p` of `size` as a fraction ×1000 (pixel centre).
fn unit(p: u32, size: u32) -> i64 {
    (i64::from(p) * 2 + 1) * 500 / i64::from(size)
}

/// A "PDF-like" document icon of `size × size` pixels: a white page with a dark outline, a
/// folded top-right corner, grey text lines and a coloured band (`band`, e.g. red).
#[must_use]
pub fn pdf_like(size: u32, band: [u8; 3]) -> Image {
    let t = (1000 / i64::from(size)).max(30); // outline thickness ≥ one pixel
    Image::from_fn(size, size, |x, y| {
        let (u, v) = (unit(x, size), unit(y, size));
        let (left, right, top, bottom, fold) = (180, 820, 60, 940, 220);
        if !(left..right).contains(&u) || !(top..bottom).contains(&v) {
            return CLEAR;
        }
        // Folded corner: the triangle above the diagonal is cut away, below it is the fold.
        let dx = u - (right - fold);
        let dy = v - top;
        if dx > 0 && dy < fold {
            if dx > dy {
                return CLEAR;
            }
            return if dx > dy - t { OUTLINE } else { FOLD };
        }
        if u < left + t || u >= right - t || v < top + t || v >= bottom - t {
            return OUTLINE;
        }
        if (560..740).contains(&v) && (left + t..right - t).contains(&u) {
            return [band[0], band[1], band[2], 255];
        }
        let line = |y0: i64| (y0..y0 + t.max(40)).contains(&v) && (280..640).contains(&u);
        if line(300) || line(380) || line(460) {
            return TEXT;
        }
        WHITE
    })
}

/// A folder icon: a yellow body with a tab at the top left.
#[must_use]
pub fn folder(size: u32) -> Image {
    Image::from_fn(size, size, |x, y| {
        let (u, v) = (unit(x, size), unit(y, size));
        let tab = (80..450).contains(&u) && (180..300).contains(&v);
        let body = (80..920).contains(&u) && (280..860).contains(&v);
        let front = (80..920).contains(&u) && (400..860).contains(&v);
        if front {
            [250, 205, 80, 255]
        } else if tab || body {
            [220, 170, 50, 255]
        } else {
            CLEAR
        }
    })
}

/// A gear icon (the negative example): a grey ring with eight teeth and a hole.
#[must_use]
pub fn gear(size: u32) -> Image {
    Image::from_fn(size, size, |x, y| {
        let (u, v) = (unit(x, size) - 500, unit(y, size) - 500);
        let r2 = u * u + v * v;
        let ring = (110 * 110..300 * 300).contains(&r2);
        // Teeth: eight spokes (axis-aligned and diagonal) reaching radius 430.
        let spoke = r2 < 430 * 430
            && (u.abs() < 60 || v.abs() < 60 || (u - v).abs() < 85 || (u + v).abs() < 85);
        if (ring || spoke) && r2 >= 110 * 110 {
            [90, 90, 100, 255]
        } else {
            CLEAR
        }
    })
}

/// Nearest-neighbour rescale to `size × size`.
#[must_use]
pub fn rescale(img: &Image, size: u32) -> Image {
    Image::from_fn(size, size, |x, y| {
        img.pixel(x * img.width / size, y * img.height / size)
    })
}

fn put16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// A DIB icon image (`BITMAPINFOHEADER`, `BI_RGB`, XOR bitmap + AND mask, bottom-up) of `img`
/// at `bits` per pixel (1, 4, 8: palette of the image's colours, which must fit; 24; 32 with
/// the alpha channel). Transparent pixels set the AND mask bit.
#[must_use]
pub fn dib(img: &Image, bits: u16) -> Vec<u8> {
    let (w, h) = (img.width as usize, img.height as usize);
    let palette: Vec<[u8; 4]> = if bits <= 8 {
        let colours: Vec<[u8; 4]> = img
            .colours()
            .into_iter()
            .map(|c| if c[3] == 0 { CLEAR } else { c })
            .fold(Vec::new(), |mut v, c| {
                if !v.contains(&c) {
                    v.push(c);
                }
                v
            });
        assert!(
            colours.len() <= 1 << bits,
            "too many colours for {bits} bpp"
        );
        colours
    } else {
        Vec::new()
    };
    let mut out = Vec::new();
    put32(&mut out, 40);
    put32(&mut out, img.width);
    put32(&mut out, img.height * 2);
    put16(&mut out, 1);
    put16(&mut out, bits);
    put32(&mut out, 0); // BI_RGB
    put32(&mut out, 0); // biSizeImage
    put32(&mut out, 0);
    put32(&mut out, 0);
    put32(&mut out, palette.len() as u32);
    put32(&mut out, 0);
    for c in &palette {
        out.extend_from_slice(&[c[2], c[1], c[0], 0]);
    }
    let stride = (w * bits as usize).div_ceil(32) * 4;
    for y in (0..h).rev() {
        let mut row = vec![0u8; stride];
        for x in 0..w {
            let p = img.pixel(x as u32, y as u32);
            let p = if p[3] == 0 { CLEAR } else { p };
            match bits {
                32 => row[x * 4..x * 4 + 4].copy_from_slice(&[p[2], p[1], p[0], p[3]]),
                24 => row[x * 3..x * 3 + 3].copy_from_slice(&[p[2], p[1], p[0]]),
                _ => {
                    let index = palette.iter().position(|c| *c == p).unwrap() as u8;
                    let bit = x * bits as usize;
                    row[bit / 8] |= index << (8 - bits as usize - bit % 8);
                }
            }
        }
        out.extend_from_slice(&row);
    }
    let mask_stride = w.div_ceil(32) * 4;
    for y in (0..h).rev() {
        let mut row = vec![0u8; mask_stride];
        for x in 0..w {
            if img.pixel(x as u32, y as u32)[3] == 0 {
                row[x / 8] |= 0x80 >> (x % 8);
            }
        }
        out.extend_from_slice(&row);
    }
    out
}

/// PNG colour types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PngColour {
    /// Type 0: grey (the image's red channel), transparent pixels by a `tRNS` key.
    Grey,
    /// Type 2: RGB, transparent pixels by a `tRNS` key (black, which the image must not use).
    Rgb,
    /// Type 3: palette with `tRNS` alpha.
    Palette,
    /// Type 4: grey + alpha.
    GreyAlpha,
    /// Type 6: RGBA.
    Rgba,
}

/// How [`png`] encodes.
#[derive(Debug, Clone, Copy)]
pub struct PngOptions {
    /// Colour type.
    pub colour: PngColour,
    /// Bit depth (valid for the colour type).
    pub depth: u8,
    /// Set the interlace flag (the data stays non-interlaced: decoders must reject it first).
    pub interlaced: bool,
}

impl Default for PngOptions {
    fn default() -> Self {
        Self {
            colour: PngColour::Rgba,
            depth: 8,
            interlaced: false,
        }
    }
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crate::crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Paeth predictor (PNG).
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

/// The filtered scanlines of `rows` (filter type `row % 5`, so every filter is used).
fn filter_rows(rows: &[Vec<u8>], step: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let empty = vec![0u8; rows.first().map_or(0, Vec::len)];
    for (r, line) in rows.iter().enumerate() {
        let prev = if r == 0 { &empty } else { &rows[r - 1] };
        let filter = (r % 5) as u8;
        out.push(filter);
        for i in 0..line.len() {
            let left = if i >= step { line[i - step] } else { 0 };
            let up = prev[i];
            let up_left = if i >= step { prev[i - step] } else { 0 };
            let predicted = match filter {
                0 => 0,
                1 => left,
                2 => up,
                3 => ((u16::from(left) + u16::from(up)) / 2) as u8,
                _ => paeth(left, up, up_left),
            };
            out.push(line[i].wrapping_sub(predicted));
        }
    }
    out
}

/// A PNG of `img` (see [`PngOptions`]); `IDAT` is zlib-compressed with `flate2`.
#[must_use]
pub fn png(img: &Image, opts: PngOptions) -> Vec<u8> {
    let depth = opts.depth;
    let (colour_type, channels) = match opts.colour {
        PngColour::Grey => (0u8, 1usize),
        PngColour::Rgb => (2, 3),
        PngColour::Palette => (3, 1),
        PngColour::GreyAlpha => (4, 2),
        PngColour::Rgba => (6, 4),
    };
    let palette: Vec<[u8; 4]> = if opts.colour == PngColour::Palette {
        let colours = img.colours();
        assert!(
            colours.len() <= 1 << depth,
            "too many colours for depth {depth}"
        );
        colours
    } else {
        Vec::new()
    };
    let wide = |v: u8| -> Vec<u8> {
        if depth == 16 {
            (u16::from(v) * 257).to_be_bytes().to_vec()
        } else {
            vec![v]
        }
    };
    let grey_max = (1u16 << depth.min(8)) - 1;
    let mut rows = Vec::new();
    for y in 0..img.height {
        let mut samples: Vec<u16> = Vec::new(); // sub-byte depths
        let mut line = Vec::new();
        for x in 0..img.width {
            let p = img.pixel(x, y);
            match opts.colour {
                PngColour::Rgba => {
                    for c in p {
                        line.extend(wide(c));
                    }
                }
                PngColour::Rgb => {
                    for c in &p[..3] {
                        line.extend(wide(*c));
                    }
                }
                PngColour::GreyAlpha => {
                    line.extend(wide(p[0]));
                    line.extend(wide(p[3]));
                }
                PngColour::Grey if depth >= 8 => {
                    line.extend(wide(if p[3] == 0 { 0 } else { p[0] }))
                }
                PngColour::Grey => {
                    let g = if p[3] == 0 { 0 } else { u16::from(p[0]) };
                    samples.push(g * grey_max / 255);
                }
                PngColour::Palette => {
                    samples.push(palette.iter().position(|c| *c == p).unwrap() as u16);
                }
            }
        }
        if !samples.is_empty() && depth == 8 {
            line.extend(samples.iter().map(|&s| s as u8));
        } else if !samples.is_empty() {
            let mut packed = vec![0u8; (samples.len() * depth as usize).div_ceil(8)];
            for (i, s) in samples.iter().enumerate() {
                let bit = i * depth as usize;
                packed[bit / 8] |= (*s as u8) << (8 - depth as usize - bit % 8);
            }
            line = packed;
        }
        rows.push(line);
    }
    let step = (channels * depth as usize / 8).max(1);
    let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
    z.write_all(&filter_rows(&rows, step)).unwrap();
    let idat = z.finish().unwrap();

    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&img.width.to_be_bytes());
    ihdr.extend_from_slice(&img.height.to_be_bytes());
    ihdr.extend_from_slice(&[depth, colour_type, 0, 0, u8::from(opts.interlaced)]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"tEXt", b"Comment\0synthetic test icon");
    match opts.colour {
        PngColour::Palette => {
            let plte: Vec<u8> = palette.iter().flat_map(|c| [c[0], c[1], c[2]]).collect();
            chunk(&mut out, b"PLTE", &plte);
            let trns: Vec<u8> = palette.iter().map(|c| c[3]).collect();
            chunk(&mut out, b"tRNS", &trns);
        }
        PngColour::Grey => chunk(&mut out, b"tRNS", &[0, 0]),
        PngColour::Rgb => chunk(&mut out, b"tRNS", &[0, 0, 0, 0, 0, 0]),
        _ => {}
    }
    // Split IDAT into two chunks: decoders must concatenate them.
    let half = idat.len() / 2;
    chunk(&mut out, b"IDAT", &idat[..half]);
    chunk(&mut out, b"IDAT", &idat[half..]);
    chunk(&mut out, b"IEND", &[]);
    out
}

/// A resource name: an integer id or a string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResName {
    /// Integer id.
    Id(u16),
    /// String name (stored as `IMAGE_RESOURCE_DIR_STRING_U`).
    Name(String),
}

/// One resource for [`resource_section`].
#[derive(Debug, Clone)]
pub struct Resource {
    /// Type id (3 = `RT_ICON`, 14 = `RT_GROUP_ICON`).
    pub type_id: u16,
    /// Name.
    pub name: ResName,
    /// Language id.
    pub lang: u16,
    /// Data.
    pub data: Vec<u8>,
}

/// Names of one resource type with their (language, resource index) pairs.
type Names = Vec<(ResName, Vec<(u16, usize)>)>;

/// A `GRPICONDIR` with one entry per `(width, height, bit count, data size, id)`; a side of
/// 256 is stored as 0.
#[must_use]
pub fn group_icon(entries: &[(u32, u32, u16, usize, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    put16(&mut out, 0);
    put16(&mut out, 1);
    put16(&mut out, entries.len() as u16);
    for &(w, h, bits, size, id) in entries {
        out.extend_from_slice(&[(w % 256) as u8, (h % 256) as u8, 0, 0]);
        put16(&mut out, 1);
        put16(&mut out, bits);
        put32(&mut out, size as u32);
        put16(&mut out, id);
    }
    out
}

/// A resource section (`.rsrc` raw data) whose data RVAs assume it is mapped at `base_rva`.
/// Types appear in first-seen order, names in first-seen order within their type, then
/// languages; directory counts are computed from the entries (string names are counted as
/// named entries wherever they appear, so the caller controls the order).
#[must_use]
pub fn resource_section(base_rva: u32, resources: &[Resource]) -> Vec<u8> {
    // Group: type -> name -> [(lang, data index)]
    let mut types: Vec<(u16, Names)> = Vec::new();
    for (i, r) in resources.iter().enumerate() {
        let t = match types.iter().position(|(id, _)| *id == r.type_id) {
            Some(t) => t,
            None => {
                types.push((r.type_id, Vec::new()));
                types.len() - 1
            }
        };
        let names = &mut types[t].1;
        let n = match names.iter().position(|(name, _)| *name == r.name) {
            Some(n) => n,
            None => {
                names.push((r.name.clone(), Vec::new()));
                names.len() - 1
            }
        };
        names[n].1.push((r.lang, i));
    }
    let dir_size = |entries: usize| 16 + 8 * entries;
    // Layout: root, type dirs, name dirs (lang dirs), data entries, strings, data.
    let mut offset = dir_size(types.len());
    let mut type_dir_at = Vec::new();
    for (_, names) in &types {
        type_dir_at.push(offset);
        offset += dir_size(names.len());
    }
    let mut lang_dir_at = Vec::new();
    for (_, names) in &types {
        let mut v = Vec::new();
        for (_, langs) in names {
            v.push(offset);
            offset += dir_size(langs.len());
        }
        lang_dir_at.push(v);
    }
    let data_entry_at = offset;
    offset += 16 * resources.len();
    let mut string_at = Vec::new();
    for (_, names) in &types {
        let mut v = Vec::new();
        for (name, _) in names {
            v.push(offset);
            if let ResName::Name(s) = name {
                offset += 2 + 2 * s.encode_utf16().count();
            }
        }
        string_at.push(v);
    }
    offset = offset.next_multiple_of(8);
    let mut data_at = Vec::new();
    for r in resources {
        data_at.push(offset);
        offset = (offset + r.data.len()).next_multiple_of(8);
    }
    let mut out = vec![0u8; offset];
    let w16 =
        |out: &mut Vec<u8>, at: usize, v: u16| out[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let w32 =
        |out: &mut Vec<u8>, at: usize, v: u32| out[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let header = |out: &mut Vec<u8>, at: usize, named: usize, ids: usize| {
        w16(out, at + 12, named as u16);
        w16(out, at + 14, ids as u16);
    };
    header(&mut out, 0, 0, types.len());
    for (t, (type_id, names)) in types.iter().enumerate() {
        w32(&mut out, 16 + 8 * t, u32::from(*type_id));
        w32(
            &mut out,
            16 + 8 * t + 4,
            0x8000_0000 | type_dir_at[t] as u32,
        );
        let named = names
            .iter()
            .filter(|(n, _)| matches!(n, ResName::Name(_)))
            .count();
        header(&mut out, type_dir_at[t], named, names.len() - named);
        for (n, (name, langs)) in names.iter().enumerate() {
            let e = type_dir_at[t] + 16 + 8 * n;
            match name {
                ResName::Id(id) => w32(&mut out, e, u32::from(*id)),
                ResName::Name(s) => {
                    let at = string_at[t][n];
                    w32(&mut out, e, 0x8000_0000 | at as u32);
                    let units: Vec<u16> = s.encode_utf16().collect();
                    w16(&mut out, at, units.len() as u16);
                    for (k, u) in units.iter().enumerate() {
                        w16(&mut out, at + 2 + 2 * k, *u);
                    }
                }
            }
            let ld = lang_dir_at[t][n];
            w32(&mut out, e + 4, 0x8000_0000 | ld as u32);
            header(&mut out, ld, 0, langs.len());
            for (l, (lang, index)) in langs.iter().enumerate() {
                let le = ld + 16 + 8 * l;
                let de = data_entry_at + 16 * index;
                w32(&mut out, le, u32::from(*lang));
                w32(&mut out, le + 4, de as u32);
                w32(&mut out, de, base_rva + data_at[*index] as u32);
                w32(&mut out, de + 4, resources[*index].data.len() as u32);
            }
        }
    }
    for (r, at) in resources.iter().zip(&data_at) {
        out[*at..*at + r.data.len()].copy_from_slice(&r.data);
    }
    out
}

/// RVA at which [`pe_with_rsrc`] maps the `.rsrc` section.
pub const RSRC_RVA: u32 = 0x2000;
/// File offset of the `.rsrc` section's raw data in [`pe_with_rsrc`] images.
pub const RSRC_RAW: usize = 0x400;

/// [`crate::pe`]`(&[])` plus a second section `.rsrc` holding `rsrc` (mapped at
/// [`RSRC_RVA`], raw data at [`RSRC_RAW`]) and the resource data directory pointing at its
/// first `dir_size` bytes.
#[must_use]
pub fn pe_with_rsrc_dir(rsrc: &[u8], dir_size: u32) -> Vec<u8> {
    let mut out = crate::pe(&[]);
    assert_eq!(out.len(), RSRC_RAW);
    let coff = 0x44;
    let opt = coff + 20;
    let set16 =
        |b: &mut Vec<u8>, at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let set32 =
        |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    set16(&mut out, coff + 2, 2);
    let raw_size = rsrc.len().max(1).next_multiple_of(0x200);
    let image_size = RSRC_RVA as usize + rsrc.len().max(1).next_multiple_of(0x1000);
    set32(&mut out, opt + 56, image_size as u32);
    set32(&mut out, opt + 112 + 16, RSRC_RVA);
    set32(&mut out, opt + 112 + 20, dir_size);
    let h = crate::PE_SECTION_HEADER + 40;
    out[h..h + 5].copy_from_slice(b".rsrc");
    set32(&mut out, h + 8, rsrc.len() as u32);
    set32(&mut out, h + 12, RSRC_RVA);
    set32(&mut out, h + 16, raw_size as u32);
    set32(&mut out, h + 20, RSRC_RAW as u32);
    set32(&mut out, h + 36, 0x4000_0040); // INITIALIZED_DATA | READ
    out.extend_from_slice(rsrc);
    out.resize(RSRC_RAW + raw_size, 0);
    out
}

/// [`pe_with_rsrc_dir`] with the directory covering the whole section.
#[must_use]
pub fn pe_with_rsrc(rsrc: &[u8]) -> Vec<u8> {
    pe_with_rsrc_dir(rsrc, rsrc.len() as u32)
}

/// A PE whose resources are `resources` (built by [`resource_section`]).
#[must_use]
pub fn pe_with_resources(resources: &[Resource]) -> Vec<u8> {
    pe_with_rsrc(&resource_section(RSRC_RVA, resources))
}

/// A PE executable whose main icon is `image` (DIB or PNG `RT_ICON` data, id 1) described as
/// `width × height × bits` in its single icon group (id 1, language 0x409).
#[must_use]
pub fn pe_with_icon(image: &[u8], width: u32, height: u32, bits: u16) -> Vec<u8> {
    pe_with_resources(&[
        Resource {
            type_id: 3,
            name: ResName::Id(1),
            lang: 0x409,
            data: image.to_vec(),
        },
        Resource {
            type_id: 14,
            name: ResName::Id(1),
            lang: 0x409,
            data: group_icon(&[(width, height, bits, image.len(), 1)]),
        },
    ])
}

/// Sets `IMAGE_FILE_DLL` in the COFF characteristics of an image built here.
pub fn pe_set_dll(image: &mut [u8]) {
    let at = 0x44 + 18;
    let v = u16::from_le_bytes([image[at], image[at + 1]]) | 0x2000;
    image[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_icons_have_few_colours_and_clear_background() {
        for img in [pdf_like(48, [220, 30, 30]), folder(48), gear(48)] {
            assert!(img.colours().len() <= 16, "{}", img.colours().len());
            assert_eq!(img.pixel(0, 0), CLEAR);
        }
        let pdf = pdf_like(32, [220, 30, 30]);
        assert!(pdf.colours().contains(&[220, 30, 30, 255]));
    }

    #[test]
    fn rsrc_pe_layout() {
        let image = pe_with_icon(&[1, 2, 3], 16, 16, 32);
        assert_eq!(&image[RSRC_RAW..RSRC_RAW + 4], &[0, 0, 0, 0]);
        assert_eq!(image.len() % 0x200, 0);
        let mut dll = image.clone();
        pe_set_dll(&mut dll);
        assert_ne!(dll, image);
    }
}
