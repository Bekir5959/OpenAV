// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Streaming reader for classic pcap and pcapng capture files (WP C).
//!
//! - Classic pcap: both byte orders, microsecond (`a1b2c3d4`) and nanosecond (`a1b23c4d`)
//!   variants; per record at most [`MAX_CAPTURED`] bytes.
//! - pcapng: section header blocks in either byte order (a file may hold several sections),
//!   interface description blocks (link type per interface, at most [`MAX_INTERFACES`]),
//!   enhanced, simple and obsolete packet blocks; every other block type is skipped. A block is
//!   at most [`MAX_BLOCK`] bytes and its trailing length must repeat the leading one.
//!
//! Timestamps are not interpreted (the report does not need them). Frames are read one at a time
//! from any [`Read`]; the file is never loaded whole.

use std::io::Read;

/// Largest captured length of one frame.
pub const MAX_CAPTURED: usize = 256 * 1024;
/// Largest pcapng block.
pub const MAX_BLOCK: usize = 1024 * 1024;
/// Most interfaces per pcapng section.
pub const MAX_INTERFACES: usize = 64;

/// A read error.
#[derive(Debug)]
pub enum PcapError {
    /// I/O error.
    Io(std::io::Error),
    /// Not a capture file this reader knows.
    UnknownFormat,
    /// A format violation (static reason).
    Malformed(&'static str),
}

impl std::fmt::Display for PcapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "read error: {e}"),
            Self::UnknownFormat => f.write_str("not a pcap or pcapng file"),
            Self::Malformed(why) => write!(f, "malformed capture: {why}"),
        }
    }
}

impl std::error::Error for PcapError {}

/// One captured frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// pcap link type.
    pub link: u32,
    /// Captured bytes.
    pub data: Vec<u8>,
}

#[derive(Debug)]
enum Format {
    Classic { big: bool, link: u32 },
    Ng { big: bool, interfaces: Vec<u32> },
}

/// The reader.
#[derive(Debug)]
pub struct PcapReader<R> {
    inner: R,
    format: Format,
}

const SHB: u32 = 0x0a0d_0d0a;
const BOM: u32 = 0x1a2b_3c4d;

fn u32_of(b: [u8; 4], big: bool) -> u32 {
    if big {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}

fn u16_of(b: [u8; 2], big: bool) -> u16 {
    if big {
        u16::from_be_bytes(b)
    } else {
        u16::from_le_bytes(b)
    }
}

/// Reads exactly `N` bytes; `Ok(None)` at a clean end of input before the first byte.
fn read_array<R: Read, const N: usize>(r: &mut R) -> Result<Option<[u8; N]>, PcapError> {
    let mut buf = [0u8; N];
    let mut got = 0usize;
    while got < N {
        let Some(rest) = buf.get_mut(got..) else {
            break;
        };
        match r.read(rest) {
            Ok(0) => {
                return if got == 0 {
                    Ok(None)
                } else {
                    Err(PcapError::Malformed("truncated"))
                };
            }
            Ok(n) => got = got.saturating_add(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(PcapError::Io(e)),
        }
    }
    Ok(Some(buf))
}

fn read_vec<R: Read>(r: &mut R, n: usize) -> Result<Vec<u8>, PcapError> {
    let mut v = Vec::new();
    let got = r
        .by_ref()
        .take(u64::try_from(n).unwrap_or(u64::MAX))
        .read_to_end(&mut v)
        .map_err(PcapError::Io)?;
    if got != n {
        return Err(PcapError::Malformed("truncated"));
    }
    Ok(v)
}

fn need<T>(v: Option<T>) -> Result<T, PcapError> {
    v.ok_or(PcapError::Malformed("truncated"))
}

impl<R: Read> PcapReader<R> {
    /// Reads the file header.
    ///
    /// # Errors
    /// [`PcapError`].
    pub fn new(mut inner: R) -> Result<Self, PcapError> {
        let magic = read_array::<R, 4>(&mut inner)?.ok_or(PcapError::UnknownFormat)?;
        let format = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => classic(&mut inner, false)?,
            [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => classic(&mut inner, true)?,
            [0x0a, 0x0d, 0x0d, 0x0a] => {
                let big = section_header(&mut inner)?;
                Format::Ng {
                    big,
                    interfaces: Vec::new(),
                }
            }
            _ => return Err(PcapError::UnknownFormat),
        };
        Ok(Self { inner, format })
    }

    /// The next frame, or `None` at the end of the file.
    ///
    /// # Errors
    /// [`PcapError`]; the reader should not be used after an error.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, PcapError> {
        match &mut self.format {
            Format::Classic { big, link } => {
                let Some(h) = read_array::<R, 16>(&mut self.inner)? else {
                    return Ok(None);
                };
                let incl = u32_of(need(h.get(8..12).and_then(|b| b.try_into().ok()))?, *big);
                let incl = usize::try_from(incl).unwrap_or(usize::MAX);
                if incl > MAX_CAPTURED {
                    return Err(PcapError::Malformed("captured length too large"));
                }
                let data = read_vec(&mut self.inner, incl)?;
                Ok(Some(Frame { link: *link, data }))
            }
            Format::Ng { .. } => self.next_ng(),
        }
    }

    fn next_ng(&mut self) -> Result<Option<Frame>, PcapError> {
        loop {
            let Format::Ng { big, interfaces } = &mut self.format else {
                return Ok(None);
            };
            let Some(t) = read_array::<R, 4>(&mut self.inner)? else {
                return Ok(None);
            };
            if u32::from_le_bytes(t) == SHB {
                // A new section: new byte order, new interface list.
                *big = section_header(&mut self.inner)?;
                interfaces.clear();
                continue;
            }
            let big = *big;
            let kind = u32_of(t, big);
            let len = u32_of(need(read_array::<R, 4>(&mut self.inner)?)?, big);
            let len = usize::try_from(len).unwrap_or(usize::MAX);
            if !(12..=MAX_BLOCK).contains(&len) || !len.is_multiple_of(4) {
                return Err(PcapError::Malformed("block length"));
            }
            let body = read_vec(&mut self.inner, len.saturating_sub(12))?;
            let trailer = u32_of(need(read_array::<R, 4>(&mut self.inner)?)?, big);
            if usize::try_from(trailer).ok() != Some(len) {
                return Err(PcapError::Malformed("block trailer"));
            }
            let field = |off: usize| -> Result<u32, PcapError> {
                let b = body
                    .get(off..off.saturating_add(4))
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .ok_or(PcapError::Malformed("block body"))?;
                Ok(u32_of(b, big))
            };
            match kind {
                // Interface description.
                1 => {
                    let b = body
                        .get(0..2)
                        .and_then(|b| <[u8; 2]>::try_from(b).ok())
                        .ok_or(PcapError::Malformed("interface block"))?;
                    if interfaces.len() >= MAX_INTERFACES {
                        return Err(PcapError::Malformed("too many interfaces"));
                    }
                    interfaces.push(u32::from(u16_of(b, big)));
                }
                // Enhanced packet: interface, ts hi, ts lo, captured, original, data.
                6 => {
                    let iface = usize::try_from(field(0)?).unwrap_or(usize::MAX);
                    let caplen = usize::try_from(field(12)?).unwrap_or(usize::MAX);
                    return Ok(Some(packet(
                        &body,
                        20,
                        caplen,
                        interfaces.get(iface).copied(),
                    )?));
                }
                // Obsolete packet: interface (u16), drops (u16), ts hi, ts lo, captured, original.
                2 => {
                    let b = body
                        .get(0..2)
                        .and_then(|b| <[u8; 2]>::try_from(b).ok())
                        .ok_or(PcapError::Malformed("packet block"))?;
                    let iface = usize::from(u16_of(b, big));
                    let caplen = usize::try_from(field(12)?).unwrap_or(usize::MAX);
                    return Ok(Some(packet(
                        &body,
                        20,
                        caplen,
                        interfaces.get(iface).copied(),
                    )?));
                }
                // Simple packet: original length, data (captured = what the block holds).
                3 => {
                    let orig = usize::try_from(field(0)?).unwrap_or(usize::MAX);
                    let caplen = orig.min(body.len().saturating_sub(4));
                    return Ok(Some(packet(&body, 4, caplen, interfaces.first().copied())?));
                }
                _ => {}
            }
        }
    }
}

fn packet(body: &[u8], off: usize, caplen: usize, link: Option<u32>) -> Result<Frame, PcapError> {
    let link = link.ok_or(PcapError::Malformed("packet for an undeclared interface"))?;
    if caplen > MAX_CAPTURED {
        return Err(PcapError::Malformed("captured length too large"));
    }
    let data = body
        .get(off..off.saturating_add(caplen))
        .ok_or(PcapError::Malformed("captured length exceeds the block"))?
        .to_vec();
    Ok(Frame { link, data })
}

fn classic<R: Read>(r: &mut R, big: bool) -> Result<Format, PcapError> {
    let h = need(read_array::<R, 20>(r)?)?;
    let link = u32_of(need(h.get(16..20).and_then(|b| b.try_into().ok()))?, big);
    // The upper bits may carry an FCS length (pcap-savefile); the link type is the low 16.
    Ok(Format::Classic {
        big,
        link: link & 0xffff,
    })
}

/// Reads the rest of a section header block (after its type); returns the byte order.
fn section_header<R: Read>(r: &mut R) -> Result<bool, PcapError> {
    let len_raw = need(read_array::<R, 4>(r)?)?;
    let bom = need(read_array::<R, 4>(r)?)?;
    let big = match (u32::from_le_bytes(bom), u32::from_be_bytes(bom)) {
        (BOM, _) => false,
        (_, BOM) => true,
        _ => return Err(PcapError::Malformed("byte-order magic")),
    };
    let len = usize::try_from(u32_of(len_raw, big)).unwrap_or(usize::MAX);
    if !(28..=MAX_BLOCK).contains(&len) || !len.is_multiple_of(4) {
        return Err(PcapError::Malformed("section header length"));
    }
    // version, section length, options, then the trailing length.
    let rest = read_vec(r, len.saturating_sub(16))?;
    let trailer = need(read_array::<R, 4>(r)?)?;
    if usize::try_from(u32_of(trailer, big)).ok() != Some(len) {
        return Err(PcapError::Malformed("block trailer"));
    }
    let major = rest
        .get(0..2)
        .and_then(|b| <[u8; 2]>::try_from(b).ok())
        .map(|b| u16_of(b, big));
    if major != Some(1) {
        return Err(PcapError::Malformed("unsupported pcapng version"));
    }
    Ok(big)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use av_testkit::net::{pcap_classic, pcapng, pcapng_block as block};

    use super::*;

    fn classic_file(big: bool, link: u32, frames: &[&[u8]]) -> Vec<u8> {
        pcap_classic(
            big,
            link,
            &frames.iter().map(|f| f.to_vec()).collect::<Vec<_>>(),
        )
    }

    fn ng_file(big: bool, link: u16, frames: &[&[u8]]) -> Vec<u8> {
        pcapng(
            big,
            link,
            &frames.iter().map(|f| f.to_vec()).collect::<Vec<_>>(),
        )
    }

    fn read_all(bytes: &[u8]) -> Result<Vec<Frame>, PcapError> {
        let mut r = PcapReader::new(bytes)?;
        let mut out = Vec::new();
        while let Some(f) = r.next_frame()? {
            out.push(f);
        }
        Ok(out)
    }

    #[test]
    fn classic_both_orders() {
        for big in [false, true] {
            let frames = read_all(&classic_file(big, 1, &[b"abc", b"", b"defgh"])).unwrap();
            assert_eq!(frames.len(), 3);
            assert_eq!(
                frames[0],
                Frame {
                    link: 1,
                    data: b"abc".to_vec()
                }
            );
            assert_eq!(frames[2].data, b"defgh");
        }
    }

    #[test]
    fn pcapng_both_orders_with_epb_and_spb() {
        for big in [false, true] {
            let frames = read_all(&ng_file(big, 101, &[b"abc", b"de", b"fghij"])).unwrap();
            let data: Vec<&[u8]> = frames.iter().map(|f| f.data.as_slice()).collect();
            assert_eq!(data, [&b"abc"[..], b"de", b"fghij"]);
            assert!(frames.iter().all(|f| f.link == 101));
        }
        // Two sections in different byte orders.
        let mut two = ng_file(false, 1, &[b"a"]);
        two.extend(ng_file(true, 228, &[b"b"]));
        let frames = read_all(&two).unwrap();
        assert_eq!((frames[0].link, frames[1].link), (1, 228));
    }

    #[test]
    fn rejects_bad_files() {
        assert!(matches!(
            PcapReader::new(&b"PK\x03\x04"[..]),
            Err(PcapError::UnknownFormat)
        ));
        assert!(matches!(
            PcapReader::new(&b""[..]),
            Err(PcapError::UnknownFormat)
        ));
        // Oversized record.
        let mut f = classic_file(false, 1, &[]);
        f.extend_from_slice(&[0; 8]);
        f.extend_from_slice(&(MAX_CAPTURED as u32 + 1).to_le_bytes());
        f.extend_from_slice(&[0; 4]);
        assert!(matches!(
            read_all(&f),
            Err(PcapError::Malformed("captured length too large"))
        ));
        // EPB for an interface that was never declared.
        let mut ng = ng_file(false, 1, &[]);
        let mut epb = vec![5, 0, 0, 0];
        epb.extend_from_slice(&[0; 8]);
        epb.extend_from_slice(&1u32.to_le_bytes());
        epb.extend_from_slice(&1u32.to_le_bytes());
        epb.push(0);
        ng.extend(block(false, 6, &epb));
        assert!(matches!(read_all(&ng), Err(PcapError::Malformed(_))));
        // Mismatched trailer.
        let mut ng = ng_file(false, 1, &[b"abcd"]);
        let n = ng.len();
        ng[n - 1] ^= 1;
        assert!(matches!(
            read_all(&ng),
            Err(PcapError::Malformed("block trailer"))
        ));
    }

    #[test]
    fn truncations_and_mutations_never_panic() {
        for file in [
            classic_file(false, 1, &[b"abcdef", b"gh"]),
            ng_file(true, 1, &[b"abcdef", b"gh", b"ij"]),
        ] {
            for n in 0..file.len() {
                let _ = read_all(&file[..n]);
            }
            for i in 0..file.len() {
                for v in [0u8, 0x0b, 0x7f, 0xff] {
                    let mut m = file.clone();
                    m[i] = v;
                    let _ = read_all(&m);
                }
            }
        }
    }
}
