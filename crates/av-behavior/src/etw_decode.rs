// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounds-checked decoding of ETW property bytes (platform-neutral, fuzzed: `etw_decode`).
//!
//! The Windows sensor (`crate::win`) asks TDH for each property **by name** and hands the raw
//! property bytes to these functions. Everything here treats its input as hostile: every length
//! is checked before use, strings are capped, and malformed input yields `None` — never a panic.
//! No payload offsets are hard-coded: the only layouts decoded here are the documented ones of a
//! single property value (integers, UTF-16/ANSI strings, a SID, a `TOKEN_USER`-prefixed SID,
//! IP addresses and network-order ports, registry string data).

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::event::Integrity;

/// Maximum characters kept from a command line; longer ones are cut and flagged.
pub const MAX_COMMAND_LINE_CHARS: usize = 8192;
/// Maximum characters kept from a path, key or name.
pub const MAX_STRING_CHARS: usize = 4096;
/// Maximum characters of a registry data preview.
pub const MAX_PREVIEW_CHARS: usize = 256;
/// Maximum number of sub-authorities in a SID (`SID_MAX_SUB_AUTHORITIES`).
const MAX_SUB_AUTHORITIES: usize = 15;

/// Reads a little-endian unsigned integer of 1, 2, 4 or 8 bytes (exact length required).
#[must_use]
pub fn uint_le(bytes: &[u8]) -> Option<u64> {
    match bytes.len() {
        1 => bytes.first().map(|b| u64::from(*b)),
        2 => <[u8; 2]>::try_from(bytes)
            .ok()
            .map(|a| u64::from(u16::from_le_bytes(a))),
        4 => <[u8; 4]>::try_from(bytes)
            .ok()
            .map(|a| u64::from(u32::from_le_bytes(a))),
        8 => <[u8; 8]>::try_from(bytes).ok().map(u64::from_le_bytes),
        _ => None,
    }
}

/// Reads a little-endian `u32` (exactly 4 bytes).
#[must_use]
pub fn u32_le(bytes: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(bytes).ok().map(u32::from_le_bytes)
}

/// `FILE_OVERWRITE`: open an existing file and discard its content; fail if it does not exist
/// (Win32 `TRUNCATE_EXISTING`).
const FILE_OVERWRITE: u32 = 4;

/// Whether the `CreateOptions` value of a `Microsoft-Windows-Kernel-File` `Create` event asks
/// for an open that discards the content of an existing file and can never create one. The
/// value is the I/O manager's create parameter: the create options in the low 24 bits and the
/// **disposition in the high 8 bits**.
///
/// Only `FILE_OVERWRITE` qualifies. `FILE_OVERWRITE_IF` and `FILE_SUPERSEDE` also create
/// missing files, which the open record alone cannot tell apart from emptying an existing
/// one, and a new file must first be seen as created (`CreateNewFile`), not as written.
#[must_use]
pub fn overwrites_existing(create_options: u32) -> bool {
    create_options >> 24 == FILE_OVERWRITE
}

/// Reads a pointer-sized value (4 or 8 bytes, as declared by the event header).
#[must_use]
pub fn pointer(bytes: &[u8], pointer_size: usize) -> Option<u64> {
    if bytes.len() != pointer_size || !(pointer_size == 4 || pointer_size == 8) {
        return None;
    }
    uint_le(bytes)
}

/// Decodes UTF-16LE up to the first NUL, keeping at most `max_chars` characters (lossy).
/// Returns the string and whether it was cut. An odd trailing byte is ignored.
#[must_use]
pub fn utf16_bounded(bytes: &[u8], max_chars: usize) -> (String, bool) {
    let units = bytes
        .chunks_exact(2)
        .filter_map(|c| <[u8; 2]>::try_from(c).ok().map(u16::from_le_bytes))
        .take_while(|u| *u != 0);
    let mut out = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for ch in char::decode_utf16(units) {
        if count >= max_chars {
            truncated = true;
            break;
        }
        out.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
        count = count.saturating_add(1);
    }
    (out, truncated)
}

/// Decodes an 8-bit (ANSI/ASCII) string up to the first NUL, at most `max_chars` bytes. Bytes
/// outside ASCII are replaced (the code page is unknown).
#[must_use]
pub fn ansi_bounded(bytes: &[u8], max_chars: usize) -> (String, bool) {
    let mut out = String::new();
    let mut truncated = false;
    for (i, b) in bytes.iter().take_while(|b| **b != 0).enumerate() {
        if i >= max_chars {
            truncated = true;
            break;
        }
        out.push(if b.is_ascii() {
            char::from(*b)
        } else {
            char::REPLACEMENT_CHARACTER
        });
    }
    (out, truncated)
}

/// Formats a binary SID (`S-1-<authority>-<sub>...`). The input may be longer than the SID;
/// only the declared sub-authorities are read.
#[must_use]
pub fn sid_to_string(bytes: &[u8]) -> Option<String> {
    let revision = *bytes.first()?;
    let count = usize::from(*bytes.get(1)?);
    if revision != 1 || count > MAX_SUB_AUTHORITIES {
        return None;
    }
    let auth = bytes.get(2..8)?;
    let authority = auth.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    let mut out = String::new();
    if authority >= 1u64 << 32 {
        write!(out, "S-1-0x{authority:012X}").ok()?;
    } else {
        write!(out, "S-1-{authority}").ok()?;
    }
    for i in 0..count {
        let start = i.checked_mul(4)?.checked_add(8)?;
        let sub = u32_le(bytes.get(start..start.checked_add(4)?)?)?;
        write!(out, "-{sub}").ok()?;
    }
    Some(out)
}

/// Decodes a WBEM SID property (MOF kernel events such as the process start's `UserSID`): a
/// `TOKEN_USER` structure (two pointer-sized fields) followed by the SID. A zero first pointer
/// means "no SID".
#[must_use]
pub fn wbem_sid(bytes: &[u8], pointer_size: usize) -> Option<String> {
    if !(pointer_size == 4 || pointer_size == 8) {
        return None;
    }
    let first = pointer(bytes.get(..pointer_size)?, pointer_size)?;
    if first == 0 {
        return None;
    }
    sid_to_string(bytes.get(pointer_size.checked_mul(2)?..)?)
}

/// Maps a mandatory-label SID (`S-1-16-<rid>`) to an integrity level.
#[must_use]
pub fn integrity_from_label(sid: &str) -> Option<Integrity> {
    let rid: u32 = sid.strip_prefix("S-1-16-")?.parse().ok()?;
    Some(match rid {
        0..0x1000 => Integrity::Untrusted,
        0x1000..0x2000 => Integrity::Low,
        0x2000..0x3000 => Integrity::Medium,
        0x3000..0x4000 => Integrity::High,
        _ => Integrity::System,
    })
}

/// An IPv4 address stored in network byte order (4 bytes).
#[must_use]
pub fn ipv4(bytes: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(bytes).ok().map(Ipv4Addr::from)
}

/// An IPv6 address (16 bytes, network byte order).
#[must_use]
pub fn ipv6(bytes: &[u8]) -> Option<Ipv6Addr> {
    <[u8; 16]>::try_from(bytes).ok().map(Ipv6Addr::from)
}

/// A TCP/UDP port stored in network byte order (2 bytes).
#[must_use]
pub fn port_be(bytes: &[u8]) -> Option<u16> {
    <[u8; 2]>::try_from(bytes).ok().map(u16::from_be_bytes)
}

/// A bounded, printable preview of registry value data: `REG_SZ` (1) and `REG_EXPAND_SZ` (2)
/// as text, `REG_DWORD` (4) as a number; other types and empty data give `None`. Control
/// characters are replaced so the preview is safe to print.
#[must_use]
pub fn registry_preview(value_type: u32, data: &[u8]) -> Option<String> {
    match value_type {
        1 | 2 => {
            let (s, truncated) = utf16_bounded(data, MAX_PREVIEW_CHARS);
            let mut s: String = s
                .chars()
                .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
                .collect();
            if truncated {
                s.push('…');
            }
            Some(s)
        }
        4 => u32_le(data).map(|v| v.to_string()),
        _ => None,
    }
}

/// Joins a registry base key name and a relative name as reported by `CreateKey`/`OpenKey`
/// events. An absolute relative name (starting with `\`) wins; empty parts are skipped. The
/// result is capped at [`MAX_STRING_CHARS`].
#[must_use]
pub fn join_registry_key(base: &str, relative: &str) -> String {
    let joined = if relative.starts_with('\\') || base.is_empty() {
        relative.to_owned()
    } else if relative.is_empty() {
        base.to_owned()
    } else {
        format!("{}\\{}", base.trim_end_matches('\\'), relative)
    };
    // A trailing `\` (`Run\`) would defeat suffix matches on the key: drop it.
    joined
        .trim_end_matches('\\')
        .chars()
        .take(MAX_STRING_CHARS)
        .collect()
}

/// TDH input types the payload walker can size (values of `_TDH_IN_TYPE`, `tdh.h`).
pub mod in_type {
    #![allow(missing_docs)]
    pub const UNICODESTRING: u16 = 1;
    pub const ANSISTRING: u16 = 2;
    pub const INT8: u16 = 3;
    pub const UINT8: u16 = 4;
    pub const INT16: u16 = 5;
    pub const UINT16: u16 = 6;
    pub const INT32: u16 = 7;
    pub const UINT32: u16 = 8;
    pub const INT64: u16 = 9;
    pub const UINT64: u16 = 10;
    pub const FLOAT: u16 = 11;
    pub const DOUBLE: u16 = 12;
    pub const BOOLEAN: u16 = 13;
    pub const BINARY: u16 = 14;
    pub const GUID: u16 = 15;
    pub const POINTER: u16 = 16;
    pub const FILETIME: u16 = 17;
    pub const SYSTEMTIME: u16 = 18;
    pub const SID: u16 = 19;
    pub const HEXINT32: u16 = 20;
    pub const HEXINT64: u16 = 21;
    pub const UNICODECHAR: u16 = 306;
    pub const ANSICHAR: u16 = 307;
    pub const SIZET: u16 = 308;
    pub const WBEMSID: u16 = 310;
}

/// `EVENT_PROPERTY_INFO` flag: the property is a structure (not sized by the walker).
pub const PROPERTY_STRUCT: u32 = 1;
/// `EVENT_PROPERTY_INFO` flag: `length` is the index of the property holding the length.
pub const PROPERTY_PARAM_LENGTH: u32 = 2;
/// `EVENT_PROPERTY_INFO` flag: `count` is the index of the property holding the count.
pub const PROPERTY_PARAM_COUNT: u32 = 4;
/// Most top-level properties a schema may have for the walker (more: TDH per property).
pub const MAX_LAYOUT_PROPERTIES: usize = 64;
/// Most array elements the walker sizes for one property.
const MAX_LAYOUT_ELEMENTS: usize = 4096;

/// Layout data of one top-level property, from the event's TDH schema (`EVENT_PROPERTY_INFO`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PropLayout {
    /// TDH input type ([`in_type`]).
    pub in_type: u16,
    /// `PROPERTY_FLAGS`.
    pub flags: u32,
    /// Fixed element count, or (with [`PROPERTY_PARAM_COUNT`]) the index of the count property.
    pub count: u16,
    /// Fixed length (bytes; characters for strings), 0 if none, or (with
    /// [`PROPERTY_PARAM_LENGTH`]) the index of the length property.
    pub length: u16,
}

/// Locates the top-level properties of one event payload from its schema layout: `(offset,
/// length)` of each property in `data`, in schema order. Walking stops at the first property it
/// cannot size (structures, counted strings, an unknown type, data too short); that property and
/// every later one are `None` and are fetched through TDH instead. Never reads outside `data`.
#[must_use]
pub fn locate_properties(
    layout: &[PropLayout],
    data: &[u8],
    pointer_size: usize,
) -> Vec<Option<(usize, usize)>> {
    let n = layout.len().min(MAX_LAYOUT_PROPERTIES);
    let mut out: Vec<Option<(usize, usize)>> = Vec::with_capacity(n);
    let mut off = 0usize;
    for p in layout.iter().take(n) {
        let Some(len) = property_size(p, &out, data, off, pointer_size) else {
            break;
        };
        out.push(Some((off, len)));
        off = off.saturating_add(len);
    }
    out.resize(n, None);
    out
}

/// Integer value of an already located property (a length or count parameter).
fn param_value(located: &[Option<(usize, usize)>], data: &[u8], index: u16) -> Option<usize> {
    let (o, l) = (*located.get(usize::from(index))?)?;
    usize::try_from(uint_le(data.get(o..o.checked_add(l)?)?)?).ok()
}

fn property_size(
    p: &PropLayout,
    located: &[Option<(usize, usize)>],
    data: &[u8],
    off: usize,
    ptr: usize,
) -> Option<usize> {
    if p.flags & PROPERTY_STRUCT != 0 || !(ptr == 4 || ptr == 8) {
        return None;
    }
    let count = if p.flags & PROPERTY_PARAM_COUNT != 0 {
        param_value(located, data, p.count)?
    } else {
        usize::from(p.count.max(1))
    };
    let length = if p.flags & PROPERTY_PARAM_LENGTH != 0 {
        Some(param_value(located, data, p.length)?)
    } else {
        (p.length > 0).then_some(usize::from(p.length))
    };
    if count > MAX_LAYOUT_ELEMENTS {
        return None;
    }
    let rest = data.get(off..)?;
    let mut total = 0usize;
    for _ in 0..count {
        let n = element_size(p.in_type, length, rest.get(total..)?, ptr)?;
        total = total.checked_add(n)?;
        if total > rest.len() {
            return None;
        }
    }
    Some(total)
}

fn element_size(t: u16, length: Option<usize>, r: &[u8], ptr: usize) -> Option<usize> {
    use in_type as T;
    Some(match t {
        T::INT8 | T::UINT8 | T::ANSICHAR => 1,
        T::INT16 | T::UINT16 | T::UNICODECHAR => 2,
        T::INT32 | T::UINT32 | T::HEXINT32 | T::FLOAT | T::BOOLEAN => 4,
        T::INT64 | T::UINT64 | T::HEXINT64 | T::DOUBLE | T::FILETIME => 8,
        T::GUID | T::SYSTEMTIME => 16,
        T::POINTER | T::SIZET => ptr,
        T::UNICODESTRING => match length {
            Some(n) => n.checked_mul(2)?,
            None => nul_terminated_len(r, 2),
        },
        T::ANSISTRING => match length {
            Some(n) => n,
            None => nul_terminated_len(r, 1),
        },
        T::BINARY => length?,
        T::SID => sid_len(r)?,
        T::WBEMSID => {
            // TOKEN_USER (two pointers) followed by the SID. The size of a null token is not
            // documented: stop walking (TDH locates that property and the later ones).
            if pointer(r.get(..ptr)?, ptr)? == 0 {
                return None;
            } else {
                let token = ptr.checked_mul(2)?;
                token.checked_add(sid_len(r.get(token..)?)?)?
            }
        }
        _ => return None,
    })
}

/// Length of a NUL-terminated string of `unit`-byte characters, terminator included; an
/// unterminated string runs to the end of the data (whole characters only).
fn nul_terminated_len(r: &[u8], unit: usize) -> usize {
    r.chunks_exact(unit)
        .position(|c| c.iter().all(|b| *b == 0))
        .map_or(
            r.len()
                .saturating_sub(r.len().checked_rem(unit).unwrap_or(0)),
            |i| i.saturating_add(1).saturating_mul(unit),
        )
}

/// Size of a binary SID: 8 + 4 per sub-authority.
fn sid_len(r: &[u8]) -> Option<usize> {
    let count = usize::from(*r.get(1)?);
    if *r.first()? != 1 || count > MAX_SUB_AUTHORITIES {
        return None;
    }
    count.checked_mul(4)?.checked_add(8)
}

/// Exercises every decoder on arbitrary bytes (the `etw_decode` fuzz target). Must never panic;
/// checks the decoders' bounds invariants.
pub fn fuzz_decode(data: &[u8]) {
    let selector = data.first().copied().unwrap_or(0);
    let rest = data.get(1..).unwrap_or_default();
    let ptr = if selector & 1 == 0 { 4 } else { 8 };
    // Payload walker: the first bytes describe a layout, the rest is the payload.
    let layout: Vec<PropLayout> = rest
        .chunks_exact(6)
        .take(usize::from(selector >> 2) % 12)
        .map(|c| {
            let w = |i: usize| {
                u16::from_le_bytes([
                    c.get(i).copied().unwrap_or(0),
                    c.get(i.saturating_add(1)).copied().unwrap_or(0),
                ])
            };
            let base = if w(0) & 0x8000 != 0 { 290 } else { 0 };
            PropLayout {
                in_type: (w(0) & 0x1f).saturating_add(base),
                flags: u32::from(w(2) & 0x7),
                count: w(2) >> 8,
                length: w(4),
            }
        })
        .collect();
    let payload = rest
        .get(layout.len().saturating_mul(6)..)
        .unwrap_or_default();
    let spans = locate_properties(&layout, payload, ptr);
    assert_eq!(spans.len(), layout.len());
    let mut end = 0usize;
    for (o, l) in spans.iter().flatten() {
        assert_eq!(*o, end, "contiguous");
        end = o.saturating_add(*l);
        assert!(end <= payload.len(), "in bounds");
    }
    let _ = uint_le(rest);
    let _ = pointer(rest.get(..ptr).unwrap_or_default(), ptr);
    let (s, t) = utf16_bounded(rest, 16);
    assert!(s.chars().count() <= 16 && (t || s.chars().count() <= rest.len() / 2));
    let (a, _) = ansi_bounded(rest, 16);
    assert!(a.chars().count() <= 16);
    if let Some(sid) = sid_to_string(rest) {
        assert!(sid.starts_with("S-1-"));
        let _ = integrity_from_label(&sid);
    }
    let _ = wbem_sid(rest, ptr);
    let _ = (ipv4(rest), ipv6(rest), port_be(rest));
    if let Some(p) = registry_preview(u32::from(selector >> 1), rest) {
        assert!(p.chars().count() <= MAX_PREVIEW_CHARS.saturating_add(1));
        assert!(!p.chars().any(char::is_control));
    }
    let (text, _) = utf16_bounded(rest, MAX_STRING_CHARS);
    let half = text.chars().count() / 2;
    let base: String = text.chars().take(half).collect();
    let relative: String = text.chars().skip(half).collect();
    let joined = join_registry_key(&base, &relative);
    assert!(joined.chars().count() <= MAX_STRING_CHARS);
    assert!(
        !joined.ends_with('\\') || joined.chars().count() == MAX_STRING_CHARS,
        "a joined key ends without `\\` unless cut at the bound"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn lay(in_type: u16, flags: u32, count: u16, length: u16) -> PropLayout {
        PropLayout {
            in_type,
            flags,
            count,
            length,
        }
    }

    #[test]
    fn payload_walker_locates_properties() {
        use in_type as T;
        // pid u32 | ptr | name (UTF-16, NUL) | size u32 | data (BINARY, length = prop 3) |
        // SID S-1-16-8192 | null WBEMSID (not sized) | struct | u32
        let mut d = 7u32.to_le_bytes().to_vec();
        d.extend(0xAAu64.to_le_bytes());
        d.extend(utf16("ab\0"));
        d.extend(3u32.to_le_bytes());
        d.extend([1, 2, 3]);
        d.extend([1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0]);
        d.extend(0u64.to_le_bytes());
        d.extend(9u32.to_le_bytes());
        let layout = [
            lay(T::UINT32, 0, 1, 0),
            lay(T::POINTER, 0, 1, 0),
            lay(T::UNICODESTRING, 0, 1, 0),
            lay(T::UINT32, 0, 1, 0),
            lay(T::BINARY, PROPERTY_PARAM_LENGTH, 1, 3),
            lay(T::SID, 0, 1, 0),
            lay(T::WBEMSID, 0, 1, 0),
            lay(0, PROPERTY_STRUCT, 1, 0),
            lay(T::UINT32, 0, 1, 0),
        ];
        let s = locate_properties(&layout, &d, 8);
        assert_eq!(
            s,
            vec![
                Some((0, 4)),
                Some((4, 8)),
                Some((12, 6)),
                Some((18, 4)),
                Some((22, 3)),
                Some((25, 12)),
                None,
                None,
                None
            ]
        );
        // Truncated data: the string runs to the end, later properties are not located.
        let s = locate_properties(&layout, d.get(..15).unwrap(), 8);
        assert_eq!(s.get(2), Some(&Some((12, 2))));
        assert_eq!(s.get(3), Some(&None));
        // A huge count parameter is refused, not looped over.
        let arr = [
            lay(T::UINT32, 0, 1, 0),
            lay(T::UINT8, PROPERTY_PARAM_COUNT, 0, 0),
        ];
        let s = locate_properties(&arr, &u32::MAX.to_le_bytes(), 4);
        assert_eq!(s, vec![Some((0, 4)), None]);
    }

    /// The disposition is the high byte of `CreateOptions`; only an overwrite that needs an
    /// existing file counts, whatever the option bits below it are.
    #[test]
    fn only_the_overwrite_disposition_empties_an_existing_file() {
        // FILE_WRITE_THROUGH | FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
        let options = 0x0000_0062;
        let with = |disposition: u32| (disposition << 24) | options;
        assert!(overwrites_existing(with(4)), "FILE_OVERWRITE");
        assert!(overwrites_existing(4 << 24));
        for (disposition, name) in [
            (0, "FILE_SUPERSEDE"),
            (1, "FILE_OPEN"),
            (2, "FILE_CREATE"),
            (3, "FILE_OPEN_IF"),
            (5, "FILE_OVERWRITE_IF"),
        ] {
            assert!(!overwrites_existing(with(disposition)), "{name}");
        }
        // An option bit that happens to be 4 is not a disposition.
        assert!(!overwrites_existing(0x0000_0004));
    }

    #[test]
    fn integers_need_exact_sizes() {
        assert_eq!(uint_le(&[1, 0, 0, 0]), Some(1));
        assert_eq!(uint_le(&[1, 2, 3]), None);
        assert_eq!(u32_le(&[0, 1, 0, 0]), Some(256));
        assert_eq!(pointer(&[1, 0, 0, 0, 0, 0, 0, 0], 8), Some(1));
        assert_eq!(pointer(&[1, 0, 0, 0], 8), None);
        assert_eq!(pointer(&[1, 0], 2), None);
    }

    #[test]
    fn utf16_stops_at_nul_and_caps() {
        let mut b = utf16("cmd /c echo hi");
        b.extend_from_slice(&[0, 0, b'x', 0]);
        assert_eq!(utf16_bounded(&b, 100), ("cmd /c echo hi".to_owned(), false));
        assert_eq!(utf16_bounded(&b, 3), ("cmd".to_owned(), true));
        assert_eq!(
            utf16_bounded(&[0x41, 0x00, 0x42], 10),
            ("A".to_owned(), false)
        );
        // Lone surrogate is replaced, not rejected.
        assert_eq!(utf16_bounded(&[0x00, 0xD8], 10).0, "\u{FFFD}");
    }

    #[test]
    fn ansi_replaces_non_ascii() {
        assert_eq!(ansi_bounded(b"WINWORD.EXE\0junk", 15).0, "WINWORD.EXE");
        assert_eq!(ansi_bounded(&[0x41, 0xFF], 15).0, "A\u{FFFD}");
        assert_eq!(ansi_bounded(b"abcdef", 2), ("ab".to_owned(), true));
    }

    fn sid_bytes(authority: u8, subs: &[u32]) -> Vec<u8> {
        let mut b = vec![
            1,
            u8::try_from(subs.len()).unwrap(),
            0,
            0,
            0,
            0,
            0,
            authority,
        ];
        for s in subs {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    #[test]
    fn sids_format_and_reject_garbage() {
        let b = sid_bytes(5, &[21, 1, 2, 3, 1001]);
        assert_eq!(sid_to_string(&b).as_deref(), Some("S-1-5-21-1-2-3-1001"));
        assert_eq!(sid_to_string(&b[..b.len() - 1]), None, "short buffer");
        assert_eq!(sid_to_string(&[2, 0, 0, 0, 0, 0, 0, 5]), None, "revision");
        assert_eq!(
            sid_to_string(&[1, 16, 0, 0, 0, 0, 0, 5]),
            None,
            "too many subs"
        );
        let label = sid_bytes(16, &[0x3000]);
        let s = sid_to_string(&label).unwrap();
        assert_eq!(s, "S-1-16-12288");
        assert_eq!(integrity_from_label(&s), Some(Integrity::High));
        assert_eq!(integrity_from_label("S-1-16-8192"), Some(Integrity::Medium));
        assert_eq!(
            integrity_from_label("S-1-16-16384"),
            Some(Integrity::System)
        );
        assert_eq!(integrity_from_label("S-1-5-18"), None);
    }

    #[test]
    fn wbem_sid_skips_token_user() {
        let mut b = vec![0xAA; 16];
        b.extend(sid_bytes(5, &[18]));
        assert_eq!(wbem_sid(&b, 8).as_deref(), Some("S-1-5-18"));
        let mut b32 = vec![0xAA; 8];
        b32.extend(sid_bytes(5, &[18]));
        assert_eq!(wbem_sid(&b32, 4).as_deref(), Some("S-1-5-18"));
        assert_eq!(wbem_sid(&[0; 8], 8), None, "null SID pointer");
        assert_eq!(wbem_sid(&[1; 3], 8), None);
    }

    #[test]
    fn network_values_are_big_endian() {
        assert_eq!(ipv4(&[127, 0, 0, 1]), Some(Ipv4Addr::LOCALHOST));
        assert_eq!(port_be(&[0x01, 0xBB]), Some(443));
        assert_eq!(ipv6(&[0; 16]), Some(Ipv6Addr::UNSPECIFIED));
        assert_eq!(ipv4(&[1, 2, 3]), None);
    }

    #[test]
    fn registry_previews_are_bounded_and_printable() {
        let mut d = utf16("cmd.exe /c echo av-sim\n");
        d.extend_from_slice(&[0, 0]);
        assert_eq!(
            registry_preview(1, &d).as_deref(),
            Some("cmd.exe /c echo av-sim\u{FFFD}")
        );
        assert_eq!(
            registry_preview(4, &7u32.to_le_bytes()).as_deref(),
            Some("7")
        );
        assert_eq!(registry_preview(3, &[1, 2]), None);
        let long = utf16(&"a".repeat(1000));
        let p = registry_preview(1, &long).unwrap();
        assert_eq!(p.chars().count(), MAX_PREVIEW_CHARS + 1);
    }

    #[test]
    fn registry_keys_join() {
        assert_eq!(
            join_registry_key(r"\REGISTRY\USER\S-1-5-21-1", r"Software\Run"),
            r"\REGISTRY\USER\S-1-5-21-1\Software\Run"
        );
        assert_eq!(
            join_registry_key("", r"\REGISTRY\MACHINE"),
            r"\REGISTRY\MACHINE"
        );
        // Trailing separators are dropped (they would defeat suffix matches, B-0003).
        assert_eq!(join_registry_key(r"\REGISTRY\A\", ""), r"\REGISTRY\A");
        assert_eq!(join_registry_key(r"\X", r"\REGISTRY\B"), r"\REGISTRY\B");
        assert_eq!(
            join_registry_key(
                r"\REGISTRY\MACHINE\",
                r"Software\Microsoft\Windows\CurrentVersion\Run\\"
            ),
            r"\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run"
        );
        assert_eq!(join_registry_key("", r"\"), "");
    }

    #[test]
    fn fuzz_entry_survives_samples() {
        for d in [
            &[][..],
            &[0],
            &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0],
            &[3; 40],
        ] {
            fuzz_decode(d);
        }
    }
}
