// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the main-icon path of a whole PE (D-76..D-78) — `av_scan::pe::resources`
//! (resource walk, `GRPICONDIR` choice), the DIB/PNG decoders and the pHash through
//! `av_scan::icon::scan_icon` — must never panic or abort; the walk opens at most five
//! directories (≤ `MAX_DIRECTORIES`), the chosen icon range lies inside the input and holds at
//! most `MAX_RESOURCE_DATA` bytes, a hash has its DC bit clear and is deterministic, and the
//! masquerade signal only appears for a non-DLL image with a hash.
//!
//! Byte 0 selects how the input is used: as a whole PE (even), or as the raw `.rsrc` section of
//! a fixed minimal PE (odd), so the walker is reached without first finding valid headers.
#![no_main]

use av_scan::icon::{self, IconReferences, MAX_DIMENSION};
use av_scan::pe::resources::{self, MAX_DIRECTORIES, MAX_RESOURCE_DATA};
use libfuzzer_sys::fuzz_target;

/// A minimal PE32+ (headers + one `.rsrc` section at RVA 0x1000, raw data at 0x200) whose
/// resource directory and section raw data are `rsrc`.
fn pe_with_rsrc(rsrc: &[u8]) -> Vec<u8> {
    let put16 =
        |b: &mut Vec<u8>, at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let mut out = vec![0u8; 0x200];
    out[..2].copy_from_slice(b"MZ");
    put32(&mut out, 0x3c, 0x40);
    out[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    put16(&mut out, coff, 0x8664);
    put16(&mut out, coff + 2, 1);
    put16(&mut out, coff + 16, 240);
    put16(&mut out, coff + 18, 0x0022);
    let opt = coff + 20;
    put16(&mut out, opt, 0x20b);
    put32(&mut out, opt + 32, 0x1000);
    put32(&mut out, opt + 36, 0x200);
    let len = u32::try_from(rsrc.len()).unwrap_or(u32::MAX);
    put32(
        &mut out,
        opt + 56,
        0x1000u32.saturating_add(len.next_multiple_of(0x1000)),
    );
    put32(&mut out, opt + 60, 0x200);
    put32(&mut out, opt + 108, 16);
    put32(&mut out, opt + 112 + 16, 0x1000);
    put32(&mut out, opt + 112 + 20, len);
    let h = opt + 240;
    out[h..h + 5].copy_from_slice(b".rsrc");
    put32(&mut out, h + 8, len);
    put32(&mut out, h + 12, 0x1000);
    put32(&mut out, h + 16, len);
    put32(&mut out, h + 20, 0x200);
    out.extend_from_slice(rsrc);
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let image = if mode % 2 == 0 {
        rest.to_vec()
    } else {
        pe_with_rsrc(rest)
    };
    let extraction = resources::main_icon(&image);
    assert!(extraction.directories <= 5 && extraction.directories <= MAX_DIRECTORIES);
    if let Ok(found) = &extraction.icon {
        assert!(found.data.end <= image.len());
        assert!(found.data.len() <= MAX_RESOURCE_DATA);
        assert!(found.width >= 1 && found.width <= 256 && found.height >= 1 && found.height <= 256);
    }
    let scan = icon::scan_icon(&image);
    assert_eq!(
        scan.icon,
        extraction.icon.as_ref().ok().map(|i| i.data.clone())
    );
    assert_eq!(scan.is_dll, extraction.is_dll);
    if let Ok(hash) = scan.phash {
        assert_eq!(hash >> 63, 0, "the DC bit is always clear");
        assert!(
            hash.count_ones() <= 31,
            "at most 31 AC coefficients exceed the median"
        );
        let bytes = &image[scan.icon.clone().expect("a hash needs an icon")];
        let decoded = icon::decode(bytes).expect("a hashed icon decodes");
        assert!(decoded.width <= MAX_DIMENSION && decoded.height <= MAX_DIMENSION);
        assert_eq!(icon::phash(&decoded), Some(hash), "deterministic");
        // A reference equal to the hash matches exactly when the image is not a DLL.
        let set = IconReferences::parse(&format!(
            "schema = 1\n[[icon]]\nid = \"I-1\"\nlabel = \"x\"\nclass = \"document\"\n\
             phash = \"{}\"\nsource = \"fuzz\"\n",
            icon::phash_hex(hash)
        ))
        .expect("a produced hash is a valid reference");
        let signal = icon::icon_signal(&scan, &set);
        assert_eq!(signal.is_some(), !scan.is_dll);
        if let Some(s) = signal {
            assert_eq!(s.score, 25);
            let ev = &s.evidence[0];
            assert!(ev.offset.saturating_add(ev.length) <= image.len() as u64);
        }
    } else {
        assert!(icon::icon_signal(&scan, &IconReferences::new()).is_none());
    }
});
