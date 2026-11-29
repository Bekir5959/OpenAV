// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the `av-memscan` parsers of hostile bytes — PE headers and base relocations (the
//! image file on disk and the scanned process's in-memory headers), the image-vs-disk code check
//! (every executable section, relocations recomputed with a load delta), and `/proc/<pid>/maps`
//! lines. They must never panic, must respect their caps and must be deterministic.
#![no_main]

use av_memscan::maps::{MAX_LABEL_CHARS, parse_maps};
use av_memscan::pe::{self, CodeCheck, MAX_RELOCATIONS, MAX_SECTIONS};
use libfuzzer_sys::fuzz_target;

/// Load address used for the code check (a delta from most `ImageBase` values).
const LOADED: u64 = 0x7FF6_1234_0000;
/// Code bytes compared at most.
const MAX_CODE: u64 = 1 << 16;

fuzz_target!(|data: &[u8]| {
    // PE headers and relocations.
    if let Ok(h) = pe::parse_headers(data) {
        assert!(h.sections.len() <= MAX_SECTIONS);
        assert_eq!(pe::parse_headers(data), Ok(h.clone()));
        if let Some(code) = h.code_section() {
            let start = u64::from(code.virtual_address);
            let len = u64::from(code.virtual_size.min(1 << 20));
            if let Ok(r) = pe::relocations_in(data, &h, code.virtual_address, len, MAX_RELOCATIONS)
            {
                assert!(r.len() <= MAX_RELOCATIONS);
                assert!(r.windows(2).all(|w| w[0].rva <= w[1].rva), "sorted");
                for x in r {
                    assert!((1..=8).contains(&x.width()));
                    assert!(x.end() > start && x.rva < start.saturating_add(len));
                }
            }
        }
    }

    // Image check: the first half plays the in-memory headers and code, the whole input the file.
    let half = data.len() / 2;
    let (mem, _) = data.split_at(half);
    let mut read = |rva: u32, buf: &mut [u8]| -> Result<(), String> {
        let start = usize::try_from(rva).map_err(|e| e.to_string())? % (mem.len() + 1);
        let end = start.checked_add(buf.len()).ok_or("overflow")?;
        let src = mem.get(start..end).ok_or("unreadable")?;
        buf.copy_from_slice(src);
        Ok(())
    };
    let first = pe::check_image(mem, data, LOADED, MAX_CODE, &mut read);
    match &first {
        CodeCheck::Unmodified(d) => {
            assert_eq!(d.differing, 0);
            assert!(d.compared <= MAX_CODE && d.masked <= d.compared);
            assert!(d.relocated + d.masked <= d.compared);
        }
        CodeCheck::Modified(d) => {
            assert!(d.differing > 0 && d.differing + d.masked <= d.compared);
            assert!(d.compared <= MAX_CODE);
            assert!(d.first_difference_rva.is_some());
        }
        CodeCheck::Incomplete(d, _) => {
            assert_eq!(d.differing, 0);
            assert!(d.compared > 0 && d.compared <= MAX_CODE);
        }
        CodeCheck::HeaderMismatch(_) | CodeCheck::Failed(_) => {}
    }
    assert_eq!(
        pe::check_image(mem, data, LOADED, MAX_CODE, &mut read),
        first
    );

    // /proc maps.
    let maps = parse_maps(data, 64);
    assert!(maps.regions.len() <= 64);
    for r in &maps.regions {
        assert!(r.base.checked_add(r.size).is_some());
        if let Some(l) = &r.label {
            assert!(l.chars().count() <= MAX_LABEL_CHARS);
            assert!(!l.chars().any(char::is_control));
        }
    }
    assert_eq!(parse_maps(data, 64), maps);
});
