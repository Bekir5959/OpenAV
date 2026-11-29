//! Fuzz target: the `av-memscan` parsers of hostile bytes — PE headers and base relocations (the
//! image file on disk and the scanned process's in-memory headers), the image-vs-disk code check,
//! and `/proc/<pid>/maps` lines. They must never panic, must respect their caps and must be
//! deterministic.
#![no_main]

use av_memscan::maps::{MAX_LABEL_CHARS, parse_maps};
use av_memscan::pe::{self, CodeCheck, MAX_RELOCATIONS, MAX_SECTIONS};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // PE headers and relocations.
    if let Ok(h) = pe::parse_headers(data) {
        assert!(h.sections.len() <= MAX_SECTIONS);
        assert_eq!(pe::parse_headers(data), Ok(h.clone()));
        if let Some(code) = h.code_section() {
            let len = code.virtual_size.min(1 << 20);
            if let Ok(r) = pe::relocations_in(data, &h, code.virtual_address, len, MAX_RELOCATIONS)
            {
                assert!(r.len() <= MAX_RELOCATIONS);
                for (off, width) in r {
                    assert!(off < len.max(1) && (1..=8).contains(&width));
                }
            }
        }
    }

    // Image check: the first half plays the in-memory headers and code, the whole input the file.
    let half = data.len() / 2;
    let (mem, _) = data.split_at(half);
    let mut read = |rva: u32, len: u32| -> Option<Vec<u8>> {
        let start = usize::try_from(rva).ok()? % (mem.len() + 1);
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        mem.get(start..end).map(<[u8]>::to_vec)
    };
    match pe::check_image(mem, data, 1 << 16, &mut read) {
        CodeCheck::Unmodified(d) => assert_eq!(d.differing, 0),
        CodeCheck::Modified(d) => {
            assert!(d.differing > 0 && d.differing + d.masked <= d.compared);
            assert!(d.first_difference.is_some_and(|f| f < d.compared));
        }
        CodeCheck::HeaderMismatch(_) | CodeCheck::Failed(_) => {}
    }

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
