// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the file-infector candidate finder `av_scan::pe::infector::find_candidates`
//! (Phase 6.5 WP E, H-13, D-117).
//!
//! Byte 0 selects the shape: 0 = the raw input as the whole file; 1 = a plain three-section
//! PE32+ host (`.text`, `.rdata` with a real import table, an RWX last section `.tail`) whose
//! host code is the input, so the linear sweep sees arbitrary code; 2 = the same with the entry
//! point moved into the last section by the first two input bytes.
//!
//! Invariants: never panics; at most `MAX_CANDIDATES` candidates with distinct addresses; a
//! candidate implies the host and last section names; in the template every candidate lies in
//! the last section and every branch hook in the host code section; the result is
//! deterministic; a search stopped by `keep_going` is marked incomplete and finds a prefix of
//! the full search's candidates; `keep_going` is asked at most once per `CHECK_EVERY` bytes of
//! code; descriptions are bounded.
#![no_main]

use av_scan::pe::infector::{CHECK_EVERY, Hook, MAX_CANDIDATES, find_candidates};
use libfuzzer_sys::fuzz_target;

const TEXT_RAW: usize = 0x400;
const RDATA_RAW: usize = 0x600;
const LAST_RAW: usize = 0x800;
const LEN: usize = 0x200;

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// The template host (PE32+, image base 0x140000000, sections at 0x1000, 0x2000, 0x3000).
fn host(code: &[u8], entry: u32) -> Vec<u8> {
    let mut pe = vec![0_u8; LAST_RAW + LEN];
    pe[..2].copy_from_slice(b"MZ");
    put32(&mut pe, 0x3c, 0x80);
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut pe, 0x84, 0x8664);
    put16(&mut pe, 0x86, 3);
    put16(&mut pe, 0x94, 240);
    put16(&mut pe, 0x96, 0x0023);
    let opt = 0x98;
    put16(&mut pe, opt, 0x20b);
    put32(&mut pe, opt + 16, entry);
    pe[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000_u64.to_le_bytes());
    put32(&mut pe, opt + 32, 0x1000);
    put32(&mut pe, opt + 36, 0x200);
    put32(&mut pe, opt + 56, 0x4000);
    put32(&mut pe, opt + 60, 0x400);
    put16(&mut pe, opt + 68, 3);
    put32(&mut pe, opt + 108, 16);
    // Import directory: one descriptor for kernel32.dll!ExitProcess.
    put32(&mut pe, opt + 112 + 8, 0x2000);
    put32(&mut pe, opt + 112 + 12, 40);
    put32(&mut pe, RDATA_RAW, 0x2040);
    put32(&mut pe, RDATA_RAW + 12, 0x20a0);
    put32(&mut pe, RDATA_RAW + 16, 0x2060);
    put32(&mut pe, RDATA_RAW + 0x40, 0x2080);
    put32(&mut pe, RDATA_RAW + 0x60, 0x2080);
    pe[RDATA_RAW + 0x82..RDATA_RAW + 0x8e].copy_from_slice(b"ExitProcess\0");
    pe[RDATA_RAW + 0xa0..RDATA_RAW + 0xad].copy_from_slice(b"kernel32.dll\0");
    let sections: [(&[u8], u32, usize, u32); 3] = [
        (b".text", 0x1000, TEXT_RAW, 0x6000_0020),
        (b".rdata", 0x2000, RDATA_RAW, 0x4000_0040),
        (b".tail", 0x3000, LAST_RAW, 0xe000_0020),
    ];
    for (i, (name, rva, raw, flags)) in sections.into_iter().enumerate() {
        let h = opt + 240 + 40 * i;
        pe[h..h + name.len()].copy_from_slice(name);
        put32(&mut pe, h + 8, LEN as u32);
        put32(&mut pe, h + 12, rva);
        put32(&mut pe, h + 16, LEN as u32);
        put32(&mut pe, h + 20, raw as u32);
        put32(&mut pe, h + 36, flags);
    }
    let n = code.len().min(LEN);
    pe[TEXT_RAW..TEXT_RAW + n].copy_from_slice(&code[..n]);
    pe
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let template = mode % 3 != 0;
    let input = match mode % 3 {
        0 => rest.to_vec(),
        1 => host(rest, 0x1000),
        _ => {
            let pick = rest.get(..2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
            host(rest.get(2..).unwrap_or_default(), 0x3000 + u32::from(pick % 0x200))
        }
    };

    let mut asked = 0usize;
    let full = find_candidates(&input, &mut || {
        asked += 1;
        true
    });
    assert!(full.candidates.len() <= MAX_CANDIDATES);
    for (i, c) in full.candidates.iter().enumerate() {
        assert!(
            full.candidates[..i].iter().all(|o| o.rva != c.rva),
            "duplicate candidate"
        );
        assert!(full.host_section.is_some() && full.last_section.is_some());
        let text = full.describe(c);
        assert!(text.len() < 512, "{text}");
        if template {
            assert!((0x3000..0x3200).contains(&c.rva), "{c:?}");
            if let Hook::Branch { from, .. } = c.hook {
                assert!((0x1000..0x1200).contains(&from), "{c:?}");
            }
        }
    }
    // At most one question per CHECK_EVERY bytes of the input (the code is part of it).
    assert!(asked <= input.len() / CHECK_EVERY + 1, "{asked} questions");
    // Deterministic.
    assert_eq!(find_candidates(&input, &mut || true), full);
    // Stopped at the first question: a prefix of the full result, marked incomplete.
    let mut stopped_asked = 0usize;
    let stopped = find_candidates(&input, &mut || {
        stopped_asked += 1;
        false
    });
    assert!(stopped_asked <= 1);
    assert!(stopped.candidates.len() <= full.candidates.len());
    assert_eq!(
        stopped.candidates[..],
        full.candidates[..stopped.candidates.len()]
    );
    if stopped_asked == 1 {
        assert!(
            stopped
                .incomplete
                .as_deref()
                .is_some_and(|why| why.contains("deadline")),
            "{stopped:?}"
        );
    } else {
        assert_eq!(stopped, full);
    }
});
