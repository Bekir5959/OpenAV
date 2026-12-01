// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! File-infector candidate finder (Phase 6.5 WP E, H-13, D-117).
//!
//! A file infector leaves its host's code intact and adds a small decryptor and body, usually
//! in the last section, reached through the entry point or through one host `call`/`jmp rel32`
//! redirected there (entry-point obscuring, EPO). A packer instead compresses or encrypts the
//! host code itself. [`find_candidates`] returns the addresses the engine emulates from
//! (`Request::start_rva`) when **both** hold:
//!
//! 1. **a structural hook** — the entry point lies in the last section of the section table and
//!    an earlier section is a code section (so the last one is not the image's first or only
//!    code section), *or* a `call rel32` / `jmp rel32` found by a linear-sweep disassembly
//!    (`iced-x86`) of that earlier code section (the *host code section*: the first section
//!    that is executable or holds code and is not the last) targets the last section; and
//! 2. **a host that does not look packed** — no section has a packer's name (the condition of
//!    `PE-PACKER-SECTION`), the host code section's entropy is not above the threshold of
//!    `PE-HIGH-ENTROPY-CODE` (sections below its minimum length are not judged, as there), and
//!    the import table parses and is not empty.
//!
//! The reputation condition (`Unknown`) is the engine's. Bounds: at most
//! [`MAX_SWEEP_BYTES`] of the host code section are disassembled (a larger section is cut and
//! the scan says so), at most [`MAX_CANDIDATES`] distinct candidates are returned in the order
//! found (the entry point first; further distinct targets are counted and reported), and
//! `keep_going` (the scan deadline) is asked every [`CHECK_EVERY`] bytes of code. Parser of
//! untrusted input: no indexing, no panics (goblin runs inside `catch_unwind` in
//! the PE module's parser); covered by the `infector_candidates` fuzz target.

use iced_x86::{Code, Decoder, DecoderOptions, Instruction};

use super::{
    CODE_ENTROPY_THRESHOLD, Depth, MAX_SECTIONS, MIN_ENTROPY_LEN, PACKER_SECTIONS, Parsed,
    SCN_CNT_CODE, SCN_MEM_EXECUTE, Section, Source, clamped, entropy, parse, to_usize,
};

/// Most candidates per object (the entry point included).
pub const MAX_CANDIDATES: usize = 4;
/// Most bytes of the host code section that are disassembled (16 MiB).
pub const MAX_SWEEP_BYTES: usize = 16 << 20;
/// `keep_going` is asked every this many bytes of disassembled code.
pub const CHECK_EVERY: usize = 64 << 10;

/// How a candidate is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hook {
    /// The image's entry point lies in the last section.
    EntryPoint,
    /// A `call rel32` (`call: true`) or `jmp rel32` at RVA `from` in the host code section
    /// targets the last section.
    Branch {
        /// RVA of the branch instruction.
        from: u32,
        /// `call` (true) or `jmp` (false).
        call: bool,
    },
}

/// One address to emulate from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    /// RVA inside the last section (`Request::start_rva`).
    pub rva: u32,
    /// How it is reached.
    pub hook: Hook,
}

/// The result of [`find_candidates`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InfectorScan {
    /// Candidates in the order found (at most [`MAX_CANDIDATES`]).
    pub candidates: Vec<Candidate>,
    /// Name of the host code section (when the image has the shape at all).
    pub host_section: Option<String>,
    /// Name of the last section (when the image has the shape at all).
    pub last_section: Option<String>,
    /// Why the search is incomplete (code cut at [`MAX_SWEEP_BYTES`], more than
    /// [`MAX_CANDIDATES`] candidates, the deadline), if it is.
    pub incomplete: Option<String>,
}

impl InfectorScan {
    /// One line per candidate for reasons and reports, e.g. `call rel32 at 0x1004 in ".text"
    /// into ".tail" at 0x3040`.
    #[must_use]
    pub fn describe(&self, candidate: &Candidate) -> String {
        let last = self.last_section.as_deref().unwrap_or("?");
        match candidate.hook {
            Hook::EntryPoint => {
                format!(
                    "entry point 0x{:X} in the last section {last:?}",
                    candidate.rva
                )
            }
            Hook::Branch { from, call } => format!(
                "{} rel32 at 0x{from:X} in {:?} into the last section {last:?} at 0x{:X}",
                if call { "call" } else { "jmp" },
                self.host_section.as_deref().unwrap_or("?"),
                candidate.rva
            ),
        }
    }
}

/// Finds the file-infector candidates of the PE image `data` (see the module documentation).
/// Never panics; an image that does not parse, does not have the shape or looks packed has no
/// candidates. `keep_going` returning `false` stops the sweep (the result says so).
pub fn find_candidates(data: &[u8], keep_going: &mut dyn FnMut() -> bool) -> InfectorScan {
    let source = Source::new(data, true);
    let Ok(parsed) = parse(&source, Depth::Full).or_else(|_| parse(&source, Depth::Permissive))
    else {
        return InfectorScan::default();
    };
    find_in(data, &parsed, keep_going)
}

fn is_code(s: &Section) -> bool {
    s.has(SCN_MEM_EXECUTE) || s.has(SCN_CNT_CODE)
}

fn find_in(data: &[u8], parsed: &Parsed, keep_going: &mut dyn FnMut() -> bool) -> InfectorScan {
    let mut scan = InfectorScan::default();
    // The real last section must have been parsed (the table is cut at MAX_SECTIONS).
    if parsed.total_sections != parsed.sections.len() || parsed.total_sections > MAX_SECTIONS {
        return scan;
    }
    let Some((last, before)) = parsed.sections.split_last() else {
        return scan;
    };
    let Some(host) = before.iter().find(|s| is_code(s)) else {
        return scan;
    };
    scan.host_section = Some(host.name.clone());
    scan.last_section = Some(last.name.clone());
    // (b) The host does not look packed.
    let packer_name = parsed
        .sections
        .iter()
        .any(|s| PACKER_SECTIONS.contains(&s.name.to_ascii_lowercase().as_str()));
    let host_raw = mapped_code(data, host);
    let high_entropy =
        host_raw.len() >= MIN_ENTROPY_LEN && entropy(host_raw) > CODE_ENTROPY_THRESHOLD;
    if packer_name || high_entropy || parsed.imports.is_none_or(|n| n == 0) {
        return scan;
    }
    let in_last = |rva: u32| last.contains_rva(rva) && rva < parsed.size_of_image;
    let mut extra = 0_usize;
    let mut push = |scan: &mut InfectorScan, candidate: Candidate| {
        if scan.candidates.iter().any(|c| c.rva == candidate.rva) {
            return;
        }
        if scan.candidates.len() < MAX_CANDIDATES {
            scan.candidates.push(candidate);
        } else {
            extra = extra.saturating_add(1);
        }
    };
    // (a) Entry point in the last section.
    if parsed.entry != 0 && in_last(parsed.entry) {
        push(
            &mut scan,
            Candidate {
                rva: parsed.entry,
                hook: Hook::EntryPoint,
            },
        );
    }
    // (a) EPO: rel32 branches of the host code into the last section.
    let cut = host_raw.len() > MAX_SWEEP_BYTES;
    let code = host_raw.get(..MAX_SWEEP_BYTES).unwrap_or(host_raw);
    let bitness = if parsed.is_64 { 64 } else { 32 };
    let mut decoder = Decoder::with_ip(
        bitness,
        code,
        u64::from(host.virtual_address),
        DecoderOptions::NONE,
    );
    let mut instruction = Instruction::default();
    let mut next_check = CHECK_EVERY;
    let mut stopped = false;
    while decoder.can_decode() {
        if decoder.position() >= next_check {
            next_check = next_check.saturating_add(CHECK_EVERY);
            if !keep_going() {
                stopped = true;
                break;
            }
        }
        decoder.decode_out(&mut instruction);
        let call = match instruction.code() {
            Code::Call_rel32_32 | Code::Call_rel32_64 => true,
            Code::Jmp_rel32_32 | Code::Jmp_rel32_64 => false,
            _ => continue,
        };
        let (Ok(target), Ok(from)) = (
            u32::try_from(instruction.near_branch_target()),
            u32::try_from(instruction.ip()),
        ) else {
            continue;
        };
        if in_last(target) {
            push(
                &mut scan,
                Candidate {
                    rva: target,
                    hook: Hook::Branch { from, call },
                },
            );
        }
    }
    let mut why = Vec::new();
    if stopped {
        why.push(format!(
            "stopped by the scan deadline after 0x{:X} bytes of code",
            decoder.position()
        ));
    }
    if cut {
        why.push(format!(
            "only the first {} MiB of the code section {:?} were disassembled",
            MAX_SWEEP_BYTES >> 20,
            host.name
        ));
    }
    if extra > 0 {
        why.push(format!(
            "{extra} further candidate(s) beyond the limit of {MAX_CANDIDATES} not emulated"
        ));
    }
    if !why.is_empty() {
        scan.incomplete = Some(format!("infector candidate search: {}", why.join("; ")));
    }
    scan
}

/// The bytes of `s` the loader maps: its raw data, clamped to the file and to its virtual size
/// (when that is not 0).
fn mapped_code<'a>(data: &'a [u8], s: &Section) -> &'a [u8] {
    let raw = clamped(data, to_usize(s.raw_offset), to_usize(s.raw_size));
    if s.virtual_size == 0 {
        raw
    } else {
        raw.get(..to_usize(s.virtual_size)).unwrap_or(raw)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation
    )]

    use super::*;
    use av_testkit::authenticode::Bits;
    use av_testkit::emu::{
        HOST_FUNCTION_RVA, HOST_LAST_RVA, HOST_TEXT_RVA, HostTail, INFECTED_DECODER_RVA, Infection,
        host_pe, infected_host,
    };

    fn find(data: &[u8]) -> InfectorScan {
        find_candidates(data, &mut || true)
    }

    /// File offset of the host code section in the testkit host.
    const TEXT_RAW: usize = 0x400;
    /// The x64 host's `call rel32` to its own function (`sub rsp, 0x28` first).
    const CALL_AT_64: u32 = HOST_TEXT_RVA + 4;
    const CALL_AT_32: u32 = HOST_TEXT_RVA;

    #[test]
    fn entry_point_in_the_last_section_is_a_candidate() {
        for bits in [Bits::Pe64, Bits::Pe32] {
            let scan = find(&infected_host(bits, Infection::EntryPoint));
            assert_eq!(
                scan.candidates,
                [Candidate {
                    rva: INFECTED_DECODER_RVA,
                    hook: Hook::EntryPoint
                }],
                "{bits:?}"
            );
            assert_eq!(scan.incomplete, None);
            assert_eq!(scan.host_section.as_deref(), Some(".text"));
            assert_eq!(scan.last_section.as_deref(), Some(".tail"));
            assert_eq!(
                scan.describe(&scan.candidates[0]),
                "entry point 0x3040 in the last section \".tail\""
            );
        }
    }

    #[test]
    fn redirected_host_call_is_an_epo_candidate() {
        for (bits, from) in [(Bits::Pe64, CALL_AT_64), (Bits::Pe32, CALL_AT_32)] {
            let scan = find(&infected_host(bits, Infection::Epo));
            assert_eq!(
                scan.candidates,
                [Candidate {
                    rva: INFECTED_DECODER_RVA,
                    hook: Hook::Branch { from, call: true }
                }],
                "{bits:?}"
            );
            assert_eq!(scan.incomplete, None);
        }
        let scan = find(&infected_host(Bits::Pe64, Infection::Epo));
        assert_eq!(
            scan.describe(&scan.candidates[0]),
            "call rel32 at 0x1004 in \".text\" into the last section \".tail\" at 0x3040"
        );
    }

    #[test]
    fn plain_hosts_and_other_shapes_have_no_candidates() {
        for bits in [Bits::Pe64, Bits::Pe32] {
            for tail in [HostTail::Resources, HostTail::Relocations] {
                let scan = find(&host_pe(bits, tail));
                assert!(scan.candidates.is_empty(), "{bits:?} {tail:?}");
                assert_eq!(scan.incomplete, None);
            }
        }
        // A single-section image: its only code section is the last one.
        let single = av_testkit::emu::write_execute_pe(Bits::Pe64);
        assert_eq!(find(&single), InfectorScan::default());
        // Not a PE, or a truncated one.
        assert_eq!(find(b"MZ not a PE"), InfectorScan::default());
        let host = infected_host(Bits::Pe64, Infection::Epo);
        assert!(find(&host[..0x300]).candidates.is_empty());
    }

    /// Patches the host's call target (x64) to `to`.
    fn redirect(pe: &mut [u8], at: u32, to: u32) {
        let offset = TEXT_RAW + (at - HOST_TEXT_RVA) as usize;
        assert_eq!(pe[offset], 0xe8);
        let rel = i64::from(to) - i64::from(at + 5);
        pe[offset + 1..offset + 5].copy_from_slice(&(rel as i32).to_le_bytes());
    }

    #[test]
    fn candidates_are_bounded_and_distinct() {
        // Many `call rel32` into the last section, the same target twice.
        let mut pe = infected_host(Bits::Pe64, Infection::EntryPoint);
        let mut at = HOST_FUNCTION_RVA + 0x10;
        let targets = [0x3050, 0x3050, 0x3060, 0x3070, 0x3080, 0x3090];
        for to in targets {
            let offset = TEXT_RAW + (at - HOST_TEXT_RVA) as usize;
            pe[offset] = 0xe8;
            redirect(&mut pe, at, to);
            at += 5;
        }
        let scan = find(&pe);
        let rvas: Vec<u32> = scan.candidates.iter().map(|c| c.rva).collect();
        assert_eq!(rvas, [INFECTED_DECODER_RVA, 0x3050, 0x3060, 0x3070]);
        assert_eq!(
            scan.incomplete.as_deref(),
            Some(
                "infector candidate search: 2 further candidate(s) beyond the limit of 4 not \
                 emulated"
            )
        );
        // Branches outside the last section are ignored; a `jmp rel32` counts as well.
        let mut pe = host_pe(Bits::Pe64, HostTail::Resources);
        assert!(find(&pe).candidates.is_empty());
        redirect(&mut pe, CALL_AT_64, 0x2000);
        assert!(find(&pe).candidates.is_empty());
        let mut pe = infected_host(Bits::Pe64, Infection::Epo);
        pe[TEXT_RAW + 4] = 0xe9;
        assert_eq!(
            find(&pe).candidates[0].hook,
            Hook::Branch {
                from: CALL_AT_64,
                call: false
            }
        );
        // A target beyond the end of the last section is not a candidate.
        pe[TEXT_RAW + 4] = 0xe8;
        redirect(&mut pe, CALL_AT_64, HOST_LAST_RVA + 0x200);
        assert!(find(&pe).candidates.is_empty());
    }

    #[test]
    fn packed_looking_hosts_are_not_candidates() {
        // A packer section name anywhere.
        let mut pe = infected_host(Bits::Pe64, Infection::EntryPoint);
        let sections = 0x80 + 4 + 20 + 240;
        pe[sections + 40..sections + 48].copy_from_slice(b"UPX1\0\0\0\0");
        assert!(find(&pe).candidates.is_empty());
        // No imports: the import directory is cleared.
        let mut pe = infected_host(Bits::Pe64, Infection::EntryPoint);
        let dirs = 0x80 + 4 + 20 + 112;
        pe[dirs + 8..dirs + 16].fill(0);
        assert!(find(&pe).candidates.is_empty());
        // High-entropy host code (synthetic headers): no candidates; the same section of
        // plain code (int3 padding) has the entry point candidate.
        let mut x = 0x2545_f491_u32;
        let mut noise = vec![0_u8; 0x400];
        for b in &mut noise {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *b = x as u8;
        }
        assert!(entropy(&noise) > CODE_ENTROPY_THRESHOLD);
        let (parsed, mut data) = synthetic(0x400, 0x2010);
        data[..0x400].copy_from_slice(&noise);
        assert!(find_in(&data, &parsed, &mut || true).candidates.is_empty());
        let (parsed, data) = synthetic(0x400, 0x2010);
        assert_eq!(find_in(&data, &parsed, &mut || true).candidates.len(), 1);
        // Below the entropy minimum a section is not judged (as `PE-HIGH-ENTROPY-CODE`).
        let (parsed, mut data) = synthetic(0x1ff, 0x2010);
        data[..0x1ff].copy_from_slice(&noise[..0x1ff]);
        assert_eq!(find_in(&data, &parsed, &mut || true).candidates.len(), 1);
    }

    /// Synthetic headers: a host code section `.text` of `text_len` bytes at RVA 0x1000 (file
    /// offset 0, `int3` padding), the last section `.tail` (0x200 bytes, RWX) right after it,
    /// one import, the entry point at `entry`.
    fn synthetic(text_len: u32, entry: u32) -> (Parsed, Vec<u8>) {
        let last_rva = 0x1000 + text_len.next_multiple_of(0x1000);
        let section = |name: &str, va: u32, raw: u32, size: u32, ch: u32| Section {
            name: name.to_owned(),
            virtual_address: va,
            virtual_size: size,
            raw_offset: raw,
            raw_size: size,
            characteristics: ch,
        };
        let parsed = Parsed {
            is_64: true,
            is_dll: false,
            subsystem: 3,
            entry,
            size_of_headers: 0x400,
            file_alignment: 0x200,
            size_of_image: last_rva + 0x1000,
            total_sections: 2,
            sections: vec![
                section(".text", 0x1000, 0, text_len, 0x6000_0020),
                section(".tail", last_rva, text_len, 0x200, 0xe000_0020),
            ],
            imports: Some(1),
            has_clr: false,
            cert_table: None,
            tls_callbacks: false,
        };
        let data = vec![0xcc; to_usize(text_len) + 0x200];
        (parsed, data)
    }

    /// Writes `call rel32` at file offset `at` of a synthetic image (RVA 0x1000 + `at`) to `to`.
    fn call_at(data: &mut [u8], at: usize, to: u32) {
        let from = 0x1000 + u32::try_from(at).unwrap();
        data[at] = 0xe8;
        let rel = i64::from(to) - i64::from(from + 5);
        data[at + 1..at + 5].copy_from_slice(&(rel as i32).to_le_bytes());
    }

    #[test]
    fn the_deadline_stops_the_sweep() {
        let len = u32::try_from(CHECK_EVERY * 2).unwrap();
        let (parsed, mut data) = synthetic(len, 0x1000);
        let last = parsed.sections[1].virtual_address;
        call_at(&mut data, 0x10, last + 0x10);
        call_at(&mut data, CHECK_EVERY + 0x10, last + 0x20);
        let mut asked = 0;
        let scan = find_in(&data, &parsed, &mut || {
            asked += 1;
            false
        });
        assert_eq!(asked, 1);
        // The call before the first check is found, the one after it is not.
        assert_eq!(scan.candidates.len(), 1);
        assert_eq!(
            scan.incomplete.as_deref(),
            Some(
                "infector candidate search: stopped by the scan deadline after 0x10000 bytes of \
                 code"
            )
        );
        let mut asked = 0;
        let scan = find_in(&data, &parsed, &mut || {
            asked += 1;
            true
        });
        assert_eq!(asked, 1);
        assert_eq!(scan.candidates.len(), 2);
        assert_eq!(scan.incomplete, None);
    }

    #[test]
    fn the_sweep_is_bounded() {
        let len = u32::try_from(MAX_SWEEP_BYTES + 0x1000).unwrap();
        let (parsed, mut data) = synthetic(len, 0x1000);
        let last = parsed.sections[1].virtual_address;
        call_at(&mut data, MAX_SWEEP_BYTES - 0x10, last + 0x10);
        call_at(&mut data, MAX_SWEEP_BYTES + 0x10, last + 0x20);
        let scan = find_in(&data, &parsed, &mut || true);
        assert_eq!(scan.candidates.len(), 1);
        assert_eq!(scan.candidates[0].rva, last + 0x10);
        assert_eq!(
            scan.incomplete.as_deref(),
            Some(
                "infector candidate search: only the first 16 MiB of the code section \".text\" \
                 were disassembled"
            )
        );
    }
}
