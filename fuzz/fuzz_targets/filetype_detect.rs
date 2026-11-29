// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_scan::filetype::{detect, ext_mismatch}` must never panic, must be
//! deterministic, and the reported type must be backed by the magic bytes it implies.
#![no_main]

use av_core::{Direction, Policy, SignalSource, Verdict, decide};
use av_scan::filetype::{FileType, detect, ext_mismatch};
use libfuzzer_sys::fuzz_target;

/// Checks the signal contract; returns whether a signal was emitted.
fn check_signal(name: &str, ty: FileType) -> bool {
    let Some(signal) = ext_mismatch(name, ty) else {
        return false;
    };
    assert_eq!(signal.id, "FT-EXT-MISMATCH");
    assert_eq!(signal.source, SignalSource::FileType);
    assert_eq!(signal.direction, Direction::Suspicious);
    assert_eq!(signal.score, 20);
    let decision = decide(std::slice::from_ref(&signal), &Policy::default());
    assert_eq!(
        decision.verdict,
        Verdict::Clean,
        "a mismatch alone must not convict"
    );
    true
}

fuzz_target!(|data: &[u8]| {
    let ty = detect(data);
    assert_eq!(ty, detect(data), "detect must be deterministic");

    // The type implies its magic bytes; `MZ` always wins (polyglots).
    let mz = data.starts_with(b"MZ");
    assert_eq!(mz, matches!(ty, FileType::Pe | FileType::Mz));
    match ty {
        FileType::Pe => {
            let lfanew = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
            assert_eq!(&data[lfanew..lfanew + 4], b"PE\0\0");
        }
        FileType::Elf => assert!(data.starts_with(b"\x7fELF")),
        FileType::Zip | FileType::Ooxml | FileType::Jar | FileType::Apk | FileType::Msix => {
            assert!(data.starts_with(b"PK"));
        }
        FileType::SevenZip => assert!(data.starts_with(b"7z")),
        FileType::Rar4 | FileType::Rar5 => assert!(data.starts_with(b"Rar!")),
        FileType::Gzip => assert!(data.starts_with(b"\x1f\x8b")),
        FileType::Cab => assert!(data.starts_with(b"MSCF")),
        FileType::Cfb => assert!(data.starts_with(b"\xd0\xcf\x11\xe0")),
        FileType::Tar => assert_eq!(&data[257..262], b"ustar"),
        FileType::Rtf => assert!(data.starts_with(b"{\\rt")),
        FileType::Pdf => assert!(data.windows(5).take(1024).any(|w| w == b"%PDF-")),
        _ => {}
    }
    if data.is_empty() {
        assert_eq!(ty, FileType::Unknown);
    }
    // Text-derived types depend only on the first 4 KiB.
    if ty.is_script() || matches!(ty, FileType::Text | FileType::Html) {
        let head = &data[..data.len().min(4096)];
        assert_eq!(detect(head), ty, "text heuristics looked beyond 4 KiB");
    }

    // Extension consistency.
    let native = matches!(ty, FileType::Pe | FileType::Mz | FileType::Elf);
    assert_eq!(check_signal("sample.pdf", ty), native || ty.is_script());
    assert_eq!(check_signal("SAMPLE.PdF", ty), native || ty.is_script());
    assert_eq!(check_signal("sample.txt", ty), native);
    assert!(!check_signal("sample.exe", ty));
    assert!(!check_signal("sample.unknownext", ty));
    assert!(!check_signal("sample", ty));

    // Arbitrary names (taken from the input) never panic and obey the same contract.
    let name = String::from_utf8_lossy(&data[..data.len().min(128)]);
    if check_signal(&name, ty) {
        assert!(native || ty.is_script());
    }
});
