// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: ransom-note recognition, file-name hint and content assessment of `av-ransom`
//! (Phase 8 WP A) must never panic on arbitrary bytes.
//!
//! A new file in a protected folder is attacker-controlled: its name and content are examined
//! by `note::note_name_hint` / `note::match_note`, its magic and entropy by `sample` and
//! `magic`. Invariants: only the first `MAX_NOTE_BYTES` bytes influence the note match; a match
//! never names a group twice; sampling never reads more than `MAX_SAMPLE_BYTES`.
#![no_main]

use std::io::Cursor;

use av_ransom::note::{MAX_NOTE_BYTES, match_note, note_name_hint};
use av_ransom::sample::{MAX_SAMPLE_BYTES, assess, sample_bytes, sample_reader};
use av_ransom::{magic, sample};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let m = match_note(data);
    let mut groups = m.groups.clone();
    groups.dedup();
    assert_eq!(groups.len(), m.groups.len());
    if data.len() > MAX_NOTE_BYTES {
        assert_eq!(match_note(&data[..MAX_NOTE_BYTES]), m, "only the prefix counts");
    }
    let _ = m.is_note();

    // The first line as a file name.
    let name = String::from_utf8_lossy(data.split(|b| *b == b'\n').next().unwrap_or_default());
    let _ = note_name_hint(&name);
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
    let _ = magic::claim(ext);
    let _ = magic::known_extension(ext);
    let _ = magic::detect(data);

    // Content assessment against itself and against the sample of the reversed input.
    let now = sample_bytes(data);
    let mut rev = data.to_vec();
    rev.reverse();
    let before = sample_bytes(&rev);
    let _ = assess(ext, Some(&before), &now);
    let _ = assess(ext, None, &now);
    assert!(now.entropy.bits() >= 0.0 && now.entropy.bits() <= 8.0);
    struct Counting<'a> {
        inner: Cursor<&'a [u8]>,
        read: usize,
    }
    impl std::io::Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.read += n;
            Ok(n)
        }
    }
    impl std::io::Seek for Counting<'_> {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }
    let mut r = Counting {
        inner: Cursor::new(data),
        read: 0,
    };
    let s = sample_reader(&mut r, data.len() as u64).expect("in-memory read");
    assert!(r.read <= MAX_SAMPLE_BYTES);
    assert_eq!(s.magic, sample::sample_bytes(data).magic);
});
