// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target for the remaining binary parsers behind the Windows sensors (`av-device`):
//! `FILE_NOTIFY_INFORMATION` chains (`ReadDirectoryChangesW`, content produced by the remote
//! server on network shares), `STORAGE_DEVICE_DESCRIPTOR` and device-notification event data.
//! None may panic, read out of bounds or loop without consuming input, and a relative name that
//! passes validation must not be able to leave the watched directory.
#![no_main]

use av_device::notify::{is_safe_relative, map_action, parse_notify_buffer};
use av_device::volume::{MAX_INTERFACE_PATH, parse_interface_event, parse_storage_descriptor};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // ReadDirectoryChangesW buffer.
    let mut items = 0usize;
    let mut failed = false;
    for item in parse_notify_buffer(data) {
        assert!(!failed, "the iterator must stop after an error");
        items += 1;
        match item {
            Ok(record) => {
                assert!(record.name.len() * 2 + 12 <= data.len());
                let _ = (map_action(record.action), record.name_lossy());
                if is_safe_relative(&record.name) {
                    // A name accepted for joining never escapes the watched directory.
                    let name = record.name_lossy();
                    assert!(!name.is_empty() && !name.starts_with('\\') && !name.contains(':'));
                    assert!(!name.contains('/') && !name.contains('\0'));
                    assert!(
                        name.split('\\')
                            .all(|c| !c.is_empty() && c != "." && c != "..")
                    );
                }
            }
            Err(_) => failed = true,
        }
    }
    // Every entry consumes at least its 12-byte header, except a final error.
    assert!(items <= data.len() / 12 + 1);

    // The raw UTF-16 view of the whole input, as a name.
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    if is_safe_relative(&units) {
        assert!(!units.is_empty() && !units.contains(&0) && !units.contains(&u16::from(b':')));
    }

    // Device arrival.
    if let Some(descriptor) = parse_storage_descriptor(data) {
        assert!(data.len() >= 32);
        let _ = descriptor;
    }
    if let Some(link) = parse_interface_event(data) {
        assert!(!link.is_empty() && link.len() <= MAX_INTERFACE_PATH && !link.contains(&0));
    }
});
