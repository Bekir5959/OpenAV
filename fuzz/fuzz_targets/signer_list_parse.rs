// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: `av_sig::SignerList::parse` (signer lists come from list files and, later,
//! updates) must never panic or abort; an accepted list keeps every documented cap, finds every
//! entry by its thumbprint, has unique ids, and a rejection message is printable.
#![no_main]

use std::collections::BTreeSet;

use av_sig::{MAX_SIGNER_ENTRIES, MAX_SIGNER_FIELD_CHARS, SignerCategory, SignerList};
use libfuzzer_sys::fuzz_target;

fn printable_bounded(text: &str) -> bool {
    text.chars().count() <= MAX_SIGNER_FIELD_CHARS && !text.chars().any(char::is_control)
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match SignerList::parse(text) {
        Ok(list) => {
            assert!(list.len() <= MAX_SIGNER_ENTRIES);
            let mut ids = BTreeSet::new();
            for entry in list.entries() {
                assert!(ids.insert(entry.id.clone()), "duplicate id {}", entry.id);
                let found = list
                    .lookup(&entry.sha256)
                    .expect("every entry is found by its sha256");
                assert_eq!(found, entry);
                let hex: String = entry.sha256.iter().map(|b| format!("{b:02x}")).collect();
                assert_eq!(list.lookup_hex(&hex), Some(entry));
                assert_eq!(list.lookup_hex(&hex.to_uppercase()), Some(entry));
                for field in [
                    Some(&entry.id),
                    entry.sha1.as_ref(),
                    entry.subject.as_ref(),
                    entry.issuer.as_ref(),
                    entry.serial.as_ref(),
                    entry.reason.as_ref(),
                    entry.reference.as_ref(),
                ]
                .into_iter()
                .flatten()
                {
                    assert!(printable_bounded(field), "unbounded field {field:?}");
                }
                match entry.category {
                    SignerCategory::Pua | SignerCategory::RevokedMalicious => {
                        assert!(
                            entry
                                .reason
                                .as_deref()
                                .is_some_and(|r| !r.trim().is_empty())
                        );
                    }
                    SignerCategory::Trusted => assert!(entry.not_before.is_none()),
                }
            }
            // Merging a list into itself conflicts (ids and thumbprints) and changes nothing.
            let mut copy = list.clone();
            if list.is_empty() {
                assert!(copy.merge(list.clone()).is_ok());
            } else {
                assert!(copy.merge(list.clone()).is_err());
            }
            assert_eq!(copy, list);
        }
        Err(e) => {
            assert!(!e.message.is_empty());
            assert!(
                !e.message.chars().any(char::is_control),
                "unsanitized error"
            );
        }
    }
});
