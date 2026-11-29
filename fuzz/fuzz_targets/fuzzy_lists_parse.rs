// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the TLSH family list (`av_scan::fuzzy::FamilyList::parse`, D-75) and the icon
//! reference set (`av_scan::icon::IconReferences::parse`, D-78) parsers, including `tlsh2`
//! digest parsing of untrusted strings. No panic or abort; an accepted list keeps every
//! documented cap (entries, `max_distance` ≤ 70, bounded text without control characters,
//! unique ids, canonical digests that parse back to themselves, hashes with the DC bit clear);
//! merging a list into itself fails and changes nothing; rejection messages are printable.
#![no_main]

use std::collections::BTreeSet;

use av_scan::fuzzy::{FAR_MAX_DISTANCE, FamilyList, MAX_FAMILY_ENTRIES, TlshDigest};
use av_scan::icon::{IconReferences, MAX_ICON_REFERENCES};
use av_scan::lists::MAX_LIST_FIELD_CHARS;
use libfuzzer_sys::fuzz_target;

fn printable_bounded(text: &str) -> bool {
    text.chars().count() <= MAX_LIST_FIELD_CHARS && !text.chars().any(char::is_control)
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    // Digest parsing on its own: canonical, round-trips, distance 0 to itself.
    if let Some(d) = TlshDigest::parse(text) {
        assert_eq!(TlshDigest::parse(d.as_str()), Some(d.clone()));
        assert_eq!(d.distance(&d), 0);
    }
    match FamilyList::parse(text) {
        Ok(list) => {
            assert!(list.len() <= MAX_FAMILY_ENTRIES);
            let mut ids = BTreeSet::new();
            for e in list.entries() {
                assert!(ids.insert(e.id.clone()), "duplicate id");
                assert!(e.max_distance <= FAR_MAX_DISTANCE);
                assert_eq!(
                    TlshDigest::parse(e.digest.as_str()).as_ref(),
                    Some(&e.digest)
                );
                let m = list
                    .best_match(&e.digest)
                    .expect("an entry matches its own digest");
                assert_eq!(m.distance, 0);
                for field in [
                    Some(&e.id),
                    Some(&e.family),
                    e.reference.as_ref(),
                    e.false_positives.as_ref(),
                ]
                .into_iter()
                .flatten()
                {
                    assert!(printable_bounded(field), "unbounded field {field:?}");
                }
            }
            if !list.is_empty() {
                let mut copy = list.clone();
                assert!(copy.merge(list.clone()).is_err());
                assert_eq!(copy, list);
            }
        }
        Err(e) => assert!(!e.message.chars().any(char::is_control)),
    }
    match IconReferences::parse(text) {
        Ok(set) => {
            assert!(set.len() <= MAX_ICON_REFERENCES);
            let mut ids = BTreeSet::new();
            for r in set.entries() {
                assert!(ids.insert(r.id.clone()), "duplicate id");
                assert_eq!(r.phash >> 63, 0);
                assert_eq!(set.best_match(r.phash).map(|m| m.distance), Some(0));
                for field in [&r.id, &r.label, &r.source] {
                    assert!(printable_bounded(field), "unbounded field {field:?}");
                }
            }
            if !set.is_empty() {
                let mut copy = set.clone();
                assert!(copy.merge(set.clone()).is_err());
                assert_eq!(copy, set);
            }
        }
        Err(e) => assert!(!e.message.chars().any(char::is_control)),
    }
});
