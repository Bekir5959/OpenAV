// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 1.5 work package E: TLSH fuzzy hashing (D-75) and the icon pHash masquerade check
//! (D-76..D-78). Uses only `av_testkit` (seeded pseudo-random PEs, synthetic icons drawn at run
//! time, in-memory archives); the family lists and reference sets are the tests' own — the
//! bundled ones ship empty. Nothing is executed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

use av_core::{SignalSource, Verdict};
use av_scan::engine::{DedupLimits, Engine, EngineConfig, ObjectReport, Origin};
use av_scan::fuzzy::{FUZZY_TLSH_FAR, FUZZY_TLSH_NEAR, FamilyList, TLSH_TEXT_LEN};
use av_scan::hashdb::HashDb;
use av_scan::icon::{
    self, DecodeError, ICON_MASQUERADE_ID, IconReferences, MAX_HAMMING, NoHash, Rgba,
};
use av_scan::names::DOUBLE_EXT_ID;
use av_scan::pe::resources::{self, IconError};
use av_scan::yara::RuleSet;
use av_testkit as tk;
use av_testkit::icons::{self as ik, Image, PngColour, PngOptions, ResName, Resource};

const RED: [u8; 3] = [220, 30, 30];

fn engine_with(config: EngineConfig) -> Engine {
    Engine::new(config, RuleSet::builtin().unwrap(), HashDb::new()).unwrap()
}

fn engine(families: FamilyList, icons: IconReferences) -> Engine {
    engine_with(EngineConfig {
        fuzzy_families: families,
        icon_references: icons,
        ..EngineConfig::default()
    })
}

fn scan_with(e: &Engine, name: &str, data: &[u8]) -> ObjectReport {
    let mut sc = e.scanner();
    e.scan_bytes(&mut sc, name, data, Origin::default())
}

fn ids(r: &ObjectReport) -> Vec<&str> {
    r.signals.iter().map(|s| s.id.as_str()).collect()
}

/// Deterministic pseudo-random bytes (xorshift64*).
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed.max(1);
    (0..len)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8
        })
        .collect()
}

fn family_list(entries: &[(&str, &str, Option<u32>)]) -> FamilyList {
    let mut text = String::from("schema = 1\n");
    for (id, tlsh, max) in entries {
        text.push_str(&format!(
            "[[family]]\nid = \"{id}\"\nfamily = \"Test.Family\"\ntlsh = \"{tlsh}\"\n\
             reference = \"synthetic fixture\"\n"
        ));
        if let Some(max) = max {
            text.push_str(&format!("max_distance = {max}\n"));
        }
    }
    FamilyList::parse(&text).unwrap()
}

fn rgba(img: &Image) -> Rgba {
    Rgba {
        width: img.width,
        height: img.height,
        pixels: img.rgba.clone(),
    }
}

fn hash_of(img: &Image) -> u64 {
    icon::phash(&rgba(img)).expect("synthetic icons are not flat")
}

fn references(entries: &[(&str, u64)]) -> IconReferences {
    let mut text = String::from("schema = 1\n");
    for (id, hash) in entries {
        text.push_str(&format!(
            "[[icon]]\nid = \"{id}\"\nlabel = \"pdf-document\"\nclass = \"document\"\n\
             phash = \"{}\"\nsource = \"synthetic test icon\"\n",
            icon::phash_hex(*hash)
        ));
    }
    IconReferences::parse(&text).unwrap()
}

/// The reference set of the icon tests: the PDF-like icon at 48 × 48.
fn pdf_references() -> IconReferences {
    references(&[("I-0001", hash_of(&ik::pdf_like(48, RED)))])
}

fn png_rgba(img: &Image) -> Vec<u8> {
    ik::png(img, PngOptions::default())
}

// ---------------------------------------------------------------------------------------------
// TLSH (D-75)
// ---------------------------------------------------------------------------------------------

/// WP E acceptance: the TLSH of a fixture and of its 1-byte variant are within the near band
/// of a test list holding the fixture's digest.
#[test]
fn tlsh_fixture_and_one_byte_variant_are_near() {
    let section = noise(42, 64 * 1024);
    let fixture = tk::pe_with_section(&section, &[]);
    let mut changed = section.clone();
    changed[30_000] ^= 0x01;
    let variant = tk::pe_with_section(&changed, &[]);

    let plain = engine(FamilyList::new(), IconReferences::new());
    let digest = scan_with(&plain, "fixture.exe", &fixture)
        .tlsh
        .expect("a 64 KiB PE has a TLSH digest");
    assert_eq!(digest.len(), TLSH_TEXT_LEN);
    assert!(digest.starts_with("T1"));
    let before = scan_with(&plain, "variant.exe", &variant);
    assert!(!ids(&before).iter().any(|id| id.starts_with("FUZZY-")));
    assert_eq!(before.verdict, Verdict::Clean, "{:?}", before.signals);

    let e = engine(
        family_list(&[("F-0001", &digest, None)]),
        IconReferences::new(),
    );
    let r = scan_with(&e, "variant.exe", &variant);
    let s = r
        .signals
        .iter()
        .find(|s| s.id == FUZZY_TLSH_NEAR)
        .unwrap_or_else(|| panic!("{:?}", r.signals));
    assert_eq!(
        (s.source, s.score, s.confidence.get()),
        (SignalSource::Fuzzy, 40, 70)
    );
    assert!(s.reason.contains("F-0001") && s.reason.contains("Test.Family"));
    let distance: u32 = s.reason.rsplit(' ').next().unwrap().parse().unwrap();
    assert!(distance <= 30, "{distance}");
    // One signal per object; Suspicious alone, never Malicious.
    assert_eq!(
        ids(&r).iter().filter(|id| id.starts_with("FUZZY-")).count(),
        1
    );
    assert_eq!(r.verdict, Verdict::Suspicious);
    assert!(r.status.is_complete(), "{:?}", r.status);
    // The fixture itself is at distance 0.
    let same = scan_with(&e, "fixture.exe", &fixture);
    assert!(
        same.signals
            .iter()
            .any(|s| s.id == FUZZY_TLSH_NEAR && s.reason.ends_with(" 0"))
    );
}

#[test]
fn unrelated_pe_gets_no_fuzzy_signal() {
    let fixture = tk::pe_with_section(&noise(42, 64 * 1024), &[]);
    let plain = engine(FamilyList::new(), IconReferences::new());
    let digest = scan_with(&plain, "f.exe", &fixture).tlsh.unwrap();
    let e = engine(
        family_list(&[("F-0001", &digest, Some(70))]),
        IconReferences::new(),
    );
    let other = tk::pe_with_section(&noise(7, 64 * 1024), &[]);
    let r = scan_with(&e, "other.exe", &other);
    assert!(r.tlsh.is_some());
    assert!(
        !ids(&r)
            .iter()
            .any(|id| *id == FUZZY_TLSH_NEAR || *id == FUZZY_TLSH_FAR),
        "{:?}",
        r.signals
    );
}

/// Small, constant and non-PE objects have no digest, no signal and no panic.
#[test]
fn small_constant_and_non_pe_objects_have_no_digest() {
    let e = engine(FamilyList::new(), IconReferences::new());
    let mut tiny = b"MZ".to_vec();
    tiny.extend_from_slice(&noise(1, 98));
    let mut constant = b"MZ".to_vec();
    constant.resize(64 * 1024, 0x41);
    for (name, data) in [("tiny.exe", tiny), ("constant.exe", constant)] {
        // (Their PE analysis may fail and be `Partial`; that is not about TLSH.)
        let r = scan_with(&e, name, &data);
        assert_eq!(r.tlsh, None, "{name}");
        assert!(!ids(&r).iter().any(|id| id.starts_with("FUZZY-")), "{name}");
        assert!(
            !r.status.reasons().iter().any(|why| why.contains("TLSH")),
            "{name}: {:?}",
            r.status
        );
    }
    // Random bytes that are not an executable are never hashed.
    let r = scan_with(&e, "noise.bin", &noise(3, 8192));
    assert_eq!((r.tlsh, r.icon_phash), (None, None));
}

/// A carved PE inside an overlay is an object of its own and gets its own digest.
#[test]
fn carved_pe_children_get_their_own_digest() {
    let inner = tk::pe_with_section(&noise(9, 8192), &[]);
    let outer = tk::pe(&inner);
    let e = engine(FamilyList::new(), IconReferences::new());
    let r = scan_with(&e, "outer.exe", &outer);
    let child = r
        .children
        .iter()
        .find(|c| c.sha256 == av_scan::hashdb::to_hex(&av_scan::hashdb::sha256(&inner)))
        .unwrap_or_else(|| {
            panic!(
                "{:#?}",
                r.children.iter().map(|c| &c.name).collect::<Vec<_>>()
            )
        });
    assert!(child.tlsh.is_some());
    assert_ne!(child.tlsh, r.tlsh);
}

// ---------------------------------------------------------------------------------------------
// Icon pHash (D-76..D-78)
// ---------------------------------------------------------------------------------------------

/// WP E acceptance: an EXE with the PDF-like icon, as a DIB and as a PNG, gets
/// `PE-ICON-MASQUERADE` (with the `RT_ICON` range as evidence) and stays Clean alone.
#[test]
fn pdf_like_icon_as_dib_and_png_is_a_masquerade_but_clean_alone() {
    let e = engine(FamilyList::new(), pdf_references());
    let img = ik::pdf_like(48, RED);
    for (what, data) in [("dib", ik::dib(&img, 32)), ("png", png_rgba(&img))] {
        let exe = ik::pe_with_icon(&data, 48, 48, 32);
        let r = scan_with(&e, "report.exe", &exe);
        let s = r
            .signals
            .iter()
            .find(|s| s.id == ICON_MASQUERADE_ID)
            .unwrap_or_else(|| panic!("{what}: {:?}", r.signals));
        assert_eq!(
            (s.source, s.score, s.confidence.get()),
            (SignalSource::Pe, 25, 60)
        );
        assert_eq!(s.attack, ["T1036.008"]);
        assert!(
            s.reason.contains("I-0001") && s.reason.contains("pdf-document"),
            "{}",
            s.reason
        );
        let ev = &s.evidence[0];
        assert_eq!(ev.label.as_deref(), Some("RT_ICON"));
        let range = ev.offset as usize..(ev.offset + ev.length) as usize;
        assert_eq!(
            &exe[range],
            &data[..],
            "{what}: evidence is the RT_ICON data"
        );
        assert_eq!(r.verdict, Verdict::Clean, "{what}: {:?}", r.signals);
        assert_eq!(
            r.icon_phash.as_deref(),
            Some(icon::phash_hex(hash_of(&img)).as_str())
        );
        assert!(r.status.is_complete(), "{what}: {:?}", r.status);
    }
}

/// With a double extension the second source pushes the file over the threshold.
#[test]
fn double_extension_with_a_document_icon_is_suspicious() {
    let e = engine(FamilyList::new(), pdf_references());
    let exe = ik::pe_with_icon(&png_rgba(&ik::pdf_like(48, RED)), 48, 48, 32);
    let r = scan_with(&e, "invoice.pdf.exe", &exe);
    assert_eq!(r.verdict, Verdict::Suspicious, "{:?}", r.signals);
    assert!(
        r.reasons.contains(&ICON_MASQUERADE_ID.to_string()),
        "{:?}",
        r.reasons
    );
    assert!(
        r.reasons.contains(&DOUBLE_EXT_ID.to_string()),
        "{:?}",
        r.reasons
    );
    // Without the icon reference the name alone stays below the threshold.
    let plain = engine(FamilyList::new(), IconReferences::new());
    assert_eq!(
        scan_with(&plain, "invoice.pdf.exe", &exe).verdict,
        Verdict::Clean
    );
}

#[test]
fn rescaled_and_recoloured_variants_match() {
    let e = engine(FamilyList::new(), pdf_references());
    let reference = hash_of(&ik::pdf_like(48, RED));
    let variants = [
        ("drawn at 32", ik::pdf_like(32, RED)),
        ("drawn at 64", ik::pdf_like(64, RED)),
        ("drawn at 256", ik::pdf_like(256, RED)),
        (
            "nearest-neighbour 48 -> 40",
            ik::rescale(&ik::pdf_like(48, RED), 40),
        ),
        ("recoloured band", ik::pdf_like(48, [200, 45, 40])),
        ("recoloured at 32", ik::pdf_like(32, [235, 20, 35])),
    ];
    for (what, img) in variants {
        let distance = (hash_of(&img) ^ reference).count_ones();
        println!("{what}: Hamming distance {distance}");
        assert!(distance <= MAX_HAMMING, "{what}: distance {distance}");
        let exe = ik::pe_with_icon(&png_rgba(&img), img.width, img.height, 32);
        let r = scan_with(&e, "x.exe", &exe);
        assert!(
            ids(&r).contains(&ICON_MASQUERADE_ID),
            "{what}: {:?}",
            r.signals
        );
    }
}

#[test]
fn gear_and_folder_icons_do_not_match_the_document_reference() {
    let e = engine(FamilyList::new(), pdf_references());
    let reference = hash_of(&ik::pdf_like(48, RED));
    for (what, img) in [("gear", ik::gear(48)), ("folder", ik::folder(48))] {
        let distance = (hash_of(&img) ^ reference).count_ones();
        println!("{what}: Hamming distance {distance}");
        assert!(distance > MAX_HAMMING + 4, "{what}: distance {distance}");
        let exe = ik::pe_with_icon(&ik::dib(&img, 32), 48, 48, 32);
        let r = scan_with(&e, "tool.exe", &exe);
        assert!(
            !ids(&r).contains(&ICON_MASQUERADE_ID),
            "{what}: {:?}",
            r.signals
        );
        assert!(r.icon_phash.is_some(), "{what}");
    }
}

#[test]
fn dll_with_a_document_icon_gets_no_signal() {
    let e = engine(FamilyList::new(), pdf_references());
    let mut dll = ik::pe_with_icon(&png_rgba(&ik::pdf_like(48, RED)), 48, 48, 32);
    ik::pe_set_dll(&mut dll);
    let r = scan_with(&e, "invoice.pdf.dll", &dll);
    assert!(!ids(&r).contains(&ICON_MASQUERADE_ID), "{:?}", r.signals);
    assert!(r.icon_phash.is_some(), "the hash is still reported");
}

fn two_groups(first: &Image, second: &Image) -> Vec<u8> {
    let (a, b) = (ik::dib(first, 32), ik::dib(second, 32));
    ik::pe_with_resources(&[
        Resource {
            type_id: 3,
            name: ResName::Id(1),
            lang: 0x409,
            data: a.clone(),
        },
        Resource {
            type_id: 3,
            name: ResName::Id(2),
            lang: 0x409,
            data: b.clone(),
        },
        Resource {
            type_id: 14,
            name: ResName::Id(1),
            lang: 0x409,
            data: ik::group_icon(&[(first.width, first.height, 32, a.len(), 1)]),
        },
        Resource {
            type_id: 14,
            name: ResName::Id(2),
            lang: 0x409,
            data: ik::group_icon(&[(second.width, second.height, 32, b.len(), 2)]),
        },
    ])
}

/// Only the first icon group is the main icon: a document-like second group (a document-type
/// icon of a real application) is never looked at.
#[test]
fn only_the_first_icon_group_counts() {
    let e = engine(FamilyList::new(), pdf_references());
    let gear = ik::gear(48);
    let pdf = ik::pdf_like(48, RED);
    let r = scan_with(&e, "app.exe", &two_groups(&gear, &pdf));
    assert!(!ids(&r).contains(&ICON_MASQUERADE_ID), "{:?}", r.signals);
    assert_eq!(r.icon_phash, Some(icon::phash_hex(hash_of(&gear))));
    // Positive control: the same resources with the groups swapped.
    let r = scan_with(&e, "app.exe", &two_groups(&pdf, &gear));
    assert!(ids(&r).contains(&ICON_MASQUERADE_ID), "{:?}", r.signals);
}

/// A string-named group comes before id-named ones in directory order and is the main icon.
#[test]
fn named_first_group_is_the_main_icon() {
    let pdf = ik::dib(&ik::pdf_like(48, RED), 32);
    let gear = ik::dib(&ik::gear(48), 32);
    let exe = ik::pe_with_resources(&[
        Resource {
            type_id: 3,
            name: ResName::Id(1),
            lang: 0x409,
            data: pdf.clone(),
        },
        Resource {
            type_id: 3,
            name: ResName::Id(2),
            lang: 0x409,
            data: gear.clone(),
        },
        Resource {
            type_id: 14,
            name: ResName::Name("MAINICON".into()),
            lang: 0x409,
            data: ik::group_icon(&[(48, 48, 32, pdf.len(), 1)]),
        },
        Resource {
            type_id: 14,
            name: ResName::Id(1),
            lang: 0x409,
            data: ik::group_icon(&[(48, 48, 32, gear.len(), 2)]),
        },
    ]);
    let x = resources::main_icon(&exe);
    assert_eq!(x.icon.unwrap().icon_id, 1);
}

/// In a group, the largest image wins, then the highest bit count.
#[test]
fn largest_image_of_the_group_is_hashed() {
    let small = ik::dib(&ik::gear(16), 32);
    let big = ik::dib(&ik::pdf_like(48, RED), 32);
    let big8 = ik::dib(&ik::pdf_like(48, RED), 8);
    let exe = ik::pe_with_resources(&[
        Resource {
            type_id: 3,
            name: ResName::Id(1),
            lang: 0x409,
            data: small.clone(),
        },
        Resource {
            type_id: 3,
            name: ResName::Id(2),
            lang: 0x409,
            data: big8.clone(),
        },
        Resource {
            type_id: 3,
            name: ResName::Id(3),
            lang: 0x409,
            data: big.clone(),
        },
        Resource {
            type_id: 14,
            name: ResName::Id(1),
            lang: 0x409,
            data: ik::group_icon(&[
                (16, 16, 32, small.len(), 1),
                (48, 48, 8, big8.len(), 2),
                (48, 48, 32, big.len(), 3),
            ]),
        },
    ]);
    let x = resources::main_icon(&exe);
    let icon = x.icon.unwrap();
    assert_eq!(
        (icon.icon_id, icon.width, icon.height, icon.bit_count),
        (3, 48, 48, 32)
    );
    assert_eq!(&exe[icon.data], &big[..]);
}

/// Audit finding L-6 (D-94): a 256 × 256 decoy image (the largest, so the main icon) no longer
/// hides a document icon at the shell sizes Explorer shows (48 and 32 px): those images are
/// hashed too, and a match on any of them is a masquerade. The report's `icon_phash` stays the
/// main (largest) image's.
#[test]
fn decoy_large_image_does_not_hide_a_document_icon_at_shell_sizes() {
    let e = engine(FamilyList::new(), pdf_references());
    let decoy = ik::gear(256);
    let reference = hash_of(&ik::pdf_like(48, RED));
    assert!(
        (hash_of(&decoy) ^ reference).count_ones() > MAX_HAMMING,
        "the decoy alone does not match"
    );
    let decoy_png = png_rgba(&decoy);
    for size in [32u32, 48] {
        let doc = ik::dib(&ik::pdf_like(size, RED), 32);
        let exe = ik::pe_with_resources(&[
            Resource {
                type_id: 3,
                name: ResName::Id(1),
                lang: 0x409,
                data: decoy_png.clone(),
            },
            Resource {
                type_id: 3,
                name: ResName::Id(2),
                lang: 0x409,
                data: doc.clone(),
            },
            Resource {
                type_id: 14,
                name: ResName::Id(1),
                lang: 0x409,
                data: ik::group_icon(&[
                    (256, 256, 32, decoy_png.len(), 1),
                    (size, size, 32, doc.len(), 2),
                ]),
            },
        ]);
        let main = resources::main_icon(&exe).icon.unwrap();
        assert_eq!(
            (main.icon_id, main.width),
            (1, 256),
            "the decoy is the main image"
        );
        assert_eq!(main.alternates.len(), 1);
        assert_eq!(&exe[main.alternates[0].data.clone()], &doc[..]);
        let r = scan_with(&e, "report.exe", &exe);
        let s = r
            .signals
            .iter()
            .find(|s| s.id == ICON_MASQUERADE_ID)
            .unwrap_or_else(|| panic!("{size} px: {:?}", r.signals));
        let ev = &s.evidence[0];
        let range = ev.offset as usize..(ev.offset + ev.length) as usize;
        assert_eq!(&exe[range], &doc[..], "evidence is the matching image");
        assert_eq!(
            r.icon_phash.as_deref(),
            Some(icon::phash_hex(hash_of(&decoy)).as_str()),
            "the reported hash is the main image's"
        );
        assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.signals);
    }
    // Control: the same decoy with a gear at 32 px is no masquerade.
    let gear32 = ik::dib(&ik::gear(32), 32);
    let exe = ik::pe_with_resources(&[
        Resource {
            type_id: 3,
            name: ResName::Id(1),
            lang: 0x409,
            data: decoy_png.clone(),
        },
        Resource {
            type_id: 3,
            name: ResName::Id(2),
            lang: 0x409,
            data: gear32.clone(),
        },
        Resource {
            type_id: 14,
            name: ResName::Id(1),
            lang: 0x409,
            data: ik::group_icon(&[
                (256, 256, 32, decoy_png.len(), 1),
                (32, 32, 32, gear32.len(), 2),
            ]),
        },
    ]);
    assert!(!ids(&scan_with(&e, "tool.exe", &exe)).contains(&ICON_MASQUERADE_ID));
}

#[test]
fn interlaced_png_icon_has_no_hash_and_no_signal() {
    let img = ik::pdf_like(48, RED);
    let data = ik::png(
        &img,
        PngOptions {
            interlaced: true,
            ..PngOptions::default()
        },
    );
    assert_eq!(
        icon::decode(&data),
        Err(DecodeError::Unsupported("interlaced PNG"))
    );
    let e = engine(FamilyList::new(), pdf_references());
    let r = scan_with(&e, "x.exe", &ik::pe_with_icon(&data, 48, 48, 32));
    assert_eq!(r.icon_phash, None);
    assert!(!ids(&r).contains(&ICON_MASQUERADE_ID));
    assert!(
        r.status.is_complete(),
        "unsupported icons are not Partial: {:?}",
        r.status
    );
}

/// The same pixels give the same pixels back and the same hash in every encoding.
#[test]
fn same_pixels_decode_identically_in_every_encoding() {
    let pdf = ik::pdf_like(48, RED);
    let reference = hash_of(&pdf);
    let grey = pdf.map(|p| [p[0], p[0], p[0], p[3]]);
    let png = |img: &Image, colour, depth| {
        ik::png(
            img,
            PngOptions {
                colour,
                depth,
                interlaced: false,
            },
        )
    };
    let cases: Vec<(&str, &Image, Vec<u8>)> = vec![
        ("dib 32", &pdf, ik::dib(&pdf, 32)),
        ("dib 24", &pdf, ik::dib(&pdf, 24)),
        ("dib 8", &pdf, ik::dib(&pdf, 8)),
        ("dib 4", &pdf, ik::dib(&pdf, 4)),
        ("png rgba 8", &pdf, png(&pdf, PngColour::Rgba, 8)),
        ("png rgba 16", &pdf, png(&pdf, PngColour::Rgba, 16)),
        ("png rgb 8", &pdf, png(&pdf, PngColour::Rgb, 8)),
        ("png rgb 16", &pdf, png(&pdf, PngColour::Rgb, 16)),
        ("png palette 8", &pdf, png(&pdf, PngColour::Palette, 8)),
        ("png palette 4", &pdf, png(&pdf, PngColour::Palette, 4)),
        (
            "png grey+alpha 8",
            &grey,
            png(&grey, PngColour::GreyAlpha, 8),
        ),
        (
            "png grey+alpha 16",
            &grey,
            png(&grey, PngColour::GreyAlpha, 16),
        ),
        ("png grey 8", &grey, png(&grey, PngColour::Grey, 8)),
        ("png grey 16", &grey, png(&grey, PngColour::Grey, 16)),
    ];
    let grey_hash = hash_of(&grey);
    for (what, img, data) in &cases {
        let decoded = icon::decode(data).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(decoded, rgba(img), "{what}");
        let want = if std::ptr::eq(*img, &grey) {
            grey_hash
        } else {
            reference
        };
        assert_eq!(icon::phash(&decoded), Some(want), "{what}");
    }
    // Two-colour images at 1 bpp (DIB) and 1/2 bpp palettes (PNG).
    let gear = ik::gear(48);
    for (what, data) in [
        ("dib 1", ik::dib(&gear, 1)),
        ("png palette 1", png(&gear, PngColour::Palette, 1)),
        ("png palette 2", png(&gear, PngColour::Palette, 2)),
    ] {
        assert_eq!(icon::decode(&data).unwrap(), rgba(&gear), "{what}");
    }
    // Sub-byte grey depths decode (quantized) to the right size.
    let bw = gear.map(|p| {
        if p[3] == 0 {
            [0, 0, 0, 0]
        } else {
            [255, 255, 255, 255]
        }
    });
    for depth in [1, 2, 4] {
        let img = icon::decode(&png(&bw, PngColour::Grey, depth)).unwrap();
        assert_eq!((img.width, img.height), (48, 48));
        assert_eq!(img, rgba(&bw), "grey {depth}");
    }
}

/// Hostile resource trees: loops, aliased subdirectories, lying counts, oversized data and
/// data outside the sections never panic, stay bounded and give no hash, no signal and a
/// complete scan.
#[test]
fn hostile_resource_trees_are_bounded() {
    let good = ik::resource_section(
        ik::RSRC_RVA,
        &[
            Resource {
                type_id: 3,
                name: ResName::Id(1),
                lang: 0x409,
                data: ik::dib(&ik::pdf_like(32, RED), 32),
            },
            Resource {
                type_id: 14,
                name: ResName::Id(1),
                lang: 0x409,
                data: ik::group_icon(&[(32, 32, 32, 0, 1)]),
            },
        ],
    );
    let set32 =
        |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let set16 =
        |b: &mut Vec<u8>, at: usize, v: u16| b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    // Layout of `good`: root (16 + 2 × 8), type dirs for RT_ICON and RT_GROUP_ICON (24 each),
    // language dirs (24 each), then two data entries.
    let root_entry = |i: usize| 16 + 8 * i;
    let icon_types_dir = 32;
    let group_types_dir = 56;
    let data_entries = 32 + 24 * 4;
    let mut cases: Vec<(&str, Vec<u8>, u32)> = Vec::new();
    {
        let mut t = good.clone();
        // RT_GROUP_ICON points back at the root.
        set32(&mut t, root_entry(1) + 4, 0x8000_0000);
        cases.push(("loop to the root", t, 0));
    }
    {
        let mut t = good.clone();
        // RT_ICON's name directory is the RT_GROUP_ICON one (aliasing).
        set32(
            &mut t,
            root_entry(0) + 4,
            0x8000_0000 | group_types_dir as u32,
        );
        cases.push(("aliased directories", t, 0));
    }
    {
        let mut t = good.clone();
        // The root claims 65,535 id entries; RT_GROUP_ICON is still found among the real
        // ones, and nothing reads past the range.
        set16(&mut t, 14, u16::MAX);
        set16(&mut t, 12, u16::MAX);
        cases.push(("lying root count", t, 0));
    }
    {
        let mut t = good.clone();
        // The group name directory claims many entries, and its first is a data entry.
        set16(&mut t, group_types_dir + 14, u16::MAX);
        set32(&mut t, group_types_dir + 16 + 4, data_entries as u32);
        cases.push(("data entry at the name level", t, 0));
    }
    {
        let mut t = good.clone();
        // The group data entry claims 2 MiB.
        set32(&mut t, data_entries + 16 + 4, 2 * 1024 * 1024);
        cases.push(("oversized group data", t, 0));
    }
    {
        let mut t = good.clone();
        // The icon data RVA lies outside every section.
        set32(&mut t, data_entries, 0x0090_0000);
        cases.push(("icon data outside the sections", t, 0));
    }
    {
        let mut t = good.clone();
        // A subdirectory offset far outside the resource range.
        set32(&mut t, icon_types_dir + 16 + 4, 0x8000_0000 | 0x7FFF_FFF0);
        cases.push(("subdirectory outside the range", t, 0));
    }
    // The resource directory size covers only the root header.
    cases.push(("truncated directory range", good.clone(), 16));
    {
        // A group whose count (64) is larger than its data.
        let pdf = ik::dib(&ik::pdf_like(32, RED), 32);
        let mut group = ik::group_icon(&[(32, 32, 32, pdf.len(), 1)]);
        set16(&mut group, 4, 64);
        let t = ik::resource_section(
            ik::RSRC_RVA,
            &[
                Resource {
                    type_id: 3,
                    name: ResName::Id(1),
                    lang: 0x409,
                    data: pdf,
                },
                Resource {
                    type_id: 14,
                    name: ResName::Id(1),
                    lang: 0x409,
                    data: group,
                },
            ],
        );
        cases.push(("lying group count", t, 0));
    }
    let e = engine(FamilyList::new(), pdf_references());
    for (what, rsrc, dir_size) in cases {
        let size = if dir_size == 0 {
            rsrc.len() as u32
        } else {
            dir_size
        };
        let exe = ik::pe_with_rsrc_dir(&rsrc, size);
        let x = resources::main_icon(&exe);
        // The main-icon walk opens at most five directories (root, two per type), far below
        // the MAX_DIRECTORIES backstop.
        assert!(x.directories <= 5, "{what}: {}", x.directories);
        if what == "lying root count" {
            // The real entries are still read; the count is only capped.
            assert!(
                x.icon.is_ok() || x.icon == Err(IconError::NoIcon),
                "{what}: {:?}",
                x.icon
            );
            continue;
        }
        assert!(x.icon.is_err(), "{what}: {:?}", x.icon);
        let r = scan_with(&e, "x.exe", &exe);
        assert_eq!(r.icon_phash, None, "{what}");
        assert!(!ids(&r).contains(&ICON_MASQUERADE_ID), "{what}");
        assert!(r.status.is_complete(), "{what}: {:?}", r.status);
    }
    // The untouched tree is found (positive control).
    assert!(resources::main_icon(&ik::pe_with_rsrc(&good)).icon.is_ok());
    // Specific errors.
    let mut t = good.clone();
    set32(&mut t, root_entry(1) + 4, 0x8000_0000);
    assert_eq!(
        resources::main_icon(&ik::pe_with_rsrc(&t)).icon,
        Err(IconError::Loop)
    );
    let mut t = good.clone();
    set32(&mut t, data_entries + 16 + 4, 2 * 1024 * 1024);
    assert_eq!(
        resources::main_icon(&ik::pe_with_rsrc(&t)).icon,
        Err(IconError::Oversize)
    );
    assert_eq!(
        resources::main_icon(&tk::pe(&[])).icon,
        Err(IconError::NoResources)
    );
}

/// Every prefix and many single-byte corruptions of valid icon data decode or fail cleanly.
#[test]
fn truncated_and_corrupted_icon_data_never_panics() {
    let img = ik::pdf_like(32, RED);
    for data in [
        ik::dib(&img, 8),
        png_rgba(&img),
        ik::png(
            &img,
            PngOptions {
                colour: PngColour::Palette,
                depth: 4,
                interlaced: false,
            },
        ),
    ] {
        for len in 0..data.len() {
            let _ = icon::decode(&data[..len]);
        }
        for at in (0..data.len()).step_by(7) {
            let mut bad = data.clone();
            bad[at] ^= 0xA5;
            if let Ok(decoded) = icon::decode(&bad) {
                assert!(decoded.width <= 512 && decoded.height <= 512);
                assert_eq!(
                    decoded.pixels.len(),
                    (decoded.width * decoded.height * 4) as usize
                );
            }
        }
    }
}

#[test]
fn decoders_reject_oversized_and_bomb_inputs() {
    use std::io::Write;
    // A PNG header announcing 513 × 1 pixels.
    let wide = Image::from_fn(513, 1, |x, _| [x as u8, 0, 0, 255]);
    assert_eq!(icon::decode(&png_rgba(&wide)), Err(DecodeError::TooLarge));
    // A DIB 600 pixels wide.
    let mut dib = ik::dib(&ik::gear(16), 32);
    dib[4..8].copy_from_slice(&600u32.to_le_bytes());
    assert_eq!(icon::decode(&dib), Err(DecodeError::TooLarge));
    // BI_BITFIELDS is unsupported.
    let mut dib = ik::dib(&ik::gear(16), 32);
    dib[16..20].copy_from_slice(&3u32.to_le_bytes());
    assert!(matches!(
        icon::decode(&dib),
        Err(DecodeError::Unsupported(_))
    ));
    // An IDAT stream that inflates to far more than the image needs (a bomb): rejected after
    // the expected size plus one byte.
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(&vec![0u8; 8 * 1024 * 1024]).unwrap();
    let bomb = z.finish().unwrap();
    let mut png = icon::PNG_SIGNATURE.to_vec();
    let chunk = |out: &mut Vec<u8>, kind: &[u8], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&[0; 4]); // CRCs are not verified
    };
    let mut ihdr = 16u32.to_be_bytes().to_vec();
    ihdr.extend_from_slice(&16u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut png, b"IHDR", &ihdr);
    chunk(&mut png, b"IDAT", &bomb);
    chunk(&mut png, b"IEND", &[]);
    assert_eq!(
        icon::decode(&png),
        Err(DecodeError::Malformed("more image data than expected"))
    );
    // An unknown critical chunk.
    let mut odd = icon::PNG_SIGNATURE.to_vec();
    chunk(&mut odd, b"IHDR", &ihdr);
    chunk(&mut odd, b"ZZZZ", &[1, 2, 3]);
    assert!(matches!(
        icon::decode(&odd),
        Err(DecodeError::Unsupported(_))
    ));
    // More than 1 MiB of IDAT.
    let mut big = icon::PNG_SIGNATURE.to_vec();
    chunk(&mut big, b"IHDR", &ihdr);
    chunk(&mut big, b"IDAT", &vec![0u8; 700 * 1024]);
    chunk(&mut big, b"IDAT", &vec![0u8; 400 * 1024]);
    chunk(&mut big, b"IEND", &[]);
    assert_eq!(icon::decode(&big), Err(DecodeError::TooLarge));
}

#[test]
fn flat_icon_has_no_hash() {
    let blank = Image::from_fn(32, 32, |_, _| [255, 255, 255, 255]);
    let exe = ik::pe_with_icon(&ik::dib(&blank, 32), 32, 32, 32);
    let scan = icon::scan_icon(&exe);
    assert_eq!(scan.phash, Err(NoHash::Flat));
    let r = scan_with(&engine(FamilyList::new(), pdf_references()), "x.exe", &exe);
    assert_eq!(r.icon_phash, None);
    assert!(r.status.is_complete());
}

// ---------------------------------------------------------------------------------------------
// Dedup (D-59): fuzzy and icon are content stages and behave identically with the cache on/off
// ---------------------------------------------------------------------------------------------

fn compare(on: &ObjectReport, off: &ObjectReport, root_on: &ObjectReport) {
    assert_eq!(on.name, off.name);
    assert_eq!(on.signals, off.signals, "{}", on.name);
    assert_eq!(on.verdict, off.verdict, "{}", on.name);
    assert_eq!(on.tlsh, off.tlsh, "{}", on.name);
    assert_eq!(on.icon_phash, off.icon_phash, "{}", on.name);
    assert_eq!(
        on.status.is_complete(),
        off.status.is_complete(),
        "{}",
        on.name
    );
    let children = match on.duplicate_of_index {
        Some(i) => &root_on.object_at(i).unwrap().children,
        None => &on.children,
    };
    assert_eq!(children.len(), off.children.len(), "{}", on.name);
    for (a, b) in children.iter().zip(&off.children) {
        compare(a, b, root_on);
    }
}

#[test]
fn fuzzy_and_icon_results_are_identical_with_dedup_on_and_off() {
    let masquerade = ik::pe_with_icon(&png_rgba(&ik::pdf_like(48, RED)), 48, 48, 32);
    let fixture = tk::pe_with_section(&noise(42, 16 * 1024), &[]);
    let plain = engine(FamilyList::new(), IconReferences::new());
    let digest = scan_with(&plain, "f.exe", &fixture).tlsh.unwrap();
    let config = EngineConfig {
        fuzzy_families: family_list(&[("F-0001", &digest, None)]),
        icon_references: pdf_references(),
        ..EngineConfig::default()
    };
    let inner = tk::zip(&[("c.exe", &masquerade), ("d.exe", &fixture)]);
    let archive = tk::zip(&[
        ("a.pdf.exe", masquerade.as_slice()),
        ("b.exe", masquerade.as_slice()),
        ("f1.exe", fixture.as_slice()),
        ("f2.exe", fixture.as_slice()),
        ("inner.zip", inner.as_slice()),
        ("inner2.zip", inner.as_slice()),
    ]);
    let on = scan_with(&engine_with(config.clone()), "top.zip", &archive);
    let off = scan_with(
        &engine_with(EngineConfig {
            dedup: DedupLimits {
                max_entries: 0,
                ..DedupLimits::default()
            },
            ..config
        }),
        "top.zip",
        &archive,
    );
    assert!(on.stats.as_ref().unwrap().duplicates >= 3, "{:?}", on.stats);
    compare(&on, &off, &on);
    // The duplicates really carry the content results.
    let b = on.children.iter().find(|c| c.name == "b.exe").unwrap();
    assert!(b.duplicate_of.is_some());
    assert!(b.icon_phash.is_some() && b.tlsh.is_some());
    assert!(ids(b).contains(&ICON_MASQUERADE_ID));
    let f2 = on.children.iter().find(|c| c.name == "f2.exe").unwrap();
    assert!(ids(f2).contains(&FUZZY_TLSH_NEAR), "{:?}", f2.signals);
    let a = on.children.iter().find(|c| c.name == "a.pdf.exe").unwrap();
    assert_eq!(a.verdict, Verdict::Suspicious, "{:?}", a.signals);
}

/// The JSON report carries both fields only when they are set (schema 2, additive).
#[test]
fn report_fields_are_additive() {
    let e = engine(FamilyList::new(), IconReferences::new());
    let exe = ik::pe_with_icon(&png_rgba(&ik::pdf_like(48, RED)), 48, 48, 32);
    let v = serde_json::to_value(scan_with(&e, "x.exe", &exe)).unwrap();
    assert_eq!(v["tlsh"].as_str().unwrap().len(), TLSH_TEXT_LEN);
    assert_eq!(v["icon_phash"].as_str().unwrap().len(), 16);
    let v = serde_json::to_value(scan_with(&e, "x.txt", b"plain text")).unwrap();
    assert!(v.get("tlsh").is_none() && v.get("icon_phash").is_none());
}
