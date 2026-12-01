// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the EMBER2024 v3 feature extractor (`av_ml::features`, Phase 7 WP A, D-123).
//! Arbitrary bytes -> raw features (the pefile-semantics PE reader, the signify-semantics
//! Authenticode reader, strings, histograms) -> vector; the same bytes are also tried as a
//! raw-feature JSON record (the training input path).
//! Invariants: no panic; extraction succeeds for every non-empty input within the default
//! budget; the vector always has `DIM` entries, all finite for extracted features; extracted
//! raw features survive a JSON round trip unchanged (same vector bits).
//!
//! Cost bounds (audit of Phases 6.5 and 7, D-249): the warning list is at most the table of
//! thrember's warning names; one extraction allocates at most [`ALLOC_BASE`] plus
//! [`ALLOC_PER_BYTE`] bytes per input byte above what was live before it (a counting global
//! allocator measures the peak), and takes at most [`MAX_SECONDS`]. Inputs here are small, so
//! the allocation bound finds amplification of a few hundred times per input byte, not the
//! linear growth a very large file can cause; that is bounded by fixed caps in the reader.
#![no_main]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Once;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use av_core::{Budget, ScanLimits};
use av_ml::features::{DIM, FeatureError, RawFeatures, extract, vectorize};
use libfuzzer_sys::fuzz_target;

/// Bytes one extraction may allocate whatever the input (tables, histograms, regex scratch).
const ALLOC_BASE: usize = 16 << 20;
/// Further bytes per input byte.
const ALLOC_PER_BYTE: usize = 256;
/// Most seconds one extraction may take here.
const MAX_SECONDS: u64 = 20;
/// The number of entries of thrember's `pefile_warnings.txt`.
const WARNING_NAMES: usize = 87;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

/// Counts live heap bytes and their peak; every call is forwarded to the system allocator.
struct Counting;

// SAFETY: every method forwards its arguments unchanged to `System`, which upholds the
// `GlobalAlloc` contract; the counters are only bookkeeping and never influence a pointer.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract for `alloc` is passed on as is.
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's contract for `dealloc` is passed on as is.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller's contract for `realloc` is passed on as is.
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
            let live = LIVE.fetch_add(new_size, Ordering::Relaxed) + new_size;
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

static WARM_UP: Once = Once::new();

fuzz_target!(|data: &[u8]| {
    // The first extraction compiles the string regexes; that one-time cost is not the input's.
    WARM_UP.call_once(|| {
        let budget = Budget::new(ScanLimits::default());
        let _ = extract(b"MZ warm-up: http://example.invalid C:\\x\\y.dll", &budget);
    });
    let budget = Budget::new(ScanLimits::default());
    let before = LIVE.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let started = Instant::now();
    let extracted = extract(data, &budget);
    let elapsed = started.elapsed();
    let grown = PEAK.load(Ordering::Relaxed).saturating_sub(before);
    let allowed = ALLOC_BASE.saturating_add(data.len().saturating_mul(ALLOC_PER_BYTE));
    assert!(
        grown <= allowed,
        "extraction of {} bytes allocated {grown} bytes (allowed {allowed})",
        data.len()
    );
    assert!(
        elapsed <= Duration::from_secs(MAX_SECONDS),
        "extraction of {} bytes took {elapsed:?}",
        data.len()
    );
    match extracted {
        Ok(raw) => {
            assert!(
                raw.pefilewarnings.len() <= WARNING_NAMES,
                "{} warning names",
                raw.pefilewarnings.len()
            );
            let v = vectorize(&raw);
            assert_eq!(v.len(), DIM);
            assert!(v.iter().all(|x| x.is_finite()), "non-finite feature value");
            let json = serde_json::to_string(&raw).expect("raw features serialise");
            let back: RawFeatures = serde_json::from_str(&json).expect("raw features parse back");
            let w = vectorize(&back);
            assert!(
                v.iter().zip(&w).all(|(a, b)| a.to_bits() == b.to_bits()),
                "JSON round trip changed the vector"
            );
        }
        Err(FeatureError::Empty) => assert!(data.is_empty()),
        Err(e) => panic!("extraction failed: {e}"),
    }
    if let Ok(raw) = serde_json::from_slice::<RawFeatures>(data) {
        assert_eq!(vectorize(&raw).len(), DIM);
    }
});
