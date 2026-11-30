// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Raw features -> the 2,568-dimensional `f32` vector, exactly as thrember's
//! `PEFeatureExtractor.process_raw_features` computes it (group order, NumPy dtype promotion,
//! float32 normalisation with pairwise sums, `FeatureHasher` columns and signs, and thrember's
//! quirks: the export count column is the hasher width 128, the last data directory is skipped).

use super::hashing::Hasher;
use super::numeric::np_sum_f32;
use super::raw::{
    Authenticode, DataDirectories, Header, Imports, RawFeatures, SectionInfo, Strings,
};
use super::thrember_tables::{
    DATA_DIRECTORY_ORDER, DLL_CHARACTERISTICS, IMAGE_CHARACTERISTICS, MACHINE_TYPES,
    PEFILE_WARNINGS, STRING_REGEXES, SUBSYSTEM_TYPES,
};

/// Dimensions of the groups in vector order.
pub const GROUP_DIMS: [(&str, usize); 12] = [
    ("general", 7),
    ("histogram", 256),
    ("byteentropy", 256),
    ("strings", 177),
    ("header", 74),
    ("section", 224),
    ("imports", 1282),
    ("exports", 129),
    ("datadirectories", 34),
    ("richheader", 33),
    ("authenticode", 8),
    ("pefilewarnings", 88),
];

/// Total vector dimension (2,568).
pub const DIM: usize = 2568;

/// `float64 -> float32` (NumPy `astype(np.float32)`, round to nearest even).
#[allow(clippy::cast_possible_truncation)]
fn f32_of(v: f64) -> f32 {
    v as f32
}

fn push_f64(out: &mut Vec<f32>, vals: impl IntoIterator<Item = f64>) {
    out.extend(vals.into_iter().map(f32_of));
}

/// A Python `int` (non-negative here) converted to `float64`.
fn f(v: u64) -> f64 {
    v as f64
}

/// `counts / counts.sum()` in float32 (counts converted from Python ints).
fn normalized(out: &mut Vec<f32>, counts: &[u64], width: usize) {
    let c: Vec<f32> = (0..width)
        .map(|i| f32_of(f(counts.get(i).copied().unwrap_or(0))))
        .collect();
    let sum = np_sum_f32(&c);
    out.extend(c.iter().map(|v| v / sum));
}

fn general(out: &mut Vec<f32>, raw: &RawFeatures) {
    let g = &raw.general;
    // `np.hstack([...], dtype=np.float32)`: each value cast straight to float32.
    #[allow(clippy::cast_precision_loss)]
    out.push(g.size as f32);
    out.push(f32_of(g.entropy));
    out.push(f32::from(g.is_pe));
    out.extend(g.start_bytes.iter().map(|b| f32::from(*b)));
}

fn strings(out: &mut Vec<f32>, s: &Strings) {
    let divisor = if s.printables > 0 {
        f(s.printables)
    } else {
        1.0
    };
    let mut counts = vec![0.0f64; STRING_REGEXES.len()];
    let mut keys: Vec<&str> = STRING_REGEXES.iter().map(|(k, _)| *k).collect();
    keys.sort_unstable();
    for (key, n) in &s.string_counts {
        // thrember raises KeyError on unknown keys; they are ignored here.
        if let Ok(i) = keys.binary_search(&key.as_str())
            && let Some(slot) = counts.get_mut(i)
        {
            // float32 array element, upcast to float64 in hstack.
            *slot = f64::from(f32_of(f(*n)));
        }
    }
    push_f64(out, [f(s.numstrings), s.avlength, f(s.printables)]);
    push_f64(
        out,
        (0..96).map(|i| f(s.printabledist.get(i).copied().unwrap_or(0)) / divisor),
    );
    push_f64(out, [s.entropy]);
    push_f64(out, counts);
}

fn header(out: &mut Vec<f32>, h: Option<&Header>) {
    let Some(h) = h else {
        out.extend([0.0; 74]);
        return;
    };
    let (c, o) = (&h.coff, &h.optional);
    let index =
        |list: &[&str], name: &str| list.iter().position(|m| *m == name).unwrap_or(0) as u64;
    let mut ints: Vec<u64> = vec![
        c.timestamp,
        c.number_of_sections,
        c.number_of_symbols,
        c.sizeof_optional_header,
        c.pointer_to_symbol_table,
        index(&MACHINE_TYPES, &c.machine),
        index(&SUBSYSTEM_TYPES, &o.subsystem),
        o.major_image_version,
        o.minor_image_version,
        o.major_linker_version,
        o.minor_linker_version,
        o.major_operating_system_version,
        o.minor_operating_system_version,
        o.major_subsystem_version,
        o.minor_subsystem_version,
        o.sizeof_code,
        o.sizeof_headers,
        o.sizeof_image,
        o.sizeof_initialized_data,
        o.sizeof_uninitialized_data,
        o.sizeof_stack_reserve,
        o.sizeof_stack_commit,
        o.sizeof_heap_reserve,
        o.sizeof_heap_commit,
        o.address_of_entrypoint,
        o.base_of_code,
        o.image_base,
        o.section_alignment,
        o.checksum,
        o.number_of_rvas_and_sizes,
    ];
    ints.extend(
        IMAGE_CHARACTERISTICS
            .iter()
            .map(|ch| u64::from(c.characteristics.iter().any(|x| x == ch))),
    );
    ints.extend(
        DLL_CHARACTERISTICS
            .iter()
            .map(|ch| u64::from(o.dll_characteristics.iter().any(|x| x == ch))),
    );
    ints.extend(h.dos.values());
    // NumPy promotes int64 + uint64 to float64: values >= 2^63 send every element through
    // float64 first; otherwise int64 is cast to float32 directly.
    let via_f64 = ints.iter().any(|v| *v > i64::MAX as u64);
    #[allow(clippy::cast_precision_loss, clippy::cast_possible_wrap)]
    out.extend(ints.iter().map(|v| {
        if via_f64 {
            f32_of(f(*v))
        } else {
            (*v as i64) as f32
        }
    }));
}

fn section(out: &mut Vec<f32>, s: Option<&SectionInfo>) {
    let Some(s) = s else {
        out.extend([0.0; 224]);
        return;
    };
    let secs = &s.sections;
    let has = |p: &[String], name: &str| p.iter().any(|x| x == name);
    let n_zero = secs.iter().filter(|x| x.size == 0).count();
    let n_empty = secs.iter().filter(|x| x.name.is_empty()).count();
    let n_rx = secs
        .iter()
        .filter(|x| has(&x.props, "MEM_READ") && has(&x.props, "MEM_EXECUTE"))
        .count();
    let n_w = secs.iter().filter(|x| has(&x.props, "MEM_WRITE")).count();
    let mut entropies: Vec<f64> = secs.iter().map(|x| x.entropy).collect();
    entropies.extend([s.overlay.entropy, 0.0]);
    let mut size_ratios: Vec<f64> = secs.iter().map(|x| x.size_ratio).collect();
    size_ratios.extend([s.overlay.size_ratio, 0.0]);
    let mut vsize_ratios: Vec<f64> = secs.iter().map(|x| x.vsize_ratio).collect();
    vsize_ratios.push(0.0);
    push_f64(
        out,
        [
            secs.len() as f64,
            n_zero as f64,
            n_empty as f64,
            n_rx as f64,
            n_w as f64,
            py_max(&entropies),
            py_min(&entropies),
            py_max(&size_ratios),
            py_min(&size_ratios),
            py_max(&vsize_ratios),
            py_min(&vsize_ratios),
        ],
    );
    let mut sizes = Hasher::new(50, true);
    let mut vsizes = Hasher::new(50, true);
    let mut entropy = Hasher::new(50, true);
    let mut chars = Hasher::new(50, true);
    for x in secs {
        sizes.add_pair(&x.name, f(x.size));
        vsizes.add_pair(&x.name, f(x.vsize));
        entropy.add_pair(&x.name, x.entropy);
    }
    for x in secs {
        for p in &x.props {
            chars.add_string(&format!("{}:{p}", x.name));
        }
    }
    let mut entry = Hasher::new(10, true);
    entry.add_string(&s.entry);
    for h in [sizes, vsizes, entropy, chars, entry] {
        push_f64(out, h.into_cols());
    }
    push_f64(
        out,
        [f(s.overlay.size), s.overlay.size_ratio, s.overlay.entropy],
    );
}

/// Python's `max(list)`: the first maximal element (`>` comparisons).
fn py_max(v: &[f64]) -> f64 {
    let mut it = v.iter();
    let mut m = it.next().copied().unwrap_or(0.0);
    for x in it {
        if *x > m {
            m = *x;
        }
    }
    m
}

/// Python's `min(list)`.
fn py_min(v: &[f64]) -> f64 {
    let mut it = v.iter();
    let mut m = it.next().copied().unwrap_or(0.0);
    for x in it {
        if *x < m {
            m = *x;
        }
    }
    m
}

fn imports(out: &mut Vec<f32>, imp: &Imports) {
    if imp.is_empty() {
        out.extend([0.0; 1282]);
        return;
    }
    let mut libraries: Vec<String> = imp.0.iter().map(|(k, _)| k.to_lowercase()).collect();
    libraries.sort_unstable();
    libraries.dedup();
    let mut libs = Hasher::new(256, false);
    for l in &libraries {
        libs.add_string(l);
    }
    let mut funcs = Hasher::new(1024, false);
    let mut n_imports = 0u64;
    for (lib, names) in &imp.0 {
        let lower = lib.to_lowercase();
        for e in names {
            funcs.add_string(&format!("{lower}:{e}"));
            n_imports = n_imports.saturating_add(1);
        }
    }
    push_f64(out, [f(n_imports), libraries.len() as f64]);
    push_f64(out, libs.into_cols());
    push_f64(out, funcs.into_cols());
}

fn exports(out: &mut Vec<f32>, exp: &[String]) {
    if exp.is_empty() {
        out.extend([0.0; 129]);
        return;
    }
    let mut h = Hasher::new(128, true);
    for e in exp {
        h.add_string(e);
    }
    // thrember: `np.array([len(exports_hashed)])` = the hasher width.
    out.push(128.0);
    push_f64(out, h.into_cols());
}

fn data_directories(out: &mut Vec<f32>, d: Option<&DataDirectories>) {
    let mut feats = [0.0f32; 34];
    if let Some(d) = d {
        // `for i in range(1, len(raw_obj) - 1)`: entries[0 .. len-1], the last one is skipped.
        let take = d.entries.len().saturating_sub(1);
        for e in d.entries.iter().take(take) {
            // thrember raises ValueError on unknown names; they are ignored here.
            if let Some(idx) = DATA_DIRECTORY_ORDER.iter().position(|n| *n == e.name) {
                if let Some(slot) = feats.get_mut(idx.saturating_mul(2)) {
                    *slot = f32_of(f(e.size));
                }
                if let Some(slot) = feats.get_mut(idx.saturating_mul(2).saturating_add(1)) {
                    *slot = f32_of(f(e.virtual_address));
                }
            }
        }
        feats[32] = f32::from(d.has_relocs);
        feats[33] = f32::from(d.has_dynamic_relocs);
    }
    out.extend(feats);
}

fn rich(out: &mut Vec<f32>, values: &[u64]) {
    if values.is_empty() {
        out.extend([0.0; 33]);
        return;
    }
    let mut h = Hasher::new(32, true);
    for pair in values.chunks_exact(2) {
        if let [k, v] = pair {
            h.add_pair(&k.to_string(), f(*v));
        }
    }
    push_f64(out, [(values.len() / 2) as f64]);
    push_f64(out, h.into_cols());
}

fn authenticode(out: &mut Vec<f32>, a: Option<&Authenticode>) {
    let Some(a) = a else {
        out.extend([0.0; 8]);
        return;
    };
    push_f64(
        out,
        [
            f(a.num_certs),
            f64::from(a.self_signed),
            f64::from(a.empty_program_name),
            f64::from(a.no_countersigner),
            f64::from(a.parse_error),
            f(a.chain_max_depth),
            a.latest_signing_time,
            a.signing_time_diff,
        ],
    );
}

fn warnings(out: &mut Vec<f32>, w: &[String]) {
    let mut ids = [0.0f32; 88];
    if !w.is_empty() {
        for name in w {
            // thrember raises KeyError on unknown names; they only count in the total here.
            if let Some(i) = PEFILE_WARNINGS.iter().position(|x| x == name)
                && let Some(slot) = ids.get_mut(i)
            {
                *slot = 1.0;
            }
        }
        ids[87] = f32_of(w.len() as f64);
    }
    out.extend(ids);
}

/// The feature vector of one raw-feature record (length [`DIM`]).
#[must_use]
pub fn vectorize(raw: &RawFeatures) -> Vec<f32> {
    let mut out = Vec::with_capacity(DIM);
    general(&mut out, raw);
    normalized(&mut out, &raw.histogram, 256);
    normalized(&mut out, &raw.byteentropy, 256);
    strings(&mut out, &raw.strings);
    header(&mut out, raw.header.as_ref());
    section(&mut out, raw.section.as_ref());
    imports(&mut out, &raw.imports);
    exports(&mut out, &raw.exports);
    data_directories(&mut out, raw.datadirectories.as_ref());
    rich(&mut out, &raw.richheader);
    authenticode(&mut out, raw.authenticode.as_ref());
    warnings(&mut out, &raw.pefilewarnings);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_dims_sum_to_dim() {
        assert_eq!(GROUP_DIMS.iter().map(|(_, d)| d).sum::<usize>(), DIM);
        assert_eq!(STRING_REGEXES.len() + 3 + 96 + 1, 177);
    }
}
