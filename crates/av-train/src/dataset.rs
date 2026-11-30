// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Stage 2 (D-126): an exact, proportionally allocated stratified sample from the pools, and the
//! column-major `f64` training matrix `perpetual` takes.
//!
//! Quotas: the requested row count is split over the strata (file type × week × label) in
//! proportion to their population in the *whole* archives (the counts of stage 1), rounded with
//! the largest-remainder method (ties broken by stratum order). Within a stratum the pooled rows
//! with the smallest sampling keys are taken, i.e. a uniform random subset; if a stratum has
//! fewer pooled rows than its quota, all are taken and the shortfall is reported. A validation
//! sample (for choosing training parameters without touching the test set) is apportioned the
//! same way and takes the next pooled rows of each stratum, disjoint from the training rows.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;

use av_ml::features::DIM;

use crate::pool::{PoolReader, Stratum, parse_stratum_key, read_summary, stratum_key};

/// A selected row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selected {
    /// Index of the pool.
    pub pool: usize,
    /// Row within the pool.
    pub row: u64,
    /// Label.
    pub label: u8,
    /// Index into `pool::FILE_TYPES`.
    pub file_type: u8,
    /// Week id.
    pub week: u16,
}

/// The result of stage 2's selection.
#[derive(Debug, Clone)]
pub struct Selection {
    /// Pool files.
    pub pools: Vec<PathBuf>,
    /// Selected rows, ordered by pool and row (sequential reads).
    pub rows: Vec<Selected>,
    /// Validation rows (disjoint from `rows`), ordered by pool and row.
    pub validation: Vec<Selected>,
    /// Population per stratum (all archives).
    pub population: BTreeMap<String, u64>,
    /// Quota per stratum.
    pub quota: BTreeMap<String, u64>,
    /// Rows missing because a stratum's pool was smaller than its quota (training, validation).
    pub shortfall: (u64, u64),
}

/// Largest-remainder apportionment of `n` over `weights` (in iteration order for ties).
pub fn apportion(n: u64, weights: &[u64]) -> Vec<u64> {
    let total: u128 = weights.iter().map(|&w| u128::from(w)).sum();
    if total == 0 {
        return vec![0; weights.len()];
    }
    let n = u128::from(n);
    let mut out: Vec<u64> = Vec::with_capacity(weights.len());
    let mut rem: Vec<(u128, usize)> = Vec::with_capacity(weights.len());
    let mut assigned: u128 = 0;
    for (i, &w) in weights.iter().enumerate() {
        let exact = n.saturating_mul(u128::from(w));
        let q = exact.checked_div(total).unwrap_or(0);
        let r = exact.checked_rem(total).unwrap_or(0);
        out.push(u64::try_from(q).unwrap_or(u64::MAX));
        rem.push((r, i));
        assigned = assigned.saturating_add(q);
    }
    // Larger remainder first; equal remainders in input order.
    rem.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let left = n.saturating_sub(assigned);
    for &(_, i) in rem.iter().take(usize::try_from(left).unwrap_or(usize::MAX)) {
        if let Some(v) = out.get_mut(i) {
            *v = v.saturating_add(1);
        }
    }
    out
}

/// Selects `n` training and `n_val` validation rows from `pools` (see the module docs).
///
/// # Errors
/// I/O errors, unreadable summaries.
pub fn select(pools: &[PathBuf], n: u64, n_val: u64) -> io::Result<Selection> {
    let mut population: BTreeMap<Stratum, u64> = BTreeMap::new();
    for p in pools {
        let s = read_summary(p)?;
        for (k, v) in &s.population {
            let st = parse_stratum_key(k).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, format!("bad stratum key {k}"))
            })?;
            let e = population.entry(st).or_insert(0);
            *e = e.saturating_add(*v);
        }
    }
    let strata: Vec<Stratum> = population.keys().copied().collect();
    let weights: Vec<u64> = population.values().copied().collect();
    let quotas = apportion(n, &weights);
    let quota: BTreeMap<Stratum, u64> = strata.iter().copied().zip(quotas).collect();
    let val_quota: BTreeMap<Stratum, u64> = strata
        .iter()
        .copied()
        .zip(apportion(n_val, &weights))
        .collect();

    // Pooled candidates per stratum: (key, pool, row, label).
    let mut cand: BTreeMap<Stratum, Vec<(u64, usize, u64, u8)>> = BTreeMap::new();
    for (pi, p) in pools.iter().enumerate() {
        let mut r = PoolReader::open(p)?;
        for (row, m) in r.metas()?.into_iter().enumerate() {
            cand.entry(m.stratum())
                .or_default()
                .push((m.key, pi, row as u64, m.label));
        }
    }
    let mut rows = Vec::new();
    let mut validation = Vec::new();
    let mut shortfall = (0u64, 0u64);
    for (st, q) in &quota {
        let to_sel = |&(_, pool, row, label): &(u64, usize, u64, u8)| Selected {
            pool,
            row,
            label,
            file_type: st.0,
            week: st.1,
        };
        let mut c = cand.remove(st).unwrap_or_default();
        c.sort_unstable();
        let take = usize::try_from(*q).unwrap_or(usize::MAX).min(c.len());
        shortfall.0 = shortfall.0.saturating_add(q.saturating_sub(take as u64));
        rows.extend(c.iter().take(take).map(to_sel));
        let vq = val_quota.get(st).copied().unwrap_or(0);
        let rest = c.get(take..).unwrap_or_default();
        let vtake = usize::try_from(vq).unwrap_or(usize::MAX).min(rest.len());
        shortfall.1 = shortfall.1.saturating_add(vq.saturating_sub(vtake as u64));
        validation.extend(rest.iter().take(vtake).map(to_sel));
    }
    rows.sort_by_key(|s| (s.pool, s.row));
    validation.sort_by_key(|s| (s.pool, s.row));
    Ok(Selection {
        pools: pools.to_vec(),
        rows,
        validation,
        population: population
            .iter()
            .map(|(k, v)| (stratum_key(*k), *v))
            .collect(),
        quota: quota.iter().map(|(k, v)| (stratum_key(*k), *v)).collect(),
        shortfall,
    })
}

/// A column-major `f64` matrix (`perpetual::Matrix` layout) and its labels.
#[derive(Debug)]
pub struct TrainMatrix {
    /// `data[col * rows + row]`.
    pub data: Vec<f64>,
    /// Rows.
    pub rows: usize,
    /// Columns.
    pub cols: usize,
    /// Labels as `f64` (0 / 1).
    pub y: Vec<f64>,
}

/// Reads the full feature vectors of `rows` (validation).
///
/// # Errors
/// I/O errors.
pub fn load_vectors(sel: &Selection, rows: &[Selected]) -> io::Result<Vec<Vec<f32>>> {
    let mut readers = sel
        .pools
        .iter()
        .map(|p| PoolReader::open(p))
        .collect::<io::Result<Vec<_>>>()?;
    let mut out = Vec::with_capacity(rows.len());
    for s in rows {
        let reader = readers
            .get_mut(s.pool)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "pool index"))?;
        let mut v = vec![0.0f32; DIM];
        reader.read_row(s.row, &mut v)?;
        out.push(v);
    }
    Ok(out)
}

/// Loads the selected training rows, keeping the vector entries listed in `columns` (in that
/// order).
///
/// # Errors
/// I/O errors or not enough memory for the matrix.
pub fn load_matrix(sel: &Selection, columns: &[usize]) -> io::Result<TrainMatrix> {
    let rows = sel.rows.len();
    let cols = columns.len();
    let cells = rows
        .checked_mul(cols)
        .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "matrix size overflows"))?;
    let mut data: Vec<f64> = Vec::new();
    data.try_reserve_exact(cells)
        .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e.to_string()))?;
    data.resize(cells, 0.0);
    let mut y = Vec::with_capacity(rows);
    let mut readers = sel
        .pools
        .iter()
        .map(|p| PoolReader::open(p))
        .collect::<io::Result<Vec<_>>>()?;
    let mut buf = vec![0.0f32; DIM];
    for (r, s) in sel.rows.iter().enumerate() {
        let reader = readers
            .get_mut(s.pool)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "pool index"))?;
        reader.read_row(s.row, &mut buf)?;
        for (j, &c) in columns.iter().enumerate() {
            let v = buf.get(c).copied().unwrap_or(0.0);
            if let Some(cell) = data.get_mut(j.saturating_mul(rows).saturating_add(r)) {
                *cell = f64::from(v);
            }
        }
        y.push(f64::from(s.label));
    }
    Ok(TrainMatrix {
        data,
        rows,
        cols,
        y,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apportionment_is_exact_and_proportional() {
        assert_eq!(apportion(10, &[1, 1, 1]), vec![4, 3, 3]);
        assert_eq!(apportion(10, &[0, 5, 5]), vec![0, 5, 5]);
        assert_eq!(apportion(7, &[1, 2, 4]), vec![1, 2, 4]);
        assert_eq!(apportion(5, &[0, 0]), vec![0, 0]);
        let q = apportion(300_000, &[60_000; 104]);
        assert_eq!(q.iter().sum::<u64>(), 300_000);
        assert!(q.iter().all(|&v| v == 2884 || v == 2885));
    }
}
