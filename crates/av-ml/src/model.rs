// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The OpenAV model file: a small, versioned, size-capped binary format for gradient-boosted
//! tree ensembles over the EMBER2024 v3 feature vector (Phase 7 WP C, D-124).
//!
//! # Layout (all integers and floats little-endian)
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 8 | magic [`MAGIC`] (`OAVGBDT` followed by `0x1a`) |
//! | 8 | 4 | format version, [`FORMAT_VERSION`] = 1 |
//! | 12 | 4 | header length, [`HEADER_LEN`] = 64 |
//! | 16 | 8 | total file length (header + tree table + nodes + metadata + signature slot) |
//! | 24 | 4 | feature version ([`crate::features::FEATURE_VERSION`] = 3) |
//! | 28 | 4 | feature count ([`crate::features::DIM`] = 2,568) |
//! | 32 | 4 | objective / link ([`Objective`]; 1 = binary logistic) |
//! | 36 | 4 | tree count `T` |
//! | 40 | 4 | node count `N` (all trees) |
//! | 44 | 4 | metadata length `M` |
//! | 48 | 8 | base score (`f64`, the margin before the first tree) |
//! | 56 | 8 | reserved, zero |
//! | 64 | 4·T | node count of each tree (sum = `N`) |
//! | … | 24·N | nodes, tree after tree: `feature: u32`, `left: u32`, `right: u32`, `missing: u32`, `value: f64` |
//! | … | M | metadata: a UTF-8 JSON object with string values |
//! | end − 104 | 104 | signature slot |
//!
//! A node with `feature` = [`LEAF`] is a leaf; its `value` is the leaf value and its three child
//! fields are zero. Any other node is a split on `feature` (< feature count) at threshold `value`;
//! `left`, `right` and `missing` are **tree-local** node indices that must be greater than the
//! node's own index (children point forward), so every walk terminates and the format cannot
//! express a cycle. Node 0 is the root; every node must be reachable from it.
//!
//! # Signature slot (reserved for the Phase 9 update channel)
//!
//! The last [`SIGNATURE_SLOT_LEN`] bytes are `scheme: u32`, `reserved: u32`, `key_id: [u8; 32]`,
//! `signature: [u8; 64]`. Only scheme 0 ("unsigned") exists today and the whole slot must be zero;
//! the loader rejects anything else, so a file signed by a future format is never silently treated
//! as unsigned. Phase 9 is expected to define an Ed25519 scheme whose signature covers every byte
//! before the slot. [`Model::sha256`] is the SHA-256 of the **whole** file (slot included); it is
//! what the engine puts into its definitions fingerprint.
//!
//! # Hostile input
//!
//! [`Model::load`] treats the file as untrusted: the total size, tree count, nodes per tree, depth
//! and metadata size are capped ([`MAX_FILE_LEN`], [`MAX_TREES`], [`MAX_TREE_NODES`],
//! [`MAX_DEPTH`], [`MAX_METADATA_LEN`]); every length is checked against the actual byte count;
//! every child index and feature index is checked; values must be finite and leaf values and the
//! base score bounded by [`MAX_ABS_VALUE`], so a margin is always finite. Validation is a single
//! forward pass per tree (no recursion). Fuzzed by `fuzz/fuzz_targets/ml_model_load.rs`.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::features::{DIM, FEATURE_VERSION};

/// File magic: `OAVGBDT` and `0x1a` (stops `type`/`cat` on Windows consoles).
pub const MAGIC: [u8; 8] = *b"OAVGBDT\x1a";
/// The only format version this loader accepts.
pub const FORMAT_VERSION: u32 = 1;
/// Length of the fixed header.
pub const HEADER_LEN: usize = 64;
/// Length of one node record.
pub const NODE_LEN: usize = 24;
/// Length of the signature slot at the end of the file.
pub const SIGNATURE_SLOT_LEN: usize = 104;
/// `feature` value marking a leaf.
pub const LEAF: u32 = u32::MAX;
/// Largest accepted model file (256 MiB; D-129: a safety bound against allocation bombs, far
/// above any planned model, not a size target).
pub const MAX_FILE_LEN: usize = 256 << 20;
/// Most trees in one model (D-129).
pub const MAX_TREES: usize = 100_000;
/// Most nodes in one tree (D-129).
pub const MAX_TREE_NODES: usize = 1 << 20;
/// Deepest accepted tree (root = depth 0); bounds the steps of one tree walk (D-129; below
/// `u16::MAX`, the loader's depth counter type, so the check cannot saturate).
pub const MAX_DEPTH: usize = 1 << 15;
/// Largest metadata block.
pub const MAX_METADATA_LEN: usize = 64 << 10;
/// Largest absolute leaf value and base score. With at most [`MAX_TREES`] trees the margin is
/// bounded by about 10^11 and always finite.
pub const MAX_ABS_VALUE: f64 = 1.0e6;
/// Metadata keys every model must carry (non-empty strings).
pub const REQUIRED_METADATA: [&str; 2] = ["training_data", "training_run"];

/// The objective the trees were trained for, i.e. how the margin maps to a probability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Objective {
    /// Binary log loss: probability = 1 / (1 + exp(−margin)).
    BinaryLogistic,
}

impl Objective {
    fn code(self) -> u32 {
        match self {
            Self::BinaryLogistic => 1,
        }
    }

    fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::BinaryLogistic),
            _ => None,
        }
    }
}

/// One node of a tree as written by a trainer (tree-local indices).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Node {
    /// A leaf contributing `value` to the margin.
    Leaf {
        /// Leaf value.
        value: f64,
    },
    /// A split: `x[feature] < threshold` goes `left`, otherwise `right`; a NaN value goes
    /// `missing` (which may equal `left` or `right`).
    Split {
        /// Feature index (< feature count).
        feature: u32,
        /// Threshold.
        threshold: f64,
        /// Tree-local index of the `<` child.
        left: u32,
        /// Tree-local index of the `>=` child.
        right: u32,
        /// Tree-local index of the child for NaN values.
        missing: u32,
    },
}

/// Everything a trainer supplies to build a model file.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelParts {
    /// Margin before the first tree.
    pub base_score: f64,
    /// The trees, each a list of nodes with node 0 as the root.
    pub trees: Vec<Vec<Node>>,
    /// Metadata (must contain [`REQUIRED_METADATA`]).
    pub metadata: BTreeMap<String, String>,
}

impl ModelParts {
    /// Serialises the parts into the file format and validates the result with [`Model::load`]
    /// (the same checks a scanner applies), returning the bytes and the loaded model.
    ///
    /// # Errors
    /// Any [`ModelError`] the loader would report for the produced file.
    pub fn encode(&self) -> Result<(Vec<u8>, Model), ModelError> {
        let too_large = ModelError::Limit("model exceeds the file-size limit");
        let tree_count = u32::try_from(self.trees.len()).map_err(|_| too_large.clone())?;
        let node_total: usize = self.trees.iter().map(Vec::len).sum();
        let node_count = u32::try_from(node_total).map_err(|_| too_large.clone())?;
        let meta = serde_json::to_vec(&self.metadata)
            .map_err(|_| ModelError::Metadata("metadata does not serialise"))?;
        let meta_len = u32::try_from(meta.len()).map_err(|_| too_large.clone())?;
        let total = HEADER_LEN
            .checked_add(self.trees.len().checked_mul(4).ok_or(too_large.clone())?)
            .and_then(|t| t.checked_add(node_total.checked_mul(NODE_LEN)?))
            .and_then(|t| t.checked_add(meta.len()))
            .and_then(|t| t.checked_add(SIGNATURE_SLOT_LEN))
            .ok_or(too_large.clone())?;
        if total > MAX_FILE_LEN {
            return Err(too_large);
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        // Both fit: HEADER_LEN is 64, DIM is 2,568 and `total` is at most MAX_FILE_LEN.
        let header_len = u32::try_from(HEADER_LEN).map_err(|_| too_large.clone())?;
        let dim = u32::try_from(DIM).map_err(|_| too_large.clone())?;
        out.extend_from_slice(&header_len.to_le_bytes());
        out.extend_from_slice(
            &u64::try_from(total)
                .map_err(|_| too_large.clone())?
                .to_le_bytes(),
        );
        out.extend_from_slice(&FEATURE_VERSION.to_le_bytes());
        out.extend_from_slice(&dim.to_le_bytes());
        out.extend_from_slice(&Objective::BinaryLogistic.code().to_le_bytes());
        out.extend_from_slice(&tree_count.to_le_bytes());
        out.extend_from_slice(&node_count.to_le_bytes());
        out.extend_from_slice(&meta_len.to_le_bytes());
        out.extend_from_slice(&self.base_score.to_le_bytes());
        out.extend_from_slice(&[0u8; 8]);
        for tree in &self.trees {
            let n = u32::try_from(tree.len()).map_err(|_| too_large.clone())?;
            out.extend_from_slice(&n.to_le_bytes());
        }
        for node in self.trees.iter().flatten() {
            let (feature, left, right, missing, value) = match *node {
                Node::Leaf { value } => (LEAF, 0, 0, 0, value),
                Node::Split {
                    feature,
                    threshold,
                    left,
                    right,
                    missing,
                } => (feature, left, right, missing, threshold),
            };
            for v in [feature, left, right, missing] {
                out.extend_from_slice(&v.to_le_bytes());
            }
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&meta);
        out.extend_from_slice(&[0u8; SIGNATURE_SLOT_LEN]);
        let model = Model::load(&out)?;
        Ok((out, model))
    }
}

/// Why a model file was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    /// The file is larger than [`MAX_FILE_LEN`] or a count exceeds its cap.
    Limit(&'static str),
    /// The file is shorter than its header or its declared length.
    Truncated,
    /// Wrong magic bytes.
    BadMagic,
    /// A format version this loader does not know.
    UnsupportedVersion(u32),
    /// An inconsistent header field.
    BadHeader(&'static str),
    /// The feature version is not [`FEATURE_VERSION`].
    FeatureVersion(u32),
    /// The feature count is not [`DIM`].
    FeatureCount(u32),
    /// Unknown objective code.
    Objective(u32),
    /// An invalid node.
    Node {
        /// Tree index.
        tree: usize,
        /// Tree-local node index.
        node: usize,
        /// What is wrong.
        reason: &'static str,
    },
    /// The metadata block is not a JSON object of strings or lacks a required key.
    Metadata(&'static str),
    /// The signature slot is not the (all-zero) unsigned slot.
    Signature(&'static str),
}

impl std::fmt::Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Limit(what) => write!(f, "model limit: {what}"),
            Self::Truncated => f.write_str("model file truncated"),
            Self::BadMagic => f.write_str("not an OpenAV model file"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported model format version {v}"),
            Self::BadHeader(what) => write!(f, "bad model header: {what}"),
            Self::FeatureVersion(v) => write!(
                f,
                "model built for feature version {v}, expected {FEATURE_VERSION}"
            ),
            Self::FeatureCount(n) => write!(f, "model expects {n} features, expected {DIM}"),
            Self::Objective(c) => write!(f, "unknown model objective {c}"),
            Self::Node { tree, node, reason } => {
                write!(f, "invalid node {node} of tree {tree}: {reason}")
            }
            Self::Metadata(what) => write!(f, "bad model metadata: {what}"),
            Self::Signature(what) => write!(f, "bad model signature slot: {what}"),
        }
    }
}

impl std::error::Error for ModelError {}

/// A node after loading: child indices are global (index into [`Model`]'s node array).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct FlatNode {
    pub(crate) feature: u32,
    pub(crate) left: u32,
    pub(crate) right: u32,
    pub(crate) missing: u32,
    pub(crate) value: f64,
}

/// A validated model, ready for evaluation ([`Model::predict`], `crate::eval`).
#[derive(Debug, Clone, PartialEq)]
pub struct Model {
    pub(crate) objective: Objective,
    pub(crate) base_score: f64,
    /// Global index of each tree's root.
    pub(crate) roots: Vec<u32>,
    pub(crate) nodes: Vec<FlatNode>,
    pub(crate) max_depth: usize,
    metadata: BTreeMap<String, String>,
    file_len: usize,
    sha256: [u8; 32],
}

/// Bounded little-endian reader over the file.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], ModelError> {
        let end = self.pos.checked_add(n).ok_or(ModelError::Truncated)?;
        let s = self.data.get(self.pos..end).ok_or(ModelError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ModelError> {
        self.bytes(N)?.try_into().map_err(|_| ModelError::Truncated)
    }

    fn u32(&mut self) -> Result<u32, ModelError> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, ModelError> {
        self.array().map(u64::from_le_bytes)
    }

    fn f64(&mut self) -> Result<f64, ModelError> {
        self.array().map(f64::from_le_bytes)
    }
}

fn usize_of(v: u32) -> usize {
    // u32 always fits in usize on the supported (32/64-bit) targets.
    usize::try_from(v).unwrap_or(usize::MAX)
}

impl Model {
    /// Parses and validates a model file.
    ///
    /// # Errors
    /// A [`ModelError`] for every violation of the format or its limits (see the module docs).
    pub fn load(data: &[u8]) -> Result<Self, ModelError> {
        if data.len() > MAX_FILE_LEN {
            return Err(ModelError::Limit("file larger than the model size limit"));
        }
        let mut r = Reader { data, pos: 0 };
        if r.array::<8>()? != MAGIC {
            return Err(ModelError::BadMagic);
        }
        let version = r.u32()?;
        if version != FORMAT_VERSION {
            return Err(ModelError::UnsupportedVersion(version));
        }
        if usize_of(r.u32()?) != HEADER_LEN {
            return Err(ModelError::BadHeader("header length"));
        }
        let file_len = r.u64()?;
        if usize::try_from(file_len).ok() != Some(data.len()) {
            return Err(if file_len > data.len() as u64 {
                ModelError::Truncated
            } else {
                ModelError::BadHeader("declared length differs from the file length")
            });
        }
        let feature_version = r.u32()?;
        if feature_version != FEATURE_VERSION {
            return Err(ModelError::FeatureVersion(feature_version));
        }
        let feature_count = r.u32()?;
        if usize_of(feature_count) != DIM {
            return Err(ModelError::FeatureCount(feature_count));
        }
        let objective_code = r.u32()?;
        let objective =
            Objective::from_code(objective_code).ok_or(ModelError::Objective(objective_code))?;
        let tree_count = usize_of(r.u32()?);
        let node_count = usize_of(r.u32()?);
        let meta_len = usize_of(r.u32()?);
        let base_score = r.f64()?;
        if r.array::<8>()? != [0u8; 8] {
            return Err(ModelError::BadHeader("reserved header bytes are not zero"));
        }
        if tree_count == 0 {
            return Err(ModelError::BadHeader("no trees"));
        }
        if tree_count > MAX_TREES {
            return Err(ModelError::Limit("too many trees"));
        }
        if meta_len > MAX_METADATA_LEN {
            return Err(ModelError::Limit("metadata block too large"));
        }
        if !base_score.is_finite() || base_score.abs() > MAX_ABS_VALUE {
            return Err(ModelError::BadHeader(
                "base score not finite or out of range",
            ));
        }
        // Exact length check before any allocation sized by the header.
        let expected = tree_count
            .checked_mul(4)
            .and_then(|t| t.checked_add(node_count.checked_mul(NODE_LEN)?))
            .and_then(|t| t.checked_add(HEADER_LEN))
            .and_then(|t| t.checked_add(meta_len))
            .and_then(|t| t.checked_add(SIGNATURE_SLOT_LEN))
            .ok_or(ModelError::BadHeader("section lengths overflow"))?;
        if expected != data.len() {
            return Err(ModelError::BadHeader(
                "section lengths do not add up to the file length",
            ));
        }

        let mut sizes = Vec::with_capacity(tree_count);
        let mut sum = 0usize;
        for _ in 0..tree_count {
            let n = usize_of(r.u32()?);
            if n == 0 {
                return Err(ModelError::BadHeader("empty tree"));
            }
            if n > MAX_TREE_NODES {
                return Err(ModelError::Limit("too many nodes in one tree"));
            }
            sum = sum.saturating_add(n);
            sizes.push(n);
        }
        if sum != node_count {
            return Err(ModelError::BadHeader(
                "tree sizes do not add up to the node count",
            ));
        }

        let mut nodes = Vec::with_capacity(node_count);
        let mut roots = Vec::with_capacity(tree_count);
        let mut max_depth = 0usize;
        let mut depth: Vec<u16> = Vec::new();
        let mut reached: Vec<bool> = Vec::new();
        for (tree, &n) in sizes.iter().enumerate() {
            let start = nodes.len();
            let start_u32 =
                u32::try_from(start).map_err(|_| ModelError::Limit("too many nodes"))?;
            roots.push(start_u32);
            depth.clear();
            depth.resize(n, 0);
            reached.clear();
            reached.resize(n, false);
            if let Some(root) = reached.first_mut() {
                *root = true;
            }
            for i in 0..n {
                let bad = |reason| ModelError::Node {
                    tree,
                    node: i,
                    reason,
                };
                let feature = r.u32()?;
                let left = r.u32()?;
                let right = r.u32()?;
                let missing = r.u32()?;
                let value = r.f64()?;
                if !reached.get(i).copied().unwrap_or(false) {
                    return Err(bad("unreachable from the root"));
                }
                if !value.is_finite() {
                    return Err(bad("value not finite"));
                }
                if feature == LEAF {
                    if left != 0 || right != 0 || missing != 0 {
                        return Err(bad("leaf with children"));
                    }
                    if value.abs() > MAX_ABS_VALUE {
                        return Err(bad("leaf value out of range"));
                    }
                    nodes.push(FlatNode {
                        feature,
                        left: 0,
                        right: 0,
                        missing: 0,
                        value,
                    });
                    continue;
                }
                if usize_of(feature) >= DIM {
                    return Err(bad("feature index out of range"));
                }
                let d = depth.get(i).copied().unwrap_or(0);
                let child_depth = d.saturating_add(1);
                if usize::from(child_depth) > MAX_DEPTH {
                    return Err(ModelError::Limit("tree deeper than the depth limit"));
                }
                let mut global = [0u32; 3];
                for (slot, c) in global.iter_mut().zip([left, right, missing]) {
                    let c = usize_of(c);
                    if c <= i || c >= n {
                        return Err(bad("child index must point forward inside the tree"));
                    }
                    if let Some(cd) = depth.get_mut(c) {
                        *cd = (*cd).max(child_depth);
                    }
                    if let Some(cr) = reached.get_mut(c) {
                        *cr = true;
                    }
                    *slot = u32::try_from(start.saturating_add(c))
                        .map_err(|_| ModelError::Limit("too many nodes"))?;
                }
                max_depth = max_depth.max(usize::from(child_depth));
                nodes.push(FlatNode {
                    feature,
                    left: global[0],
                    right: global[1],
                    missing: global[2],
                    value,
                });
            }
        }

        let meta = r.bytes(meta_len)?;
        let metadata: BTreeMap<String, String> = serde_json::from_slice(meta)
            .map_err(|_| ModelError::Metadata("not a JSON object of strings"))?;
        for key in REQUIRED_METADATA {
            if metadata.get(key).is_none_or(String::is_empty) {
                return Err(ModelError::Metadata("a required key is missing or empty"));
            }
        }
        // Canonical form only (sorted keys, no whitespace, serde_json escapes), so one model has
        // exactly one byte representation and therefore one fingerprint.
        if serde_json::to_vec(&metadata).ok().as_deref() != Some(meta) {
            return Err(ModelError::Metadata("not in canonical form"));
        }

        let slot = r.bytes(SIGNATURE_SLOT_LEN)?;
        let scheme = slot.get(..4).and_then(|s| <[u8; 4]>::try_from(s).ok());
        if scheme.map(u32::from_le_bytes) != Some(0) {
            return Err(ModelError::Signature("unknown signature scheme"));
        }
        if slot.iter().any(|&b| b != 0) {
            return Err(ModelError::Signature("unsigned slot is not zero"));
        }
        if r.pos != data.len() {
            return Err(ModelError::BadHeader("trailing bytes"));
        }

        Ok(Self {
            objective,
            base_score,
            roots,
            nodes,
            max_depth,
            metadata,
            file_len: data.len(),
            sha256: Sha256::digest(data).into(),
        })
    }

    /// The objective (margin-to-probability link).
    pub fn objective(&self) -> Objective {
        self.objective
    }

    /// Margin before the first tree.
    pub fn base_score(&self) -> f64 {
        self.base_score
    }

    /// Number of trees.
    pub fn tree_count(&self) -> usize {
        self.roots.len()
    }

    /// Number of nodes over all trees.
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Depth of the deepest tree (root = 0).
    pub fn max_depth(&self) -> usize {
        self.max_depth
    }

    /// Feature count the model expects ([`DIM`]).
    pub fn feature_count(&self) -> usize {
        DIM
    }

    /// The metadata block.
    pub fn metadata(&self) -> &BTreeMap<String, String> {
        &self.metadata
    }

    /// Length of the file the model was loaded from.
    pub fn file_len(&self) -> usize {
        self.file_len
    }

    /// SHA-256 of the whole file (signature slot included), for the definitions fingerprint.
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// The trees as tree-local [`Node`] lists (the inverse of [`ModelParts::encode`]).
    pub fn to_parts(&self) -> ModelParts {
        let mut trees = Vec::with_capacity(self.roots.len());
        for (i, &root) in self.roots.iter().enumerate() {
            let start = usize_of(root);
            let end = self
                .roots
                .get(i.saturating_add(1))
                .map_or(self.nodes.len(), |&r| usize_of(r));
            let local = |g: u32| g.saturating_sub(root);
            let tree = self
                .nodes
                .get(start..end)
                .unwrap_or_default()
                .iter()
                .map(|n| {
                    if n.feature == LEAF {
                        Node::Leaf { value: n.value }
                    } else {
                        Node::Split {
                            feature: n.feature,
                            threshold: n.value,
                            left: local(n.left),
                            right: local(n.right),
                            missing: local(n.missing),
                        }
                    }
                })
                .collect();
            trees.push(tree);
        }
        ModelParts {
            base_score: self.base_score,
            trees,
            metadata: self.metadata.clone(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::arithmetic_side_effects)]
mod tests {
    use super::*;

    fn meta() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("training_data".to_owned(), "unit test".to_owned()),
            ("training_run".to_owned(), "hand-built".to_owned()),
        ])
    }

    /// root: x[3] < 0.5 -> leaf -1 | leaf 2, NaN -> leaf 7 (ternary).
    fn small() -> ModelParts {
        ModelParts {
            base_score: 0.25,
            trees: vec![
                vec![
                    Node::Split {
                        feature: 3,
                        threshold: 0.5,
                        left: 1,
                        right: 2,
                        missing: 3,
                    },
                    Node::Leaf { value: -1.0 },
                    Node::Leaf { value: 2.0 },
                    Node::Leaf { value: 7.0 },
                ],
                vec![Node::Leaf { value: 0.125 }],
            ],
            metadata: meta(),
        }
    }

    #[test]
    fn round_trip() {
        let parts = small();
        let (bytes, model) = parts.encode().unwrap();
        assert_eq!(&bytes[..8], &MAGIC);
        assert_eq!(
            bytes.len(),
            HEADER_LEN
                + 2 * 4
                + 5 * NODE_LEN
                + serde_json::to_vec(&meta()).unwrap().len()
                + SIGNATURE_SLOT_LEN
        );
        assert_eq!(model.tree_count(), 2);
        assert_eq!(model.node_count(), 5);
        assert_eq!(model.max_depth(), 1);
        assert_eq!(model.file_len(), bytes.len());
        assert_eq!(model.sha256(), <[u8; 32]>::from(Sha256::digest(&bytes)));
        assert_eq!(model.to_parts(), parts);
        assert_eq!(model.objective(), Objective::BinaryLogistic);
        assert_eq!(model.metadata(), &meta());
        assert_eq!(Model::load(&bytes).unwrap(), model);
    }

    fn encoded() -> Vec<u8> {
        small().encode().unwrap().0
    }

    fn put_u32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Offset of node `i` (global) in the file of [`small`].
    fn node_off(i: usize) -> usize {
        HEADER_LEN + 2 * 4 + i * NODE_LEN
    }

    #[test]
    fn every_truncation_is_rejected() {
        let b = encoded();
        for len in 0..b.len() {
            assert!(
                Model::load(&b[..len]).is_err(),
                "prefix of {len} bytes loaded"
            );
        }
        let mut longer = b.clone();
        longer.push(0);
        assert!(Model::load(&longer).is_err());
    }

    #[test]
    fn header_checks() {
        let b = encoded();
        let mut m = b.clone();
        m[0] = b'X';
        assert_eq!(Model::load(&m), Err(ModelError::BadMagic));
        let mut m = b.clone();
        put_u32(&mut m, 8, 2);
        assert_eq!(Model::load(&m), Err(ModelError::UnsupportedVersion(2)));
        let mut m = b.clone();
        put_u32(&mut m, 12, 65);
        assert!(matches!(Model::load(&m), Err(ModelError::BadHeader(_))));
        let mut m = b.clone();
        put_u32(&mut m, 24, 2);
        assert_eq!(Model::load(&m), Err(ModelError::FeatureVersion(2)));
        let mut m = b.clone();
        put_u32(&mut m, 28, 2381);
        assert_eq!(Model::load(&m), Err(ModelError::FeatureCount(2381)));
        let mut m = b.clone();
        put_u32(&mut m, 32, 0);
        assert_eq!(Model::load(&m), Err(ModelError::Objective(0)));
        // Tree / node counts inconsistent with the file length.
        let mut m = b.clone();
        put_u32(&mut m, 36, 3);
        assert!(matches!(Model::load(&m), Err(ModelError::BadHeader(_))));
        let mut m = b.clone();
        put_u32(&mut m, 40, u32::MAX);
        assert!(matches!(Model::load(&m), Err(ModelError::BadHeader(_))));
        let mut m = b.clone();
        put_u32(&mut m, 36, u32::MAX);
        assert!(matches!(Model::load(&m), Err(ModelError::Limit(_))));
        let mut m = b.clone();
        put_u32(&mut m, 44, u32::MAX);
        assert!(matches!(Model::load(&m), Err(ModelError::Limit(_))));
        // Declared total length larger / smaller than the data.
        let mut m = b.clone();
        m[16..24].copy_from_slice(&(b.len() as u64 + 1).to_le_bytes());
        assert_eq!(Model::load(&m), Err(ModelError::Truncated));
        let mut m = b.clone();
        m[16..24].copy_from_slice(&(b.len() as u64 - 1).to_le_bytes());
        assert!(matches!(Model::load(&m), Err(ModelError::BadHeader(_))));
        // Reserved bytes.
        let mut m = b.clone();
        m[60] = 1;
        assert!(matches!(Model::load(&m), Err(ModelError::BadHeader(_))));
        // Base score.
        for bad in [f64::NAN, f64::INFINITY, 2.0 * MAX_ABS_VALUE] {
            let mut m = b.clone();
            m[48..56].copy_from_slice(&bad.to_le_bytes());
            assert!(matches!(Model::load(&m), Err(ModelError::BadHeader(_))));
        }
        // Tree sizes.
        let mut m = b.clone();
        put_u32(&mut m, HEADER_LEN, 3);
        assert!(matches!(Model::load(&m), Err(ModelError::BadHeader(_))));
        let mut m = b.clone();
        put_u32(&mut m, HEADER_LEN + 4, 0);
        assert!(matches!(Model::load(&m), Err(ModelError::BadHeader(_))));
    }

    #[test]
    fn oversized_file_is_rejected_before_parsing() {
        let b = vec![0u8; MAX_FILE_LEN + 1];
        assert!(matches!(Model::load(&b), Err(ModelError::Limit(_))));
    }

    #[test]
    fn node_checks() {
        let b = encoded();
        let node_err = |m: &[u8]| matches!(Model::load(m), Err(ModelError::Node { .. }));
        // Child pointing backwards (cycle) or to itself.
        for (field, v) in [(4, 0u32), (8, 0), (12, 0), (4, 4), (8, 9), (12, u32::MAX)] {
            let mut m = b.clone();
            put_u32(&mut m, node_off(0) + field, v);
            assert!(node_err(&m), "child field {field} = {v}");
        }
        // Feature index out of range (LEAF - 1 is not a leaf marker).
        for f in [DIM as u32, LEAF - 1] {
            let mut m = b.clone();
            put_u32(&mut m, node_off(0), f);
            assert!(node_err(&m));
        }
        // Leaf with a child.
        let mut m = b.clone();
        put_u32(&mut m, node_off(1) + 8, 2);
        assert!(node_err(&m));
        // Non-finite threshold / leaf value, leaf value out of range.
        for (i, v) in [
            (0, f64::NAN),
            (1, f64::INFINITY),
            (2, -f64::INFINITY),
            (3, 1e300),
        ] {
            let mut m = b.clone();
            m[node_off(i) + 16..node_off(i) + 24].copy_from_slice(&v.to_le_bytes());
            assert!(node_err(&m), "node {i} value {v}");
        }
        // Unreachable node: the root's missing child becomes the right child, node 3 dangles.
        let mut m = b.clone();
        put_u32(&mut m, node_off(0) + 12, 2);
        assert!(node_err(&m));
        // A leaf root makes every other node unreachable.
        let mut m = b.clone();
        put_u32(&mut m, node_off(0), LEAF);
        assert!(node_err(&m));
    }

    #[test]
    fn metadata_and_signature_checks() {
        let mut parts = small();
        parts.metadata.remove("training_run");
        assert!(matches!(parts.encode(), Err(ModelError::Metadata(_))));
        let mut parts = small();
        parts
            .metadata
            .insert("training_data".to_owned(), String::new());
        assert!(matches!(parts.encode(), Err(ModelError::Metadata(_))));

        let b = encoded();
        let meta_off = node_off(5);
        let mut m = b.clone();
        m[meta_off] = b'[';
        assert!(matches!(Model::load(&m), Err(ModelError::Metadata(_))));
        // Same content, keys out of order: valid JSON, but not canonical.
        let canonical = br#"{"training_data":"unit test","training_run":"hand-built"}"#;
        let reordered = br#"{"training_run":"hand-built","training_data":"unit test"}"#;
        assert_eq!(&b[meta_off..meta_off + canonical.len()], canonical);
        let mut m = b.clone();
        m[meta_off..meta_off + reordered.len()].copy_from_slice(reordered);
        assert_eq!(
            Model::load(&m),
            Err(ModelError::Metadata("not in canonical form"))
        );

        let slot = b.len() - SIGNATURE_SLOT_LEN;
        let mut m = b.clone();
        m[slot] = 1;
        assert!(matches!(Model::load(&m), Err(ModelError::Signature(_))));
        let mut m = b.clone();
        m[b.len() - 1] = 1;
        assert!(matches!(Model::load(&m), Err(ModelError::Signature(_))));
    }

    #[test]
    fn depth_limit() {
        // A chain of MAX_DEPTH splits is accepted, one more is rejected.
        let chain = |depth: usize| {
            let mut tree = Vec::new();
            for i in 0..depth as u32 {
                tree.push(Node::Split {
                    feature: 0,
                    threshold: 1.0,
                    left: i + 1,
                    right: depth as u32 + 1 + i,
                    missing: i + 1,
                });
            }
            tree.push(Node::Leaf { value: 1.0 });
            for _ in 0..depth {
                tree.push(Node::Leaf { value: -1.0 });
            }
            ModelParts {
                base_score: 0.0,
                trees: vec![tree],
                metadata: meta(),
            }
        };
        let (_, m) = chain(MAX_DEPTH).encode().unwrap();
        assert_eq!(m.max_depth(), MAX_DEPTH);
        assert!(matches!(
            chain(MAX_DEPTH + 1).encode(),
            Err(ModelError::Limit(_))
        ));
    }

    #[test]
    fn tree_and_size_limits() {
        let leaf_trees = |n: usize| ModelParts {
            base_score: 0.0,
            trees: vec![vec![Node::Leaf { value: 0.0 }]; n],
            metadata: meta(),
        };
        assert!(leaf_trees(MAX_TREES).encode().is_ok());
        assert!(matches!(
            leaf_trees(MAX_TREES + 1).encode(),
            Err(ModelError::Limit(_))
        ));
        let big_tree = |n: usize| {
            let mut t = vec![Node::Leaf { value: 0.0 }; n];
            // A balanced-enough shape is irrelevant here: the size cap fires first.
            t[0] = Node::Leaf { value: 0.0 };
            ModelParts {
                base_score: 0.0,
                trees: vec![t],
                metadata: meta(),
            }
        };
        assert!(matches!(
            big_tree(MAX_TREE_NODES + 1).encode(),
            Err(ModelError::Limit(_))
        ));
        let mut huge = small();
        huge.metadata
            .insert("x".to_owned(), "y".repeat(MAX_METADATA_LEN));
        assert!(matches!(huge.encode(), Err(ModelError::Limit(_))));
    }

    #[test]
    fn errors_display() {
        for e in [
            ModelError::Limit("x"),
            ModelError::Truncated,
            ModelError::BadMagic,
            ModelError::UnsupportedVersion(9),
            ModelError::BadHeader("x"),
            ModelError::FeatureVersion(2),
            ModelError::FeatureCount(1),
            ModelError::Objective(5),
            ModelError::Node {
                tree: 1,
                node: 2,
                reason: "x",
            },
            ModelError::Metadata("x"),
            ModelError::Signature("x"),
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
