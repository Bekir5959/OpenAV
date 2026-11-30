// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Export of a trained `perpetual` booster into the `av_ml::model` format (D-124, D-125).
//!
//! perpetual 2.5.0 keeps each tree as a map from node number to `Node` (root 0) with
//! `split_feature`, `split_value` (`f64`), `left_child`, `right_child`, `missing_node`,
//! `weight_value` (`f32`, the leaf value) and `is_leaf`; its prediction walks
//! `Node::get_child_idx` (NaN → `missing_node`, `x < split_value` → left, else right) and adds
//! `weight_value as f64` per tree to `base_score`. The exporter renumbers every tree breadth-first
//! (children always get higher indices than their parent, as the loader requires), maps the
//! trainer's column index to the global feature index (column subsets for the monotone model)
//! and widens the leaf values to `f64` exactly, so `av_ml::eval` reproduces the trainer's margins
//! bit for bit. Categorical splits (`left_cats`) cannot be expressed and are rejected.

use std::collections::{BTreeMap, HashMap};

use av_ml::features::DIM;
use av_ml::model::{MAX_TREE_NODES, ModelParts, Node};
use perpetual::PerpetualBooster;
use perpetual::objective::Objective;

/// Why a booster could not be exported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportError {
    /// The booster was not trained with log loss.
    Objective,
    /// A tree references a node it does not contain.
    MissingNode {
        /// Tree index.
        tree: usize,
        /// Node number.
        node: usize,
    },
    /// A categorical split.
    Categorical {
        /// Tree index.
        tree: usize,
    },
    /// A split on a column outside the column map.
    Column {
        /// Tree index.
        tree: usize,
        /// Trainer column.
        column: usize,
    },
    /// A tree larger than the format allows.
    TreeTooLarge {
        /// Tree index.
        tree: usize,
    },
    /// The column map is not a valid list of feature indices.
    ColumnMap,
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Objective => f.write_str("booster objective is not LogLoss"),
            Self::MissingNode { tree, node } => write!(f, "tree {tree} lacks node {node}"),
            Self::Categorical { tree } => write!(f, "tree {tree} has a categorical split"),
            Self::Column { tree, column } => {
                write!(f, "tree {tree} splits on unmapped column {column}")
            }
            Self::TreeTooLarge { tree } => write!(f, "tree {tree} exceeds the node limit"),
            Self::ColumnMap => f.write_str("column map holds an invalid feature index"),
        }
    }
}

impl std::error::Error for ExportError {}

/// Converts `booster` into model parts. `columns[j]` is the global feature index of the
/// trainer's column `j`; `None` means the booster was trained on all [`DIM`] features in order.
///
/// # Errors
/// See [`ExportError`].
pub fn export(
    booster: &PerpetualBooster,
    columns: Option<&[usize]>,
    metadata: BTreeMap<String, String>,
) -> Result<ModelParts, ExportError> {
    if !matches!(booster.cfg.objective, Objective::LogLoss) {
        return Err(ExportError::Objective);
    }
    if let Some(cols) = columns
        && cols.iter().any(|&c| c >= DIM)
    {
        return Err(ExportError::ColumnMap);
    }
    let feature_of = |tree: usize, column: usize| -> Result<u32, ExportError> {
        let global = match columns {
            Some(cols) => *cols
                .get(column)
                .ok_or(ExportError::Column { tree, column })?,
            None if column < DIM => column,
            None => return Err(ExportError::Column { tree, column }),
        };
        u32::try_from(global).map_err(|_| ExportError::ColumnMap)
    };
    let mut trees = Vec::with_capacity(booster.get_prediction_trees().len());
    for (t, tree) in booster.get_prediction_trees().iter().enumerate() {
        // Breadth-first renumbering from the root.
        let mut order: Vec<usize> = vec![0];
        let mut index: HashMap<usize, u32> = HashMap::from([(0, 0)]);
        let mut q = 0usize;
        while let Some(&id) = order.get(q) {
            q = q.saturating_add(1);
            let node = tree
                .nodes
                .get(&id)
                .ok_or(ExportError::MissingNode { tree: t, node: id })?;
            if node.is_leaf {
                continue;
            }
            for c in [node.left_child, node.right_child, node.missing_node] {
                if let std::collections::hash_map::Entry::Vacant(e) = index.entry(c) {
                    if order.len() >= MAX_TREE_NODES {
                        return Err(ExportError::TreeTooLarge { tree: t });
                    }
                    let i = u32::try_from(order.len())
                        .map_err(|_| ExportError::TreeTooLarge { tree: t })?;
                    e.insert(i);
                    order.push(c);
                }
            }
        }
        let mut nodes = Vec::with_capacity(order.len());
        for &id in &order {
            let node = tree
                .nodes
                .get(&id)
                .ok_or(ExportError::MissingNode { tree: t, node: id })?;
            if node.is_leaf {
                nodes.push(Node::Leaf {
                    value: f64::from(node.weight_value),
                });
                continue;
            }
            if node.left_cats.is_some() {
                return Err(ExportError::Categorical { tree: t });
            }
            let child = |c: usize| {
                index
                    .get(&c)
                    .copied()
                    .ok_or(ExportError::MissingNode { tree: t, node: c })
            };
            nodes.push(Node::Split {
                feature: feature_of(t, node.split_feature)?,
                threshold: node.split_value,
                left: child(node.left_child)?,
                right: child(node.right_child)?,
                missing: child(node.missing_node)?,
            });
        }
        trees.push(nodes);
    }
    Ok(ModelParts {
        base_score: booster.base_score,
        trees,
        metadata,
    })
}
