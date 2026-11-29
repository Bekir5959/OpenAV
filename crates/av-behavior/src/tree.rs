// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded process tree keyed by [`ProcessKey`] (pid + start time, so PID reuse cannot confuse two
//! process instances).
//!
//! - Events for processes the tree has never seen create a **placeholder** node; a
//!   `ProcessStart` whose parent is unknown links to a placeholder parent. Placeholders are
//!   *incomplete*: rules see no image or command line for them.
//! - A `Lost` event marks the affected process (or every process, for [`ProcessKey::NONE`])
//!   incomplete — the engine never pretends to have a full view after a loss.
//! - The tree holds at most [`TreeLimits::max_processes`] nodes. When full, the oldest *exited*
//!   process is evicted first, otherwise the oldest node; every eviction is counted.
//! - Ancestry queries are bounded in depth and result size, so crafted parent links (cycles,
//!   very deep chains, huge fan-out) cannot make a query unbounded.

use std::collections::{BTreeSet, HashMap};

use serde::Serialize;

use crate::event::{Event, EventKind, Integrity, ProcessKey};
use crate::matcher::{DeviceMap, basename, normalize_command_line, normalize_path};

/// Bounds of a [`ProcessTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TreeLimits {
    /// Maximum number of nodes (live, exited and placeholders together).
    pub max_processes: usize,
    /// Maximum number of child links remembered per node (further children are still tracked as
    /// nodes and keep their parent link, but the parent's child list is marked truncated).
    pub max_children: usize,
    /// Maximum depth walked by ancestor queries.
    pub max_depth: usize,
    /// Maximum number of processes returned by a descendant query.
    pub max_descendants: usize,
}

impl Default for TreeLimits {
    fn default() -> Self {
        Self {
            max_processes: 16 * 1024,
            max_children: 1024,
            max_depth: 64,
            max_descendants: 256,
        }
    }
}

/// What the tree knows about one process instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessNode {
    /// The process.
    pub key: ProcessKey,
    /// Its parent, if known.
    pub parent: Option<ProcessKey>,
    /// The real creating process when it differs from `parent` (see
    /// [`EventKind::ProcessStart`]`::creator`); not linked as a parent.
    pub creator: Option<ProcessKey>,
    /// Image path as reported by the sensor (verbatim, untrusted); `None` for placeholders.
    pub image: Option<String>,
    /// Normalized image path (see [`crate::matcher`]).
    pub image_norm: Option<String>,
    /// Command line, verbatim; `None` for placeholders.
    pub command_line: Option<String>,
    /// Normalized command line.
    pub command_line_norm: Option<String>,
    /// Token integrity level, if known.
    pub integrity: Option<Integrity>,
    /// User SID string, if known.
    pub user_sid: Option<String>,
    /// Time of the start event (0 for placeholders).
    pub started: u64,
    /// Time of the stop event, if the process exited.
    pub exited: Option<u64>,
    /// The tree never saw this process start (created from a reference).
    pub placeholder: bool,
    /// Events for this process may have been lost.
    pub lost: bool,
    /// Children links (bounded, see [`TreeLimits::max_children`]).
    pub children: Vec<ProcessKey>,
    /// More children existed than `children` holds.
    pub children_truncated: bool,
    /// Insertion order (for eviction).
    #[serde(skip)]
    seq: u64,
}

impl ProcessNode {
    /// Whether the tree's view of this process is incomplete (placeholder or lost events).
    #[must_use]
    pub fn incomplete(&self) -> bool {
        self.placeholder || self.lost
    }

    /// Normalized basename of the image (`cmd.exe`), if known.
    #[must_use]
    pub fn image_name(&self) -> Option<&str> {
        self.image_norm.as_deref().map(basename)
    }

    fn placeholder(key: ProcessKey, seq: u64) -> Self {
        Self {
            key,
            parent: None,
            creator: None,
            image: None,
            image_norm: None,
            command_line: None,
            command_line_norm: None,
            integrity: None,
            user_sid: None,
            started: 0,
            exited: None,
            placeholder: true,
            lost: false,
            children: Vec::new(),
            children_truncated: false,
            seq,
        }
    }
}

/// Counters of a [`ProcessTree`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct TreeStats {
    /// Nodes currently held.
    pub processes: usize,
    /// Nodes whose view is incomplete (placeholders or after lost events).
    pub incomplete: usize,
    /// Nodes evicted because the tree was full.
    pub evictions: u64,
    /// Placeholder nodes created for unknown processes or parents.
    pub placeholders_created: u64,
    /// Child links not recorded because a node's child list was full.
    pub children_truncated: u64,
}

/// The process tree. See the module documentation.
#[derive(Debug, Clone)]
pub struct ProcessTree {
    limits: TreeLimits,
    devices: DeviceMap,
    nodes: HashMap<ProcessKey, ProcessNode>,
    /// All nodes by insertion order.
    order: BTreeSet<(u64, ProcessKey)>,
    /// Exited nodes by (exit time, insertion order).
    exited: BTreeSet<(u64, u64, ProcessKey)>,
    next_seq: u64,
    stats: TreeStats,
}

impl ProcessTree {
    /// An empty tree. A zero `max_processes` is treated as 1.
    #[must_use]
    pub fn new(limits: TreeLimits, devices: DeviceMap) -> Self {
        let limits = TreeLimits {
            max_processes: limits.max_processes.max(1),
            ..limits
        };
        Self {
            limits,
            devices,
            nodes: HashMap::new(),
            order: BTreeSet::new(),
            exited: BTreeSet::new(),
            next_seq: 0,
            stats: TreeStats::default(),
        }
    }

    /// The device map used to normalize image paths.
    #[must_use]
    pub fn devices(&self) -> &DeviceMap {
        &self.devices
    }

    /// Looks up a process.
    #[must_use]
    pub fn get(&self, key: &ProcessKey) -> Option<&ProcessNode> {
        self.nodes.get(key)
    }

    /// Number of nodes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether the tree is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Current counters (the incomplete count is computed on demand).
    #[must_use]
    pub fn stats(&self) -> TreeStats {
        TreeStats {
            processes: self.nodes.len(),
            incomplete: self.nodes.values().filter(|n| n.incomplete()).count(),
            ..self.stats
        }
    }

    /// Applies one event: process start/stop update the tree, `Lost` marks processes incomplete,
    /// and any other event makes sure its process has (at least) a placeholder node.
    pub fn apply(&mut self, event: &Event) {
        match &event.kind {
            EventKind::ProcessStart {
                parent,
                image,
                command_line,
                integrity,
                user_sid,
                creator,
                ..
            } => {
                self.start(
                    event.process,
                    *parent,
                    event.time,
                    image,
                    command_line,
                    *integrity,
                    user_sid.clone(),
                );
                // The creator is only remembered (for `parent.*` matching), never linked: it is
                // looked up when needed and not kept alive as a placeholder.
                let creator = creator
                    .filter(|c| *c != ProcessKey::NONE && *c != event.process && *c != *parent);
                if let Some(n) = self.nodes.get_mut(&event.process) {
                    n.creator = creator;
                }
            }
            EventKind::ProcessStop { .. } => {
                self.ensure(event.process);
                self.stop(event.process, event.time);
            }
            EventKind::Lost { .. } => self.mark_lost(event.process),
            _ => self.ensure(event.process),
        }
    }

    /// Marks `key` (or every node, for [`ProcessKey::NONE`]) as having lost events.
    pub fn mark_lost(&mut self, key: ProcessKey) {
        if key == ProcessKey::NONE {
            for n in self.nodes.values_mut() {
                n.lost = true;
            }
            return;
        }
        self.ensure(key);
        if let Some(n) = self.nodes.get_mut(&key) {
            n.lost = true;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        &mut self,
        key: ProcessKey,
        parent: ProcessKey,
        time: u64,
        image: &str,
        command_line: &str,
        integrity: Option<Integrity>,
        user_sid: Option<String>,
    ) {
        if key == ProcessKey::NONE {
            return;
        }
        let parent = (parent != ProcessKey::NONE && parent != key).then_some(parent);
        if let Some(p) = parent {
            self.ensure(p);
        }
        self.ensure(key);
        let image_norm = normalize_path(image, &self.devices);
        let command_line_norm = normalize_command_line(command_line);
        let mut old_parent = None;
        if let Some(n) = self.nodes.get_mut(&key) {
            old_parent = n.parent;
            n.parent = parent;
            n.image = Some(image.to_owned());
            n.image_norm = Some(image_norm);
            n.command_line = Some(command_line.to_owned());
            n.command_line_norm = Some(command_line_norm);
            n.integrity = integrity;
            n.user_sid = user_sid;
            n.started = time;
            n.placeholder = false;
        }
        if old_parent != parent {
            if let Some(op) = old_parent
                && let Some(n) = self.nodes.get_mut(&op)
            {
                n.children.retain(|c| *c != key);
            }
            if let Some(p) = parent {
                self.link_child(p, key);
            }
        }
    }

    fn link_child(&mut self, parent: ProcessKey, child: ProcessKey) {
        let max = self.limits.max_children;
        if let Some(n) = self.nodes.get_mut(&parent) {
            if n.children.contains(&child) {
                return;
            }
            if n.children.len() < max {
                n.children.push(child);
            } else {
                n.children_truncated = true;
                self.stats.children_truncated = self.stats.children_truncated.saturating_add(1);
            }
        }
    }

    fn stop(&mut self, key: ProcessKey, time: u64) {
        if let Some(n) = self.nodes.get_mut(&key) {
            if let Some(old) = n.exited {
                self.exited.remove(&(old, n.seq, key));
            }
            n.exited = Some(time);
            self.exited.insert((time, n.seq, key));
        }
    }

    /// Makes sure `key` has a node, creating a placeholder (and evicting if full).
    fn ensure(&mut self, key: ProcessKey) {
        if key == ProcessKey::NONE || self.nodes.contains_key(&key) {
            return;
        }
        while self.nodes.len() >= self.limits.max_processes {
            if !self.evict_one() {
                break;
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.nodes.insert(key, ProcessNode::placeholder(key, seq));
        self.order.insert((seq, key));
        self.stats.placeholders_created = self.stats.placeholders_created.saturating_add(1);
    }

    /// Evicts the oldest exited node, or else the oldest node. Returns whether one was evicted.
    fn evict_one(&mut self) -> bool {
        let victim = match self.exited.first() {
            Some(&(_, _, k)) => Some(k),
            None => self.order.first().map(|&(_, k)| k),
        };
        let Some(victim) = victim else {
            return false;
        };
        self.remove(victim);
        self.stats.evictions = self.stats.evictions.saturating_add(1);
        true
    }

    fn remove(&mut self, key: ProcessKey) {
        let Some(node) = self.nodes.remove(&key) else {
            return;
        };
        self.order.remove(&(node.seq, key));
        if let Some(t) = node.exited {
            self.exited.remove(&(t, node.seq, key));
        }
        if let Some(p) = node.parent
            && let Some(pn) = self.nodes.get_mut(&p)
        {
            pn.children.retain(|c| *c != key);
        }
        // Children keep their (now dangling) parent key: ancestry walks simply stop there.
    }

    /// The parent node of `key`, if both are known.
    #[must_use]
    pub fn parent(&self, key: &ProcessKey) -> Option<&ProcessNode> {
        self.nodes
            .get(key)
            .and_then(|n| n.parent)
            .and_then(|p| self.nodes.get(&p))
    }

    /// The real creator node of `key` when it differs from the reported parent and is known
    /// (see [`ProcessNode::creator`]).
    #[must_use]
    pub fn creator(&self, key: &ProcessKey) -> Option<&ProcessNode> {
        self.nodes
            .get(key)
            .and_then(|n| n.creator)
            .and_then(|c| self.nodes.get(&c))
    }

    /// Ancestors of `key`, nearest first, at most [`TreeLimits::max_depth`] of them; stops at
    /// an unknown parent or a cycle.
    #[must_use]
    pub fn ancestors(&self, key: &ProcessKey) -> Vec<ProcessKey> {
        let mut out = Vec::new();
        let mut cur = self.nodes.get(key).and_then(|n| n.parent);
        while let Some(p) = cur {
            if out.len() >= self.limits.max_depth || p == *key || out.contains(&p) {
                break;
            }
            let Some(node) = self.nodes.get(&p) else {
                break;
            };
            out.push(p);
            cur = node.parent;
        }
        out
    }

    /// Direct children of `key` known to the tree.
    #[must_use]
    pub fn children(&self, key: &ProcessKey) -> Vec<ProcessKey> {
        self.nodes
            .get(key)
            .map(|n| n.children.clone())
            .unwrap_or_default()
    }

    /// Descendants of `key` (breadth first), bounded by [`TreeLimits::max_descendants`] and
    /// [`TreeLimits::max_depth`]; cycles are ignored.
    #[must_use]
    pub fn descendants(&self, key: &ProcessKey) -> Vec<ProcessKey> {
        let mut out: Vec<ProcessKey> = Vec::new();
        let mut frontier = vec![*key];
        let mut depth = 0usize;
        while !frontier.is_empty() && depth < self.limits.max_depth {
            let mut next = Vec::new();
            for k in &frontier {
                for c in self
                    .nodes
                    .get(k)
                    .map(|n| n.children.as_slice())
                    .unwrap_or(&[])
                {
                    if out.len() >= self.limits.max_descendants {
                        return out;
                    }
                    if *c != *key && !out.contains(c) {
                        out.push(*c);
                        next.push(*c);
                    }
                }
            }
            frontier = next;
            depth = depth.saturating_add(1);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::EventSource;

    fn k(pid: u32, start: u64) -> ProcessKey {
        ProcessKey {
            pid,
            start_time: start,
        }
    }

    fn start(t: u64, key: ProcessKey, parent: ProcessKey, image: &str) -> Event {
        Event {
            time: t,
            process: key,
            thread_id: None,
            kind: EventKind::ProcessStart {
                parent,
                image: image.into(),
                command_line: image.into(),
                command_line_truncated: false,
                integrity: None,
                session_id: None,
                user_sid: None,
                creator: None,
            },
            source: EventSource::Synthetic,
        }
    }

    fn other(t: u64, key: ProcessKey, kind: EventKind) -> Event {
        Event {
            time: t,
            process: key,
            thread_id: None,
            kind,
            source: EventSource::Synthetic,
        }
    }

    fn tree(max: usize) -> ProcessTree {
        ProcessTree::new(
            TreeLimits {
                max_processes: max,
                max_children: 4,
                max_depth: 8,
                max_descendants: 16,
            },
            DeviceMap::new(),
        )
    }

    #[test]
    fn pid_reuse_creates_distinct_nodes() {
        let mut t = tree(16);
        let root = k(4, 1);
        t.apply(&start(
            1,
            root,
            ProcessKey::NONE,
            r"C:\Windows\explorer.exe",
        ));
        t.apply(&start(10, k(100, 10), root, r"C:\a\first.exe"));
        t.apply(&other(
            20,
            k(100, 10),
            EventKind::ProcessStop { exit_code: Some(0) },
        ));
        // The same pid is reused by a different process with another start time.
        t.apply(&start(30, k(100, 30), k(200, 25), r"C:\b\second.exe"));
        let first = t.get(&k(100, 10)).unwrap();
        let second = t.get(&k(100, 30)).unwrap();
        assert_eq!(first.image_name(), Some("first.exe"));
        assert_eq!(first.exited, Some(20));
        assert_eq!(second.image_name(), Some("second.exe"));
        assert_eq!(second.exited, None);
        assert_eq!(t.parent(&k(100, 10)).unwrap().key, root);
        // The reused pid's parent is an unknown process: a placeholder, marked incomplete.
        let p = t.parent(&k(100, 30)).unwrap();
        assert!(p.placeholder && p.incomplete());
        assert_eq!(t.children(&root), vec![k(100, 10)]);
        assert_eq!(t.children(&k(200, 25)), vec![k(100, 30)]);
    }

    #[test]
    fn unknown_process_gets_placeholder_then_start_completes_it() {
        let mut t = tree(16);
        t.apply(&other(
            1,
            k(7, 0),
            EventKind::FileWrite { path: "x".into() },
        ));
        assert!(t.get(&k(7, 0)).unwrap().incomplete());
        assert!(t.get(&k(7, 0)).unwrap().image.is_none());
        t.apply(&start(2, k(8, 2), k(1, 1), "a.exe"));
        assert!(!t.get(&k(8, 2)).unwrap().incomplete());
        assert_eq!(t.stats().placeholders_created, 3);
        assert_eq!(t.stats().incomplete, 2);
        // Self-parent links and the NONE key are ignored.
        t.apply(&start(3, k(9, 3), k(9, 3), "b.exe"));
        assert_eq!(t.get(&k(9, 3)).unwrap().parent, None);
        t.apply(&start(3, ProcessKey::NONE, k(1, 1), "c.exe"));
        assert!(t.get(&ProcessKey::NONE).is_none());
    }

    #[test]
    fn ancestry_queries_are_bounded() {
        let mut t = tree(64);
        t.apply(&start(1, k(1, 1), ProcessKey::NONE, "root.exe"));
        for i in 2..20u32 {
            let (t_i, t_p) = (u64::from(i), u64::from(i - 1));
            t.apply(&start(t_i, k(i, t_i), k(i - 1, t_p), "c.exe"));
        }
        let deep = k(19, 19);
        assert_eq!(t.ancestors(&deep).len(), 8, "max_depth bounds the walk");
        assert_eq!(t.ancestors(&deep)[0], k(18, 18));
        let d = t.descendants(&k(2, 2));
        assert!(d.len() <= 16 && d.contains(&k(3, 3)) && !d.contains(&k(2, 2)));
        // Fan-out beyond max_children is truncated and counted.
        for i in 100..110u32 {
            t.apply(&start(50, k(i, 50), k(1, 1), "f.exe"));
        }
        // k(1, 1) already has one child (k(2, 2)); three more fit.
        assert_eq!(t.children(&k(1, 1)).len(), 4);
        assert!(t.get(&k(1, 1)).unwrap().children_truncated);
        assert_eq!(t.stats().children_truncated, 7);
    }

    #[test]
    fn crafted_cycles_terminate() {
        let mut t = tree(16);
        t.apply(&start(1, k(1, 1), k(2, 2), "a.exe"));
        t.apply(&start(2, k(2, 2), k(1, 1), "b.exe"));
        assert_eq!(t.ancestors(&k(1, 1)), vec![k(2, 2)]);
        assert_eq!(t.descendants(&k(1, 1)), vec![k(2, 2)]);
    }

    #[test]
    fn eviction_prefers_exited_and_is_counted() {
        let mut t = tree(3);
        t.apply(&start(1, k(1, 1), ProcessKey::NONE, "a.exe"));
        t.apply(&start(2, k(2, 2), ProcessKey::NONE, "b.exe"));
        t.apply(&start(3, k(3, 3), ProcessKey::NONE, "c.exe"));
        t.apply(&other(
            4,
            k(2, 2),
            EventKind::ProcessStop { exit_code: None },
        ));
        t.apply(&start(5, k(4, 5), ProcessKey::NONE, "d.exe"));
        assert!(t.get(&k(2, 2)).is_none(), "the exited process goes first");
        assert!(t.get(&k(1, 1)).is_some());
        t.apply(&start(6, k(5, 6), ProcessKey::NONE, "e.exe"));
        assert!(t.get(&k(1, 1)).is_none(), "then the oldest");
        assert_eq!(t.len(), 3);
        assert_eq!(t.stats().evictions, 2);
    }

    #[test]
    fn lost_marks_one_or_all_incomplete() {
        let mut t = tree(16);
        t.apply(&start(1, k(1, 1), ProcessKey::NONE, "a.exe"));
        t.apply(&start(2, k(2, 2), ProcessKey::NONE, "b.exe"));
        let lost = |key| {
            other(
                3,
                key,
                EventKind::Lost {
                    count: 5,
                    reason: "test".into(),
                },
            )
        };
        t.apply(&lost(k(1, 1)));
        assert!(t.get(&k(1, 1)).unwrap().incomplete());
        assert!(!t.get(&k(2, 2)).unwrap().incomplete());
        t.apply(&lost(ProcessKey::NONE));
        assert!(t.get(&k(2, 2)).unwrap().incomplete());
        assert_eq!(t.stats().incomplete, 2);
    }
}
