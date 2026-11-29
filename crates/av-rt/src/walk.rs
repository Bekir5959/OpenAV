// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded, read-only directory enumeration for rescans and volume walks.
//!
//! Symbolic links, junctions and other non-regular entries are never followed or reported;
//! only regular files are emitted. The walk streams: memory use is one open directory per
//! level, bounded by the depth limit.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::core::WalkEnd;

/// Walks `root` and calls `emit` for every regular file. `emit` returns false to abort.
pub(crate) fn walk(
    root: &Path,
    recursive: bool,
    max_entries: u64,
    max_depth: usize,
    should_stop: &dyn Fn() -> bool,
    emit: &mut dyn FnMut(PathBuf) -> bool,
) -> WalkEnd {
    let mut end = WalkEnd::default();
    let md = match fs::symlink_metadata(root) {
        Ok(md) => md,
        Err(e) => {
            // A directory that vanished is not an error; anything else is a blind spot.
            if e.kind() != io::ErrorKind::NotFound {
                end.errors = 1;
            }
            return end;
        }
    };
    if md.is_file() {
        end.aborted = !emit(root.to_path_buf());
        return end;
    }
    if !md.is_dir() {
        return end;
    }
    let mut stack = Vec::new();
    match fs::read_dir(root) {
        Ok(rd) => stack.push(rd),
        Err(_) => {
            end.errors = 1;
            return end;
        }
    }
    let mut entries = 0u64;
    while let Some(top) = stack.last_mut() {
        let Some(entry) = top.next() else {
            stack.pop();
            continue;
        };
        entries = entries.saturating_add(1);
        // `emit` notices a stop only when a file is found; a tree of directories (or a slow
        // volume) must not keep shutdown waiting.
        if entries.is_multiple_of(256) && should_stop() {
            end.aborted = true;
            break;
        }
        if entries > max_entries {
            end.truncated = Some("entry limit");
            break;
        }
        let Ok(entry) = entry else {
            end.errors = end.errors.saturating_add(1);
            continue;
        };
        // `DirEntry::file_type` does not follow links.
        let Ok(file_type) = entry.file_type() else {
            end.errors = end.errors.saturating_add(1);
            continue;
        };
        if file_type.is_file() {
            if !emit(entry.path()) {
                end.aborted = true;
                break;
            }
        } else if file_type.is_dir() && recursive {
            if stack.len() >= max_depth.max(1) {
                end.truncated = Some("depth limit");
                continue;
            }
            match fs::read_dir(entry.path()) {
                Ok(rd) => stack.push(rd),
                Err(_) => end.errors = end.errors.saturating_add(1),
            }
        }
    }
    end
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn collect(
        root: &Path,
        recursive: bool,
        max_entries: u64,
        max_depth: usize,
    ) -> (BTreeSet<String>, WalkEnd) {
        let mut seen = BTreeSet::new();
        let end = walk(
            root,
            recursive,
            max_entries,
            max_depth,
            &|| false,
            &mut |p| {
                seen.insert(
                    p.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
                true
            },
        );
        (seen, end)
    }

    #[test]
    fn walks_files_and_respects_limits() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("a/b/c")).unwrap();
        for f in ["top", "a/one", "a/b/two", "a/b/c/three"] {
            fs::write(root.join(f), b"x").unwrap();
        }

        let (seen, end) = collect(root, true, 1_000, 64);
        assert_eq!(seen.len(), 4);
        assert_eq!(end, WalkEnd::default());

        let (seen, end) = collect(root, false, 1_000, 64);
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["top"]);
        assert_eq!(end.truncated, None);

        // Depth 2: root and a/ are read, a/b is not.
        let (seen, end) = collect(root, true, 1_000, 2);
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["a/one", "top"]);
        assert_eq!(end.truncated, Some("depth limit"));

        let (seen, end) = collect(root, true, 2, 64);
        assert!(seen.len() <= 2);
        assert_eq!(end.truncated, Some("entry limit"));

        // A single file as the root; a missing root.
        let mut n = 0;
        let end = walk(&root.join("top"), true, 10, 10, &|| false, &mut |_| {
            n += 1;
            true
        });
        assert_eq!((n, end), (1, WalkEnd::default()));
        let end = walk(&root.join("missing"), true, 10, 10, &|| false, &mut |_| {
            true
        });
        assert_eq!(end, WalkEnd::default());

        // Abort.
        let end = walk(root, true, 1_000, 64, &|| false, &mut |_| false);
        assert!(end.aborted);
    }

    #[cfg(unix)]
    #[test]
    fn never_follows_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"x").unwrap();
        let root = tmp.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("real"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("dirlink")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), root.join("filelink")).unwrap();
        let (seen, _) = collect(&root, true, 1_000, 64);
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), ["real"]);
        // A symlinked root is not walked at all.
        let (seen, _) = collect(&root.join("dirlink"), true, 1_000, 64);
        assert!(seen.is_empty());
    }

    #[test]
    fn a_directory_only_tree_still_notices_a_stop() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..300 {
            fs::create_dir(tmp.path().join(format!("d{i}"))).unwrap();
        }
        let mut emitted = 0;
        let end = walk(tmp.path(), true, 1_000_000, 64, &|| true, &mut |_| {
            emitted += 1;
            true
        });
        assert!(end.aborted);
        assert_eq!(emitted, 0);
    }
}
