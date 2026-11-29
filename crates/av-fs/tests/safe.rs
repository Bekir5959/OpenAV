// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Tests for the safe file primitives, including link-swap attacks. Unix uses real symlinks;
//! Windows uses junctions (no privilege needed) and symlinks where the test user may create them.

// Helper functions outside `#[test]` bodies also unwrap.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use av_fs::{
    LockMode, OpenError, file_id, open_dir_no_follow, open_file_for_delete, open_file_no_follow,
};

/// A scratch directory whose own path contains no links (the primitives refuse those).
fn scratch() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let real = fs::canonicalize(tmp.path()).unwrap();
    (tmp, real)
}

/// Creates a directory link `link` -> `target`. Returns false if the platform refused.
#[cfg(unix)]
fn link_dir(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).unwrap();
    true
}

/// Creates a directory junction (works without privileges).
#[cfg(windows)]
fn link_dir(target: &Path, link: &Path) -> bool {
    std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(unix)]
fn link_file(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).unwrap();
    true
}

/// File symlinks need SeCreateSymbolicLinkPrivilege or developer mode on Windows.
#[cfg(windows)]
fn link_file(target: &Path, link: &Path) -> bool {
    std::os::windows::fs::symlink_file(target, link).is_ok()
}

/// What a refused link traversal must look like. Windows may also report a junction in a parent
/// component as a final-path mismatch.
fn is_link_refusal(e: &OpenError) -> bool {
    matches!(e, OpenError::ReparsePoint) || (cfg!(windows) && matches!(e, OpenError::PathMismatch))
}

#[test]
fn opens_regular_file_and_reports_its_identity() {
    let (_t, dir) = scratch();
    let p = dir.join("a.bin");
    fs::write(&p, b"hello").unwrap();

    let f = open_file_no_follow(&p, false).unwrap();
    let mut s = String::new();
    f.file().read_to_string(&mut s).unwrap();
    assert_eq!(s, "hello");
    assert_eq!(f.id(), file_id(&fs::File::open(&p).unwrap()).unwrap());
    assert_eq!(f.id(), file_id(f.file()).unwrap());
    assert!(f.path().ends_with("a.bin"));

    let other = dir.join("b.bin");
    fs::write(&other, b"x").unwrap();
    assert_ne!(f.id(), open_file_no_follow(&other, false).unwrap().id());
}

#[test]
fn write_open_allows_writing() {
    let (_t, dir) = scratch();
    let p = dir.join("w.bin");
    fs::write(&p, b"").unwrap();
    let f = open_file_no_follow(&p, true).unwrap();
    f.file().write_all(b"abc").unwrap();
    drop(f);
    assert_eq!(fs::read(&p).unwrap(), b"abc");
}

#[test]
fn missing_file_is_an_io_error() {
    let (_t, dir) = scratch();
    match open_file_no_follow(&dir.join("nope"), false) {
        Err(OpenError::Io(e)) => assert_eq!(e.kind(), ErrorKind::NotFound),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn file_symlink_is_refused() {
    let (_t, dir) = scratch();
    let protected = dir.join("protected.txt");
    fs::write(&protected, b"keep me").unwrap();
    let link = dir.join("link.txt");
    if !link_file(&protected, &link) {
        return;
    }
    for write in [false, true] {
        let e = open_file_no_follow(&link, write).unwrap_err();
        assert!(matches!(e, OpenError::ReparsePoint), "{e:?}");
    }
    assert_eq!(fs::read(&protected).unwrap(), b"keep me");
}

#[test]
fn parent_directory_link_is_refused() {
    let (_t, dir) = scratch();
    let protected = dir.join("protected");
    fs::create_dir(&protected).unwrap();
    fs::write(protected.join("f.txt"), b"keep me").unwrap();
    let link = dir.join("linkdir");
    if !link_dir(&protected, &link) {
        return;
    }

    let e = open_file_no_follow(&link.join("f.txt"), true).unwrap_err();
    assert!(is_link_refusal(&e), "{e:?}");
    let e = open_dir_no_follow(&link).unwrap_err();
    assert!(matches!(e, OpenError::ReparsePoint), "{e:?}");
    assert_eq!(fs::read(protected.join("f.txt")).unwrap(), b"keep me");
}

#[test]
fn link_in_an_ancestor_component_is_refused() {
    let (_t, dir) = scratch();
    let protected = dir.join("protected");
    fs::create_dir_all(protected.join("x").join("y")).unwrap();
    fs::write(protected.join("x").join("y").join("f"), b"keep").unwrap();
    let link = dir.join("l");
    if !link_dir(&protected, &link) {
        return;
    }
    let e = open_dir_no_follow(&link.join("x").join("y")).unwrap_err();
    assert!(is_link_refusal(&e), "{e:?}");
    let e = open_file_no_follow(&link.join("x").join("y").join("f"), false).unwrap_err();
    assert!(is_link_refusal(&e), "{e:?}");
}

#[test]
fn directory_is_not_a_regular_file() {
    let (_t, dir) = scratch();
    fs::create_dir(dir.join("d")).unwrap();
    let e = open_file_no_follow(&dir.join("d"), false).unwrap_err();
    assert!(matches!(e, OpenError::NotRegular), "{e:?}");
}

#[test]
fn regular_file_is_not_a_directory() {
    let (_t, dir) = scratch();
    fs::write(dir.join("f"), b"x").unwrap();
    assert!(open_dir_no_follow(&dir.join("f")).is_err());
    assert!(open_file_no_follow(&dir.join("f").join("g"), false).is_err());
}

#[cfg(unix)]
#[test]
fn socket_is_not_a_regular_file() {
    let (_t, dir) = scratch();
    let p = dir.join("sock");
    let _listener = std::os::unix::net::UnixListener::bind(&p).unwrap();
    let e = open_file_no_follow(&p, false).unwrap_err();
    assert!(matches!(e, OpenError::NotRegular), "{e:?}");
}

#[cfg(unix)]
#[test]
fn parent_components_are_rejected() {
    let (_t, dir) = scratch();
    fs::create_dir(dir.join("d")).unwrap();
    fs::write(dir.join("f"), b"x").unwrap();
    match open_file_no_follow(&dir.join("d").join("..").join("f"), false) {
        Err(OpenError::Io(e)) => assert_eq!(e.kind(), ErrorKind::InvalidInput),
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn create_new_never_opens_an_existing_object() {
    let (_t, dir) = scratch();
    let d = open_dir_no_follow(&dir).unwrap();

    let f = d.create_new(OsStr::new("new.bin")).unwrap();
    f.file().write_all(b"data").unwrap();
    drop(f);
    assert_eq!(fs::read(dir.join("new.bin")).unwrap(), b"data");

    let e = d.create_new(OsStr::new("new.bin")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(dir.join("new.bin")).unwrap(), b"data");
}

#[test]
fn create_new_does_not_follow_a_dangling_link() {
    let (_t, dir) = scratch();
    let outside = dir.join("outside");
    fs::create_dir(&outside).unwrap();
    let store = dir.join("store");
    fs::create_dir(&store).unwrap();
    // A link whose target does not exist yet: following it would create the target.
    if !link_file(&outside.join("planted"), &store.join("x.q")) {
        return;
    }
    let d = open_dir_no_follow(&store).unwrap();
    assert!(d.create_new(OsStr::new("x.q")).is_err());
    assert!(!outside.join("planted").exists());
}

#[test]
fn child_names_must_be_single_components() {
    let (_t, dir) = scratch();
    fs::create_dir(dir.join("sub")).unwrap();
    let d = open_dir_no_follow(&dir.join("sub")).unwrap();
    for bad in ["", ".", "..", "a/b", "../escape"] {
        let e = d.create_new(OsStr::new(bad)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{bad:?}");
        assert!(d.open_child(OsStr::new(bad), false).is_err(), "{bad:?}");
    }
    assert!(!dir.join("escape").exists());
}

#[test]
fn delete_removes_the_opened_file() {
    let (_t, dir) = scratch();
    let p = dir.join("victim");
    fs::write(&p, b"x").unwrap();
    open_file_no_follow(&p, true).unwrap().delete().unwrap();
    assert!(!p.exists());
}

#[test]
fn remove_child_if_same_checks_identity() {
    let (_t, dir) = scratch();
    fs::write(dir.join("a"), b"a").unwrap();
    fs::write(dir.join("b"), b"b").unwrap();
    let d = open_dir_no_follow(&dir).unwrap();
    let id_a = d.open_child(OsStr::new("a"), false).unwrap().id();

    let e = d.remove_child_if_same(OsStr::new("b"), &id_a).unwrap_err();
    assert!(matches!(e, OpenError::PathMismatch), "{e:?}");
    assert!(dir.join("b").exists());

    d.remove_child_if_same(OsStr::new("a"), &id_a).unwrap();
    assert!(!dir.join("a").exists());
}

#[test]
fn child_names_lists_entries() {
    let (_t, dir) = scratch();
    fs::write(dir.join("one"), b"").unwrap();
    fs::create_dir(dir.join("two")).unwrap();
    let mut names = open_dir_no_follow(&dir).unwrap().child_names().unwrap();
    names.sort();
    assert_eq!(names, ["one", "two"]);
}

#[test]
fn is_within_uses_whole_components() {
    let (_t, dir) = scratch();
    fs::create_dir(dir.join("root")).unwrap();
    fs::create_dir(dir.join("rootx")).unwrap();
    fs::write(dir.join("root").join("f"), b"").unwrap();
    fs::write(dir.join("rootx").join("f"), b"").unwrap();
    let inside = open_file_no_follow(&dir.join("root").join("f"), false).unwrap();
    let outside = open_file_no_follow(&dir.join("rootx").join("f"), false).unwrap();
    assert!(inside.is_within(&dir.join("root")).unwrap());
    assert!(!outside.is_within(&dir.join("root")).unwrap());
}

#[test]
fn relative_paths_resolve_against_the_current_directory() {
    // The test binary's working directory is the crate root; Cargo.toml is a regular file there
    // (skipped if the checkout itself lives behind a link).
    let cwd = std::env::current_dir().unwrap();
    if fs::canonicalize(&cwd).unwrap() != cwd {
        return;
    }
    let f = open_file_no_follow(Path::new("Cargo.toml"), false).unwrap();
    assert!(f.path().is_absolute());
}

/// Unix: there is no delete-by-handle, so the directory entry is compared with the opened file
/// before unlinking. A swap after the open must not delete the replacement.
#[cfg(unix)]
#[test]
fn delete_refuses_when_the_name_was_swapped_for_another_file() {
    let (_t, dir) = scratch();
    let p = dir.join("victim");
    fs::write(&p, b"scanned").unwrap();
    let f = open_file_no_follow(&p, true).unwrap();

    fs::rename(&p, dir.join("moved")).unwrap();
    fs::write(&p, b"innocent replacement").unwrap();

    let e = f.delete().unwrap_err();
    assert!(matches!(e, OpenError::PathMismatch), "{e:?}");
    assert_eq!(fs::read(&p).unwrap(), b"innocent replacement");
    assert_eq!(fs::read(dir.join("moved")).unwrap(), b"scanned");
}

#[cfg(unix)]
#[test]
fn delete_refuses_when_the_name_was_swapped_for_a_symlink() {
    let (_t, dir) = scratch();
    let protected = dir.join("protected");
    fs::write(&protected, b"keep me").unwrap();
    let p = dir.join("victim");
    fs::write(&p, b"scanned").unwrap();
    let f = open_file_no_follow(&p, true).unwrap();

    fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink(&protected, &p).unwrap();

    let e = f.delete().unwrap_err();
    assert!(matches!(e, OpenError::PathMismatch), "{e:?}");
    assert_eq!(fs::read(&protected).unwrap(), b"keep me");
    assert!(fs::symlink_metadata(&p).unwrap().file_type().is_symlink());
}

/// A hard link is another name for the same object: deleting through one name removes only that
/// name.
#[cfg(unix)]
#[test]
fn delete_through_a_hard_link_keeps_the_other_name() {
    let (_t, dir) = scratch();
    let protected = dir.join("protected");
    fs::write(&protected, b"keep me").unwrap();
    let alias = dir.join("alias");
    fs::hard_link(&protected, &alias).unwrap();
    open_file_no_follow(&alias, true).unwrap().delete().unwrap();
    assert!(!alias.exists());
    assert_eq!(fs::read(&protected).unwrap(), b"keep me");
}

/// Once a directory is verified, operations stay in it even if its path is re-pointed.
#[cfg(unix)]
#[test]
fn safe_dir_is_immune_to_a_path_swap_after_open() {
    let (_t, dir) = scratch();
    let protected = dir.join("protected");
    fs::create_dir(&protected).unwrap();
    let work = dir.join("work");
    fs::create_dir(&work).unwrap();
    let d = open_dir_no_follow(&work).unwrap();

    fs::rename(&work, dir.join("work.real")).unwrap();
    std::os::unix::fs::symlink(&protected, &work).unwrap();

    d.create_new(OsStr::new("x")).unwrap();
    assert!(dir.join("work.real").join("x").exists());
    assert!(fs::read_dir(&protected).unwrap().next().is_none());
    // And a fresh open of the swapped path is refused.
    assert!(matches!(
        open_dir_no_follow(&work),
        Err(OpenError::ReparsePoint)
    ));
}

#[cfg(windows)]
#[test]
fn windows_directory_is_a_protected_root() {
    let roots = av_fs::protected_system_roots();
    assert_eq!(roots.len(), 1);
    let notepad = roots[0].join("System32").join("notepad.exe");
    if let Ok(f) = open_file_no_follow(&notepad, false) {
        assert!(f.is_within(&roots[0]).unwrap());
    }
}

/// MagicDot (T-16): a verbatim open must not strip the trailing dot and land on a sibling.
#[cfg(windows)]
#[test]
fn trailing_dot_names_are_distinct_objects() {
    let (_t, dir) = scratch();
    let d = open_dir_no_follow(&dir).unwrap();
    let plain = d.create_new(OsStr::new("name")).unwrap();
    let dotted = d.create_new(OsStr::new("name.")).unwrap();
    assert_ne!(plain.id(), dotted.id());
    dotted.delete().unwrap();
    drop(plain);
    assert!(d.open_child(OsStr::new("name"), false).is_ok());
}

#[cfg(windows)]
#[test]
fn stream_names_are_rejected_as_child_names() {
    let (_t, dir) = scratch();
    let d = open_dir_no_follow(&dir).unwrap();
    let e = d.create_new(OsStr::new("a.txt:hidden")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
}

#[cfg(unix)]
#[test]
fn protected_roots_are_empty_on_unix() {
    assert!(av_fs::protected_system_roots().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Append handles, advisory locks, no-replace rename, private objects
// ---------------------------------------------------------------------------------------------

#[test]
fn open_append_creates_and_always_writes_at_the_end() {
    use std::io::{Seek, SeekFrom};
    let (_t, dir) = scratch();
    let d = open_dir_no_follow(&dir).unwrap();
    let name = OsStr::new("log");
    assert!(d.open_append(name, false).is_err());
    let a = d.open_append(name, true).unwrap();
    // A second appender can open the file while the first holds it.
    let b = d.open_append(name, true).unwrap();
    assert_eq!(a.id(), b.id());
    a.file().write_all(b"one\n").unwrap();
    b.file().write_all(b"two\n").unwrap();
    // Moving the file position does not let an append handle overwrite earlier data.
    a.file().seek(SeekFrom::Start(0)).unwrap();
    a.file().write_all(b"three\n").unwrap();
    let mut back = String::new();
    a.file().seek(SeekFrom::Start(0)).unwrap();
    a.file().read_to_string(&mut back).unwrap();
    assert_eq!(back, "one\ntwo\nthree\n");
    assert_eq!(fs::read(dir.join("log")).unwrap(), b"one\ntwo\nthree\n");
}

#[test]
fn open_append_refuses_links_and_directories() {
    let (_t, dir) = scratch();
    let outside = dir.join("outside.txt");
    fs::write(&outside, b"keep").unwrap();
    fs::create_dir(dir.join("store")).unwrap();
    fs::create_dir(dir.join("store").join("sub")).unwrap();
    let d = open_dir_no_follow(&dir.join("store")).unwrap();
    assert!(matches!(
        d.open_append(OsStr::new("sub"), true),
        Err(OpenError::NotRegular)
    ));
    if link_file(&outside, &dir.join("store").join("log")) {
        let e = d.open_append(OsStr::new("log"), true).unwrap_err();
        assert!(is_link_refusal(&e), "{e:?}");
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
    }
}

#[test]
fn exclusive_lock_excludes_other_handles_until_released() {
    use std::time::Duration;
    let (_t, dir) = scratch();
    let d = open_dir_no_follow(&dir).unwrap();
    let a = d.open_append(OsStr::new("log"), true).unwrap();
    let b = d.open_append(OsStr::new("log"), true).unwrap();
    let short = Duration::from_millis(60);

    let held = a.lock(LockMode::Exclusive, short).unwrap();
    for mode in [LockMode::Exclusive, LockMode::Shared] {
        let e = b.lock(mode, short).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::TimedOut, "{mode:?}");
    }
    // The lock is advisory: plain I/O through the other handle still works.
    b.file().write_all(b"x").unwrap();
    drop(held);
    let shared = b.lock(LockMode::Shared, short).unwrap();
    // Readers share; a writer has to wait for them.
    let reader = d.open_child(OsStr::new("log"), false).unwrap();
    let also_shared = reader.lock(LockMode::Shared, short).unwrap();
    assert_eq!(
        a.lock(LockMode::Exclusive, short).unwrap_err().kind(),
        ErrorKind::TimedOut
    );
    drop(shared);
    drop(also_shared);
    drop(a.lock(LockMode::Exclusive, short).unwrap());
}

/// A waiter gets the lock as soon as the holder lets go (bounded wait, not a failure).
#[test]
fn lock_waits_for_the_holder() {
    use std::time::Duration;
    let (_t, dir) = scratch();
    let d = open_dir_no_follow(&dir).unwrap();
    let a = d.open_append(OsStr::new("log"), true).unwrap();
    let b = d.open_append(OsStr::new("log"), true).unwrap();
    let held = a.lock(LockMode::Exclusive, Duration::from_secs(5)).unwrap();
    std::thread::scope(|scope| {
        let waiter = scope.spawn(|| {
            drop(
                b.lock(LockMode::Exclusive, Duration::from_secs(30))
                    .unwrap(),
            );
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiter.is_finished());
        drop(held);
        waiter.join().unwrap();
    });
}

#[test]
fn rename_no_replace_publishes_once_and_never_overwrites() {
    let (_t, dir) = scratch();
    let d = open_dir_no_follow(&dir).unwrap();
    let mut first = d.create_new(OsStr::new("tmp-1")).unwrap();
    first.file().write_all(b"first").unwrap();
    let id = first.id();
    first.rename_no_replace(&d, OsStr::new("final")).unwrap();
    assert!(!dir.join("tmp-1").exists());
    assert_eq!(fs::read(dir.join("final")).unwrap(), b"first");
    assert_eq!(first.id(), id);
    assert_eq!(first.path().file_name(), Some(OsStr::new("final")));
    drop(first);

    let mut second = d.create_new(OsStr::new("tmp-2")).unwrap();
    second.file().write_all(b"second").unwrap();
    let e = second
        .rename_no_replace(&d, OsStr::new("final"))
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AlreadyExists);
    assert_eq!(fs::read(dir.join("final")).unwrap(), b"first");
    // The loser still has its temporary name and can be removed through its handle.
    assert_eq!(second.path().file_name(), Some(OsStr::new("tmp-2")));
    second.delete().unwrap();
    assert!(!dir.join("tmp-2").exists());
    assert_eq!(fs::read(dir.join("final")).unwrap(), b"first");

    // After a successful rename, delete removes the new name.
    let mut third = d.create_new(OsStr::new("tmp-3")).unwrap();
    third.rename_no_replace(&d, OsStr::new("third")).unwrap();
    third.delete().unwrap();
    assert!(!dir.join("third").exists());
}

/// A dangling link at the target name counts as "exists": nothing is written through it.
#[test]
fn rename_no_replace_does_not_follow_a_link_at_the_target() {
    let (_t, dir) = scratch();
    fs::create_dir(dir.join("store")).unwrap();
    let d = open_dir_no_follow(&dir.join("store")).unwrap();
    if !link_file(
        &dir.join("missing-target"),
        &dir.join("store").join("final"),
    ) {
        return;
    }
    let mut f = d.create_new(OsStr::new("tmp")).unwrap();
    let e = f.rename_no_replace(&d, OsStr::new("final")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::AlreadyExists);
    assert!(!dir.join("missing-target").exists());
}

#[test]
fn rename_no_replace_rejects_names_with_separators() {
    let (_t, dir) = scratch();
    fs::create_dir(dir.join("sub")).unwrap();
    let d = open_dir_no_follow(&dir).unwrap();
    let mut f = d.create_new(OsStr::new("tmp")).unwrap();
    for bad in ["sub/x", "..", "", "."] {
        let e = f.rename_no_replace(&d, OsStr::new(bad)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{bad:?}");
    }
    assert!(dir.join("tmp").exists());
}

#[test]
fn open_for_delete_reads_and_removes() {
    let (_t, dir) = scratch();
    let path = dir.join("victim.bin");
    fs::write(&path, b"payload").unwrap();
    let f = open_file_for_delete(&path).unwrap();
    let mut content = Vec::new();
    f.file().read_to_end(&mut content).unwrap();
    assert_eq!(content, b"payload");
    f.delete().unwrap();
    assert!(!path.exists());
}

/// The read-only attribute is not a permission: a file carrying it is still removed, both
/// through `open_file_for_delete` and through `remove_child_if_same`.
#[cfg(windows)]
#[test]
fn read_only_attribute_does_not_prevent_deletion() {
    let (_t, dir) = scratch();
    let set_read_only = |p: &Path| {
        let mut perms = fs::metadata(p).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(p, perms).unwrap();
    };
    let path = dir.join("readonly.bin");
    fs::write(&path, b"payload").unwrap();
    set_read_only(&path);
    // Asking for write access is refused for such a file; asking to delete it is not.
    assert!(open_file_no_follow(&path, true).is_err());
    open_file_for_delete(&path).unwrap().delete().unwrap();
    assert!(!path.exists());

    let other = dir.join("readonly-2.bin");
    fs::write(&other, b"payload").unwrap();
    set_read_only(&other);
    let d = open_dir_no_follow(&dir).unwrap();
    let id = d
        .open_child(OsStr::new("readonly-2.bin"), false)
        .unwrap()
        .id();
    d.remove_child_if_same(OsStr::new("readonly-2.bin"), &id)
        .unwrap();
    assert!(!other.exists());
}

#[cfg(unix)]
#[test]
fn verify_private_checks_mode_and_owner_on_the_descriptor() {
    use std::os::unix::fs::PermissionsExt;
    let (_t, dir) = scratch();
    let sub = dir.join("private");
    fs::create_dir(&sub).unwrap();
    let chmod = |p: &Path, mode| fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    chmod(&sub, 0o755);
    let d = open_dir_no_follow(&sub).unwrap();
    let e = d.verify_private().unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PermissionDenied);
    assert!(e.to_string().contains("0755"), "{e}");
    d.make_private().unwrap();
    d.verify_private().unwrap();
    assert_eq!(
        fs::metadata(&sub).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let f = d.create_new(OsStr::new("key")).unwrap();
    f.verify_private().unwrap();
    for mode in [0o644, 0o660, 0o602] {
        chmod(&sub.join("key"), mode);
        assert_eq!(
            f.verify_private().unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }
    f.make_private().unwrap();
    f.verify_private().unwrap();

    // A foreign owner is refused whatever the mode (needs root to set up).
    if std::os::unix::fs::chown(sub.join("key"), Some(54_321), None).is_ok() {
        let e = f.verify_private().unwrap_err();
        assert!(e.to_string().contains("owned by uid 54321"), "{e}");
    }
}

/// On Windows a freshly created directory and file belong to the current user (or to
/// Administrators for an elevated process) and can be given the owner-only DACL.
#[cfg(windows)]
#[test]
fn private_dacl_can_be_applied_and_owner_is_accepted() {
    let (_t, dir) = scratch();
    let sub = dir.join("private");
    fs::create_dir(&sub).unwrap();
    let d = open_dir_no_follow(&sub).unwrap();
    d.make_private().unwrap();
    d.verify_private().unwrap();
    let f = d.create_new(OsStr::new("key")).unwrap();
    f.make_private().unwrap();
    f.verify_private().unwrap();
    f.file().write_all(b"still writable by the owner").unwrap();
    drop(f);
    d.open_child(OsStr::new("key"), false)
        .unwrap()
        .verify_private()
        .unwrap();
}

/// The 8.3 short form of an existing path, if the volume has short names (`None` otherwise).
#[cfg(windows)]
fn short_path(p: &Path) -> Option<PathBuf> {
    let out = std::process::Command::new("cmd")
        .arg("/C")
        .arg(format!("for %I in (\"{}\") do @echo %~sI", p.display()))
        .output()
        .ok()?;
    let s = String::from_utf8(out.stdout).ok()?;
    let short = PathBuf::from(s.trim());
    (out.status.success() && short != p && short.exists()).then_some(short)
}

/// First Windows CI run: `%TEMP%` was `C:\Users\RUNNER~1\...` and every no-follow open failed
/// with `PathMismatch`, because the handle's final path uses long names.
#[cfg(windows)]
#[test]
fn short_names_in_the_path_are_accepted_but_links_are_still_refused() {
    let (_tmp, root) = scratch();
    let long_dir = root.join("a rather long directory name");
    fs::create_dir(&long_dir).unwrap();
    fs::write(long_dir.join("payload file.txt"), b"x").unwrap();
    let Some(short_dir) = short_path(&long_dir) else {
        eprintln!("skipped: no 8.3 names on this volume");
        return;
    };
    open_dir_no_follow(&short_dir).expect("short directory name must be accepted");
    let short_file = short_path(&long_dir.join("payload file.txt"))
        .unwrap_or_else(|| short_dir.join("payload file.txt"));
    open_file_no_follow(&short_file, false).expect("short file name must be accepted");

    // A junction reached through its short name is still a link.
    let junction = root.join("a rather long junction name");
    if link_dir(&long_dir, &junction)
        && let Some(short_junction) = short_path(&junction)
    {
        assert!(open_dir_no_follow(&short_junction).is_err());
        assert!(open_file_no_follow(&short_junction.join("payload file.txt"), false).is_err());
    }
}

#[test]
fn deny_write_open_reads_at_offsets_and_refuses_links() {
    let (_t, dir) = scratch();
    let p = dir.join("db.bin");
    fs::write(&p, b"0123456789").unwrap();
    let f = av_fs::open_file_deny_write(&p).unwrap();
    let mut buf = [0u8; 4];
    av_fs::read_exact_at(f.file(), &mut buf, 3).unwrap();
    assert_eq!(&buf, b"3456");
    // Reads past the end are errors, never short reads.
    let err = av_fs::read_exact_at(f.file(), &mut buf, 8).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    // Other readers are still let in.
    assert_eq!(fs::read(&p).unwrap(), b"0123456789");
    // Windows: writers and deleters are kept out while the handle is open.
    if cfg!(windows) {
        assert!(fs::OpenOptions::new().write(true).open(&p).is_err());
        assert!(fs::remove_file(&p).is_err());
    }
    drop(f);
    let link = dir.join("link.bin");
    if link_file(&p, &link) {
        assert!(is_link_refusal(
            &av_fs::open_file_deny_write(&link).unwrap_err()
        ));
    }
}

/// D-89: a directory just created (the RAR worker's spool directory) is made private through
/// a handle that does not follow a link at its last component; the result passes
/// `verify_private`, and a link or a file in its place is refused.
#[test]
fn new_directory_is_made_private_without_following_links() {
    let (_t, dir) = scratch();
    let sub = dir.join("spool");
    fs::create_dir(&sub).unwrap();
    av_fs::make_new_dir_private(&sub).unwrap();
    open_dir_no_follow(&sub).unwrap().verify_private().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&sub).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    let file = dir.join("file");
    fs::write(&file, b"x").unwrap();
    assert!(av_fs::make_new_dir_private(&file).is_err());
    let target = dir.join("target");
    fs::create_dir(&target).unwrap();
    let link = dir.join("link");
    if link_dir(&target, &link) {
        assert!(
            av_fs::make_new_dir_private(&link).is_err(),
            "a link is refused"
        );
    }
}
