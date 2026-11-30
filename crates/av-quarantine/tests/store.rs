// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Acceptance tests for the quarantine store (`docs/PHASE2_PLAN.md` §2.3): round trip,
//! symlink/junction redirection attacks, tampering, no-overwrite restore.
//!
//! The only "malware" used is the EICAR test string, assembled at run time by `av_testkit`.
//! Unix runs the attacks with real symlinks; Windows uses junctions (no privilege needed) and
//! file symlinks where the test user may create them (the test returns early otherwise).

// Helper functions outside `#[test]` bodies also unwrap.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

use av_fs::OpenError;
use av_quarantine::format::{hex_encode, sha256};
use av_quarantine::{Error, FormatError, QuarantineRequest, Store};

const PROTECTED: &[u8] = b"important system file - must survive";

/// A scratch directory whose own path contains no links, with a store and a work directory.
struct Fixture {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    store_dir: PathBuf,
    work: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let work = base.join("work");
        fs::create_dir(&work).unwrap();
        Self {
            store_dir: base.join("quarantine"),
            work,
            base,
            _tmp: tmp,
        }
    }

    fn store(&self) -> Store {
        Store::open(&self.store_dir).unwrap()
    }

    /// Drops an EICAR test file into the work directory.
    fn eicar(&self, name: &str) -> PathBuf {
        let p = self.work.join(name);
        fs::write(&p, av_testkit::eicar()).unwrap();
        p
    }

    /// A file outside the work directory that the attacker wants us to destroy.
    fn protected_file(&self) -> PathBuf {
        let dir = self.protected_dir();
        let p = dir.join("hosts");
        fs::write(&p, PROTECTED).unwrap();
        p
    }

    fn protected_dir(&self) -> PathBuf {
        let dir = self.base.join("protected");
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn item_files(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(&self.store_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "q"))
            .collect();
        v.sort();
        v
    }
}

/// Creates a directory that only its owner can access (what the store requires of its root).
fn create_private_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    #[cfg(not(unix))]
    fs::create_dir(path).unwrap();
}

fn request(reason: &str) -> QuarantineRequest {
    QuarantineRequest {
        reason: reason.to_string(),
        verdict: Some("Malicious".to_string()),
        ..QuarantineRequest::default()
    }
}

fn scanned(content: &[u8]) -> QuarantineRequest {
    QuarantineRequest {
        expected_sha256: Some(sha256(content)),
        ..request("scan hit")
    }
}

#[cfg(unix)]
fn link_dir(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).unwrap();
    true
}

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

#[cfg(windows)]
fn link_file(target: &Path, link: &Path) -> bool {
    std::os::windows::fs::symlink_file(target, link).is_ok()
}

/// A refused link traversal: `ReparsePoint`, or on Windows a final-path mismatch for a junction
/// in a parent component.
fn assert_link_refused<T: std::fmt::Debug>(result: Result<T, Error>) {
    match result {
        Err(Error::Open {
            source: OpenError::ReparsePoint,
            ..
        }) => {}
        Err(Error::Open {
            source: OpenError::PathMismatch,
            ..
        }) if cfg!(windows) => {}
        other => panic!("expected a link refusal, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// 1. Round trip
// ---------------------------------------------------------------------------------------------

#[test]
fn quarantine_and_restore_round_trip() {
    let fx = Fixture::new();
    let store = fx.store();
    let eicar = av_testkit::eicar();
    let path = fx.eicar("eicar.com");

    let out = store.quarantine(&path, &scanned(&eicar)).unwrap();
    assert!(out.original_deleted);
    assert!(out.delete_error.is_none());
    assert!(out.audit_error.is_none());
    assert!(av_quarantine::format::is_rfc3339_utc(
        &out.metadata.quarantined_at
    ));
    assert!(!path.exists(), "original must be gone");
    assert_eq!(out.metadata.size, eicar.len() as u64);
    assert_eq!(out.metadata.sha256, hex_encode(&sha256(&eicar)));
    assert_eq!(out.metadata.reason, "scan hit");
    assert_eq!(out.metadata.verdict.as_deref(), Some("Malicious"));
    assert_eq!(out.metadata.original_path.to_path().unwrap(), path);
    assert_eq!(out.metadata.id, out.id);

    // The stored item is defanged: the test string does not appear in it.
    let items = fx.item_files();
    assert_eq!(items.len(), 1);
    let stored = fs::read(&items[0]).unwrap();
    assert!(stored.starts_with(b"AVQ1"));
    assert!(!stored.windows(eicar.len()).any(|w| w == eicar.as_slice()));
    assert!(!stored.windows(8).any(|w| w == b"scan hit"));

    // Metadata read back from the store is identical to what was reported.
    let listed = store.list().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, out.id);
    assert_eq!(listed[0].metadata.as_ref(), Some(&out.metadata));
    assert_eq!(listed[0].stored_size, stored.len() as u64);
    assert!(listed[0].error.is_none());

    // Restore to the original location: identical bytes.
    let restored = store.restore(&out.id, None).unwrap();
    assert_eq!(restored, path);
    assert_eq!(fs::read(&path).unwrap(), eicar);

    // The item stays until purged; a second restore elsewhere works too.
    let elsewhere = fx.work.join("copy.bin");
    store.restore(&out.id, Some(&elsewhere)).unwrap();
    assert_eq!(fs::read(&elsewhere).unwrap(), eicar);

    store.purge(&out.id).unwrap();
    assert!(store.list().unwrap().is_empty());
    assert!(matches!(
        store.restore(&out.id, None),
        Err(Error::NotFound(_))
    ));
    assert!(matches!(store.purge(&out.id), Err(Error::NotFound(_))));
}

#[test]
fn store_can_be_reopened_with_the_same_key() {
    let fx = Fixture::new();
    let path = fx.eicar("a.com");
    let id = fx.store().quarantine(&path, &request("r")).unwrap().id;
    let again = fx.store();
    again.restore(&id, None).unwrap();
    assert_eq!(fs::read(&path).unwrap(), av_testkit::eicar());
}

#[test]
fn empty_file_round_trips() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.work.join("empty");
    fs::write(&path, b"").unwrap();
    let out = store.quarantine(&path, &scanned(b"")).unwrap();
    assert!(out.original_deleted);
    store.restore(&out.id, None).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"");
}

#[cfg(unix)]
#[test]
fn non_utf8_file_names_round_trip() {
    use std::os::unix::ffi::OsStrExt;
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx
        .work
        .join(std::ffi::OsStr::from_bytes(b"bad\xff\xfename.bin"));
    fs::write(&path, av_testkit::eicar()).unwrap();
    let out = store.quarantine(&path, &request("r")).unwrap();
    assert!(!path.exists());
    assert_eq!(store.restore(&out.id, None).unwrap(), path);
    assert!(path.exists());
}

#[cfg(unix)]
#[test]
fn store_files_are_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::new();
    let store = fx.store();
    let out = store.quarantine(&fx.eicar("a.com"), &request("r")).unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&fx.store_dir), 0o700);
    assert_eq!(mode(&fx.store_dir.join("store.key")), 0o600);
    assert_eq!(mode(&fx.item_files()[0]), 0o600);
    // A restored sample is not executable.
    let restored = store.restore(&out.id, None).unwrap();
    assert_eq!(mode(&restored), 0o600);
}

// ---------------------------------------------------------------------------------------------
// 2. Link redirection attacks: every one must be refused with the target untouched
// ---------------------------------------------------------------------------------------------

/// 2a. The "file" to quarantine is a symlink to a protected file elsewhere.
#[test]
fn attack_file_is_a_symlink_to_a_protected_file() {
    let fx = Fixture::new();
    let store = fx.store();
    let protected = fx.protected_file();
    let link = fx.work.join("malware.exe");
    if !link_file(&protected, &link) {
        return;
    }

    assert_link_refused(store.quarantine(&link, &request("r")));
    // Even with force and without a hash, a link is never followed.
    let forced = QuarantineRequest {
        force: true,
        ..request("r")
    };
    assert_link_refused(store.quarantine(&link, &forced));

    assert_eq!(fs::read(&protected).unwrap(), PROTECTED);
    assert!(fs::symlink_metadata(&link).is_ok(), "link left in place");
    assert!(fx.item_files().is_empty(), "nothing was quarantined");
}

/// 2b. A parent directory of the path is a symlink/junction to a protected directory.
#[test]
fn attack_parent_directory_is_a_link_to_a_protected_directory() {
    let fx = Fixture::new();
    let store = fx.store();
    let protected = fx.protected_file();
    let link = fx.work.join("downloads");
    if !link_dir(&fx.protected_dir(), &link) {
        return;
    }

    assert_link_refused(store.quarantine(&link.join("hosts"), &request("r")));
    // Also when the link is further up the path.
    fs::create_dir(fx.protected_dir().join("sub")).unwrap();
    fs::write(fx.protected_dir().join("sub").join("f"), PROTECTED).unwrap();
    assert_link_refused(store.quarantine(&link.join("sub").join("f"), &request("r")));

    assert_eq!(fs::read(&protected).unwrap(), PROTECTED);
    assert_eq!(
        fs::read(fx.protected_dir().join("sub").join("f")).unwrap(),
        PROTECTED
    );
    assert!(fx.item_files().is_empty());
}

/// 2c. The file is scanned, then swapped for a symlink to a protected file before quarantine
/// (the Aikido-style TOCTOU race, made deterministic by doing the swap between the two steps).
#[test]
fn attack_file_swapped_for_a_symlink_between_scan_and_quarantine() {
    let fx = Fixture::new();
    let store = fx.store();
    let protected = fx.protected_file();
    let path = fx.eicar("payload.exe");

    // "Scan": the scanner read the file and remembers what it saw.
    let req = scanned(&fs::read(&path).unwrap());

    // Attacker: replace the scanned file with a link to the protected file.
    fs::remove_file(&path).unwrap();
    if !link_file(&protected, &path) {
        return;
    }

    assert_link_refused(store.quarantine(&path, &req));
    assert_eq!(fs::read(&protected).unwrap(), PROTECTED);
    assert!(fx.item_files().is_empty());
}

/// 2c'. Same race, but the attacker swaps in a *hard link* to the protected file. A hard link is
/// indistinguishable from a regular file when opened; the content hash catches it.
#[cfg(unix)]
#[test]
fn attack_file_swapped_for_a_hard_link_between_scan_and_quarantine() {
    let fx = Fixture::new();
    let store = fx.store();
    let protected = fx.protected_file();
    let path = fx.eicar("payload.exe");
    let req = scanned(&fs::read(&path).unwrap());

    fs::remove_file(&path).unwrap();
    fs::hard_link(&protected, &path).unwrap();

    let err = store.quarantine(&path, &req).unwrap_err();
    assert!(matches!(err, Error::HashMismatch { .. }), "{err:?}");
    assert_eq!(fs::read(&protected).unwrap(), PROTECTED);
    assert!(path.exists(), "nothing was deleted");
    assert!(fx.item_files().is_empty());
}

/// 2c''. Same race with a different regular file (for example the user's document renamed into
/// place): the hash no longer matches, nothing is taken.
#[test]
fn attack_file_swapped_for_another_file_between_scan_and_quarantine() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.eicar("payload.exe");
    let req = scanned(&fs::read(&path).unwrap());

    fs::remove_file(&path).unwrap();
    fs::write(&path, b"the user's thesis").unwrap();

    match store.quarantine(&path, &req) {
        Err(Error::HashMismatch { expected, actual }) => {
            assert_eq!(expected, hex_encode(&sha256(&av_testkit::eicar())));
            assert_eq!(actual, hex_encode(&sha256(b"the user's thesis")));
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(fs::read(&path).unwrap(), b"the user's thesis");
    assert!(fx.item_files().is_empty());
}

/// 2d. The restore destination's parent is a link to a protected directory.
#[test]
fn attack_restore_destination_parent_is_a_link() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.eicar("payload.exe");
    let id = store.quarantine(&path, &request("r")).unwrap().id;

    // Attacker: replace the original directory with a link to a protected directory, hoping the
    // restore drops the file there (the AVGater class).
    let protected_dir = fx.protected_dir();
    fs::remove_dir(&fx.work).unwrap();
    if !link_dir(&protected_dir, &fx.work) {
        return;
    }

    assert_link_refused(store.restore(&id, None));
    assert_link_refused(store.restore(&id, Some(&fx.work.join("other.bin"))));
    assert!(
        fs::read_dir(&protected_dir).unwrap().next().is_none(),
        "nothing was written into the protected directory"
    );
    // The item is still there and can be restored to a safe place.
    let safe = fx.base.join("safe.bin");
    store.restore(&id, Some(&safe)).unwrap();
    assert_eq!(fs::read(&safe).unwrap(), av_testkit::eicar());
}

/// 2d'. The restore destination itself is a link (to an existing protected file, or dangling so
/// that following it would create a file in a protected directory).
#[test]
fn attack_restore_destination_is_a_link() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.eicar("payload.exe");
    let id = store.quarantine(&path, &request("r")).unwrap().id;
    let protected = fx.protected_file();

    if !link_file(&protected, &path) {
        return;
    }
    let err = store.restore(&id, None).unwrap_err();
    assert!(matches!(err, Error::DestinationExists(_)), "{err:?}");
    assert_eq!(fs::read(&protected).unwrap(), PROTECTED);

    let dangling = fx.work.join("dangling");
    let planted = fx.protected_dir().join("planted.dll");
    if !link_file(&planted, &dangling) {
        return;
    }
    assert!(store.restore(&id, Some(&dangling)).is_err());
    assert!(!planted.exists(), "the link was not followed");
}

/// 2e. The quarantine store root is a link to a protected directory when the store is opened.
#[test]
fn attack_store_root_is_a_link_at_open() {
    let fx = Fixture::new();
    let protected_dir = fx.protected_dir();
    if !link_dir(&protected_dir, &fx.store_dir) {
        return;
    }
    assert_link_refused(Store::open(&fx.store_dir));
    assert!(
        fs::read_dir(&protected_dir).unwrap().next().is_none(),
        "no key or item was created in the protected directory"
    );
}

/// 2e'. The store root is replaced by a link after the store was opened. (On Windows the open
/// directory handle prevents the rename; the test then ends early.)
#[test]
fn attack_store_root_replaced_by_a_link_after_open() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.eicar("payload.exe");
    let earlier = store
        .quarantine(&fx.eicar("old.exe"), &request("r"))
        .unwrap()
        .id;

    let protected_dir = fx.protected_dir();
    if fs::rename(&fx.store_dir, fx.base.join("quarantine.moved")).is_err() {
        return;
    }
    if !link_dir(&protected_dir, &fx.store_dir) {
        return;
    }

    assert_link_refused(store.quarantine(&path, &request("r")));
    assert_link_refused(store.restore(&earlier, None));
    assert_link_refused(store.list());
    assert_link_refused(store.purge(&earlier));
    assert_eq!(
        fs::read(&path).unwrap(),
        av_testkit::eicar(),
        "original kept"
    );
    assert!(
        fs::read_dir(&protected_dir).unwrap().next().is_none(),
        "nothing was written into the protected directory"
    );
    assert!(
        fx.base
            .join("quarantine.moved")
            .join(format!("{earlier}.q"))
            .exists(),
        "existing items were not touched"
    );
}

/// 2e''. The store root is replaced by a different real directory.
#[cfg(unix)]
#[test]
fn store_root_replaced_by_another_directory_is_detected() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.eicar("payload.exe");
    fs::rename(&fx.store_dir, fx.base.join("quarantine.moved")).unwrap();
    fs::create_dir(&fx.store_dir).unwrap();

    let err = store.quarantine(&path, &request("r")).unwrap_err();
    assert!(matches!(err, Error::StoreReplaced), "{err:?}");
    assert!(path.exists());
    assert!(fs::read_dir(&fx.store_dir).unwrap().next().is_none());
}

/// The store key is replaced by a link (to make us read or create a key elsewhere).
#[test]
fn attack_store_key_is_a_link() {
    let fx = Fixture::new();
    create_private_dir(&fx.store_dir);
    let protected = fx.protected_file();
    if !link_file(&protected, &fx.store_dir.join("store.key")) {
        return;
    }
    assert_link_refused(Store::open(&fx.store_dir));
    assert_eq!(fs::read(&protected).unwrap(), PROTECTED);
}

/// A link planted inside the store under an item name is not followed.
#[test]
fn attack_item_is_a_link() {
    let fx = Fixture::new();
    let store = fx.store();
    let protected = fx.protected_file();
    let id = "00112233445566778899aabbccddeeff";
    if !link_file(&protected, &fx.store_dir.join(format!("{id}.q"))) {
        return;
    }
    assert_link_refused(store.restore(id, Some(&fx.work.join("out"))));
    assert_link_refused(store.purge(id));
    let listed = store.list().unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].metadata.is_none() && listed[0].error.is_some());
    assert_eq!(fs::read(&protected).unwrap(), PROTECTED);
}

// ---------------------------------------------------------------------------------------------
// 3. Tampering
// ---------------------------------------------------------------------------------------------

#[test]
fn tampered_item_fails_restore_with_an_integrity_error() {
    let fx = Fixture::new();
    let store = fx.store();
    let id = store
        .quarantine(&fx.eicar("a.com"), &request("r"))
        .unwrap()
        .id;
    let item = fx.item_files().remove(0);
    let original = fs::read(&item).unwrap();
    let dest = fx.work.join("restored.bin");

    // Flip one bit at several positions: salt, nonce, ciphertext, tag.
    for pos in [6, 38, 50, original.len() / 2, original.len() - 1] {
        let mut bad = original.clone();
        bad[pos] ^= 0x80;
        fs::write(&item, &bad).unwrap();
        let err = store.restore(&id, Some(&dest)).unwrap_err();
        assert!(
            matches!(err, Error::Format(FormatError::Integrity)),
            "byte {pos}: {err:?}"
        );
        assert!(!dest.exists(), "nothing may be written for a tampered item");
    }

    // Truncated and garbage items.
    fs::write(&item, &original[..original.len() - 1]).unwrap();
    assert!(matches!(
        store.restore(&id, Some(&dest)),
        Err(Error::Format(FormatError::Integrity))
    ));
    fs::write(&item, b"AVQ1").unwrap();
    assert!(matches!(
        store.restore(&id, Some(&dest)),
        Err(Error::Format(FormatError::Truncated))
    ));
    fs::write(
        &item,
        b"MZ\x90\x00 not a quarantine item at all, just some bytes....",
    )
    .unwrap();
    assert!(matches!(
        store.restore(&id, Some(&dest)),
        Err(Error::Format(FormatError::BadMagic))
    ));
    assert!(!dest.exists());

    // The listing reports the damaged item instead of hiding it.
    let listed = store.list().unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].metadata.is_none());
    assert!(listed[0].error.is_some());

    // Putting the original bytes back makes it restorable again.
    fs::write(&item, &original).unwrap();
    store.restore(&id, Some(&dest)).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), av_testkit::eicar());
}

#[test]
fn item_renamed_to_another_id_is_rejected() {
    let fx = Fixture::new();
    let store = fx.store();
    let id = store
        .quarantine(&fx.eicar("a.com"), &request("r"))
        .unwrap()
        .id;
    let other = "ffffffffffffffffffffffffffffffff";
    fs::rename(
        fx.store_dir.join(format!("{id}.q")),
        fx.store_dir.join(format!("{other}.q")),
    )
    .unwrap();
    let err = store.restore(other, Some(&fx.work.join("x"))).unwrap_err();
    assert!(
        matches!(err, Error::Format(FormatError::IdMismatch)),
        "{err:?}"
    );
}

// (Unix key file format: raw bytes. On Windows a replaced key file fails DPAPI unwrapping.)
#[cfg(unix)]
#[test]
fn replaced_key_makes_items_fail_integrity() {
    let fx = Fixture::new();
    let id = fx
        .store()
        .quarantine(&fx.eicar("a.com"), &request("r"))
        .unwrap()
        .id;
    fs::write(fx.store_dir.join("store.key"), [0x42u8; 32]).unwrap();
    let err = fx.store().restore(&id, None).unwrap_err();
    assert!(
        matches!(err, Error::Format(FormatError::Integrity)),
        "{err:?}"
    );
}

#[test]
fn damaged_key_file_is_an_error_not_a_new_key() {
    let fx = Fixture::new();
    drop(fx.store());
    for bad in [&b""[..], &[1u8; 31], &[1u8; 33]] {
        fs::write(fx.store_dir.join("store.key"), bad).unwrap();
        let err = Store::open(&fx.store_dir).unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err:?}");
        assert_eq!(fs::read(fx.store_dir.join("store.key")).unwrap(), bad);
    }
}

// ---------------------------------------------------------------------------------------------
// 4. Restore never overwrites
// ---------------------------------------------------------------------------------------------

#[test]
fn restore_never_overwrites_an_existing_file() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.eicar("a.com");
    let id = store.quarantine(&path, &request("r")).unwrap().id;

    // Something new appeared at the original location in the meantime.
    fs::write(&path, b"new user data").unwrap();
    let err = store.restore(&id, None).unwrap_err();
    assert!(
        matches!(err, Error::DestinationExists(ref p) if *p == path),
        "{err:?}"
    );
    assert_eq!(fs::read(&path).unwrap(), b"new user data");

    // Same for an explicit destination, including a directory in the way.
    let dir_in_the_way = fx.work.join("d");
    fs::create_dir(&dir_in_the_way).unwrap();
    assert!(matches!(
        store.restore(&id, Some(&dir_in_the_way)),
        Err(Error::DestinationExists(_))
    ));
    assert!(dir_in_the_way.is_dir());
    // The item is still available.
    assert_eq!(store.list().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------------------------
// Policy checks and input validation
// ---------------------------------------------------------------------------------------------

#[test]
fn matching_expected_hash_is_accepted_and_mismatch_refused() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.eicar("a.com");
    let wrong = QuarantineRequest {
        expected_sha256: Some([0u8; 32]),
        ..request("r")
    };
    assert!(matches!(
        store.quarantine(&path, &wrong),
        Err(Error::HashMismatch { .. })
    ));
    assert!(path.exists());
    assert!(fx.item_files().is_empty());
    assert!(
        store
            .quarantine(&path, &scanned(&av_testkit::eicar()))
            .is_ok()
    );
}

#[test]
fn files_over_the_size_limit_are_refused() {
    let fx = Fixture::new();
    let mut store = fx.store();
    assert_eq!(store.max_file_size(), av_quarantine::DEFAULT_MAX_FILE_SIZE);
    store.set_max_file_size(16);
    let path = fx.eicar("a.com");
    match store.quarantine(&path, &request("r")) {
        Err(Error::TooLarge { size, limit }) => {
            assert_eq!(size, av_testkit::eicar().len() as u64);
            assert_eq!(limit, 16);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert!(path.exists());
    assert!(fx.item_files().is_empty());

    let small = fx.work.join("small");
    fs::write(&small, [7u8; 16]).unwrap();
    assert!(store.quarantine(&small, &request("r")).is_ok());
}

#[test]
fn never_touch_directories_need_force() {
    let fx = Fixture::new();
    let mut store = fx.store();
    let system = fx.base.join("system32");
    fs::create_dir(&system).unwrap();
    let path = system.join("kernel.dll");
    fs::write(&path, av_testkit::eicar()).unwrap();
    store.set_never_touch(vec![system.clone()]);
    assert_eq!(store.never_touch(), std::slice::from_ref(&system));

    let err = store.quarantine(&path, &request("r")).unwrap_err();
    assert!(matches!(err, Error::Protected(_)), "{err:?}");
    assert!(path.exists());
    assert!(fx.item_files().is_empty());

    // A sibling directory with a similar name is not protected.
    let other = fx.eicar("b.com");
    assert!(store.quarantine(&other, &request("r")).is_ok());

    let forced = QuarantineRequest {
        force: true,
        ..request("explicit override")
    };
    assert!(store.quarantine(&path, &forced).unwrap().original_deleted);
    assert!(!path.exists());
}

#[cfg(windows)]
#[test]
fn windows_directory_is_never_touched_by_default() {
    let fx = Fixture::new();
    let store = fx.store();
    let win = &store.never_touch()[0];
    let notepad = win.join("notepad.exe");
    if !notepad.exists() {
        return;
    }
    // Either the never-touch list or (for a non-admin user) the write-access open refuses it.
    assert!(store.quarantine(&notepad, &request("r")).is_err());
    assert!(notepad.exists());
}

#[test]
fn store_files_cannot_be_quarantined() {
    let fx = Fixture::new();
    let store = fx.store();
    store.quarantine(&fx.eicar("a.com"), &request("r")).unwrap();
    let forced = QuarantineRequest {
        force: true,
        ..request("r")
    };
    for target in [
        fx.store_dir.join("store.key"),
        fx.store_dir.join("audit.jsonl"),
        fx.item_files().remove(0),
    ] {
        let err = store.quarantine(&target, &forced).unwrap_err();
        assert!(matches!(err, Error::InsideStore), "{err:?}");
        assert!(target.exists());
    }
}

#[test]
fn directories_and_missing_files_are_refused() {
    let fx = Fixture::new();
    let store = fx.store();
    let err = store.quarantine(&fx.work, &request("r")).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Open {
                source: OpenError::NotRegular,
                ..
            }
        ),
        "{err:?}"
    );
    let err = store
        .quarantine(&fx.work.join("missing"), &request("r"))
        .unwrap_err();
    assert!(
        matches!(err, Error::Open { source: OpenError::Io(ref e), .. } if e.kind() == std::io::ErrorKind::NotFound),
        "{err:?}"
    );
}

#[test]
fn ids_are_validated_before_touching_the_file_system() {
    let fx = Fixture::new();
    let store = fx.store();
    fs::write(fx.base.join("victim.q"), b"x").unwrap();
    for bad in [
        "",
        "abc",
        "../victim",
        "00112233445566778899AABBCCDDEEFF",
        "00112233445566778899aabbccddeeff0",
        "0011223344556677/899aabbccddeeff",
    ] {
        assert!(
            matches!(store.restore(bad, None), Err(Error::InvalidId)),
            "{bad:?}"
        );
        assert!(matches!(store.purge(bad), Err(Error::InvalidId)), "{bad:?}");
    }
    assert!(fx.base.join("victim.q").exists());
    assert!(matches!(
        store.purge("00112233445566778899aabbccddeeff"),
        Err(Error::NotFound(_))
    ));
}

#[test]
fn oversized_request_fields_are_refused() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.eicar("a.com");
    let long_reason = QuarantineRequest {
        reason: "x".repeat(av_quarantine::MAX_REASON_LEN + 1),
        ..QuarantineRequest::default()
    };
    assert!(matches!(
        store.quarantine(&path, &long_reason),
        Err(Error::InvalidRequest(_))
    ));
    let long_verdict = QuarantineRequest {
        verdict: Some("x".repeat(av_quarantine::MAX_VERDICT_LEN + 1)),
        ..QuarantineRequest::default()
    };
    assert!(matches!(
        store.quarantine(&path, &long_verdict),
        Err(Error::InvalidRequest(_))
    ));
    assert!(path.exists());
}

#[test]
fn unrelated_files_in_the_store_are_ignored_by_list() {
    let fx = Fixture::new();
    let store = fx.store();
    fs::write(fx.store_dir.join("notes.txt"), b"hi").unwrap();
    fs::write(fx.store_dir.join("short.q"), b"hi").unwrap();
    fs::create_dir(fx.store_dir.join("00112233445566778899aabbccddeeff.q")).unwrap();
    let listed = store.list().unwrap();
    // The directory with an item-like name is reported as a broken item, not followed.
    assert_eq!(listed.len(), 1);
    assert!(listed[0].error.is_some());
}

#[test]
fn list_is_ordered_and_each_item_gets_a_fresh_id() {
    let fx = Fixture::new();
    let store = fx.store();
    let a = store
        .quarantine(&fx.eicar("a.com"), &request("first"))
        .unwrap();
    let b = store
        .quarantine(&fx.eicar("b.com"), &request("second"))
        .unwrap();
    assert_ne!(a.id, b.id);
    let items = fx.item_files();
    assert_eq!(items.len(), 2);
    // Same plaintext, different nonces: the stored items differ.
    assert_ne!(
        fs::read(&items[0]).unwrap()[5..29],
        fs::read(&items[1]).unwrap()[5..29]
    );
    let listed = store.list().unwrap();
    assert_eq!(listed.len(), 2);
    let ids: Vec<&str> = listed.iter().map(|e| e.id.as_str()).collect();
    assert!(ids.contains(&a.id.as_str()) && ids.contains(&b.id.as_str()));
}

#[test]
fn debug_output_does_not_reveal_the_key() {
    let fx = Fixture::new();
    let store = fx.store();
    let key = fs::read(fx.store_dir.join("store.key")).unwrap();
    let dbg = format!("{store:?}");
    assert!(dbg.contains("Store"));
    assert!(!dbg.contains("key"), "{dbg}");
    assert!(!dbg.contains(&hex_encode(&key)));
}

// ---------------------------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------------------------

#[test]
fn every_action_is_recorded_in_a_hash_chained_audit_log() {
    use av_quarantine::{AuditAction, AuditOutcome};
    let fx = Fixture::new();
    let store = fx.store();
    assert!(store.audit_log().unwrap().is_empty());
    let eicar = av_testkit::eicar();
    let path = fx.eicar("eicar.com");

    // A refused attempt, a successful quarantine, a restore, a refused restore, a purge.
    let wrong = QuarantineRequest {
        expected_sha256: Some([0u8; 32]),
        ..request("SECRET-REASON-TEXT")
    };
    assert!(store.quarantine(&path, &wrong).is_err());
    let out = store
        .quarantine(&path, &request("SECRET-REASON-TEXT"))
        .unwrap();
    store.restore(&out.id, None).unwrap();
    assert!(store.restore(&out.id, None).is_err());
    store.purge(&out.id).unwrap();
    assert!(store.purge("not-an-id").is_err());

    let log = store.audit_log().unwrap();
    let summary: Vec<_> = log.iter().map(|r| (r.action, r.outcome)).collect();
    assert_eq!(
        summary,
        [
            (AuditAction::Quarantine, AuditOutcome::Failed),
            (AuditAction::Quarantine, AuditOutcome::Ok),
            (AuditAction::Restore, AuditOutcome::Ok),
            (AuditAction::Restore, AuditOutcome::Failed),
            (AuditAction::Purge, AuditOutcome::Ok),
            (AuditAction::Purge, AuditOutcome::Failed),
        ]
    );
    let sha = hex_encode(&sha256(&eicar));
    // The refused attempt records what was actually found at the path.
    assert_eq!(log[0].sha256.as_deref(), Some(sha.as_str()));
    assert!(log[0].id.is_none());
    assert!(
        log[0]
            .detail
            .as_deref()
            .unwrap()
            .contains("changed since it was scanned")
    );
    for r in &log[1..5] {
        assert_eq!(r.id.as_deref(), Some(out.id.as_str()));
    }
    for r in [&log[1], &log[2], &log[4]] {
        assert_eq!(r.sha256.as_deref(), Some(sha.as_str()));
        assert_eq!(
            r.original_path.as_deref(),
            Some(out.metadata.original_path.display.as_str())
        );
    }
    assert!(log[3].detail.as_deref().unwrap().contains("already exists"));
    // A malformed id is not copied into the log.
    assert!(log[5].id.is_none());
    for r in &log {
        assert!(av_quarantine::format::is_rfc3339_utc(&r.ts), "{}", r.ts);
    }
    assert_eq!(log[0].prev, av_quarantine::audit::GENESIS);

    // Raw file: one JSON object per line, chained, and no content or reason text in it.
    let raw = fs::read(fx.store_dir.join("audit.jsonl")).unwrap();
    assert_eq!(raw.iter().filter(|&&b| b == b'\n').count(), 6);
    assert!(raw.ends_with(b"\n"));
    assert!(!raw.windows(eicar.len()).any(|w| w == eicar.as_slice()));
    assert!(!raw.windows(18).any(|w| w == b"SECRET-REASON-TEXT"));
    let lines: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    assert_eq!(log[1].prev, av_quarantine::audit::chain_hash(lines[0]));
    assert_eq!(av_quarantine::audit::verify(&raw).unwrap(), log);
}

#[test]
fn tampering_with_the_audit_log_is_evident() {
    use av_quarantine::audit::AuditErrorKind;
    let fx = Fixture::new();
    let store = fx.store();
    let out = store.quarantine(&fx.eicar("a.com"), &request("r")).unwrap();
    store.restore(&out.id, None).unwrap();
    store.purge(&out.id).unwrap();
    let log_path = fx.store_dir.join("audit.jsonl");
    let original = fs::read(&log_path).unwrap();
    let lines: Vec<&[u8]> = original.split_inclusive(|&b| b == b'\n').collect();
    assert_eq!(lines.len(), 3);

    // Rewrite history: the restore becomes a purge.
    let edited =
        String::from_utf8(original.clone())
            .unwrap()
            .replacen("\"restore\"", "\"purge\"", 1);
    fs::write(&log_path, edited).unwrap();
    match store.audit_log() {
        Err(Error::Audit(e)) => {
            assert_eq!(e.kind, AuditErrorKind::ChainBroken);
            assert_eq!(e.line, 3);
        }
        other => panic!("unexpected: {other:?}"),
    }
    // Drop a record from the middle.
    fs::write(&log_path, [lines[0], lines[2]].concat()).unwrap();
    assert!(matches!(store.audit_log(), Err(Error::Audit(_))));
    // Garbage.
    fs::write(&log_path, b"{}\n").unwrap();
    assert!(matches!(store.audit_log(), Err(Error::Audit(_))));

    // New records still chain onto whatever is there, so the damage stays visible.
    fs::write(&log_path, &original).unwrap();
    assert_eq!(store.audit_log().unwrap().len(), 3);
    assert!(store.purge(&out.id).is_err());
    assert_eq!(store.audit_log().unwrap().len(), 4);
}

/// An interrupted write leaves an unterminated fragment: later records must not be glued onto
/// it, and the fragment must stay visible to verification.
#[test]
fn audit_log_survives_a_torn_last_line() {
    let fx = Fixture::new();
    let store = fx.store();
    store.quarantine(&fx.eicar("a.com"), &request("r")).unwrap();
    let log_path = fx.store_dir.join("audit.jsonl");
    let mut raw = fs::read(&log_path).unwrap();
    raw.extend_from_slice(b"{\"ts\":\"2026");
    fs::write(&log_path, &raw).unwrap();

    let out = store.quarantine(&fx.eicar("b.com"), &request("r")).unwrap();
    assert!(out.audit_error.is_none());
    let after = fs::read(&log_path).unwrap();
    assert_eq!(after.iter().filter(|&&b| b == b'\n').count(), 3);
    match store.audit_log() {
        Err(Error::Audit(e)) => assert_eq!(e.line, 2),
        other => panic!("unexpected: {other:?}"),
    }
}

/// The audit log is replaced by a link to a protected file: nothing is appended through it, and
/// the caller is told that the action could not be recorded.
#[test]
fn attack_audit_log_is_a_link() {
    let fx = Fixture::new();
    let store = fx.store();
    let protected = fx.protected_file();
    if !link_file(&protected, &fx.store_dir.join("audit.jsonl")) {
        return;
    }
    let path = fx.eicar("a.com");
    let out = store.quarantine(&path, &request("r")).unwrap();
    assert!(out.original_deleted);
    assert!(out.audit_error.is_some(), "the missing record is reported");
    assert_eq!(fs::read(&protected).unwrap(), PROTECTED);

    // Restore and purge complete, and say that the record is missing.
    assert!(matches!(
        store.restore(&out.id, None),
        Err(Error::AuditLog(_))
    ));
    assert_eq!(fs::read(&path).unwrap(), av_testkit::eicar());
    assert!(matches!(store.purge(&out.id), Err(Error::AuditLog(_))));
    assert!(fx.item_files().is_empty());
    // A failed action whose record cannot be written says so too, and keeps its own error.
    match store.purge(&out.id) {
        Err(Error::Unrecorded { error, audit_error }) => {
            assert!(matches!(*error, Error::NotFound(_)), "{error:?}");
            assert!(!audit_error.is_empty());
        }
        other => panic!("unexpected: {other:?}"),
    }
    let err = store
        .quarantine(&fx.work.join("missing.bin"), &request("r"))
        .unwrap_err();
    assert!(
        matches!(&err, Error::Unrecorded { error, .. } if matches!(**error, Error::Open { .. })),
        "{err:?}"
    );
    assert!(err.to_string().contains("could not be recorded"), "{err}");
    assert_eq!(fs::read(&protected).unwrap(), PROTECTED);
    assert_link_refused(store.audit_log());
}

#[cfg(unix)]
#[test]
fn audit_log_is_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::new();
    fx.store()
        .quarantine(&fx.eicar("a.com"), &request("r"))
        .unwrap();
    let mode = fs::metadata(fx.store_dir.join("audit.jsonl"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}

/// Each item is sealed under its own key and nonce: quarantining the same content twice gives
/// unrelated ciphertexts, and the header announces format version 1, algorithm 1.
#[test]
fn items_use_fresh_salts_and_nonces() {
    let fx = Fixture::new();
    let store = fx.store();
    store.quarantine(&fx.eicar("a.com"), &request("r")).unwrap();
    store.quarantine(&fx.eicar("b.com"), &request("r")).unwrap();
    let items = fx.item_files();
    let a = fs::read(&items[0]).unwrap();
    let b = fs::read(&items[1]).unwrap();
    assert_eq!(&a[..6], b"AVQ1\x01\x01");
    assert_eq!(&b[..6], b"AVQ1\x01\x01");
    assert_ne!(a[6..38], b[6..38], "salt");
    assert_ne!(a[38..50], b[38..50], "nonce");
}

/// The master key never appears in an item, and on Unix the key file is exactly the raw key.
#[test]
fn master_key_is_not_stored_in_items() {
    let fx = Fixture::new();
    fx.store()
        .quarantine(&fx.eicar("a.com"), &request("r"))
        .unwrap();
    let key_file = fs::read(fx.store_dir.join("store.key")).unwrap();
    #[cfg(unix)]
    assert_eq!(key_file.len(), 32);
    #[cfg(windows)]
    assert!(key_file.starts_with(b"AVQK-DPAPI-1\n"));
    let item = fs::read(&fx.item_files()[0]).unwrap();
    assert!(
        !item
            .windows(16)
            .any(|w| key_file.windows(16).any(|k| k == w))
    );
}

// ---------------------------------------------------------------------------------------------
// Concurrency: audit appends and first-use key creation
// ---------------------------------------------------------------------------------------------

/// Many threads, each with its own `Store` (own file handles, like separate processes), append
/// to the audit log at the same time: every record must be there and the chain must verify.
#[test]
fn concurrent_audit_appends_keep_every_record_and_the_chain() {
    use av_quarantine::{AuditAction, AuditOutcome};
    const THREADS: usize = 24;
    const FAILURES_PER_THREAD: usize = 12;

    let fx = Fixture::new();
    drop(fx.store());
    let files: Vec<PathBuf> = (0..THREADS)
        .map(|i| fx.eicar(&format!("sample-{i}.com")))
        .collect();
    let barrier = std::sync::Barrier::new(THREADS);

    let ids: Vec<String> = std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .iter()
            .map(|file| {
                let (barrier, store_dir) = (&barrier, &fx.store_dir);
                scope.spawn(move || {
                    let store = Store::open(store_dir).unwrap();
                    barrier.wait();
                    // Refused actions (one "failed" record each) around a real quarantine.
                    for _ in 0..FAILURES_PER_THREAD / 2 {
                        let err = store.purge("00112233445566778899aabbccddeeff").unwrap_err();
                        assert!(matches!(err, Error::NotFound(_)), "{err:?}");
                    }
                    let out = store.quarantine(file, &request("r")).unwrap();
                    assert!(out.audit_error.is_none(), "{:?}", out.audit_error);
                    for _ in 0..FAILURES_PER_THREAD / 2 {
                        let err = store
                            .restore("ffeeddccbbaa99887766554433221100", None)
                            .unwrap_err();
                        assert!(matches!(err, Error::NotFound(_)), "{err:?}");
                    }
                    out.id
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let store = fx.store();
    // `audit_log` verifies the whole hash chain.
    let log = store.audit_log().unwrap();
    assert_eq!(log.len(), THREADS * (FAILURES_PER_THREAD + 1));
    let ok: Vec<&str> = log
        .iter()
        .filter(|r| r.action == AuditAction::Quarantine && r.outcome == AuditOutcome::Ok)
        .map(|r| r.id.as_deref().unwrap())
        .collect();
    assert_eq!(ok.len(), THREADS);
    for id in &ids {
        assert!(ok.contains(&id.as_str()), "{id} missing from the log");
    }
    let failed = log
        .iter()
        .filter(|r| r.outcome == AuditOutcome::Failed)
        .count();
    assert_eq!(failed, THREADS * FAILURES_PER_THREAD);
    // The raw file is exactly the verified records: nothing torn, nothing interleaved.
    let raw = fs::read(fx.store_dir.join("audit.jsonl")).unwrap();
    assert_eq!(raw.iter().filter(|&&b| b == b'\n').count(), log.len());
    assert_eq!(av_quarantine::audit::verify(&raw).unwrap(), log);
}

/// Readers that verify the log while others append never see a half-written record.
#[test]
fn audit_log_can_be_verified_while_others_append() {
    let fx = Fixture::new();
    drop(fx.store());
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let store = fx.store();
            for _ in 0..150 {
                assert!(store.purge("00112233445566778899aabbccddeeff").is_err());
            }
        });
        let store = fx.store();
        let mut seen = 0;
        while !writer.is_finished() {
            let n = store.audit_log().unwrap().len();
            assert!(n >= seen, "the log shrank");
            seen = n;
        }
        writer.join().unwrap();
    });
    assert_eq!(fx.store().audit_log().unwrap().len(), 150);
}

/// Many threads open a brand-new store at once: exactly one key is published, everybody ends
/// up with it, and no temporary key file is left behind.
#[test]
fn concurrent_first_opens_agree_on_one_key() {
    const THREADS: usize = 16;
    let fx = Fixture::new();
    let barrier = std::sync::Barrier::new(THREADS);
    let stores: Vec<Store> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    Store::open(&fx.store_dir).unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    // An item sealed through one handle opens through every other one: same key everywhere.
    let path = fx.eicar("a.com");
    let out = stores[0].quarantine(&path, &request("r")).unwrap();
    for (i, store) in stores.iter().enumerate() {
        let dest = fx.work.join(format!("restored-{i}.bin"));
        store.restore(&out.id, Some(&dest)).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), av_testkit::eicar());
    }
    let names: Vec<String> = fs::read_dir(&fx.store_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().any(|n| n == "store.key"), "{names:?}");
    assert!(
        !names.iter().any(|n| n.starts_with("store.key.tmp-")),
        "{names:?}"
    );
}

/// A key file that is caught half-written (as an older version without atomic publication
/// could leave it for a moment) is re-read instead of failing at once.
#[cfg(unix)]
#[test]
fn reader_retries_a_key_that_is_still_being_written() {
    let fx = Fixture::new();
    let id = fx
        .store()
        .quarantine(&fx.eicar("a.com"), &request("r"))
        .unwrap()
        .id;
    let key_path = fx.store_dir.join("store.key");
    let key = fs::read(&key_path).unwrap();
    fs::write(&key_path, &key[..7]).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(120));
            fs::write(&key_path, &key).unwrap();
        });
        let store = Store::open(&fx.store_dir).unwrap();
        let dest = fx.work.join("back.bin");
        store.restore(&id, Some(&dest)).unwrap();
    });
}

// ---------------------------------------------------------------------------------------------
// The store must be private to its user
// ---------------------------------------------------------------------------------------------

#[cfg(unix)]
mod private_store {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn assert_insecure(result: Result<Store, Error>, offender: &Path, needle: &str) {
        match result {
            Err(Error::InsecureStore { path, reason }) => {
                assert_eq!(path, offender);
                assert!(reason.contains(needle), "{reason}");
            }
            other => panic!("expected InsecureStore, got {other:?}"),
        }
    }

    #[test]
    fn group_or_world_accessible_root_is_refused() {
        let fx = Fixture::new();
        drop(fx.store());
        for mode in [0o777, 0o750, 0o705, 0o701, 0o1777] {
            chmod(&fx.store_dir, mode);
            assert_insecure(Store::open(&fx.store_dir), &fx.store_dir, "group or others");
        }
        chmod(&fx.store_dir, 0o700);
        Store::open(&fx.store_dir).unwrap();
    }

    /// A directory somebody prepared with ordinary permissions is not adopted as a store, and
    /// no key is created inside it.
    #[test]
    fn pre_existing_non_private_directory_is_not_adopted() {
        let fx = Fixture::new();
        fs::create_dir(&fx.store_dir).unwrap();
        chmod(&fx.store_dir, 0o755);
        assert_insecure(Store::open(&fx.store_dir), &fx.store_dir, "group or others");
        assert!(fs::read_dir(&fx.store_dir).unwrap().next().is_none());
    }

    #[test]
    fn group_or_world_accessible_key_is_refused() {
        let fx = Fixture::new();
        drop(fx.store());
        let key = fx.store_dir.join("store.key");
        let before = fs::read(&key).unwrap();
        for mode in [0o666, 0o640, 0o604, 0o660] {
            chmod(&key, mode);
            assert_insecure(Store::open(&fx.store_dir), &key, "group or others");
        }
        // Refusing is all that happens: the key is neither replaced nor "repaired".
        assert_eq!(fs::read(&key).unwrap(), before);
        chmod(&key, 0o600);
        Store::open(&fx.store_dir).unwrap();
    }

    /// Changing the owner needs root; when the tests do not run as root this case is skipped.
    #[test]
    fn root_or_key_owned_by_another_user_is_refused() {
        let fx = Fixture::new();
        drop(fx.store());
        let me = fs::metadata(&fx.store_dir).unwrap().uid();
        let other = if me == 54_321 { 54_322 } else { 54_321 };
        let key = fx.store_dir.join("store.key");
        if std::os::unix::fs::chown(&key, Some(other), None).is_err() {
            eprintln!("skipped: cannot chown without privileges");
            return;
        }
        assert_insecure(Store::open(&fx.store_dir), &key, "owned by uid");
        std::os::unix::fs::chown(&key, Some(me), None).unwrap();
        Store::open(&fx.store_dir).unwrap();

        std::os::unix::fs::chown(&fx.store_dir, Some(other), None).unwrap();
        assert_insecure(Store::open(&fx.store_dir), &fx.store_dir, "owned by uid");
        std::os::unix::fs::chown(&fx.store_dir, Some(me), None).unwrap();
        Store::open(&fx.store_dir).unwrap();
    }

    /// The permission check happens before any action: a store that became accessible to
    /// others is not written to.
    #[test]
    fn nothing_is_quarantined_into_an_insecure_store() {
        let fx = Fixture::new();
        drop(fx.store());
        chmod(&fx.store_dir, 0o777);
        let path = fx.eicar("a.com");
        assert!(Store::open(&fx.store_dir).is_err());
        assert!(path.exists());
        assert!(fx.item_files().is_empty());
    }
}

/// Windows: the read-only attribute must not keep a file out of quarantine (or in the store).
#[cfg(windows)]
#[test]
fn read_only_files_are_quarantined_and_purged() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.eicar("readonly.com");
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&path, perms).unwrap();

    let out = store.quarantine(&path, &request("r")).unwrap();
    assert!(out.original_deleted, "{:?}", out.delete_error);
    assert!(!path.exists());

    let item = fx.item_files().remove(0);
    let mut perms = fs::metadata(&item).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&item, perms).unwrap();
    store.purge(&out.id).unwrap();
    assert!(fx.item_files().is_empty());
}

/// D-142: `copy_in` stores a verified encrypted copy, leaves the original untouched, follows no
/// link and is recorded as a `copy` action.
#[test]
fn copy_in_keeps_the_original_and_restores_byte_identically() {
    let fx = Fixture::new();
    let store = fx.store();
    let path = fx.work.join("report.docx");
    let content = b"PK\x03\x04 user document body".to_vec();
    fs::write(&path, &content).unwrap();

    let out = store.copy_in(&path, &request("pre-write backup")).unwrap();
    assert!(!out.original_deleted);
    assert!(out.delete_error.is_none() && out.audit_error.is_none());
    assert_eq!(fs::read(&path).unwrap(), content, "original untouched");
    assert_eq!(out.metadata.sha256, hex_encode(&sha256(&content)));

    // The user's file is then destroyed; the copy restores it byte-identically.
    fs::write(&path, b"\x8f\x13 ciphertext").unwrap();
    let elsewhere = fx.work.join("report.restored.docx");
    store.restore(&out.id, Some(&elsewhere)).unwrap();
    assert_eq!(fs::read(&elsewhere).unwrap(), content);

    let log = store.audit_log().unwrap();
    assert_eq!(log[0].action, av_quarantine::AuditAction::Copy);
    assert_eq!(log[0].outcome, av_quarantine::AuditOutcome::Ok);

    // A link is refused like in quarantine, and the target stays as it was.
    let target = fx.protected_file();
    let link = fx.work.join("link.docx");
    if link_file(&target, &link) {
        assert_link_refused(store.copy_in(&link, &request("x")));
        assert_eq!(fs::read(&target).unwrap(), PROTECTED);
    }
    assert_eq!(fx.item_files().len(), 1, "a refused copy leaves no item");
}
