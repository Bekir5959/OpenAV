// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! RAR 4/5 through our own safe wrapper over `unrar_sys` (vendored UnRAR, C++) — D-19.
//!
//! Why not the `unrar` crate: its `read()` buffers a whole entry without any bound and cannot be
//! cancelled. Here every entry is "tested" (`RAR_TEST`: decompress and verify, write nothing) and
//! the decompressed chunks arrive in [`callback`], which copies them into a buffer charged
//! against the shared [`Budget`] and aborts UnRAR (`-1`) the moment a limit is hit.
//!
//! Safety rules implemented here:
//! - UnRAR can only open a path. The **compressed container** (never extracted content) is
//!   always spooled to a private, randomly named temporary file that is deleted when the walk
//!   ends (D-35; the caller's `src_path` is not used, so no sibling volume can ever be reached).
//!   No spool file → `Unscanned`.
//! - Dictionaries above 64 MiB are refused before UnRAR allocates them.
//! - Passwords are never supplied (`UCM_NEEDPASSWORD*` → encrypted).
//! - The next volume of a multi-volume archive is never opened. Refusing `UCM_CHANGEVOLUME*`
//!   (`-1`) is not enough for that: UnRAR opens and parses the next volume (`MergeArchive` →
//!   `Arc.Open(NextName)`, `CheckArc`, volume.cpp) *before* it asks or notifies the callback. So
//!   as soon as anything says "volume" (the archive flags at open, or a file header that is split
//!   across volumes) a caller-supplied path is abandoned for the randomly named private spool
//!   copy, next to which no sibling volume can exist — see [`needs_private_copy`] for what this
//!   does and does not cover.
//! - Every FFI call runs under one process-wide mutex (UnRAR keeps a global `ErrHandler`).
//! - The `extern "C"` callback catches panics; nothing unwinds into C++.
//! - A damaged entry does not end the walk: after a checksum mismatch UnRAR is already positioned
//!   on the next block, and after an aborted entry a non-solid archive is reopened and
//!   fast-forwarded. That repeated work is bounded by the budget deadline and by generous hard
//!   caps ([`MAX_REOPENS`], [`MAX_FAST_FORWARD`]), never by a small fixed count an attacker could
//!   use up with a few junk entries placed before the payload.
//! - `RAR_SKIP` is never used on solid archives: UnRAR would decompress the skipped entry without
//!   calling back, i.e. without any way to enforce the budget.
//!
//! FFI layout note: `dll.hpp` declares its structs under `#pragma pack(push, 1)`, but
//! `unrar_sys::HeaderDataEx` is a plain `#[repr(C)]` struct, so on 64-bit targets every field
//! after `file_attr` (including `dict_size`) sits at the wrong offset. [`RawHeader`] below mirrors
//! the real packed layout and is what we pass to `RARReadHeaderEx`. `unrar_sys::OpenArchiveDataEx`
//! only differs after `op_flags` (fields we leave zeroed) and is larger than the C struct, so it
//! is used as is.
//!
//! Residual risks (accepted; contained because this code only runs in the sandboxed worker with
//! the D-19 limits):
//! - **C++ exceptions.** `RARProcessFileW` and `RAROpenArchiveEx` catch both `RAR_EXIT` and
//!   `std::bad_alloc`, but `RARReadHeaderEx` (dll.cpp) only catches `RAR_EXIT`, and
//!   `RARCloseArchive` likewise. A `std::bad_alloc` (or any other C++ exception) thrown while
//!   UnRAR parses a header would therefore unwind out of an `extern "C"` function into Rust,
//!   which is not a recoverable error: the process aborts. Header parsing allocates little
//!   (names and extra records are bounded by the header size), so this needs real memory
//!   pressure, e.g. the worker's job-object memory limit. The consequence is a dead worker (whose
//!   supervisor must treat the file as not scanned), never memory corruption, and we do
//!   not patch the vendored sources to add the missing `catch`.
//! - **Lock wait counts against the deadline.** [`Budget`] has an absolute deadline, and all
//!   UnRAR calls of the process share one mutex, so a walk that waits for another thread's RAR
//!   entry loses that time. The deadline is only ever evaluated after the lock was acquired
//!   (never while waiting, and a wait does not by itself fail a call), but the time cannot be
//!   given back without a `Budget` API for it. The wait is measured and, when a walk ends on an
//!   expired deadline after having waited, named in the status reasons so that such a `Partial`
//!   result is recognizable as contention rather than as a hostile archive.

use std::cell::Cell;

// UnRAR's `pathfn.cpp` (`GetRarDataPath`) calls the registry API (`RegOpenKeyExW`,
// `RegQueryValueExW`, `RegCloseKey`), but `unrar_sys`'s build script does not link advapi32, so
// every Windows binary that contains UnRAR failed to link (found by the first Windows CI run).
// The empty block only adds the import library; no function from it is declared or called here.
#[cfg(windows)]
#[link(name = "advapi32")]
unsafe extern "system" {}
use std::ffi::{c_char, c_int, c_uint};
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use av_core::{BoundedRead, Budget, LimitHit};
use unrar_sys as sys;

use super::{EntryMeta, MAX_DECODER_MEMORY_KB, Next, Walker};

/// Callback return value: abort the current operation ("user break").
const ABORT: c_int = -1;
/// Callback return value: go on.
const PROCEED: c_int = 1;

/// After an aborted entry UnRAR's read position is undefined; a non-solid archive is reopened and
/// fast-forwarded instead. The real bounds on that are the budget (deadline, entry count: every
/// reopen is preceded by a counted entry); this is only the hard backstop that keeps the loop
/// finite when the budget has no deadline.
const MAX_REOPENS: u32 = 4096;

/// Hard cap on the total number of headers re-read while fast-forwarding after reopens (the
/// quadratic part of the work: `reopens × entries already visited`).
const MAX_FAST_FORWARD: u64 = 1 << 20;

/// RAR5 "unpacked size unknown" marker as reported through the DLL interface.
const UNKNOWN_SIZE: u64 = 0x7fff_ffff_7fff_ffff;

/// Serializes every UnRAR call in the process.
static UNRAR: Mutex<()> = Mutex::new(());

thread_local! {
    /// Total time this thread spent blocked on [`UNRAR`] (see "Residual risks" in the module docs).
    static LOCK_WAIT: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

fn lock() -> MutexGuard<'static, ()> {
    // The guarded value is `()`: a poisoned lock carries no broken state.
    match UNRAR.try_lock() {
        Ok(guard) => return guard,
        Err(TryLockError::Poisoned(poisoned)) => return poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => {}
    }
    // Contended: another walk is inside UnRAR. No deadline is evaluated while waiting; callers
    // check it only once they hold the lock. The wait is recorded for the status report.
    let start = Instant::now();
    let guard = UNRAR.lock().unwrap_or_else(PoisonError::into_inner);
    LOCK_WAIT.set(LOCK_WAIT.get().saturating_add(start.elapsed()));
    guard
}

fn lock_wait() -> Duration {
    LOCK_WAIT.get()
}

// ---------------------------------------------------------------------------------------------
// Walk
// ---------------------------------------------------------------------------------------------

/// Always walk the private spool copy, never the caller's path (D-35).
const ALWAYS_SPOOL: bool = true;

pub(super) fn walk(w: &mut Walker<'_>, data: &[u8], src_path: Option<&Path>) {
    let data_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    // D-35: always walk a private spool copy. A caller-supplied path could have sibling volumes
    // (`x.part2.rar`, `x.r00`) that UnRAR opens and parses before our callback can refuse — some
    // of those cases are invisible through the DLL interface. The copy is the compressed
    // container only (never extracted content), as D-19 allows.
    let on_disk = if ALWAYS_SPOOL {
        None
    } else {
        src_path.filter(|path| {
            std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() == data_len)
        })
    };
    let source = match on_disk {
        Some(path) => Source::Caller(path),
        None => match spool_container(data) {
            Ok(file) => Source::Private(file),
            Err(e) => {
                w.unscanned(format!("rar: cannot create the private spool file: {e}"));
                return;
            }
        },
    };
    let waited_before = lock_wait();
    walk_source(w, data, source);
    // A private spool file (if any) was dropped inside `walk_source`, which deletes it.
    let waited = lock_wait().saturating_sub(waited_before);
    if !waited.is_zero() && w.budget.check_deadline().is_err() {
        // Operational note, see "Residual risks" in the module docs.
        w.partial(format!(
            "rar: the deadline includes {} ms spent waiting for another RAR scan in this process",
            waited.as_millis()
        ));
    }
}

/// The file UnRAR opens.
enum Source<'p> {
    /// The caller's path: the container where it lives, with whatever lies next to it.
    Caller(&'p Path),
    /// Our spool copy: random name, private, deleted on drop; nothing we did not write sits
    /// next to it under a name UnRAR could derive from it.
    Private(tempfile::NamedTempFile),
}

impl Source<'_> {
    fn path(&self) -> &Path {
        match self {
            Self::Caller(path) => path,
            Self::Private(file) => file.path(),
        }
    }

    fn is_private(&self) -> bool {
        matches!(self, Self::Private(_))
    }
}

/// Decides whether the walk must move to the private spool copy before UnRAR does anything
/// further with the archive.
///
/// `volume_hint` is any sign that UnRAR may go looking for another volume: `ROADF_VOLUME` in the
/// flags returned by `RAROpenArchiveEx`, or `RHDF_SPLITBEFORE`/`RHDF_SPLITAFTER` on a file
/// header. The latter matters because UnRAR's data reader follows a split-after *file* header
/// (rdwrfn.cpp, `UnpVolume`) even when the archive itself is not flagged as a volume. UnRAR
/// derives the next volume's name from the archive path and opens and parses that file before
/// our callback can refuse, so the only reliable defence is that no such sibling can exist:
/// the spool copy has an unpredictable 16-character random name in the temporary directory.
///
/// With [`ALWAYS_SPOOL`] (D-35) the walk never starts on a caller path, which also closes the
/// case this function alone cannot see: a crafted RAR5 archive that is not flagged
/// as a volume at open but carries a *second main header* further in that turns the volume flag
/// on, followed by an end-of-archive record with "next volume" set. UnRAR's header reader takes
/// the flag from the latest main header (arcread.cpp), neither is visible through the DLL
/// interface, and `RARReadHeaderEx` then opens the sibling. The sibling is still only parsed
/// (inside the worker), never extracted, and the walk stops with `Partial`.
pub(super) fn needs_private_copy(source_is_private: bool, volume_hint: bool) -> bool {
    volume_hint && !source_is_private
}

/// Writes the compressed container to a private temporary file (0600 on Unix, random name).
pub(super) fn spool_container(data: &[u8]) -> std::io::Result<tempfile::NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("av-spool-").suffix(".bin").rand_bytes(16);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o600));
    }
    let mut file = builder.tempfile()?;
    file.as_file_mut().write_all(data)?;
    file.as_file_mut().flush()?;
    Ok(file)
}

#[cfg(test)]
thread_local! {
    /// Every path handed to `RAROpenArchiveEx` on this thread, in order.
    static OPENED: std::cell::RefCell<Vec<std::path::PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Test helper: returns and clears the paths this thread has opened with UnRAR.
#[cfg(test)]
pub(super) fn take_opened_paths() -> Vec<std::path::PathBuf> {
    OPENED.take()
}

/// Test helper: dictionary size (KiB) declared by the first header of the archive at `path`.
#[cfg(test)]
pub(super) fn first_header_dict_kb(path: &Path) -> Option<u32> {
    let mut archive = Archive::open(path).ok()?;
    archive.read_header().ok()?.map(|header| header.dict_kb)
}

fn walk_source(w: &mut Walker<'_>, data: &[u8], mut source: Source<'_>) {
    // Number of entries already visited; after a reopen that many headers are skipped.
    let mut visited = 0u64;
    let mut reopens = 0u32;
    // Headers re-read by all fast-forwards so far.
    let mut skipped = 0u64;
    loop {
        let mut archive = match Archive::open(source.path()) {
            Ok(archive) => archive,
            Err(e) => {
                report_error(w, &e, "rar headers");
                if visited == 0 {
                    w.unscanned("rar archive could not be opened".to_owned());
                }
                return;
            }
        };
        // Opening reads the main header only and never looks for other volumes; everything
        // after it may. Decide before the first header is read.
        let mut go_private = needs_private_copy(source.is_private(), archive.volume);
        if !go_private {
            if !fast_forward(w, &mut archive, visited, &mut skipped, source.is_private()) {
                return;
            }
            match walk_entries(w, &mut archive, &mut visited, source.is_private()) {
                Resume::Done => return,
                Resume::PrivateCopy => go_private = true,
                Resume::Reopen => {
                    if archive.solid {
                        w.partial(
                            "solid rar: entries after a truncated entry cannot be read".to_owned(),
                        );
                        return;
                    }
                    if reopens >= MAX_REOPENS {
                        w.partial(
                            "rar: too many truncated entries; remaining not scanned".to_owned(),
                        );
                        return;
                    }
                    reopens = reopens.saturating_add(1);
                }
            }
        }
        // Starting over is work too: it is only done while the budget has time left.
        if let Err(hit) = w.budget.check_deadline() {
            w.limit(hit);
            return;
        }
        if go_private {
            // Happens at most once per walk: afterwards the source is private.
            if archive.solid && visited > 0 {
                // The copy would have to be decompressed again from the start.
                w.partial(
                    "solid rar: a split entry appeared mid-archive; remaining not scanned"
                        .to_owned(),
                );
                return;
            }
            // Close the handle on the caller's path before anything else happens.
            drop(archive);
            match spool_container(data) {
                Ok(file) => source = Source::Private(file),
                Err(e) => {
                    let reason = format!("rar: cannot create the private spool file: {e}");
                    if visited == 0 {
                        w.unscanned(reason);
                    } else {
                        w.partial(reason);
                    }
                    return;
                }
            }
        }
    }
}

/// Skips the `count` entries that an earlier pass already handled. Only used on non-solid
/// archives, where skipping is a seek. Returns `false` (reason already recorded) when the walk
/// cannot go on.
fn fast_forward(
    w: &mut Walker<'_>,
    archive: &mut Archive,
    count: u64,
    skipped: &mut u64,
    private: bool,
) -> bool {
    for _ in 0..count {
        if *skipped >= MAX_FAST_FORWARD {
            w.partial("rar: too many truncated entries; remaining not scanned".to_owned());
            return false;
        }
        *skipped = skipped.saturating_add(1);
        if let Err(hit) = w.budget.check_deadline() {
            w.limit(hit);
            return false;
        }
        let skipped_entry = match archive.read_header() {
            Ok(Some(header)) if needs_private_copy(private, header.volume_hint()) => {
                // Every header up to here was already seen without a volume hint on this very
                // path, so the file was replaced under us. Do not let UnRAR follow it.
                w.partial("rar: the container changed while it was scanned".to_owned());
                return false;
            }
            Ok(Some(_)) => archive.skip(),
            Ok(None) => return false,
            Err(e) => Err(e),
        };
        if let Err(e) = skipped_entry {
            report_error(w, &e, "rar entry");
            return false;
        }
    }
    true
}

/// How `walk_entries` ended.
enum Resume {
    /// Finished (end of archive, limit, stop, or an unrecoverable error — already reported).
    Done,
    /// The read position was lost after the last visited entry; reopen to continue.
    Reopen,
    /// The next (not yet visited) entry is split across volumes and the archive is open on the
    /// caller's path: continue on a private copy (see [`needs_private_copy`]).
    PrivateCopy,
}

fn walk_entries(
    w: &mut Walker<'_>,
    archive: &mut Archive,
    visited: &mut u64,
    private: bool,
) -> Resume {
    // Set after an entry failed in a way that, by our reading of UnRAR, keeps the read position
    // (see `position_after`). If the very next header then cannot be read, fall back to the
    // reopen path once instead of trusting that reading.
    let mut position_unverified = false;
    loop {
        let header = match archive.read_header() {
            Ok(Some(header)) => header,
            Ok(None) => return Resume::Done,
            Err(RarError::Code(_)) if position_unverified => return Resume::Reopen,
            Err(e) => {
                report_error(w, &e, "rar headers");
                return Resume::Done;
            }
        };
        position_unverified = false;
        if needs_private_copy(private, header.volume_hint()) {
            // Not counted as visited: the private pass starts with this entry.
            return Resume::PrivateCopy;
        }
        if !w.begin_entry() {
            return Resume::Done;
        }
        *visited = visited.saturating_add(1);
        w.check_name(&header.name);

        let skip_reason = if header.is_dir {
            None
        } else if header.encrypted {
            w.encrypted("rar entry");
            Some("encrypted")
        } else if header.split_before {
            w.partial("rar: entry continues from a previous volume".to_owned());
            Some("split")
        } else if header.dict_kb > MAX_DECODER_MEMORY_KB {
            w.unsupported(&format!(
                "rar dictionary of {} KiB is above the limit",
                header.dict_kb
            ));
            Some("dictionary")
        } else {
            match visit(w, archive, &header) {
                Visit::Next => continue,
                Visit::NextUnverified => {
                    position_unverified = true;
                    continue;
                }
                Visit::Done => return Resume::Done,
                Visit::PositionLost => return Resume::Reopen,
            }
        };
        // Not processed: move to the next header. Directories carry no data, so "testing" them
        // is free even in a solid archive; anything else cannot be skipped there (see module docs).
        if skip_reason.is_some() && archive.solid {
            w.partial("solid rar: an entry could not be read; remaining not scanned".to_owned());
            return Resume::Done;
        }
        if let Err(e) = archive.skip() {
            report_error(w, &e, "rar entry");
            return Resume::Done;
        }
    }
}

/// Result of processing one file entry.
#[derive(Clone, Copy)]
enum Visit {
    /// Go on with the next header.
    Next,
    /// Go on, but the entry failed: the position is where UnRAR should have left it.
    NextUnverified,
    /// The walk is over (reported).
    Done,
    /// UnRAR was interrupted mid-entry; its read position is undefined.
    PositionLost,
}

/// Where UnRAR's read position is after `RARProcessFileW(RAR_TEST)` returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Position {
    /// On the next block, entry processed normally.
    Next,
    /// On the next block, although the entry failed.
    NextAfterError,
    /// Undefined.
    Lost,
}

/// Classifies the outcome of testing one entry. `aborted`: our callback returned "abort" during
/// the call (limit, password, volume change, panic).
///
/// An abort makes UnRAR throw out of the middle of the entry, which leaves the position
/// undefined. Without one, two error codes are produced by code that has already finished the
/// entry and moved on:
/// - `ERAR_BAD_DATA`: `ExtractCurrentFile` (extract.cpp) calls `Arc.SeekToNext()` *before* it
///   compares the checksum and merely records the mismatch in `DllError`; `ProcessFile`
///   (dll.cpp) then walks over service headers and seeks to the next block as on success.
///   Treating this as "position lost" would let a handful of deliberately corrupt entries use up
///   the reopen allowance and hide whatever follows them.
/// - `ERAR_UNKNOWN_FORMAT` (unsupported unpack version): `Arc.SeekToNext()` and an early return;
///   UnRAR itself only continues from there in a non-solid archive.
pub(super) fn position_after(code: c_int, aborted: bool, solid: bool) -> Position {
    match code {
        sys::ERAR_SUCCESS => Position::Next,
        sys::ERAR_BAD_DATA if !aborted => Position::NextAfterError,
        sys::ERAR_UNKNOWN_FORMAT if !aborted && !solid => Position::NextAfterError,
        _ => Position::Lost,
    }
}

fn visit(w: &mut Walker<'_>, archive: &mut Archive, header: &Header) -> Visit {
    let base = w.ratio_base(Some(header.pack_size));
    let tested = archive.test(w.budget, base);
    let aborted =
        tested.hit.is_some() || tested.need_password || tested.next_volume || tested.panicked;
    let position = position_after(tested.code, aborted, archive.solid);
    let position_ok = position != Position::Lost;
    let onward = match position {
        Position::Next => Visit::Next,
        Position::NextAfterError => Visit::NextUnverified,
        Position::Lost => Visit::PositionLost,
    };

    if tested.panicked {
        w.partial("rar: internal error while receiving data".to_owned());
        return Visit::Done;
    }
    if tested.need_password
        || matches!(
            tested.code,
            sys::ERAR_MISSING_PASSWORD | sys::ERAR_BAD_PASSWORD
        )
    {
        // Nothing decrypted is ever handed out.
        w.encrypted("rar entry");
        return onward;
    }
    if tested.next_volume {
        w.partial("rar: multi-volume archive, next volume not opened".to_owned());
    }
    // Reported through `deliver`, which emits ARCHIVE-MALFORMED once per walk.
    let error = if tested.code == sys::ERAR_SUCCESS || tested.hit.is_some() || tested.next_volume {
        None
    } else {
        Some(match tested.code {
            sys::ERAR_BAD_DATA => "corrupt data or checksum mismatch".to_owned(),
            sys::ERAR_NO_MEMORY => "out of memory in the decoder".to_owned(),
            sys::ERAR_UNKNOWN_FORMAT => "unsupported compression version".to_owned(),
            code => format!("UnRAR error {code}"),
        })
    };
    let read = BoundedRead {
        data: tested.data,
        hit: tested.hit,
        error,
    };
    let meta = EntryMeta {
        name_raw: header.name.as_bytes(),
        name: header.name.clone(),
        // An entry that continues in another volume legitimately yields less than declared.
        declared_size: header.unp_size.filter(|_| !tested.next_volume),
        compressed_size: Some(header.pack_size),
        encrypted: false,
        is_dir: false,
    };
    match w.deliver(&meta, read) {
        Next::Halt => Visit::Done,
        Next::SinkStop => {
            // If the position is lost we cannot look ahead; assume entries remained.
            let remaining = !position_ok || !matches!(archive.read_header(), Ok(None));
            w.stopped_by_sink(remaining);
            Visit::Done
        }
        Next::Continue | Next::SkipRest => onward,
    }
}

fn report_error(w: &mut Walker<'_>, error: &RarError, what: &str) {
    match error {
        RarError::Encrypted => w.encrypted(what),
        RarError::NextVolume => {
            w.partial("rar: multi-volume archive, next volume not opened".to_owned());
        }
        RarError::Path => w.partial("rar: the container path cannot be passed to UnRAR".to_owned()),
        RarError::Panicked => w.partial("rar: internal error in the data callback".to_owned()),
        RarError::Code(sys::ERAR_EOPEN) => {
            w.partial("rar: container could not be opened".to_owned())
        }
        RarError::Code(sys::ERAR_NO_MEMORY) => w.partial("rar: out of memory".to_owned()),
        RarError::Code(code) => w.malformed(format!("{what}: UnRAR error {code}")),
    }
}

// ---------------------------------------------------------------------------------------------
// Safe wrapper
// ---------------------------------------------------------------------------------------------

/// Failure of an UnRAR operation.
#[derive(Debug)]
enum RarError {
    /// A password was requested (encrypted headers or data).
    Encrypted,
    /// UnRAR asked for the next volume.
    NextVolume,
    /// The path cannot be represented for UnRAR (interior NUL).
    Path,
    /// The callback panicked (caught; reported as an internal error).
    Panicked,
    /// Any other `ERAR_*` code.
    Code(c_int),
}

/// The fields we use from a file header.
#[derive(Debug)]
struct Header {
    name: String,
    is_dir: bool,
    encrypted: bool,
    split_before: bool,
    split_after: bool,
    pack_size: u64,
    /// `None` when the archive does not declare it.
    unp_size: Option<u64>,
    /// Dictionary size in KiB.
    dict_kb: u32,
}

/// Outcome of testing (decompressing to memory) the current entry.
struct Tested {
    data: Vec<u8>,
    hit: Option<LimitHit>,
    code: c_int,
    need_password: bool,
    next_volume: bool,
    panicked: bool,
}

/// An open UnRAR archive handle. Closed on drop.
struct Archive {
    handle: NonNull<sys::Handle>,
    solid: bool,
    /// `ROADF_VOLUME`: the main header declares a volume of a multi-volume set.
    volume: bool,
}

impl Archive {
    fn open(path: &Path) -> Result<Self, RarError> {
        #[cfg(test)]
        OPENED.with_borrow_mut(|opened| opened.push(path.to_path_buf()));
        let name = NativeName::new(path)?;
        let mut state = CallbackState::refusing();
        let mut open = sys::OpenArchiveDataEx::new(std::ptr::null(), sys::RAR_OM_EXTRACT);
        name.apply(&mut open);
        open.callback = Some(callback);
        open.user_data = state.as_user_data();

        let handle = {
            let _guard = lock();
            // SAFETY: `open` is a fully initialized struct that outlives the call; UnRAR writes
            // its result fields through the pointer, which is derived from `&mut open`. The name
            // pointer inside it points into `name`, a NUL-terminated buffer that outlives the
            // call. `state` outlives the call and is not touched by Rust while UnRAR may invoke
            // `callback` with it.
            let handle =
                unsafe { sys::RAROpenArchiveEx(std::ptr::from_mut(&mut open).cast_const()) };
            if !handle.is_null() {
                // SAFETY: `handle` was just returned non-null by `RAROpenArchiveEx`. Clearing the
                // user data makes sure UnRAR keeps no pointer to `state` after this function.
                unsafe { sys::RARSetCallback(handle, Some(callback), 0) };
            }
            handle
        };
        // UnRAR may return a handle together with an error code (e.g. encrypted headers without
        // a password). Wrapping it first guarantees it is closed on every path below.
        let archive = NonNull::new(handle.cast_mut()).map(|handle| Self {
            handle,
            solid: open.flags & sys::ROADF_SOLID != 0,
            volume: open.flags & sys::ROADF_VOLUME != 0,
        });
        let code = c_int::try_from(open.open_result).unwrap_or(sys::ERAR_UNKNOWN);
        state.check()?;
        match (code, archive) {
            (sys::ERAR_MISSING_PASSWORD | sys::ERAR_BAD_PASSWORD, _) => Err(RarError::Encrypted),
            (sys::ERAR_SUCCESS, Some(archive)) => Ok(archive),
            (sys::ERAR_SUCCESS, None) => Err(RarError::Code(sys::ERAR_EOPEN)),
            (code, _) => Err(RarError::Code(code)),
        }
    }

    /// Runs one UnRAR call with `state` installed as the callback's user data.
    fn with_callback<R>(
        &mut self,
        state: &mut CallbackState<'_>,
        call: impl FnOnce(*const sys::Handle) -> R,
    ) -> R {
        let handle = self.handle.as_ptr().cast_const();
        let _guard = lock();
        // SAFETY: `handle` is a live archive handle (owned by `self`, closed only in `drop`).
        // `state` is exclusively borrowed for this whole function and not used by Rust until
        // the user data is cleared again below.
        unsafe { sys::RARSetCallback(handle, Some(callback), state.as_user_data()) };
        let result = call(handle);
        // SAFETY: same live handle; this removes the pointer to `state` before it can dangle.
        unsafe { sys::RARSetCallback(handle, Some(callback), 0) };
        result
    }

    /// Reads the next file header. `Ok(None)` at the end of the archive.
    ///
    /// Unlike the other entry points, `RARReadHeaderEx` does not catch `std::bad_alloc`; see
    /// "Residual risks" in the module docs.
    fn read_header(&mut self) -> Result<Option<Header>, RarError> {
        let mut raw = Box::new(RawHeader::zeroed());
        let mut state = CallbackState::refusing();
        let code = self.with_callback(&mut state, |handle| {
            let out: *mut RawHeader = &raw mut *raw;
            // SAFETY: `handle` is live. `out` points to a zero-initialized, writable `RawHeader`
            // whose layout and size equal the packed C `RARHeaderDataEx` (see `RawHeader`), so
            // UnRAR writes only inside it; all its optional output pointers are null.
            unsafe { sys::RARReadHeaderEx(handle, out.cast_const().cast()) }
        });
        state.check()?;
        match code {
            sys::ERAR_SUCCESS => Ok(Some(Header::from_raw(&raw))),
            sys::ERAR_END_ARCHIVE => Ok(None),
            sys::ERAR_MISSING_PASSWORD | sys::ERAR_BAD_PASSWORD => Err(RarError::Encrypted),
            code => Err(RarError::Code(code)),
        }
    }

    /// Moves past the current entry without handing out data. On a solid archive this must only
    /// be called for directory entries (it "tests" them, refusing any data).
    fn skip(&mut self) -> Result<(), RarError> {
        let operation = if self.solid {
            sys::RAR_TEST
        } else {
            sys::RAR_SKIP
        };
        let mut state = CallbackState::refusing();
        let code = self.with_callback(&mut state, |handle| {
            // SAFETY: `handle` is live; null destination pointers are allowed and mean "none".
            // Neither operation writes to disk.
            unsafe { sys::RARProcessFileW(handle, operation, std::ptr::null(), std::ptr::null()) }
        });
        state.check()?;
        match code {
            sys::ERAR_SUCCESS => Ok(()),
            code => Err(RarError::Code(code)),
        }
    }

    /// Decompresses the current entry into memory within `budget` (`RAR_TEST`: nothing is
    /// written to disk). `ratio_base` is the compressed size used for the ratio check.
    fn test(&mut self, budget: &mut Budget, ratio_base: Option<u64>) -> Tested {
        let mut state = CallbackState {
            data: Some(DataSink {
                budget,
                buf: Vec::new(),
                hit: None,
                ratio_base,
            }),
            ..CallbackState::refusing()
        };
        let code = self.with_callback(&mut state, |handle| {
            // SAFETY: `handle` is live; null destination pointers are allowed and mean "none".
            // `RAR_TEST` decompresses and verifies without creating any file.
            unsafe {
                sys::RARProcessFileW(handle, sys::RAR_TEST, std::ptr::null(), std::ptr::null())
            }
        });
        let (data, hit) = match state.data {
            Some(sink) => (sink.buf, sink.hit),
            None => (Vec::new(), None),
        };
        Tested {
            data,
            hit,
            code,
            need_password: state.need_password,
            next_volume: state.next_volume,
            panicked: state.panicked,
        }
    }
}

impl Drop for Archive {
    fn drop(&mut self) {
        let _guard = lock();
        // SAFETY: `self.handle` came from `RAROpenArchiveEx` and is closed exactly once, here.
        let _code = unsafe { sys::RARCloseArchive(self.handle.as_ptr().cast_const()) };
        // A close failure cannot be acted upon: the archive was only read and the handle is gone
        // either way.
    }
}

impl Header {
    /// The entry is part of a volume set (see [`needs_private_copy`]).
    fn volume_hint(&self) -> bool {
        self.split_before || self.split_after
    }

    fn from_raw(raw: &RawHeader) -> Self {
        // Fields of a packed struct are copied out by value; references to them are not allowed.
        let flags = raw.flags;
        let name_w = raw.file_name_w;
        let pack_size = join_u32(raw.pack_size_high, raw.pack_size);
        let unp_size = join_u32(raw.unp_size_high, raw.unp_size);
        Self {
            name: portable_name(wide_to_string(&name_w)),
            is_dir: flags & sys::RHDF_DIRECTORY != 0,
            encrypted: flags & sys::RHDF_ENCRYPTED != 0,
            split_before: flags & sys::RHDF_SPLITBEFORE != 0,
            split_after: flags & sys::RHDF_SPLITAFTER != 0,
            pack_size,
            unp_size: (unp_size != UNKNOWN_SIZE).then_some(unp_size),
            dict_kb: raw.dict_size,
        }
    }
}

fn join_u32(high: c_uint, low: c_uint) -> u64 {
    (u64::from(high) << 32) | u64::from(low)
}

/// UnRAR converts stored names to the host's separator, so on Windows entry names arrive as
/// `dir\file` (found by the first Windows CI run). Every other archive format reports `/`; use it
/// for RAR too so reports, name checks and tests do not depend on the host. A backslash cannot be
/// part of a Windows file name, so the mapping is lossless there.
fn portable_name(name: String) -> String {
    if cfg!(windows) {
        name.replace('\\', "/")
    } else {
        name
    }
}

/// Converts a wide string from UnRAR. The terminator is searched within the array bounds only.
fn wide_to_string(wide: &[sys::WCHAR]) -> String {
    let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    let wide = wide.get(..len).unwrap_or_default();
    #[cfg(windows)]
    {
        String::from_utf16_lossy(wide)
    }
    #[cfg(not(windows))]
    {
        wide.iter()
            .map(|&c| {
                u32::try_from(c)
                    .ok()
                    .and_then(char::from_u32)
                    .unwrap_or(char::REPLACEMENT_CHARACTER)
            })
            .collect()
    }
}

/// The archive path in the form UnRAR wants on this platform.
#[cfg(not(windows))]
struct NativeName(std::ffi::CString);

#[cfg(not(windows))]
impl NativeName {
    fn new(path: &Path) -> Result<Self, RarError> {
        std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
            .map(Self)
            .map_err(|_| RarError::Path)
    }

    fn apply(&self, open: &mut sys::OpenArchiveDataEx) {
        open.archive_name = self.0.as_ptr();
    }
}

/// The archive path in the form UnRAR wants on this platform.
#[cfg(windows)]
struct NativeName(Vec<sys::WCHAR>);

#[cfg(windows)]
impl NativeName {
    fn new(path: &Path) -> Result<Self, RarError> {
        use std::os::windows::ffi::OsStrExt;
        let mut wide: Vec<sys::WCHAR> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(RarError::Path);
        }
        wide.push(0);
        Ok(Self(wide))
    }

    fn apply(&self, open: &mut sys::OpenArchiveDataEx) {
        open.archive_name_w = self.0.as_ptr();
    }
}

/// `RARHeaderDataEx` exactly as `dll.hpp` declares it (`#pragma pack(push, 1)`).
///
/// `unrar_sys::HeaderDataEx` lacks the packing, so it must not be used to read fields after
/// `file_attr`. Size: identical to the C struct, so UnRAR never writes outside it (asserted at
/// compile time below, for 64-bit and 32-bit targets).
#[repr(C, packed)]
struct RawHeader {
    arc_name: [c_char; 1024],
    arc_name_w: [sys::WCHAR; 1024],
    file_name: [c_char; 1024],
    file_name_w: [sys::WCHAR; 1024],
    flags: c_uint,
    pack_size: c_uint,
    pack_size_high: c_uint,
    unp_size: c_uint,
    unp_size_high: c_uint,
    host_os: c_uint,
    file_crc: c_uint,
    file_time: c_uint,
    unp_ver: c_uint,
    method: c_uint,
    file_attr: c_uint,
    cmt_buf: *mut c_char,
    cmt_buf_size: c_uint,
    cmt_size: c_uint,
    cmt_state: c_uint,
    dict_size: c_uint,
    hash_type: c_uint,
    hash: [c_char; 32],
    redir_type: c_uint,
    redir_name: *mut sys::WCHAR,
    redir_name_size: c_uint,
    dir_target: c_uint,
    mtime_low: c_uint,
    mtime_high: c_uint,
    ctime_low: c_uint,
    ctime_high: c_uint,
    atime_low: c_uint,
    atime_high: c_uint,
    arc_name_ex: *mut sys::WCHAR,
    arc_name_ex_size: c_uint,
    file_name_ex: *mut sys::WCHAR,
    file_name_ex_size: c_uint,
    reserved: [c_uint; 982],
}

// Compile-time layout check against `dll.hpp` under `#pragma pack(push, 1)` (no padding at all):
//   2 × char[1024]                     = 2048
//   2 × wchar_t[1024]                  = 2048 × sizeof(wchar_t)
//   27 × unsigned int + Reserved[982]  = 108 + 3928
//   char Hash[32]                      = 32
//   4 pointers                         = 4 × sizeof(void *)
// i.e. 6116 + 2048 × sizeof(wchar_t) + 4 × sizeof(void *). `wchar_t` is 2 bytes on Windows and
// 4 bytes on the other supported targets. `DictSize` follows the two name pairs, 11 integers,
// `CmtBuf` and 3 integers. Each constant is (size of the struct, offset of `DictSize`).
#[cfg(all(target_pointer_width = "64", not(windows)))]
const RAW_HEADER_LAYOUT: (usize, usize) = (14_340, 8_192 + 2_048 + 44 + 8 + 12);
#[cfg(all(target_pointer_width = "64", windows))]
const RAW_HEADER_LAYOUT: (usize, usize) = (10_244, 4_096 + 2_048 + 44 + 8 + 12);
#[cfg(all(target_pointer_width = "32", not(windows)))]
const RAW_HEADER_LAYOUT: (usize, usize) = (14_332, 8_192 + 2_048 + 44 + 4 + 12);
#[cfg(all(target_pointer_width = "32", windows))]
const RAW_HEADER_LAYOUT: (usize, usize) = (10_236, 4_096 + 2_048 + 44 + 4 + 12);

const _: () = assert!(size_of::<RawHeader>() == RAW_HEADER_LAYOUT.0);
const _: () = assert!(std::mem::offset_of!(RawHeader, dict_size) == RAW_HEADER_LAYOUT.1);
const _: () = assert!(align_of::<RawHeader>() == 1);
// The callback's user data carries a pointer (see `CallbackState::as_user_data`).
const _: () = assert!(size_of::<sys::LPARAM>() == size_of::<*mut ()>());

impl RawHeader {
    /// All integers zero and all pointers null, as the UnRAR documentation requires.
    fn zeroed() -> Self {
        Self {
            arc_name: [0; 1024],
            arc_name_w: [0; 1024],
            file_name: [0; 1024],
            file_name_w: [0; 1024],
            flags: 0,
            pack_size: 0,
            pack_size_high: 0,
            unp_size: 0,
            unp_size_high: 0,
            host_os: 0,
            file_crc: 0,
            file_time: 0,
            unp_ver: 0,
            method: 0,
            file_attr: 0,
            cmt_buf: std::ptr::null_mut(),
            cmt_buf_size: 0,
            cmt_size: 0,
            cmt_state: 0,
            dict_size: 0,
            hash_type: 0,
            hash: [0; 32],
            redir_type: 0,
            redir_name: std::ptr::null_mut(),
            redir_name_size: 0,
            dir_target: 0,
            mtime_low: 0,
            mtime_high: 0,
            ctime_low: 0,
            ctime_high: 0,
            atime_low: 0,
            atime_high: 0,
            arc_name_ex: std::ptr::null_mut(),
            arc_name_ex_size: 0,
            file_name_ex: std::ptr::null_mut(),
            file_name_ex_size: 0,
            reserved: [0; 982],
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Callback
// ---------------------------------------------------------------------------------------------

/// What the callback may do during one UnRAR call. Lives on the stack of the wrapper method that
/// makes the call; UnRAR only holds a pointer to it for the duration of that call.
struct CallbackState<'b> {
    /// Where decompressed data goes. `None`: any data is refused (open, header, skip).
    data: Option<DataSink<'b>>,
    need_password: bool,
    next_volume: bool,
    panicked: bool,
}

/// Budget-charged buffer for the entry being decompressed.
struct DataSink<'b> {
    budget: &'b mut Budget,
    buf: Vec<u8>,
    hit: Option<LimitHit>,
    ratio_base: Option<u64>,
}

impl CallbackState<'_> {
    fn refusing() -> Self {
        Self {
            data: None,
            need_password: false,
            next_volume: false,
            panicked: false,
        }
    }

    /// The value UnRAR passes back to [`callback`] as `user_data`.
    fn as_user_data(&mut self) -> sys::LPARAM {
        // Pointer-to-integer cast: `LPARAM` is pointer-sized on every supported target.
        std::ptr::from_mut(self).cast::<()>() as sys::LPARAM
    }

    /// Turns the flags of a call that carried no data into an error.
    fn check(&self) -> Result<(), RarError> {
        if self.panicked {
            Err(RarError::Panicked)
        } else if self.need_password {
            Err(RarError::Encrypted)
        } else if self.next_volume {
            Err(RarError::NextVolume)
        } else {
            Ok(())
        }
    }
}

impl DataSink<'_> {
    /// Appends a decompressed chunk within the budget (same rules as `av_core::BudgetReader`).
    /// Returns `false` when UnRAR must stop; `hit` then tells why.
    fn push(&mut self, chunk: &[u8]) -> bool {
        if let Err(hit) = self.budget.check_deadline() {
            self.hit = Some(hit);
            return false;
        }
        let limits = self.budget.limits();
        let (max_entry, max_ratio, ratio_floor) =
            (limits.max_entry_size, limits.max_ratio, limits.ratio_floor);
        let have = u64::try_from(self.buf.len()).unwrap_or(u64::MAX);
        let entry_left = max_entry.saturating_sub(have);
        let total_left = self.budget.remaining_bytes();
        let (allow, which) = if entry_left <= total_left {
            (entry_left, LimitHit::EntrySize)
        } else {
            (total_left, LimitHit::TotalBytes)
        };
        let take = usize::try_from(allow)
            .unwrap_or(usize::MAX)
            .min(chunk.len());
        let accepted = chunk.get(..take).unwrap_or_default();
        self.buf.extend_from_slice(accepted);
        let charged = self
            .budget
            .charge_bytes(u64::try_from(accepted.len()).unwrap_or(u64::MAX));
        if let Err(hit) = charged {
            self.hit = Some(hit);
            return false;
        }
        if accepted.len() < chunk.len() {
            self.hit = Some(which);
            return false;
        }
        if let Some(base) = self.ratio_base {
            let have = u64::try_from(self.buf.len()).unwrap_or(u64::MAX);
            if have > ratio_floor && have.checked_div(base.max(1)).unwrap_or(u64::MAX) > max_ratio {
                self.hit = Some(LimitHit::Ratio);
                return false;
            }
        }
        true
    }
}

/// The single callback registered with UnRAR. Never unwinds into C++.
extern "C" fn callback(
    msg: sys::UINT,
    user_data: sys::LPARAM,
    p1: sys::LPARAM,
    p2: sys::LPARAM,
) -> c_int {
    let outcome = catch_unwind(AssertUnwindSafe(|| on_event(msg, user_data, p1, p2)));
    match outcome {
        Ok(code) => code,
        Err(_payload) => {
            // SAFETY: see `state_from`; the closure that borrowed the state has ended.
            if let Some(state) = unsafe { state_from(user_data) } {
                state.panicked = true;
            }
            ABORT
        }
    }
}

/// Recovers the [`CallbackState`] from the callback's user data.
///
/// # Safety
/// `user_data` must be `0` or a value produced by [`CallbackState::as_user_data`] for a state that
/// is still alive and not accessed by anything else for the returned lifetime. Both hold inside
/// [`callback`]: the wrapper methods install the pointer only around a single synchronous UnRAR
/// call (which invokes the callback on the calling thread) and reset it to `0` afterwards.
unsafe fn state_from<'a>(user_data: sys::LPARAM) -> Option<&'a mut CallbackState<'a>> {
    let ptr = user_data as *mut CallbackState<'a>;
    // SAFETY: guaranteed by the caller (see above); a null pointer yields `None`.
    unsafe { ptr.as_mut() }
}

fn on_event(msg: sys::UINT, user_data: sys::LPARAM, p1: sys::LPARAM, p2: sys::LPARAM) -> c_int {
    // SAFETY: called only from `callback` with the user data UnRAR hands back, see `state_from`.
    let Some(state) = (unsafe { state_from(user_data) }) else {
        return ABORT;
    };
    match msg {
        sys::UCM_PROCESSDATA => {
            let Some(sink) = state.data.as_mut() else {
                return ABORT;
            };
            let Ok(len) = usize::try_from(p2) else {
                return ABORT;
            };
            if len == 0 {
                return PROCEED;
            }
            let ptr = p1 as *const u8;
            if ptr.is_null() || isize::try_from(len).is_err() {
                return ABORT;
            }
            // SAFETY: for `UCM_PROCESSDATA` UnRAR passes the address (`p1`) and length (`p2`) of
            // a buffer of decompressed bytes that stays valid and unmodified until the callback
            // returns. Non-null and `len <= isize::MAX` were checked above; the slice is not
            // kept beyond this call (its bytes are copied).
            let chunk = unsafe { std::slice::from_raw_parts(ptr, len) };
            if sink.push(chunk) { PROCEED } else { ABORT }
        }
        sys::UCM_NEEDPASSWORD | sys::UCM_NEEDPASSWORDW => {
            // Never supply a password: the entry/archive is reported as encrypted.
            state.need_password = true;
            ABORT
        }
        sys::UCM_CHANGEVOLUME | sys::UCM_CHANGEVOLUMEW => {
            // Never follow to another volume (it would open a second, unvetted file).
            state.next_volume = true;
            ABORT
        }
        // Includes UCM_LARGEDICT: anything but `1` refuses an over-sized dictionary.
        _ => ABORT,
    }
}
