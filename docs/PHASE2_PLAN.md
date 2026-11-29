# Phase 2 Plan — Quarantine and restore (encrypted, handle-based, junction-safe)

> **Status (2026-11-28): implemented.** All §2.3 attack tests pass on Linux with real symlinks
> (link to protected file, linked ancestor, swap between scan and quarantine incl. hard link,
> linked restore destination, replaced store root, tampered items, no-overwrite). Windows
> equivalents (junctions, DPAPI, POSIX delete) pass on the Windows CI runner (update 2026-11-29). CLI:
> `av-cli quarantine add|list|restore|purge|audit`. Decisions D-38, D-39.

> Acceptance criterion (`docs/PROJECT_BRIEF.md` §8): the junction attack test fails (i.e. we are
> protected). Threat model: Aikido-style weaponization (T-12, T-13, T-16, §2.5), TOCTOU (T-47).
> Constraint: Rust only.

## 1. Scope

| In | Out (later) |
|---|---|
| `av-fs` safe primitives (Windows + Unix): no-follow open, file identity, verified delete/rename by handle, safe directory handles, create-new inside a verified directory | NT-native `NtCreateFile` + `OBJ_DONT_REPARSE` everywhere (Redirection Guard, service ACLs — Phase 9) |
| `av-quarantine`: encrypted store (XChaCha20-Poly1305), metadata, `quarantine` / `restore` / `list` / `purge`, integrity verification | Automatic quarantine from real-time protection (Phase 3+), service-owned store ACLs (Phase 9) |
| `av-cli quarantine add|list|restore|purge` (explicit user action; passive scan never deletes) | UI |
| Junction/symlink attack tests on Unix (symlinks) and Windows (`#[cfg(windows)]`, junctions) | |

## 2. Design

### 2.1 `av-fs` (contract)

```rust
pub struct FileId { pub volume: u64, pub index: u128 }        // dev+inode / volume serial + 128-bit file id
pub struct SafeDir { /* open directory handle, verified not a reparse point/symlink */ }
pub struct SafeFile { /* open file handle + FileId + path it was opened as */ }
pub enum OpenError { ReparsePoint, NotRegular, PathMismatch, Io(io::Error) }

pub fn open_dir_no_follow(path: &Path) -> Result<SafeDir, OpenError>;   // every component checked
pub fn open_file_no_follow(path: &Path, write: bool) -> Result<SafeFile, OpenError>;
impl SafeDir {
    pub fn create_new(&self, name: &OsStr) -> io::Result<SafeFile>;      // O_EXCL / CREATE_NEW, no follow
    pub fn open_child(&self, name: &OsStr, write: bool) -> Result<SafeFile, OpenError>;
    pub fn remove_child_if_same(&self, name: &OsStr, expect: &FileId) -> Result<(), OpenError>;
}
impl SafeFile {
    pub fn id(&self) -> FileId;
    pub fn file(&self) -> &File;
    pub fn delete(self) -> Result<(), OpenError>;   // Windows: FileDispositionInfoEx (POSIX semantics) on the handle
}
pub fn file_id(file: &File) -> io::Result<FileId>;
```

Rules: a path is opened component by component without following symlinks/junctions/mount-point
reparse points (Unix: `openat` + `O_NOFOLLOW|O_DIRECTORY`, Linux `openat2(RESOLVE_NO_SYMLINKS)`
when available; Windows: `CreateFileW` with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`,
reject `FILE_ATTRIBUTE_REPARSE_POINT`, then verify `GetFinalPathNameByHandleW` equals the expected
normalized path). Deletes and renames operate on handles/verified directory handles; before a
destructive action the file id is re-checked.

### 2.2 `av-quarantine`

- Store layout: `<root>/store.key` (32-byte random key, created 0600; Windows: ACL in Phase 9),
  `<root>/<id>.q` per item: header `AVQ1` + version + 24-byte nonce + ciphertext of
  `{ metadata JSON length, metadata JSON, file bytes }` with XChaCha20-Poly1305 (AEAD, so tampering
  is detected). Encryption defangs the sample (cannot be executed or re-detected by other scanners);
  it is not secrecy against an admin.
- `id` = random 128-bit hex. Metadata: original path (as bytes/UTF-16 lossless), size, SHA-256, file
  id, timestamps, verdict + reasons from the scan report, quarantine time, tool version.
- `quarantine(path, expected_sha256: Option<..>, reason)`: open no-follow (write access), verify it
  is a regular file and (if given) that its SHA-256 matches what was scanned (TOCTOU), read through
  the handle, write `<id>.q` via `create_new` + fsync, re-read and verify, then delete the original
  **by handle**. If deletion fails, the item stays quarantined but the result says "original still
  present" (never silent).
- `restore(id, to: Option<&Path>)`: decrypt + verify SHA-256; destination parent opened with
  `open_dir_no_follow`; file created with `create_new` (never overwrites); refuse if the destination
  exists. Only the owner of the store (CLI user now, admin/service later) can restore.
- Size limits: refuse files above a configurable limit (default 512 MiB); bounded memory streaming
  is a later improvement (documented).
- Never-touch list hook: refuse to quarantine files under `%SystemRoot%` / `C:\Windows` and
  catalog-signed Microsoft files unless `force` (Phase 2: path-based check; signature check reused
  from `av-sig` by the CLI).

### 2.3 Tests (acceptance)
1. Quarantine + restore round trip (bytes and metadata identical).
2. **Symlink/junction attacks** (must all be refused, target untouched):
   - the file to quarantine is a symlink to a "protected" file outside the test dir;
   - a parent directory of the path is a symlink/junction to a protected directory;
   - the file is swapped for a symlink between scan and quarantine (SHA-256/file-id mismatch);
   - restore destination's parent is a symlink to a protected directory;
   - the quarantine store root itself is replaced by a symlink.
3. Tampered `.q` file → restore fails with an integrity error.
4. Restore never overwrites an existing file.
5. Fuzz target for the `.q` parser (`quarantine_parse`).
