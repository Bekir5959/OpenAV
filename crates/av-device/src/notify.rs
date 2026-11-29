// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `ReadDirectoryChangesW`: platform-neutral parsing of `FILE_NOTIFY_INFORMATION` buffers.
//!
//! On a network share the buffer content is ultimately produced by the remote server, so the
//! parser is bounds-checked and the names are validated ([`is_safe_relative`]) before they are
//! joined to the watched directory.

use av_core::ChangeReason;

use crate::bytes::{u32_at, utf16le_units};

/// `FILE_ACTION_ADDED`.
pub const FILE_ACTION_ADDED: u32 = 1;
/// `FILE_ACTION_REMOVED`.
pub const FILE_ACTION_REMOVED: u32 = 2;
/// `FILE_ACTION_MODIFIED`.
pub const FILE_ACTION_MODIFIED: u32 = 3;
/// `FILE_ACTION_RENAMED_OLD_NAME`.
pub const FILE_ACTION_RENAMED_OLD_NAME: u32 = 4;
/// `FILE_ACTION_RENAMED_NEW_NAME`.
pub const FILE_ACTION_RENAMED_NEW_NAME: u32 = 5;

/// Fixed part of `FILE_NOTIFY_INFORMATION` (`NextEntryOffset`, `Action`, `FileNameLength`).
const HEADER: usize = 12;

/// One `FILE_NOTIFY_INFORMATION` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyRecord {
    /// `FILE_ACTION_*`.
    pub action: u32,
    /// Path relative to the watched directory, as raw UTF-16 units (`\`-separated).
    pub name: Vec<u16>,
}

impl NotifyRecord {
    /// The relative path with unpaired surrogates replaced (for logs).
    #[must_use]
    pub fn name_lossy(&self) -> String {
        String::from_utf16_lossy(&self.name)
    }
}

/// The buffer is not a valid chain of `FILE_NOTIFY_INFORMATION` entries. The caller must treat
/// it as lost events (`ChangeReason::Overflow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyParseError {
    /// Fewer bytes remain than an entry header needs.
    Truncated,
    /// The file name is outside the buffer or has an odd byte length.
    BadName,
    /// `NextEntryOffset` is unaligned, points into the current entry or outside the buffer.
    BadOffset,
}

impl std::fmt::Display for NotifyParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated FILE_NOTIFY_INFORMATION entry",
            Self::BadName => "invalid FILE_NOTIFY_INFORMATION file name",
            Self::BadOffset => "invalid FILE_NOTIFY_INFORMATION next-entry offset",
        })
    }
}

impl std::error::Error for NotifyParseError {}

/// Iterator over the entries of a `ReadDirectoryChangesW` buffer. Stops after the first error.
/// Every step consumes at least 12 bytes, so the number of items is bounded by the buffer size.
#[derive(Debug, Clone)]
pub struct NotifyRecords<'a> {
    rest: Option<&'a [u8]>,
}

/// Iterates over the first `bytes_returned` bytes of a `ReadDirectoryChangesW` buffer. An empty
/// buffer yields nothing (the caller reports the zero-byte completion as an overflow).
#[must_use]
pub fn parse_notify_buffer(buffer: &[u8]) -> NotifyRecords<'_> {
    NotifyRecords {
        rest: (!buffer.is_empty()).then_some(buffer),
    }
}

impl<'a> NotifyRecords<'a> {
    fn parse_one(&mut self, buf: &'a [u8]) -> Result<NotifyRecord, NotifyParseError> {
        let truncated = NotifyParseError::Truncated;
        let next = usize::try_from(u32_at(buf, 0).ok_or(truncated)?)
            .map_err(|_| NotifyParseError::BadOffset)?;
        let action = u32_at(buf, 4).ok_or(truncated)?;
        let name_len = usize::try_from(u32_at(buf, 8).ok_or(truncated)?)
            .map_err(|_| NotifyParseError::BadName)?;
        if name_len % 2 != 0 {
            return Err(NotifyParseError::BadName);
        }
        let end = HEADER
            .checked_add(name_len)
            .ok_or(NotifyParseError::BadName)?;
        let name = buf.get(HEADER..end).ok_or(NotifyParseError::BadName)?;
        self.rest = if next == 0 {
            None
        } else {
            if next < end || next % 4 != 0 {
                return Err(NotifyParseError::BadOffset);
            }
            Some(buf.get(next..).ok_or(NotifyParseError::BadOffset)?)
        };
        Ok(NotifyRecord {
            action,
            name: utf16le_units(name),
        })
    }
}

impl Iterator for NotifyRecords<'_> {
    type Item = Result<NotifyRecord, NotifyParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        let buf = self.rest?;
        let item = self.parse_one(buf);
        if item.is_err() {
            self.rest = None;
        }
        Some(item)
    }
}

/// Maps a `FILE_ACTION_*` to the event the pipeline should see; `None` for removals, the old
/// name of a rename and unknown actions. There is no close notification on this path: the
/// pipeline debounces `Modified`.
#[must_use]
pub fn map_action(action: u32) -> Option<ChangeReason> {
    match action {
        FILE_ACTION_ADDED => Some(ChangeReason::Created),
        FILE_ACTION_MODIFIED => Some(ChangeReason::Modified),
        FILE_ACTION_RENAMED_NEW_NAME => Some(ChangeReason::Renamed),
        _ => None,
    }
}

/// Whether a reported name may be joined to the watched directory: non-empty, relative, and made
/// only of ordinary components — no `.`/`..`, no empty component, no drive or stream separator
/// (`:`), no NUL, `/` or other characters Win32 forbids in file names. A name that fails this
/// check did not come from a well-behaved file system; the watcher reports an overflow (rescan)
/// instead of building a path from it.
#[must_use]
pub fn is_safe_relative(name: &[u16]) -> bool {
    const FORBIDDEN: &[u8] = b"/:*?\"<>|";
    if name.is_empty() {
        return false;
    }
    name.split(|&u| u == u16::from(b'\\')).all(|component| {
        let dots_only = component.iter().all(|&u| u == u16::from(b'.'));
        !component.is_empty()
            && !dots_only
            && component
                .iter()
                .all(|&u| u >= 0x20 && !FORBIDDEN.iter().any(|&f| u16::from(f) == u))
    })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
pub(crate) mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    /// Builds a chain of entries the way the kernel lays them out (DWORD-aligned).
    pub(crate) fn buffer(entries: &[(u32, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, (action, name)) in entries.iter().enumerate() {
            let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let len = (HEADER + name.len()).next_multiple_of(4);
            let next = if i + 1 == entries.len() { 0 } else { len };
            out.extend_from_slice(&u32::try_from(next).unwrap().to_le_bytes());
            out.extend_from_slice(&action.to_le_bytes());
            out.extend_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
            out.extend_from_slice(&name);
            out.resize(out.len().next_multiple_of(4), 0);
        }
        out
    }

    fn collect(buf: &[u8]) -> Vec<Result<NotifyRecord, NotifyParseError>> {
        parse_notify_buffer(buf).collect()
    }

    #[test]
    fn parses_a_chain() {
        let buf = buffer(&[
            (FILE_ACTION_ADDED, "a.exe"),
            (FILE_ACTION_MODIFIED, "sub\\b.dll"),
            (FILE_ACTION_RENAMED_NEW_NAME, "ç"),
        ]);
        let items: Vec<_> = collect(&buf).into_iter().map(Result::unwrap).collect();
        assert_eq!(items.len(), 3);
        assert_eq!(
            (items[0].action, items[0].name_lossy()),
            (1, "a.exe".into())
        );
        assert_eq!(items[1].name, wide("sub\\b.dll"));
        assert_eq!(items[2].name_lossy(), "ç");
        assert!(collect(&[]).is_empty());
    }

    #[test]
    fn rejects_malformed_buffers() {
        use NotifyParseError::{BadName, BadOffset, Truncated};
        let good = buffer(&[(1, "abcd"), (3, "ef")]);
        assert_eq!(collect(&good[..11]), vec![Err(Truncated)]);

        let patch = |off: usize, v: u32| {
            let mut b = good.clone();
            b[off..off + 4].copy_from_slice(&v.to_le_bytes());
            collect(&b)
        };
        // Name length: odd, past the buffer, huge.
        assert_eq!(patch(8, 3), vec![Err(BadName)]);
        assert_eq!(patch(8, 4000), vec![Err(BadName)]);
        assert_eq!(patch(8, u32::MAX - 1), vec![Err(BadName)]);
        // Next offset: into this entry, unaligned, past the buffer; self-loop is "into this entry".
        for next in [4, 12, 18, 22, 4096, u32::MAX] {
            assert_eq!(patch(0, next)[..], [Err(BadOffset)], "{next}");
        }
        // An offset that lands exactly at the end: the second entry is truncated.
        let end = u32::try_from(good.len()).unwrap();
        let items = patch(0, end);
        assert_eq!(items.len(), 2);
        assert!(items[0].is_ok());
        assert_eq!(items[1], Err(Truncated));
    }

    #[test]
    fn action_mapping() {
        assert_eq!(map_action(FILE_ACTION_ADDED), Some(ChangeReason::Created));
        assert_eq!(
            map_action(FILE_ACTION_MODIFIED),
            Some(ChangeReason::Modified)
        );
        assert_eq!(
            map_action(FILE_ACTION_RENAMED_NEW_NAME),
            Some(ChangeReason::Renamed)
        );
        for a in [
            0,
            FILE_ACTION_REMOVED,
            FILE_ACTION_RENAMED_OLD_NAME,
            6,
            u32::MAX,
        ] {
            assert_eq!(map_action(a), None);
        }
    }

    #[test]
    fn relative_name_validation() {
        for ok in [
            "a",
            "a.exe",
            "dir\\sub\\file.txt",
            "..a",
            "a..b",
            "a b",
            "ünï",
        ] {
            assert!(is_safe_relative(&wide(ok)), "{ok}");
        }
        for bad in [
            "",
            "..",
            ".",
            "...",
            "a\\..\\b",
            "..\\..\\Windows\\x",
            "\\abs",
            "a\\",
            "a\\\\b",
            "C:\\x",
            "file:stream",
            "a/b",
            "a\0b",
            "a\nb",
            "a*",
            "\\\\server\\share",
        ] {
            assert!(!is_safe_relative(&wide(bad)), "{bad:?}");
        }
        // Lone surrogates are legal in NTFS names and are kept.
        assert!(is_safe_relative(&[0xD800, u16::from(b'a')]));
    }
}
