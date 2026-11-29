// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! NTFS/ReFS USN change journal: platform-neutral record parsing and reason mapping.
//!
//! The Windows reader (`win::usn_sensor`) hands the raw output of `FSCTL_READ_USN_JOURNAL` to
//! [`parse_read_output`]. The buffer comes from the kernel, but the volume behind it may be a
//! hostile image (USB stick, mounted VHD), so every offset and length is bounds-checked and the
//! parser never trusts a record's own idea of its size beyond the buffer.

use av_core::ChangeReason;

use crate::bytes::{i64_at, u16_at, u32_at, u64_at, u128_at, utf16le_units};

/// `USN_REASON_DATA_OVERWRITE`.
pub const USN_REASON_DATA_OVERWRITE: u32 = 0x0000_0001;
/// `USN_REASON_DATA_EXTEND`.
pub const USN_REASON_DATA_EXTEND: u32 = 0x0000_0002;
/// `USN_REASON_DATA_TRUNCATION`.
pub const USN_REASON_DATA_TRUNCATION: u32 = 0x0000_0004;
/// `USN_REASON_NAMED_DATA_OVERWRITE` (alternate data stream content).
pub const USN_REASON_NAMED_DATA_OVERWRITE: u32 = 0x0000_0010;
/// `USN_REASON_NAMED_DATA_EXTEND`.
pub const USN_REASON_NAMED_DATA_EXTEND: u32 = 0x0000_0020;
/// `USN_REASON_NAMED_DATA_TRUNCATION`.
pub const USN_REASON_NAMED_DATA_TRUNCATION: u32 = 0x0000_0040;
/// `USN_REASON_FILE_CREATE`.
pub const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
/// `USN_REASON_FILE_DELETE`.
pub const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
/// `USN_REASON_RENAME_OLD_NAME`.
pub const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
/// `USN_REASON_RENAME_NEW_NAME`.
pub const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;
/// `USN_REASON_HARD_LINK_CHANGE`.
pub const USN_REASON_HARD_LINK_CHANGE: u32 = 0x0001_0000;
/// `USN_REASON_STREAM_CHANGE` (a named stream was added, removed or renamed).
pub const USN_REASON_STREAM_CHANGE: u32 = 0x0020_0000;
/// `USN_REASON_CLOSE`.
pub const USN_REASON_CLOSE: u32 = 0x8000_0000;

/// Content of the file (default or named stream) changed, or the file is new.
const CONTENT_REASONS: u32 = USN_REASON_FILE_CREATE
    | USN_REASON_DATA_OVERWRITE
    | USN_REASON_DATA_EXTEND
    | USN_REASON_DATA_TRUNCATION
    | USN_REASON_NAMED_DATA_OVERWRITE
    | USN_REASON_NAMED_DATA_EXTEND
    | USN_REASON_NAMED_DATA_TRUNCATION;
/// The file became reachable under a new name.
const NAME_REASONS: u32 = USN_REASON_RENAME_NEW_NAME | USN_REASON_HARD_LINK_CHANGE;

/// The `ReasonMask` the reader asks the journal for: everything [`map_reason`] can turn into an
/// event.
pub const INTERESTING_REASONS: u32 =
    CONTENT_REASONS | NAME_REASONS | USN_REASON_STREAM_CHANGE | USN_REASON_CLOSE;

/// `FILE_ATTRIBUTE_DIRECTORY`.
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

/// Fixed part of `USN_RECORD_V2` (the file name follows).
const V2_HEADER: usize = 60;
/// Fixed part of `USN_RECORD_V3`.
const V3_HEADER: usize = 76;
/// `USN_RECORD_COMMON_HEADER`: record length + major/minor version.
const COMMON_HEADER: usize = 8;

/// One `USN_RECORD_V2` / `USN_RECORD_V3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnRecord {
    /// Record major version (2 or 3).
    pub major: u16,
    /// File reference number (V2: 64-bit, zero-extended; V3: 128-bit `FILE_ID_128`).
    pub file: u128,
    /// Parent directory reference number.
    pub parent: u128,
    /// USN of this record.
    pub usn: i64,
    /// Timestamp (FILETIME, 100 ns since 1601-01-01 UTC).
    pub timestamp: i64,
    /// `USN_REASON_*` bit mask accumulated since the file was opened.
    pub reason: u32,
    /// `USN_SOURCE_*` flags.
    pub source_info: u32,
    /// `FILE_ATTRIBUTE_*` of the file.
    pub attributes: u32,
    /// File name (final component only) as raw UTF-16 units. **A hint**: never used to open the
    /// file; paths are resolved from [`UsnRecord::file`].
    pub name: Vec<u16>,
}

impl UsnRecord {
    /// The file name with unpaired surrogates replaced (for logs).
    #[must_use]
    pub fn name_lossy(&self) -> String {
        String::from_utf16_lossy(&self.name)
    }

    /// Whether the record describes a directory.
    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.attributes & FILE_ATTRIBUTE_DIRECTORY != 0
    }
}

/// One step of the record iterator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsnItem {
    /// A V2 or V3 record.
    Record(UsnRecord),
    /// A well-framed record of another major version (e.g. V4 range-tracking records) that was
    /// stepped over.
    Skipped {
        /// Its major version.
        major: u16,
    },
}

/// The buffer is not a valid sequence of USN records. The caller must treat the rest of the
/// buffer as lost events (`ChangeReason::Overflow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsnParseError {
    /// Fewer bytes remain than a record header needs.
    Truncated,
    /// The record length is smaller than its header, not 8-byte aligned or larger than the rest
    /// of the buffer.
    BadLength,
    /// The file name lies outside the record or has an odd byte length.
    BadName,
}

impl std::fmt::Display for UsnParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated USN record",
            Self::BadLength => "invalid USN record length",
            Self::BadName => "invalid USN record file name",
        })
    }
}

impl std::error::Error for UsnParseError {}

/// Iterator over the records of a USN buffer. Stops after the first error.
#[derive(Debug, Clone)]
pub struct UsnRecords<'a> {
    rest: &'a [u8],
}

impl<'a> UsnRecords<'a> {
    /// Iterates over a buffer that starts directly with a record (no leading USN).
    #[must_use]
    pub fn new(records: &'a [u8]) -> Self {
        Self { rest: records }
    }

    fn parse_one(&mut self) -> Result<UsnItem, UsnParseError> {
        let buf = self.rest;
        let len = u32_at(buf, 0).ok_or(UsnParseError::Truncated)?;
        let major = u16_at(buf, 4).ok_or(UsnParseError::Truncated)?;
        let len = usize::try_from(len).map_err(|_| UsnParseError::BadLength)?;
        if len < COMMON_HEADER || len % 8 != 0 {
            return Err(UsnParseError::BadLength);
        }
        let record = buf.get(..len).ok_or(UsnParseError::BadLength)?;
        // The record is well framed: advance past it whatever its content turns out to be.
        self.rest = buf.get(len..).unwrap_or_default();

        let (header, name_field) = match major {
            2 => (V2_HEADER, 56),
            3 => (V3_HEADER, 72),
            _ => return Ok(UsnItem::Skipped { major }),
        };
        if record.len() < header {
            return Err(UsnParseError::BadLength);
        }
        let bad = UsnParseError::BadLength;
        let (file, parent, at): (u128, u128, usize) = if major == 2 {
            (
                u128::from(u64_at(record, 8).ok_or(bad)?),
                u128::from(u64_at(record, 16).ok_or(bad)?),
                24,
            )
        } else {
            (
                u128_at(record, 8).ok_or(bad)?,
                u128_at(record, 24).ok_or(bad)?,
                40,
            )
        };
        // `at` is 24 or 40 and the header length was checked, so these offsets cannot overflow.
        let field = |off: usize| at.saturating_add(off);
        let name_len = usize::from(u16_at(record, name_field).ok_or(bad)?);
        let name_off = usize::from(u16_at(record, name_field.saturating_add(2)).ok_or(bad)?);
        if name_len % 2 != 0 || name_off < header {
            return Err(UsnParseError::BadName);
        }
        let name = name_off
            .checked_add(name_len)
            .and_then(|end| record.get(name_off..end))
            .ok_or(UsnParseError::BadName)?;
        Ok(UsnItem::Record(UsnRecord {
            major,
            file,
            parent,
            usn: i64_at(record, field(0)).ok_or(bad)?,
            timestamp: i64_at(record, field(8)).ok_or(bad)?,
            reason: u32_at(record, field(16)).ok_or(bad)?,
            source_info: u32_at(record, field(20)).ok_or(bad)?,
            attributes: u32_at(record, field(28)).ok_or(bad)?,
            name: utf16le_units(name),
        }))
    }
}

impl Iterator for UsnRecords<'_> {
    type Item = Result<UsnItem, UsnParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let item = self.parse_one();
        if item.is_err() {
            // Fuse: nothing after a framing error can be trusted.
            self.rest = &[];
        }
        Some(item)
    }
}

/// Splits the output buffer of `FSCTL_READ_USN_JOURNAL` into the next USN to read from (the
/// leading 8 bytes) and the records. `None` when the buffer is shorter than 8 bytes.
#[must_use]
pub fn parse_read_output(output: &[u8]) -> Option<(i64, UsnRecords<'_>)> {
    let next = i64_at(output, 0)?;
    Some((next, UsnRecords::new(output.get(8..)?)))
}

/// `USN_JOURNAL_DATA_V0` (output of `FSCTL_QUERY_USN_JOURNAL`), the fields the reader needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalData {
    /// Identifier of this journal instance; changes when the journal is deleted and recreated
    /// (`docs/THREAT_MODEL.md` T-38).
    pub journal_id: u64,
    /// Oldest USN still in the journal.
    pub first_usn: i64,
    /// USN the next record will get.
    pub next_usn: i64,
}

/// A position in a specific journal instance. Returned by the sensor when it stops; persist it
/// and pass it back to continue without a gap. The pipeline's verdict cache is only valid for
/// the `journal_id` it was built under (T-38).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct UsnCursor {
    /// `UsnJournalID` the position belongs to.
    pub journal_id: u64,
    /// USN to read from next.
    pub next_usn: i64,
}

/// Parses `USN_JOURNAL_DATA_V0` (V1/V2 only append fields). `None` when the buffer is too short.
#[must_use]
pub fn parse_journal_data(output: &[u8]) -> Option<JournalData> {
    Some(JournalData {
        journal_id: u64_at(output, 0)?,
        first_usn: i64_at(output, 8)?,
        next_usn: i64_at(output, 16)?,
    })
}

/// Maps a `USN_REASON_*` mask to the single [`ChangeReason`] the pipeline should see, or `None`
/// when the record is not interesting (deleted file, attribute-only change, the old-name half of
/// a rename).
///
/// A record with `USN_REASON_CLOSE` summarises everything that happened while the file was open:
/// it maps to `Closed` when content changed (the moment to scan), otherwise to the name/stream
/// change it carries. Records without `CLOSE` are the early, possibly repeating notifications.
#[must_use]
pub fn map_reason(reason: u32) -> Option<ChangeReason> {
    if reason & USN_REASON_FILE_DELETE != 0 {
        return None;
    }
    let content = reason & CONTENT_REASONS != 0;
    let renamed = reason & NAME_REASONS != 0;
    let stream = reason & USN_REASON_STREAM_CHANGE != 0;
    if reason & USN_REASON_CLOSE != 0 {
        return if content {
            Some(ChangeReason::Closed)
        } else if renamed {
            Some(ChangeReason::Renamed)
        } else if stream {
            Some(ChangeReason::StreamChanged)
        } else {
            None
        };
    }
    if reason & USN_REASON_FILE_CREATE != 0 {
        Some(ChangeReason::Created)
    } else if renamed {
        Some(ChangeReason::Renamed)
    } else if content {
        Some(ChangeReason::Modified)
    } else if stream {
        Some(ChangeReason::StreamChanged)
    } else {
        None
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
pub(crate) mod tests {
    use super::*;

    /// Builds a V2 or V3 record; `pad` extra bytes keep the 8-byte alignment.
    pub(crate) fn record(major: u16, file: u128, reason: u32, attrs: u32, name: &str) -> Vec<u8> {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let header = if major == 2 { V2_HEADER } else { V3_HEADER };
        let len = (header + name.len()).next_multiple_of(8);
        let mut r = Vec::new();
        r.extend_from_slice(&u32::try_from(len).unwrap().to_le_bytes());
        r.extend_from_slice(&major.to_le_bytes());
        r.extend_from_slice(&0u16.to_le_bytes());
        if major == 2 {
            r.extend_from_slice(&u64::try_from(file).unwrap().to_le_bytes());
            r.extend_from_slice(&5u64.to_le_bytes());
        } else {
            r.extend_from_slice(&file.to_le_bytes());
            r.extend_from_slice(&5u128.to_le_bytes());
        }
        r.extend_from_slice(&1234i64.to_le_bytes()); // Usn
        r.extend_from_slice(&99i64.to_le_bytes()); // TimeStamp
        r.extend_from_slice(&reason.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes()); // SourceInfo
        r.extend_from_slice(&0u32.to_le_bytes()); // SecurityId
        r.extend_from_slice(&attrs.to_le_bytes());
        r.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
        r.extend_from_slice(&u16::try_from(header).unwrap().to_le_bytes());
        assert_eq!(r.len(), header);
        r.extend_from_slice(&name);
        r.resize(len, 0);
        r
    }

    fn v4_record() -> Vec<u8> {
        let mut r = vec![0u8; 80];
        r[..4].copy_from_slice(&80u32.to_le_bytes());
        r[4..6].copy_from_slice(&4u16.to_le_bytes());
        r
    }

    fn collect(buf: &[u8]) -> Vec<Result<UsnItem, UsnParseError>> {
        UsnRecords::new(buf).collect()
    }

    #[test]
    fn parses_v2_and_v3_and_skips_v4() {
        let mut out = 777i64.to_le_bytes().to_vec();
        out.extend(record(
            2,
            0x0001_0000_0000_002a,
            USN_REASON_CLOSE,
            0x20,
            "a.exe",
        ));
        out.extend(v4_record());
        out.extend(record(
            3,
            u128::MAX - 1,
            USN_REASON_FILE_CREATE,
            0x10,
            "dïr",
        ));

        let (next, records) = parse_read_output(&out).unwrap();
        assert_eq!(next, 777);
        let items: Vec<_> = records.map(Result::unwrap).collect();
        assert_eq!(items.len(), 3);
        let UsnItem::Record(a) = &items[0] else {
            panic!("expected a record")
        };
        assert_eq!(
            (a.major, a.file, a.parent, a.usn, a.timestamp),
            (2, 0x0001_0000_0000_002a, 5, 1234, 99)
        );
        assert_eq!((a.reason, a.attributes), (USN_REASON_CLOSE, 0x20));
        assert_eq!(a.name_lossy(), "a.exe");
        assert!(!a.is_directory());
        assert_eq!(items[1], UsnItem::Skipped { major: 4 });
        let UsnItem::Record(c) = &items[2] else {
            panic!("expected a record")
        };
        assert_eq!(
            (c.major, c.file, c.name_lossy()),
            (3, u128::MAX - 1, "dïr".into())
        );
        assert!(c.is_directory());
    }

    #[test]
    fn empty_and_short_buffers() {
        assert!(parse_read_output(&[0; 7]).is_none());
        let five = 5i64.to_le_bytes();
        let (next, mut records) = parse_read_output(&five).unwrap();
        assert_eq!(next, 5);
        assert!(records.next().is_none());
        assert_eq!(collect(&[1, 2, 3]), vec![Err(UsnParseError::Truncated)]);
    }

    #[test]
    fn rejects_bad_lengths_and_stops() {
        let good = record(2, 1, USN_REASON_CLOSE, 0, "x");
        for bad_len in [0u32, 4, 7, 12, 61, 4096, u32::MAX] {
            let mut buf = good.clone();
            buf[..4].copy_from_slice(&bad_len.to_le_bytes());
            buf.extend(&good);
            assert_eq!(
                collect(&buf),
                vec![Err(UsnParseError::BadLength)],
                "{bad_len}"
            );
        }
        // A V2 record whose length is shorter than the V2 header.
        let mut short = good.clone();
        short[..4].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(collect(&short[..16]), vec![Err(UsnParseError::BadLength)]);
    }

    #[test]
    fn rejects_names_outside_the_record() {
        let good = record(3, 1, USN_REASON_CLOSE, 0, "name.txt");
        // (FileNameLength, FileNameOffset)
        for (len, off) in [
            (1u16, 76u16),
            (2, 0),
            (2, 75),
            (400, 76),
            (2, u16::MAX),
            (u16::MAX - 1, 76),
        ] {
            let mut buf = good.clone();
            buf[72..74].copy_from_slice(&len.to_le_bytes());
            buf[74..76].copy_from_slice(&off.to_le_bytes());
            assert_eq!(
                collect(&buf),
                vec![Err(UsnParseError::BadName)],
                "{len} {off}"
            );
        }
        // An empty name at the very end of the record is fine.
        let mut buf = good.clone();
        buf[72..74].copy_from_slice(&0u16.to_le_bytes());
        let end = u16::try_from(buf.len()).unwrap();
        buf[74..76].copy_from_slice(&end.to_le_bytes());
        assert!(matches!(collect(&buf)[..], [Ok(UsnItem::Record(ref r))] if r.name.is_empty()));
    }

    #[test]
    fn keeps_unpaired_surrogates_in_names() {
        let mut buf = record(2, 1, USN_REASON_CLOSE, 0, "ab");
        buf[60..62].copy_from_slice(&0xD800u16.to_le_bytes());
        let items = collect(&buf);
        let Ok(UsnItem::Record(r)) = &items[0] else {
            panic!("expected a record")
        };
        assert_eq!(r.name, vec![0xD800, u16::from(b'b')]);
        assert_eq!(r.name_lossy(), "\u{fffd}b");
    }

    #[test]
    fn journal_data() {
        let mut out = Vec::new();
        out.extend_from_slice(&0xABCDu64.to_le_bytes());
        out.extend_from_slice(&10i64.to_le_bytes());
        out.extend_from_slice(&20i64.to_le_bytes());
        assert_eq!(parse_journal_data(&out[..23]), None);
        assert_eq!(
            parse_journal_data(&out),
            Some(JournalData {
                journal_id: 0xABCD,
                first_usn: 10,
                next_usn: 20
            })
        );
    }

    #[test]
    fn reason_mapping() {
        use ChangeReason::{Closed, Created, Modified, Renamed, StreamChanged};
        let close = USN_REASON_CLOSE;
        for (reason, expected) in [
            (USN_REASON_FILE_CREATE, Some(Created)),
            (
                USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND,
                Some(Created),
            ),
            (USN_REASON_DATA_EXTEND, Some(Modified)),
            (USN_REASON_DATA_OVERWRITE, Some(Modified)),
            (USN_REASON_DATA_TRUNCATION, Some(Modified)),
            (USN_REASON_NAMED_DATA_EXTEND, Some(Modified)),
            (USN_REASON_RENAME_NEW_NAME, Some(Renamed)),
            (USN_REASON_HARD_LINK_CHANGE, Some(Renamed)),
            (USN_REASON_STREAM_CHANGE, Some(StreamChanged)),
            (
                close | USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND,
                Some(Closed),
            ),
            (close | USN_REASON_DATA_OVERWRITE, Some(Closed)),
            (
                close | USN_REASON_NAMED_DATA_EXTEND | USN_REASON_STREAM_CHANGE,
                Some(Closed),
            ),
            (close | USN_REASON_RENAME_NEW_NAME, Some(Renamed)),
            (close | USN_REASON_STREAM_CHANGE, Some(StreamChanged)),
            // Not interesting.
            (close, None),
            (0, None),
            (USN_REASON_RENAME_OLD_NAME, None),
            (0x0000_8000, None), // BASIC_INFO_CHANGE
            (
                close | USN_REASON_FILE_DELETE | USN_REASON_DATA_EXTEND,
                None,
            ),
            (USN_REASON_FILE_DELETE, None),
        ] {
            assert_eq!(map_reason(reason), expected, "{reason:#x}");
        }
        // Everything that maps to an event is requested from the journal.
        for bit in 0..32 {
            let reason = 1u32 << bit;
            if map_reason(reason).is_some() {
                assert_ne!(reason & INTERESTING_REASONS, 0, "{reason:#x}");
            }
        }
    }
}
