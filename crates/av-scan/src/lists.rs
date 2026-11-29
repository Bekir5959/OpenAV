// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Shared validation for the TOML list files of the fuzzy-hash family list
//! ([`crate::fuzzy::FamilyList`]) and the icon reference set ([`crate::icon::IconReferences`])
//! (D-75, D-78). Both are hostile input: the byte cap is checked before parsing, unknown keys are
//! rejected by the callers' `deny_unknown_fields`, text fields are bounded and free of control
//! and bidirectional-formatting characters, and every error message is sanitized and bounded.

use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

/// Longest free-text field of a list entry, in characters.
pub const MAX_LIST_FIELD_CHARS: usize = 256;
/// Longest entry id, in characters.
const MAX_ID_CHARS: usize = 64;
/// Longest error message kept, in characters.
const MAX_MESSAGE_CHARS: usize = 512;

/// Why a list file was rejected. The whole list is rejected on the first problem: a partially
/// loaded list would silently weaken detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListError {
    /// 1-based index of the offending entry, if the problem is in one.
    pub entry: Option<usize>,
    /// What is wrong (sanitized: no control or bidi characters, bounded).
    pub message: String,
}

impl ListError {
    /// A problem of the file as a whole.
    pub(crate) fn file(message: impl AsRef<str>) -> Self {
        Self {
            entry: None,
            message: sanitize(message.as_ref()),
        }
    }

    /// A problem of the entry at 0-based `index`.
    pub(crate) fn entry(index: usize, message: impl AsRef<str>) -> Self {
        Self {
            entry: Some(index.saturating_add(1)),
            message: sanitize(message.as_ref()),
        }
    }
}

impl std::fmt::Display for ListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.entry {
            Some(i) => write!(f, "entry {i}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for ListError {}

/// In-process identity of a validated list (D-86): SHA-256 over `tag`, the entry count and the
/// `Debug` rendering of every entry in list order, each length-prefixed. The rendering covers
/// every field (a field added later is covered automatically); it is only compared within one
/// process (verdict caches), never stored, so it does not depend on `Debug` staying the same
/// across compiler versions.
pub(crate) fn fingerprint<T: std::fmt::Debug>(tag: &str, entries: &[T]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update([0]);
    h.update((entries.len() as u64).to_le_bytes());
    for entry in entries {
        let text = format!("{entry:?}");
        h.update((text.len() as u64).to_le_bytes());
        h.update(text.as_bytes());
    }
    h.finalize().into()
}

/// Control, bidirectional-formatting and zero-width characters that must never reach a report.
fn is_format_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Bounded copy of `text` with every control or formatting character replaced by U+FFFD.
pub(crate) fn sanitize(text: &str) -> String {
    text.chars()
        .take(MAX_MESSAGE_CHARS)
        .map(|c| if is_format_char(c) { '\u{FFFD}' } else { c })
        .collect()
}

/// Parses `text` as TOML into `T` after checking the byte cap. Errors name the line.
pub(crate) fn parse_toml<T: DeserializeOwned>(
    text: &str,
    max_bytes: usize,
) -> Result<T, ListError> {
    if text.len() > max_bytes {
        return Err(ListError::file(format!("larger than {max_bytes} bytes")));
    }
    toml::from_str(text).map_err(|e| {
        let line = e.span().map(|span| {
            text.get(..span.start)
                .map_or(0, |before| before.bytes().filter(|&b| b == b'\n').count())
                .saturating_add(1)
        });
        ListError::file(match line {
            Some(line) => format!("line {line}: {}", e.message()),
            None => e.message().to_owned(),
        })
    })
}

/// A mandatory text field: at most [`MAX_LIST_FIELD_CHARS`] characters, no control or
/// formatting characters, not blank.
pub(crate) fn text(name: &str, value: String) -> Result<String, String> {
    let value = optional_text(name, Some(value))?.unwrap_or_default();
    if value.trim().is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    Ok(value)
}

/// An optional text field with the rules of [`text`] (blank is allowed).
pub(crate) fn optional_text(name: &str, value: Option<String>) -> Result<Option<String>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.chars().count() > MAX_LIST_FIELD_CHARS {
        return Err(format!(
            "{name} is longer than {MAX_LIST_FIELD_CHARS} characters"
        ));
    }
    if value.chars().any(is_format_char) {
        return Err(format!(
            "{name} contains control or bidirectional formatting characters"
        ));
    }
    Ok(Some(value))
}

/// An entry id: 1–64 characters of `A-Z a-z 0-9 - _ .`.
pub(crate) fn id(value: String) -> Result<String, String> {
    let ok = !value.is_empty()
        && value.chars().count() <= MAX_ID_CHARS
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok {
        Ok(value)
    } else {
        Err(format!(
            "id must be 1-{MAX_ID_CHARS} characters of A-Z, a-z, 0-9, '-', '_', '.'"
        ))
    }
}

/// An optional `YYYY-MM-DD` date, kept as text after validation.
pub(crate) fn optional_date(name: &str, value: Option<String>) -> Result<Option<String>, String> {
    value
        .map(|v| {
            av_sig::Date::parse(&v)
                .map(|_| v)
                .ok_or_else(|| format!("{name} must be a date YYYY-MM-DD"))
        })
        .transpose()
}

/// The first duplicate among `keys` (in list order): `(index of the later entry, key)`.
pub(crate) fn first_duplicate<'a>(keys: impl Iterator<Item = &'a str>) -> Option<(usize, &'a str)> {
    let mut seen = std::collections::HashSet::new();
    keys.enumerate().find(|(_, k)| !seen.insert(*k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_rules() {
        assert!(text("x", "fine".into()).is_ok());
        assert!(text("x", "  ".into()).is_err());
        assert!(text("x", "a\u{202e}b".into()).is_err());
        assert!(text("x", "a\nb".into()).is_err());
        assert!(text("x", "y".repeat(MAX_LIST_FIELD_CHARS + 1)).is_err());
        assert!(optional_text("x", Some(String::new())).unwrap() == Some(String::new()));
        assert!(id("F-0001".into()).is_ok());
        assert!(id("F 1".into()).is_err());
        assert!(id(String::new()).is_err());
        assert!(optional_date("added", Some("2026-02-30".into())).is_err());
        assert_eq!(
            optional_date("added", Some("2026-11-29".into())).unwrap(),
            Some("2026-11-29".into())
        );
        assert_eq!(first_duplicate(["a", "b", "a"].into_iter()), Some((2, "a")));
        assert_eq!(sanitize("a\u{202e}\n"), "a\u{FFFD}\u{FFFD}");
    }
}
