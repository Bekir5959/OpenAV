// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded, lenient deserialization helpers for sandbox reports (D-184, T-236).
//!
//! A CAPE report is large, version-dependent and — if the sandbox or the network path is
//! compromised — hostile. These helpers keep the parse bounded and tolerant:
//!
//! - [`Capped<T, N>`] keeps the first `N` elements of a JSON array and skips the rest without
//!   storing them (counting them), and skips elements that do not have the expected shape
//!   (counting those too); anything that is not an array becomes an empty list.
//! - [`LStr`] accepts a string (control characters replaced, truncated), a number (formatted) or
//!   anything else (ignored → `None`).
//! - [`LNum`] accepts a finite number or a numeric string; anything else → `None`.
//!
//! Recursion depth is bounded by serde_json's own limit (128); the body size by the caller.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// Longest string kept from a report.
pub const MAX_TEXT: usize = 256;

/// Replaces control and bidi-override characters and truncates to [`MAX_TEXT`] bytes.
#[must_use]
pub fn clean_text(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let c = if c.is_control()
            || ('\u{202a}'..='\u{202e}').contains(&c)
            || ('\u{2066}'..='\u{2069}').contains(&c)
        {
            '?'
        } else {
            c
        };
        if out.len().saturating_add(c.len_utf8()) > MAX_TEXT {
            break;
        }
        out.push(c);
    }
    out
}

/// The first `N` well-formed elements of an array, plus counts of the rest.
#[derive(Debug, Clone, PartialEq)]
pub struct Capped<T, const N: usize> {
    /// Kept elements (at most `N`).
    pub items: Vec<T>,
    /// Elements in the array (kept, skipped and malformed).
    pub total: u64,
    /// Elements that did not have the expected shape.
    pub invalid: u64,
}

impl<T, const N: usize> Default for Capped<T, N> {
    fn default() -> Self {
        Self {
            items: Vec::new(),
            total: 0,
            invalid: 0,
        }
    }
}

impl<T, const N: usize> Capped<T, N> {
    /// Whether elements were dropped (over the cap or malformed).
    #[must_use]
    pub fn truncated(&self) -> bool {
        self.invalid > 0 || self.total > u64::try_from(self.items.len()).unwrap_or(u64::MAX)
    }
}

struct CappedVisitor<T, const N: usize>(PhantomData<T>);

impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for CappedVisitor<T, N> {
    type Value = Capped<T, N>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value (arrays are kept)")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Capped::default();
        loop {
            if out.items.len() < N {
                let Some(value) = seq.next_element::<serde_json::Value>()? else {
                    break;
                };
                out.total = out.total.saturating_add(1);
                match T::deserialize(value) {
                    Ok(item) => out.items.push(item),
                    Err(_) => out.invalid = out.invalid.saturating_add(1),
                }
            } else {
                if seq.next_element::<IgnoredAny>()?.is_none() {
                    break;
                }
                out.total = out.total.saturating_add(1);
            }
        }
        Ok(out)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Capped::default())
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(Capped::default())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(Capped::default())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(Capped::default())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Capped::default())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(Capped::default())
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Capped::default())
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(Capped::default())
    }
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for Capped<T, N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(CappedVisitor::<T, N>(PhantomData))
    }
}

/// A lenient, cleaned string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LStr(pub Option<String>);

impl LStr {
    /// The cleaned text, if any (empty strings count as none).
    #[must_use]
    pub fn get(&self) -> Option<&str> {
        self.0.as_deref().filter(|s| !s.is_empty())
    }
}

struct LStrVisitor;

impl<'de> Visitor<'de> for LStrVisitor {
    type Value = LStr;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<LStr, E> {
        Ok(LStr(Some(clean_text(v))))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<LStr, E> {
        Ok(LStr(Some(v.to_string())))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<LStr, E> {
        Ok(LStr(Some(v.to_string())))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<LStr, E> {
        Ok(LStr(Some(v.to_string())))
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<LStr, E> {
        Ok(LStr(None))
    }
    fn visit_unit<E: de::Error>(self) -> Result<LStr, E> {
        Ok(LStr(None))
    }
    fn visit_none<E: de::Error>(self) -> Result<LStr, E> {
        Ok(LStr(None))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<LStr, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(LStr(None))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<LStr, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(LStr(None))
    }
}

impl<'de> Deserialize<'de> for LStr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(LStrVisitor)
    }
}

/// A lenient finite number.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct LNum(pub Option<f64>);

struct LNumVisitor;

impl<'de> Visitor<'de> for LNumVisitor {
    type Value = LNum;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    #[allow(clippy::cast_precision_loss)] // report scores are small numbers
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<LNum, E> {
        Ok(LNum(Some(v as f64)))
    }
    #[allow(clippy::cast_precision_loss)] // report scores are small numbers
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<LNum, E> {
        Ok(LNum(Some(v as f64)))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<LNum, E> {
        Ok(LNum(v.is_finite().then_some(v)))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<LNum, E> {
        Ok(LNum(v.trim().parse::<f64>().ok().filter(|x| x.is_finite())))
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<LNum, E> {
        Ok(LNum(None))
    }
    fn visit_unit<E: de::Error>(self) -> Result<LNum, E> {
        Ok(LNum(None))
    }
    fn visit_none<E: de::Error>(self) -> Result<LNum, E> {
        Ok(LNum(None))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<LNum, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(LNum(None))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<LNum, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(LNum(None))
    }
}

impl<'de> Deserialize<'de> for LNum {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(LNumVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, serde::Deserialize, PartialEq)]
    struct Item {
        a: u32,
    }

    #[test]
    fn capped_keeps_first_n_and_counts() {
        let c: Capped<Item, 2> =
            serde_json::from_str(r#"[{"a":1},"x",{"a":2},{"a":3},{"a":4}]"#).unwrap();
        assert_eq!(c.items, vec![Item { a: 1 }, Item { a: 2 }]);
        assert_eq!(c.total, 5);
        assert_eq!(c.invalid, 1);
        assert!(c.truncated());
        let c: Capped<Item, 2> = serde_json::from_str(r#"{"a":1}"#).unwrap();
        assert!(c.items.is_empty());
        let c: Capped<Item, 2> = serde_json::from_str("null").unwrap();
        assert_eq!(c.total, 0);
        assert!(!c.truncated());
    }

    #[test]
    fn lenient_scalars() {
        let s: LStr = serde_json::from_str("\"a\\u0000b\\u202ec\"").unwrap();
        assert_eq!(s.get(), Some("a?b?c"));
        let s: LStr = serde_json::from_str("[1,2]").unwrap();
        assert_eq!(s.get(), None);
        let s: LStr = serde_json::from_str(&format!("\"{}\"", "é".repeat(400))).unwrap();
        assert!(s.get().unwrap().len() <= MAX_TEXT);
        let n: LNum = serde_json::from_str("\"7.5\"").unwrap();
        assert_eq!(n.0, Some(7.5));
        let n: LNum = serde_json::from_str("{\"x\":1}").unwrap();
        assert_eq!(n.0, None);
        let n: LNum = serde_json::from_str("\"NaN\"").unwrap();
        assert_eq!(n.0, None);
    }
}
