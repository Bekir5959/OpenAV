// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded YAML loading for capa rule files (Phase 6.5 WP D, D-114).
//!
//! The event parser of `saphyr-parser` turns the text into events; this module builds the
//! document tree itself so that it can bound it ([`MAX_DEPTH`] nested collections,
//! [`MAX_NODES`] nodes) and refuse what capa rules never use: aliases (no expansion, so no
//! "billion laughs"), explicit tags, merge keys, non-scalar keys and more than one document.
//!
//! capa loads rules with PyYAML's `SafeLoader` (YAML 1.1), so plain scalars are resolved the way
//! PyYAML resolves them — `0x10` and `010` are integers (16 and 8), `yes`/`off` are booleans,
//! `~` is null, `2020-01-01` is a date — and quoted scalars are always strings. Only the
//! distinction matters to the rule parser (a `string:` value that PyYAML reads as an integer
//! makes the rule invalid in capa, and here too); floats and dates are kept as [`Yaml::Other`].
//! A duplicate mapping key keeps its first position and takes the last value (Python `dict`).

use std::borrow::Cow;

use saphyr_parser::{Event, Parser, ScalarStyle};

/// Most nested collections in one document.
pub const MAX_DEPTH: usize = 64;
/// Most nodes (scalars and collections) in one document.
pub const MAX_NODES: usize = 100_000;
/// Keys in one mapping at most (capa rules use a handful; bounds the duplicate-key check, D-258).
pub const MAX_MAPPING_KEYS: usize = 1024;

/// A loaded YAML node.
#[derive(Debug, Clone, PartialEq)]
pub enum Yaml {
    /// `~`, `null`, an empty plain scalar.
    Null,
    /// A YAML 1.1 boolean (`true`, `yes`, `on`, … and their negations).
    Bool(bool),
    /// An integer in the `i128` range (decimal, `0x…`, `0b…`, octal `0…`, base 60, with `_`).
    Int(i128),
    /// A string (every quoted or block scalar, and every plain scalar that resolves to nothing
    /// else).
    Str(String),
    /// A sequence.
    Seq(Vec<Yaml>),
    /// A mapping in key order (keys are scalars).
    Map(Vec<(Yaml, Yaml)>),
    /// A float, a date, an integer outside `i128`, or another plain scalar PyYAML would turn
    /// into a non-string value.
    Other,
}

impl Yaml {
    /// The value of the string key `key` of a mapping.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Map(entries) => entries
                .iter()
                .find(|(k, _)| matches!(k, Self::Str(s) if s == key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    /// The string value, if this is a string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Python truthiness of the value (`if value:`).
    #[must_use]
    pub fn truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(b) => *b,
            Self::Int(i) => *i != 0,
            Self::Str(s) => !s.is_empty(),
            Self::Seq(v) => !v.is_empty(),
            Self::Map(m) => !m.is_empty(),
            Self::Other => true,
        }
    }

    /// A short name of the value's type for error messages.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Int(_) => "integer",
            Self::Str(_) => "string",
            Self::Seq(_) => "sequence",
            Self::Map(_) => "mapping",
            Self::Other => "non-string scalar",
        }
    }
}

enum Frame {
    Seq(Vec<Yaml>),
    Map(Vec<(Yaml, Yaml)>, Option<Yaml>),
}

/// Loads the single document of `text`. An empty stream gives [`Yaml::Null`] (as `yaml.load`).
///
/// # Errors
/// A syntax error, an unsupported construct (alias, tag, merge key, non-scalar key, several
/// documents) or a limit.
pub fn load(text: &str) -> Result<Yaml, String> {
    // saphyr-parser keeps internal invariants with a few `unwrap`s; a panic on hostile input
    // must never take the scanner down (the fuzz target `capa_rules_parse` covers this).
    std::panic::catch_unwind(|| load_inner(text))
        .unwrap_or_else(|_| Err("the YAML parser failed (internal error)".to_owned()))
}

fn load_inner(text: &str) -> Result<Yaml, String> {
    let mut parser = Parser::new_from_str(text);
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<Yaml> = None;
    let mut documents = 0usize;
    let mut nodes = 0usize;
    while let Some(event) = parser.next_event() {
        let (event, span) = event.map_err(|e| format!("YAML syntax error: {e}"))?;
        let value = match event {
            Event::StreamStart | Event::Nothing | Event::DocumentEnd => continue,
            Event::StreamEnd => break,
            Event::DocumentStart(_) => {
                documents = documents.saturating_add(1);
                if documents > 1 {
                    return Err("more than one YAML document".to_owned());
                }
                continue;
            }
            Event::Alias(_) => {
                return Err(format!(
                    "YAML aliases are not supported (line {})",
                    span.start.line()
                ));
            }
            Event::Scalar(value, style, _anchor, tag) => {
                if tag.is_some() {
                    return Err(format!(
                        "explicit YAML tags are not supported (line {})",
                        span.start.line()
                    ));
                }
                resolve(value, style)
            }
            Event::SequenceStart(_anchor, tag) => {
                open(
                    &mut stack,
                    &mut nodes,
                    tag.is_some(),
                    Frame::Seq(Vec::new()),
                    &span,
                )?;
                continue;
            }
            Event::MappingStart(_anchor, tag) => {
                open(
                    &mut stack,
                    &mut nodes,
                    tag.is_some(),
                    Frame::Map(Vec::new(), None),
                    &span,
                )?;
                continue;
            }
            Event::SequenceEnd => match stack.pop() {
                Some(Frame::Seq(items)) => Yaml::Seq(items),
                _ => return Err("unbalanced YAML sequence".to_owned()),
            },
            Event::MappingEnd => match stack.pop() {
                Some(Frame::Map(entries, None)) => Yaml::Map(entries),
                _ => return Err("unbalanced YAML mapping".to_owned()),
            },
        };
        if !matches!(value, Yaml::Seq(_) | Yaml::Map(_)) {
            nodes = nodes.saturating_add(1);
            if nodes > MAX_NODES {
                return Err(format!("more than {MAX_NODES} YAML nodes"));
            }
        }
        push(&mut stack, &mut root, value)?;
    }
    if !stack.is_empty() {
        return Err("unterminated YAML collection".to_owned());
    }
    Ok(root.unwrap_or(Yaml::Null))
}

/// Opens a collection after checking its tag and the limits.
fn open(
    stack: &mut Vec<Frame>,
    nodes: &mut usize,
    tagged: bool,
    frame: Frame,
    span: &saphyr_parser::Span,
) -> Result<(), String> {
    if tagged {
        return Err(format!(
            "explicit YAML tags are not supported (line {})",
            span.start.line()
        ));
    }
    if stack.len() >= MAX_DEPTH {
        return Err(format!("YAML nesting deeper than {MAX_DEPTH}"));
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_NODES {
        return Err(format!("more than {MAX_NODES} YAML nodes"));
    }
    stack.push(frame);
    Ok(())
}

fn push(stack: &mut [Frame], root: &mut Option<Yaml>, value: Yaml) -> Result<(), String> {
    match stack.last_mut() {
        None => {
            if root.is_some() {
                return Err("more than one YAML root node".to_owned());
            }
            *root = Some(value);
        }
        Some(Frame::Seq(items)) => items.push(value),
        Some(Frame::Map(entries, pending)) => match pending.take() {
            None => {
                if matches!(value, Yaml::Seq(_) | Yaml::Map(_)) {
                    return Err("non-scalar YAML mapping keys are not supported".to_owned());
                }
                if value == Yaml::Str("<<".to_owned()) {
                    return Err("YAML merge keys are not supported".to_owned());
                }
                *pending = Some(value);
            }
            Some(key) => {
                if let Some(slot) = entries.iter_mut().find(|(k, _)| *k == key) {
                    slot.1 = value;
                } else if entries.len() >= MAX_MAPPING_KEYS {
                    return Err(format!(
                        "more than {MAX_MAPPING_KEYS} keys in one YAML mapping"
                    ));
                } else {
                    entries.push((key, value));
                }
            }
        },
    }
    Ok(())
}

/// PyYAML (YAML 1.1) resolution of a scalar: only plain scalars are resolved.
fn resolve(value: Cow<'_, str>, style: ScalarStyle) -> Yaml {
    if style != ScalarStyle::Plain {
        return Yaml::Str(value.into_owned());
    }
    let s = value.as_ref();
    match s {
        "" | "~" | "null" | "Null" | "NULL" => return Yaml::Null,
        "yes" | "Yes" | "YES" | "true" | "True" | "TRUE" | "on" | "On" | "ON" => {
            return Yaml::Bool(true);
        }
        "no" | "No" | "NO" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" => {
            return Yaml::Bool(false);
        }
        "=" => return Yaml::Other,
        _ => {}
    }
    if let Some(int) = yaml11_int(s) {
        return int.map_or(Yaml::Other, Yaml::Int);
    }
    if is_yaml11_float(s) || is_yaml11_timestamp(s) {
        return Yaml::Other;
    }
    Yaml::Str(value.into_owned())
}

/// `None`: not a YAML 1.1 integer. `Some(None)`: an integer PyYAML accepts that does not fit
/// (or that PyYAML fails to construct, such as `0b_`).
fn yaml11_int(s: &str) -> Option<Option<i128>> {
    let (negative, body) = match s.as_bytes().first() {
        Some(b'-') => (true, s.get(1..)?),
        Some(b'+') => (false, s.get(1..)?),
        _ => (false, s),
    };
    let digits_of = |rest: &str, ok: fn(u8) -> bool| {
        (!rest.is_empty() && rest.bytes().all(|b| ok(b) || b == b'_'))
            .then(|| rest.replace('_', ""))
    };
    let (digits, radix) = if let Some(rest) = body.strip_prefix("0b") {
        (digits_of(rest, |b| matches!(b, b'0' | b'1'))?, 2)
    } else if let Some(rest) = body.strip_prefix("0x") {
        (digits_of(rest, |b| b.is_ascii_hexdigit())?, 16)
    } else if body == "0" {
        ("0".to_owned(), 10)
    } else if let Some(rest) = body.strip_prefix('0') {
        (digits_of(rest, |b| matches!(b, b'0'..=b'7'))?, 8)
    } else if body.contains(':') {
        return sexagesimal(body)
            .map(|v| v.and_then(|v| if negative { v.checked_neg() } else { Some(v) }));
    } else {
        let first = body.as_bytes().first()?;
        if !matches!(first, b'1'..=b'9') {
            return None;
        }
        (digits_of(body, |b| b.is_ascii_digit())?, 10)
    };
    if digits.is_empty() {
        return Some(None);
    }
    let value = i128::from_str_radix(&digits, radix).ok();
    Some(value.and_then(|v| if negative { v.checked_neg() } else { Some(v) }))
}

/// `[1-9][0-9_]*(:[0-5]?[0-9])+` in base 60.
fn sexagesimal(body: &str) -> Option<Option<i128>> {
    let mut parts = body.split(':');
    let head = parts.next()?;
    let first = head.as_bytes().first()?;
    if !matches!(first, b'1'..=b'9') || !head.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        return None;
    }
    let mut value = head.replace('_', "").parse::<i128>().ok();
    let mut any = false;
    for part in parts {
        let ok = match part.as_bytes() {
            [d] => d.is_ascii_digit(),
            [a, b] => matches!(a, b'0'..=b'5') && b.is_ascii_digit(),
            _ => false,
        };
        if !ok {
            return None;
        }
        any = true;
        let digit = part.parse::<i128>().ok();
        value = value
            .zip(digit)
            .and_then(|(v, d)| v.checked_mul(60)?.checked_add(d));
    }
    any.then_some(value)
}

/// PyYAML's float resolver (`[-+]?[0-9][0-9_]*\.[0-9_]*([eE][-+][0-9]+)?`, `\.[0-9_]+…`,
/// base 60 with a fraction, `.inf`, `.nan`).
fn is_yaml11_float(s: &str) -> bool {
    let unsigned = s.strip_prefix(['-', '+']).unwrap_or(s);
    if matches!(unsigned, ".inf" | ".Inf" | ".INF") {
        return true;
    }
    if matches!(s, ".nan" | ".NaN" | ".NAN") {
        return true;
    }
    let (mantissa, exponent) = match unsigned.find(['e', 'E']) {
        Some(at) => (unsigned.get(..at).unwrap_or(""), unsigned.get(at..)),
        None => (unsigned, None),
    };
    if let Some(exp) = exponent {
        let rest = exp.get(1..).unwrap_or("");
        let digits = rest.strip_prefix(['-', '+']);
        if !digits.is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit())) {
            return false;
        }
    }
    let Some((int_part, frac)) = mantissa.split_once('.') else {
        return false;
    };
    if !frac.bytes().all(|b| b.is_ascii_digit() || b == b'_') {
        return false;
    }
    if int_part.is_empty() {
        // `\.[0-9_]+`, no sign
        return s.starts_with('.') && !frac.is_empty();
    }
    if int_part.contains(':') {
        return exponent.is_none() && sexagesimal(int_part).is_some();
    }
    int_part.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && int_part.bytes().all(|b| b.is_ascii_digit() || b == b'_')
}

/// PyYAML's timestamp resolver, first form exactly (`YYYY-MM-DD`) and the date-time form by its
/// shape (`YYYY-M-D` followed by `T`/`t`/blanks and a time).
fn is_yaml11_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    let year = b.len() >= 8 && b.iter().take(4).all(u8::is_ascii_digit) && b.get(4) == Some(&b'-');
    if !year {
        return false;
    }
    let rest = s.get(5..).unwrap_or("");
    let date_len = rest
        .bytes()
        .position(|c| !(c.is_ascii_digit() || c == b'-'))
        .unwrap_or(rest.len());
    let date = rest.get(..date_len).unwrap_or("");
    let mut fields = date.split('-');
    let month = fields.next().unwrap_or("");
    let day = fields.next().unwrap_or("");
    let short = |f: &str| (1..=2).contains(&f.len()) && f.bytes().all(|c| c.is_ascii_digit());
    if fields.next().is_some() || !short(month) || !short(day) {
        return false;
    }
    let tail = rest.get(date_len..).unwrap_or("");
    if tail.is_empty() {
        return month.len() == 2 && day.len() == 2;
    }
    let time = tail
        .strip_prefix(['T', 't'])
        .unwrap_or_else(|| tail.trim_start_matches([' ', '\t']));
    time.len() < tail.len() && time.as_bytes().get(1..3).is_some_and(|t| t.contains(&b':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_scalars_resolve_like_pyyaml() {
        let doc = load(
            "a: 0x10\nb: 010\nc: 16\nd: yes\ne: ~\nf: 1.5\ng: '0x10'\nh: 2020-01-01\ni: 1_000\nj: \
             1:20\nk: -0x4\nl: text = x\nm:\n",
        )
        .unwrap();
        assert_eq!(doc.get("a"), Some(&Yaml::Int(16)));
        assert_eq!(doc.get("b"), Some(&Yaml::Int(8)));
        assert_eq!(doc.get("c"), Some(&Yaml::Int(16)));
        assert_eq!(doc.get("d"), Some(&Yaml::Bool(true)));
        assert_eq!(doc.get("e"), Some(&Yaml::Null));
        assert_eq!(doc.get("f"), Some(&Yaml::Other));
        assert_eq!(doc.get("g"), Some(&Yaml::Str("0x10".into())));
        assert_eq!(doc.get("h"), Some(&Yaml::Other));
        assert_eq!(doc.get("i"), Some(&Yaml::Int(1000)));
        assert_eq!(doc.get("j"), Some(&Yaml::Int(80)));
        assert_eq!(doc.get("k"), Some(&Yaml::Int(-4)));
        assert_eq!(doc.get("l"), Some(&Yaml::Str("text = x".into())));
        assert_eq!(doc.get("m"), Some(&Yaml::Null));
    }

    #[test]
    fn duplicate_keys_keep_position_and_take_the_last_value() {
        let doc = load("x: 1\ny: 2\nx: 3\n").unwrap();
        assert_eq!(
            doc,
            Yaml::Map(vec![
                (Yaml::Str("x".into()), Yaml::Int(3)),
                (Yaml::Str("y".into()), Yaml::Int(2)),
            ])
        );
    }

    #[test]
    fn unsupported_constructs_and_limits_are_refused() {
        assert!(load("a: &x 1\nb: *x\n").unwrap_err().contains("aliases"));
        assert!(load("a: !!str 1\n").unwrap_err().contains("tags"));
        assert!(load("<<: {a: 1}\n").unwrap_err().contains("merge"));
        assert!(load("? [a]\n: 1\n").unwrap_err().contains("non-scalar"));
        assert!(
            load("a: 1\n---\nb: 2\n")
                .unwrap_err()
                .contains("more than one")
        );
        let deep = "[".repeat(MAX_DEPTH + 1) + &"]".repeat(MAX_DEPTH + 1);
        assert!(load(&deep).unwrap_err().contains("nesting"));
        assert!(load("a: [1, 2").is_err());
        assert_eq!(load("").unwrap(), Yaml::Null);
    }
}
