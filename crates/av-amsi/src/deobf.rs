// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The second match view: cheap, bounded deobfuscation of normalised script text.
//!
//! Applied to each normalised window (lowercase, whitespace collapsed, `` ` ``/`^` removed) before
//! a second Aho-Corasick pass. It resolves the string tricks that defeat literal matching:
//!
//! - quotes are dropped and literal concatenation is joined: `'amsi'+'utils'` → `amsiutils`;
//! - simple format expressions are resolved: `"{1}{0}" -f 'utils','amsi'` → `amsiutils`;
//! - character casts are resolved: `[char]105`, `[char]0x69`, `[char[]](105,101,120)`;
//! - the `-join` operator is dropped, so `-join [char[]](...)` and `(...) -join ''` collapse.
//!
//! One linear pass: every scan ahead is bounded ([`MAX_QUOTED_BYTES`], [`MAX_FORMAT_ARGS`],
//! [`MAX_CHAR_LIST`]) and either consumes what it scanned or fails at the first unexpected
//! character, and the output is capped by the caller. Expressions longer than these bounds, or
//! built at run time from variables, are left as they are (the script host's own deobfuscated
//! re-submission to AMSI is the backstop, `docs/THREAT_MODEL.md` T-91).
#![deny(clippy::indexing_slicing)]

/// Longest quoted literal resolved (bytes); longer ones are copied without quotes.
pub const MAX_QUOTED_BYTES: usize = 4096;
/// Most arguments of one `-f` format expression.
pub const MAX_FORMAT_ARGS: usize = 32;
/// Most character codes in one `[char[]](...)` list.
pub const MAX_CHAR_LIST: usize = 1024;
/// Largest output of one resolved format expression (bytes).
pub const MAX_FORMAT_OUTPUT: usize = 4096;

fn is_quote(c: char) -> bool {
    c == '\'' || c == '"'
}

/// Parses a quoted literal at the start of `s`: `(content, bytes consumed)`.
fn quoted(s: &str) -> Option<(&str, usize)> {
    let q = s.chars().next().filter(|&c| is_quote(c))?;
    let body = s.get(1..)?;
    let end = body
        .char_indices()
        .take_while(|&(i, _)| i <= MAX_QUOTED_BYTES)
        .find(|&(_, c)| c == q)
        .map(|(i, _)| i)?;
    Some((body.get(..end)?, end.saturating_add(2)))
}

/// Parses an unsigned decimal or `0x` hex number at the start of `s`: `(value, bytes consumed)`.
fn number(s: &str) -> Option<(u32, usize)> {
    let (digits, radix, prefix) = match s.strip_prefix("0x") {
        Some(hex) => (hex, 16, 2usize),
        None => (s, 10, 0),
    };
    let len = digits
        .bytes()
        .take(8)
        .take_while(|b| b.is_ascii_hexdigit() && (radix == 16 || b.is_ascii_digit()))
        .count();
    if len == 0 || len >= 8 {
        return None;
    }
    let value = u32::from_str_radix(digits.get(..len)?, radix).ok()?;
    Some((value, prefix.saturating_add(len)))
}

fn push_code(out: &mut String, code: u32) -> bool {
    match char::from_u32(code) {
        Some(c) if !c.is_control() || c == '\t' => {
            out.extend(c.to_lowercase());
            true
        }
        _ => false,
    }
}

fn skip_space(s: &str) -> &str {
    s.strip_prefix(' ').unwrap_or(s)
}

/// `[char]NN` (after the `[char]` prefix): `(bytes consumed)` with the character pushed.
fn char_cast(rest: &str, out: &mut String) -> Option<usize> {
    let t = skip_space(rest);
    let (code, used) = number(t)?;
    push_code(out, code).then_some(rest.len().saturating_sub(t.len()).saturating_add(used))
}

/// `[char[]](NN, NN, ...)` (after the `[char[]]` prefix): bytes consumed, characters pushed.
fn char_list(rest: &str, out: &mut String) -> Option<usize> {
    let mut t = skip_space(rest).strip_prefix('(')?;
    let mut decoded = String::new();
    for _ in 0..MAX_CHAR_LIST {
        t = skip_space(t);
        let (code, used) = number(t)?;
        if !push_code(&mut decoded, code) {
            return None;
        }
        t = skip_space(t.get(used..)?);
        if let Some(after) = t.strip_prefix(',') {
            t = after;
            continue;
        }
        let after = t.strip_prefix(')')?;
        out.push_str(&decoded);
        return Some(rest.len().saturating_sub(after.len()));
    }
    None
}

/// `-f 'a','b'` after a format literal: the resolved text and the bytes consumed after the
/// literal, or `None` when it is not a resolvable format expression.
fn format_expr(fmt: &str, after: &str) -> Option<(String, usize)> {
    if !fmt.contains('{') {
        return None;
    }
    let mut t = skip_space(after).strip_prefix("-f")?;
    let mut args: Vec<&str> = Vec::new();
    while args.len() < MAX_FORMAT_ARGS {
        t = skip_space(t);
        let (arg, used) = quoted(t)?;
        args.push(arg);
        t = t.get(used..)?;
        let s = skip_space(t);
        match s.strip_prefix(',') {
            Some(next) => t = next,
            None => break,
        }
    }
    let consumed = after.len().saturating_sub(t.len());
    let mut out = String::new();
    let mut rest = fmt;
    while let Some(open) = rest.find('{') {
        out.push_str(rest.get(..open)?);
        let tail = rest.get(open.saturating_add(1)..)?;
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        let resolved = (1..=3)
            .contains(&digits)
            .then(|| tail.get(digits..).filter(|r| r.starts_with('}')))
            .flatten()
            .and_then(|_| tail.get(..digits)?.parse::<usize>().ok())
            .and_then(|i| args.get(i));
        match resolved {
            Some(arg) => {
                out.push_str(arg);
                rest = tail.get(digits.saturating_add(1)..)?;
            }
            None => {
                out.push('{');
                rest = tail;
            }
        }
        if out.len() > MAX_FORMAT_OUTPUT {
            return None;
        }
    }
    out.push_str(rest);
    Some((out, consumed))
}

/// After a literal token: skips `+` concatenation when the next operand is another literal
/// (quoted string or `[char]` cast). Returns the bytes to skip.
fn concat_skip(rest: &str) -> usize {
    let t = skip_space(rest);
    let Some(t) = t.strip_prefix('+') else {
        return 0;
    };
    let t = skip_space(t);
    if t.starts_with(is_quote) || t.starts_with("[char]") {
        rest.len().saturating_sub(t.len())
    } else {
        0
    }
}

/// Writes the deobfuscated view of normalised `text` into `out` (cleared first); `out` never
/// exceeds `max_out` bytes.
pub fn deobfuscate(text: &str, out: &mut String, max_out: usize) {
    out.clear();
    let mut i = 0usize;
    while out.len() < max_out {
        let Some(rest) = text.get(i..) else {
            break;
        };
        let Some(c) = rest.chars().next() else {
            break;
        };
        let literal_end = if let Some(r) = rest.strip_prefix("[char[]]") {
            char_list(r, out).map(|used| used.saturating_add(8))
        } else if let Some(r) = rest.strip_prefix("[char]") {
            char_cast(r, out).map(|used| used.saturating_add(6))
        } else if is_quote(c) {
            quoted(rest).map(|(lit, used)| {
                let after = rest.get(used..).unwrap_or("");
                match format_expr(lit, after) {
                    Some((resolved, more)) => {
                        out.push_str(&resolved);
                        used.saturating_add(more)
                    }
                    None => {
                        out.push_str(lit);
                        used
                    }
                }
            })
        } else {
            None
        };
        if let Some(used) = literal_end {
            i = i.saturating_add(used);
            i = i.saturating_add(concat_skip(text.get(i..).unwrap_or("")));
            continue;
        }
        if let Some(r) = rest.strip_prefix("-join") {
            i = i.saturating_add(rest.len().saturating_sub(skip_space(r).len()));
            continue;
        }
        if !is_quote(c) {
            out.push(c);
        }
        i = i.saturating_add(c.len_utf8());
    }
    if out.len() > max_out {
        let mut cut = max_out;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        out.truncate(cut);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> String {
        let mut out = String::new();
        deobfuscate(s, &mut out, 1 << 20);
        out
    }

    #[test]
    fn concatenation_and_quotes() {
        assert_eq!(d("'amsi'+'utils'"), "amsiutils");
        assert_eq!(d("('am' + \"si\" + 'utils')"), "(amsiutils)");
        assert_eq!(d("&('i'+'ex') $x"), "&(iex) $x");
        assert_eq!(d("$a + 1"), "$a + 1");
        assert_eq!(
            d("write-host 'hello ' + $name"),
            "write-host hello  + $name"
        );
    }

    #[test]
    fn format_expressions() {
        assert_eq!(d("(\"{1}{0}\" -f 'utils','amsi')"), "(amsiutils)");
        assert_eq!(d("'{0}{2}{1}' -f 'a', 'c', 'b'"), "abc");
        // Out-of-range index and non-literal args are left alone.
        assert_eq!(d("'{5}' -f 'a'"), "{5}");
        assert_eq!(d("\"{0} files\" -f $n"), "{0} files -f $n");
    }

    #[test]
    fn char_casts_and_join() {
        assert_eq!(d("[char]105+[char]0x65+[char]120"), "iex");
        assert_eq!(d("&(-join [char[]](105, 101,120)) $c"), "&(iex) $c");
        assert_eq!(d("[char[]](73,69,88) -join ''"), "iex ");
        assert_eq!(d("[char]"), "[char]");
        assert_eq!(d("[char[]](1,2"), "[char[]](1,2");
        assert_eq!(d("[char]0"), "[char]0");
    }

    #[test]
    fn bounded_and_never_panics() {
        let long = format!("'{}", "a".repeat(MAX_QUOTED_BYTES + 10));
        assert_eq!(d(&long).len(), MAX_QUOTED_BYTES + 10);
        let mut out = String::new();
        deobfuscate(&"x".repeat(100), &mut out, 10);
        assert_eq!(out.len(), 10);
        deobfuscate(&format!("'{}'", "\u{442}".repeat(100)), &mut out, 11);
        assert_eq!(out.len(), 10);
        let big = format!("'{}' -f '{}'", "{0}".repeat(1000), "z".repeat(100));
        assert!(d(&big).len() < 4 * MAX_FORMAT_OUTPUT);
        for s in [
            "'",
            "\"",
            "[char[]]",
            "-join",
            "'{' -f",
            "'{0' -f 'a'",
            "\u{442}'\u{442}'",
        ] {
            let _ = d(s);
        }
    }
}
