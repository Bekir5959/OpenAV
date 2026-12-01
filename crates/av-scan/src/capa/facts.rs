// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Static file facts of a PE object for capa's `file` scope (Phase 6.5 WP D, D-114).
//!
//! Mirrors capa's `pefile` extractor (`capa/features/extractors/pefile.py`, `strings.py`,
//! `helpers.py`): imports as `dll.name`, `name` and, for `A`/`W` functions, both without the
//! suffix (`dll.#N` for ordinals; the DLL name lower-cased without its extension), exports
//! (forwarded ones as `dll.symbol` with the DLL part lower-cased), section names, `os:
//! windows`, `format: pe`, `arch: i386` / `amd64`, and every ASCII and UTF-16LE string of at
//! least four characters from `[\t\x20-\x7e]`. Names that are not ASCII are skipped (capa's
//! `decode("ascii")` fails on them). .NET images are not handled: capa analyses them with its
//! .NET extractor (other features, format `dotnet`), which is not reproduced.

use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};

use goblin::options::ParseMode;
use goblin::pe::PE;
use goblin::pe::export::Reexport;
use goblin::pe::import::SyntheticImportLookupTableEntry;
use goblin::pe::options::ParseOptions;

use super::matcher::{FeatureSet, Key, Loc, Predicate};

/// Minimum string length (capa `extract_*_strings(n=4)`).
pub const MIN_STRING: usize = 4;
/// A string of at least this many characters has the deadline asked before it is matched.
pub const LONG_STRING: usize = 64 * 1024;

/// The static file facts of a PE image (strings are streamed separately, see `scan_strings`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileFacts {
    /// Import names with the import address table entry's virtual address.
    pub imports: Vec<(String, u64)>,
    /// Export names with their virtual address.
    pub exports: Vec<(String, u64)>,
    /// Section names with their virtual address.
    pub sections: Vec<(String, u64)>,
    /// `i386` or `amd64` (capa knows no other PE architecture).
    pub arch: Option<String>,
}

/// What [`pe_facts`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeFacts {
    /// A native PE image.
    Native(FileFacts),
    /// A .NET image (CLR header present): not matched.
    DotNet,
    /// Not parseable as a PE image.
    NotPe(String),
    /// A PE image whose import or export table is over the parsing bounds
    /// ([`crate::pe::bounds`], D-248): not parsed, and the object is incomplete.
    OverBound(String),
}

/// Most import facts (names with their variants) and most export facts taken from one image.
/// The table bounds of [`crate::pe::bounds`] keep real tables far below both; the caps make
/// the bound hold whatever the parser returns.
pub const MAX_IMPORT_FACTS: usize = 4 * crate::pe::bounds::MAX_IMPORT_THUNKS;
/// See [`MAX_IMPORT_FACTS`].
pub const MAX_EXPORT_FACTS: usize = crate::pe::bounds::MAX_EXPORT_NAMES;

fn ascii(s: &str) -> Option<&str> {
    s.is_ascii().then_some(s)
}

/// capa `is_aw_function`.
fn is_aw(symbol: &str) -> bool {
    symbol.len() >= 2 && (symbol.ends_with('A') || symbol.ends_with('W'))
}

/// capa `generate_symbols(dll, symbol, include_dll=True)`.
fn import_symbols(dll: &str, symbol: &str) -> Vec<String> {
    let mut dll = dll.to_ascii_lowercase();
    for ext in [".dll", ".drv"] {
        if let Some(stem) = dll.strip_suffix(ext) {
            dll = stem.to_owned();
        }
    }
    if let Some(stem) = dll.strip_suffix(".so") {
        dll = stem.to_owned();
    }
    let mut out = vec![format!("{dll}.{symbol}")];
    if !symbol.starts_with('#') {
        out.push(symbol.to_owned());
        if is_aw(symbol)
            && let Some(stem) = symbol.get(..symbol.len().saturating_sub(1))
        {
            out.push(format!("{dll}.{stem}"));
            out.push(stem.to_owned());
        }
    }
    out
}

/// capa `reformat_forwarded_export_name`.
fn forwarded_name(raw: &str) -> String {
    let (dll, symbol) = raw.rsplit_once('.').unwrap_or(("", raw));
    format!("{}.{symbol}", dll.to_ascii_lowercase())
}

/// Parses `data` (inside `catch_unwind`, permissive like `pefile`).
#[must_use]
pub fn pe_facts(data: &[u8]) -> PeFacts {
    catch_unwind(AssertUnwindSafe(|| pe_facts_inner(data)))
        .unwrap_or_else(|_| PeFacts::NotPe("the PE parser panicked".to_owned()))
}

fn pe_facts_inner(data: &[u8]) -> PeFacts {
    // goblin's import and export walks are unbounded: checked first (D-248).
    let table_bounds = crate::pe::bounds::check(data, true);
    if let Some(why) = table_bounds.exports.or(table_bounds.imports) {
        return PeFacts::OverBound(why);
    }
    let mut opts = ParseOptions::default();
    opts.parse_attribute_certificates = false;
    opts.parse_resources = false;
    opts.parse_mode = ParseMode::Permissive;
    let pe = match PE::parse_with_opts(data, &opts) {
        Ok(pe) => pe,
        Err(e) => return PeFacts::NotPe(e.to_string().chars().take(200).collect()),
    };
    let clr = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|o| o.data_directories.get_clr_runtime_header())
        .is_some_and(|d| d.virtual_address != 0 && d.size != 0);
    if clr {
        return PeFacts::DotNet;
    }
    let base = pe.image_base;
    let va = |rva: u64| base.wrapping_add(rva);
    let mut facts = FileFacts {
        arch: match pe.header.coff_header.machine {
            0x014c => Some("i386".to_owned()),
            0x8664 => Some("amd64".to_owned()),
            _ => None,
        },
        ..FileFacts::default()
    };
    for s in &pe.sections {
        let raw = s.name;
        let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        if let Some(name) = raw.get(..end).filter(|n| n.is_ascii())
            && let Ok(name) = std::str::from_utf8(name)
        {
            facts
                .sections
                .push((name.to_owned(), va(u64::from(s.virtual_address))));
        }
    }
    for e in pe.exports.iter().take(MAX_EXPORT_FACTS) {
        let Some(name) = e.name.and_then(ascii).filter(|n| !n.is_empty()) else {
            continue;
        };
        let at = va(e.rva as u64);
        match &e.reexport {
            None => facts.exports.push((name.to_owned(), at)),
            Some(Reexport::DLLName { export, lib }) => {
                if let (Some(lib), Some(export)) = (ascii(lib), ascii(export)) {
                    facts
                        .exports
                        .push((forwarded_name(&format!("{lib}.{export}")), at));
                }
            }
            Some(Reexport::DLLOrdinal { ordinal, lib }) => {
                if let Some(lib) = ascii(lib) {
                    facts
                        .exports
                        .push((forwarded_name(&format!("{lib}.#{ordinal}")), at));
                }
            }
        }
    }
    let entry_size: u64 = if pe.is_64 { 8 } else { 4 };
    if let Some(imports) = &pe.import_data {
        for dll in &imports.import_data {
            let Some(module) = ascii(dll.name) else {
                continue;
            };
            // capa: `modname.rpartition(".")[0].lower()` (empty without a dot).
            let module = module
                .rsplit_once('.')
                .map_or(String::new(), |(m, _)| m.to_ascii_lowercase());
            let iat = u64::from(dll.import_directory_entry.import_address_table_rva);
            let Some(table) = &dll.import_lookup_table else {
                continue;
            };
            for (i, entry) in table.iter().enumerate() {
                let symbol = match entry {
                    SyntheticImportLookupTableEntry::OrdinalNumber(n) => format!("#{n}"),
                    SyntheticImportLookupTableEntry::HintNameTableRVA((_, hint)) => {
                        let Some(name) = ascii(hint.name) else {
                            continue;
                        };
                        name.to_owned()
                    }
                };
                let at = va(iat.wrapping_add((i as u64).wrapping_mul(entry_size)));
                if facts.imports.len() >= MAX_IMPORT_FACTS {
                    return PeFacts::OverBound(format!(
                        "the import table gives more than {MAX_IMPORT_FACTS} import names"
                    ));
                }
                for name in import_symbols(&module, &symbol) {
                    facts.imports.push((name, at));
                }
            }
        }
    }
    PeFacts::Native(facts)
}

/// The file feature set of `facts` (without strings): imports, exports, sections and the
/// global features (present without a location, as capa's file scope records `NO_ADDRESS`).
#[must_use]
pub fn file_features(facts: &FileFacts) -> FeatureSet {
    let mut set = FeatureSet::new();
    for (name, at) in &facts.imports {
        set.insert(Key::Import(name.clone()), Loc::Va(*at));
    }
    for (name, at) in &facts.exports {
        set.insert(Key::Export(name.clone()), Loc::Va(*at));
    }
    for (name, at) in &facts.sections {
        set.insert(Key::Section(name.clone()), Loc::Va(*at));
    }
    for g in global_features(facts) {
        set.insert_present(g);
    }
    set
}

/// `os: windows`, `format: pe` and the architecture, when known.
#[must_use]
pub fn global_features(facts: &FileFacts) -> Vec<Key> {
    let mut out = vec![Key::Os("windows".to_owned()), Key::Format("pe".to_owned())];
    if let Some(arch) = &facts.arch {
        out.push(Key::Arch(arch.clone()));
    }
    out
}

/// Limits of the string pass.
#[derive(Debug, Clone, Copy)]
pub struct StringLimits {
    /// Most strings.
    pub max_strings: usize,
    /// Most string bytes (characters) in total.
    pub max_bytes: usize,
}

/// Why the string pass stopped early.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StringsStopped {
    /// More than [`StringLimits::max_strings`] strings.
    Count(usize),
    /// More than [`StringLimits::max_bytes`] bytes.
    Bytes(usize),
    /// The caller's deadline.
    Deadline,
}

/// The string features of one pass: the exact strings rules ask for (with their offsets) and
/// the predicate results over all strings.
struct Collector<'a> {
    wanted: &'a HashSet<String>,
    set_matcher: Option<&'a regex::RegexSet>,
    predicates: &'a [Predicate],
    preds: Vec<bool>,
    open: usize,
    out: &'a mut FeatureSet,
    strings: usize,
    bytes: usize,
    limits: StringLimits,
}

impl Collector<'_> {
    fn visit(&mut self, s: &str, offset: usize) -> Result<(), StringsStopped> {
        self.strings = self.strings.saturating_add(1);
        self.bytes = self.bytes.saturating_add(s.len());
        if self.strings > self.limits.max_strings {
            return Err(StringsStopped::Count(self.limits.max_strings));
        }
        if self.bytes > self.limits.max_bytes {
            return Err(StringsStopped::Bytes(self.limits.max_bytes));
        }
        if self.wanted.contains(s) {
            self.out
                .insert(Key::String(s.to_owned()), Loc::File(offset as u64));
        }
        if self.open == 0 {
            return Ok(());
        }
        match self.set_matcher {
            Some(set) => {
                for id in set.matches(s).iter() {
                    if let Some(p) = self.preds.get_mut(id)
                        && !*p
                    {
                        *p = true;
                        self.open = self.open.saturating_sub(1);
                    }
                }
            }
            None => {
                for (id, p) in self.predicates.iter().enumerate() {
                    if let Some(hit) = self.preds.get_mut(id)
                        && !*hit
                        && p.test(s)
                    {
                        *hit = true;
                        self.open = self.open.saturating_sub(1);
                    }
                }
            }
        }
        Ok(())
    }
}

/// `[\t\x20-\x7e]` (capa `ASCII_BYTE`).
const fn printable(b: u8) -> bool {
    b == b'\t' || (b >= 0x20 && b <= 0x7e)
}

/// Streams every string of `data` (capa `extract_file_strings`) into `out`: exact strings in
/// `wanted` with their offsets, and the bulk predicate results. `keep_going` is asked every
/// 4,096 strings.
///
/// # Errors
/// A limit or the deadline stopped the pass (what was found so far is kept in `out`).
pub fn scan_strings(
    data: &[u8],
    wanted: &HashSet<String>,
    set_matcher: Option<&regex::RegexSet>,
    predicates: &[Predicate],
    limits: StringLimits,
    out: &mut FeatureSet,
    keep_going: &mut dyn FnMut() -> bool,
) -> Result<(), StringsStopped> {
    let mut c = Collector {
        wanted,
        set_matcher,
        predicates,
        preds: vec![false; predicates.len()],
        open: predicates.len(),
        out,
        strings: 0,
        bytes: 0,
        limits,
    };
    let result = strings_inner(data, &mut c, keep_going);
    let preds = std::mem::take(&mut c.preds);
    out.set_predicates(preds);
    result
}

fn strings_inner(
    data: &[u8],
    c: &mut Collector<'_>,
    keep_going: &mut dyn FnMut() -> bool,
) -> Result<(), StringsStopped> {
    if !keep_going() {
        return Err(StringsStopped::Deadline);
    }
    // capa: a buffer filled with one of `A`, 0x00, 0xFE, 0xFF has no strings.
    if let Some(first) = data.first()
        && matches!(first, b'A' | 0x00 | 0xfe | 0xff)
        && data.iter().all(|b| b == first)
    {
        return Ok(());
    }
    // The deadline is asked every 4,096 strings and before every long string (one string is
    // one pass of the combined regex set, whatever its length).
    let mut check = |c: &Collector<'_>, next_len: usize| {
        if (c.strings.is_multiple_of(4096) || next_len >= LONG_STRING) && !keep_going() {
            Err(StringsStopped::Deadline)
        } else {
            Ok(())
        }
    };
    // ASCII: maximal runs of at least four printable bytes.
    let mut i = 0usize;
    while i < data.len() {
        let len = data
            .get(i..)
            .map_or(0, |rest| rest.iter().take_while(|b| printable(**b)).count());
        if len >= MIN_STRING {
            let run = data.get(i..i.saturating_add(len)).unwrap_or(&[]);
            let s = std::str::from_utf8(run).unwrap_or("");
            check(c, s.len())?;
            c.visit(s, i)?;
        }
        i = i.saturating_add(len.max(1));
    }
    // UTF-16LE: leftmost-longest runs of at least four `printable, 0x00` pairs, at any offset.
    let mut i = 0usize;
    let mut text = String::new();
    while i.saturating_add(1) < data.len() {
        text.clear();
        let mut j = i;
        while let (Some(&b), Some(&0)) = (data.get(j), data.get(j.saturating_add(1))) {
            if !printable(b) {
                break;
            }
            text.push(char::from(b));
            j = j.saturating_add(2);
        }
        let pairs = text.len();
        if pairs >= MIN_STRING {
            check(c, text.len())?;
            c.visit(&text, i)?;
            i = j;
        } else {
            i = i.saturating_add(1);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_symbols_follow_capa() {
        assert_eq!(
            import_symbols("kernel32", "CreateFileA"),
            vec![
                "kernel32.CreateFileA",
                "CreateFileA",
                "kernel32.CreateFile",
                "CreateFile"
            ]
        );
        assert_eq!(import_symbols("ws2_32", "#1"), vec!["ws2_32.#1"]);
        assert_eq!(import_symbols("X.DLL", "f"), vec!["x.f", "f"]);
        assert_eq!(
            forwarded_name("C:/Windows/NTDLL.RtlAlloc"),
            "c:/windows/ntdll.RtlAlloc"
        );
        assert_eq!(forwarded_name("a.b.c"), "a.b.c");
    }

    fn strings(data: &[u8]) -> Vec<String> {
        let wanted: HashSet<String> = ["abcd", "wide", "tab\there", "zzzz"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let mut out = FeatureSet::new();
        let limits = StringLimits {
            max_strings: 100,
            max_bytes: 1000,
        };
        scan_strings(data, &wanted, None, &[], limits, &mut out, &mut || true).unwrap();
        wanted
            .iter()
            .filter(|w| out.contains(&Key::String((*w).clone())))
            .cloned()
            .collect()
    }

    #[test]
    fn ascii_and_utf16_strings_are_found_like_capa() {
        let mut data = b"\x01abcd\x02abc\x03tab\there\x00".to_vec();
        data.extend_from_slice(b"\x05w\0i\0d\0e\0\x07\x07");
        let mut found = strings(&data);
        found.sort();
        assert_eq!(found, vec!["abcd", "tab\there", "wide"]);
        // A run of five is the string itself, not a four-character prefix.
        assert!(strings(b"\x01abcde\x01").is_empty());
        // A buffer of one repeated filler byte has no strings.
        assert!(strings(&[0u8; 64]).is_empty());
        assert_eq!(strings(b"zzzz"), vec!["zzzz"]);
    }

    #[test]
    fn string_limits_stop_the_pass() {
        let wanted = HashSet::new();
        let mut out = FeatureSet::new();
        let limits = StringLimits {
            max_strings: 2,
            max_bytes: 1000,
        };
        let r = scan_strings(
            b"aaaa\x01bbbb\x01cccc",
            &wanted,
            None,
            &[],
            limits,
            &mut out,
            &mut || true,
        );
        assert_eq!(r, Err(StringsStopped::Count(2)));
        let limits = StringLimits {
            max_strings: 100,
            max_bytes: 5,
        };
        let r = scan_strings(
            b"aaaa\x01bbbb",
            &wanted,
            None,
            &[],
            limits,
            &mut out,
            &mut || true,
        );
        assert_eq!(r, Err(StringsStopped::Bytes(5)));
        let limits = StringLimits {
            max_strings: 100,
            max_bytes: 100,
        };
        let r = scan_strings(b"aaaa", &wanted, None, &[], limits, &mut out, &mut || false);
        assert_eq!(r, Err(StringsStopped::Deadline));
    }
}
