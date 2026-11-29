// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The capa rule format: one YAML document → one [`ParsedRule`] (Phase 6.5 WP D, D-114).
//!
//! Follows capa 10.0.0 (`capa/rules/__init__.py`: `Rule.from_dict`, `build_statements`,
//! `build_feature`, `parse_description`, `Scopes.from_dict`, `ensure_feature_valid_for_scopes`)
//! so that a rule capa accepts gives the same statement tree here and a rule capa refuses is
//! refused here, with the same quirks: a statement mapping may carry a second key that is
//! ignored, `substring` (unlike `string`) takes an inline ` = description`, feature children
//! of a statement are de-duplicated (which changes what `N or more` counts), the DLL part of an
//! `api` name is dropped, and `count(string(/re/))` builds a regex child that never has a count.
//! Every feature kind is parsed, including the ones the matcher does not support, so that the
//! load report can name the first unsupported feature of a rule.

use super::yaml::Yaml;

/// Largest `bytes` feature (capa `MAX_BYTES_FEATURE_SIZE`).
pub const MAX_BYTES_FEATURE: usize = 0x100;

/// A capa scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// Static and dynamic: the whole file.
    File,
    /// Dynamic: a process.
    Process,
    /// Dynamic: a thread.
    Thread,
    /// Dynamic: a sliding window of 20 calls.
    SpanOfCalls,
    /// Dynamic: one API call.
    Call,
    /// Static: a function.
    Function,
    /// Static: a basic block.
    BasicBlock,
    /// Static: an instruction.
    Instruction,
    /// Accepted by capa's scope validation (`global`); never a matching scope.
    Global,
}

impl Scope {
    /// The rule-file spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Process => "process",
            Self::Thread => "thread",
            Self::SpanOfCalls => "span of calls",
            Self::Call => "call",
            Self::Function => "function",
            Self::BasicBlock => "basic block",
            Self::Instruction => "instruction",
            Self::Global => "global",
        }
    }

    fn parse_static(s: &str) -> Option<Self> {
        Some(match s {
            "file" => Self::File,
            "global" => Self::Global,
            "function" => Self::Function,
            "basic block" => Self::BasicBlock,
            "instruction" => Self::Instruction,
            _ => return None,
        })
    }

    fn parse_dynamic(s: &str) -> Option<Self> {
        Some(match s {
            "file" => Self::File,
            "global" => Self::Global,
            "process" => Self::Process,
            "thread" => Self::Thread,
            "span of calls" => Self::SpanOfCalls,
            "call" => Self::Call,
            _ => return None,
        })
    }
}

/// The two scopes of a rule (`None`: `unsupported`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scopes {
    /// Static flavor.
    pub static_scope: Option<Scope>,
    /// Dynamic flavor.
    pub dynamic_scope: Option<Scope>,
}

impl Scopes {
    /// The distinct scopes capa evaluates the rule at.
    #[must_use]
    pub fn evaluated(&self) -> Vec<Scope> {
        let mut out: Vec<Scope> = self.static_scope.into_iter().collect();
        if let Some(d) = self.dynamic_scope
            && !out.contains(&d)
        {
            out.push(d);
        }
        out
    }
}

/// A feature of a rule (equality as capa's `Feature.__eq__`: kind and value, never the
/// description).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Feature {
    /// `api` (DLL part trimmed).
    Api(String),
    /// `string` (verbatim).
    String(String),
    /// `substring`.
    Substring(String),
    /// `string: /…/` or `/…/i` (the source including the slashes).
    Regex(String),
    /// `bytes`.
    Bytes(Vec<u8>),
    /// `number`.
    Number(i128),
    /// `section`.
    Section(String),
    /// `import`.
    Import(String),
    /// `export`.
    Export(String),
    /// `os`.
    Os(String),
    /// `arch`.
    Arch(String),
    /// `format`.
    Format(String),
    /// `match` (a rule name or a namespace).
    Match(String),
    /// `characteristic`.
    Characteristic(String),
    /// `mnemonic`.
    Mnemonic(String),
    /// `offset`.
    Offset(i128),
    /// `operand[N].number`.
    OperandNumber(i128, i128),
    /// `operand[N].offset`.
    OperandOffset(i128, i128),
    /// `basic blocks`.
    BasicBlock,
    /// `function-name`.
    FunctionName(String),
    /// `class`.
    Class(String),
    /// `namespace` (the .NET feature, not the rule namespace).
    Namespace(String),
    /// `property`, `property/read`, `property/write`.
    Property(Option<String>, String),
    /// `com/class`, `com/interface`: translated by capa through its COM database, which is not
    /// imported; always unsupported here.
    Com(String, String),
}

impl Feature {
    /// The feature kind as written in rules (`api`, `string`, `characteristic: nzxor`, …).
    #[must_use]
    pub fn kind(&self) -> String {
        match self {
            Self::Api(_) => "api".into(),
            Self::String(_) => "string".into(),
            Self::Substring(_) => "substring".into(),
            Self::Regex(_) => "string (regex)".into(),
            Self::Bytes(_) => "bytes".into(),
            Self::Number(_) => "number".into(),
            Self::Section(_) => "section".into(),
            Self::Import(_) => "import".into(),
            Self::Export(_) => "export".into(),
            Self::Os(_) => "os".into(),
            Self::Arch(_) => "arch".into(),
            Self::Format(_) => "format".into(),
            Self::Match(_) => "match".into(),
            Self::Characteristic(c) => format!("characteristic: {c}"),
            Self::Mnemonic(_) => "mnemonic".into(),
            Self::Offset(_) => "offset".into(),
            Self::OperandNumber(..) => "operand number".into(),
            Self::OperandOffset(..) => "operand offset".into(),
            Self::BasicBlock => "basic blocks".into(),
            Self::FunctionName(_) => "function-name".into(),
            Self::Class(_) => "class".into(),
            Self::Namespace(_) => "namespace".into(),
            Self::Property(..) => "property".into(),
            Self::Com(kind, _) => format!("com/{kind}"),
        }
    }

    /// Whether the matcher supports the feature kind (tier 1 of the WP D refresh).
    #[must_use]
    pub const fn tier1(&self) -> bool {
        matches!(
            self,
            Self::Api(_)
                | Self::String(_)
                | Self::Substring(_)
                | Self::Regex(_)
                | Self::Bytes(_)
                | Self::Number(_)
                | Self::Section(_)
                | Self::Import(_)
                | Self::Export(_)
                | Self::Os(_)
                | Self::Arch(_)
                | Self::Format(_)
                | Self::Match(_)
        )
    }
}

/// A statement of a rule.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    /// All children.
    And(Vec<Node>),
    /// Any child.
    Or(Vec<Node>),
    /// Not the child.
    Not(Box<Node>),
    /// At least N children (`optional` is `0 or more`).
    Some(i128, Vec<Node>),
    /// `count(feature)`: the number of locations of exactly this feature in `[min, max]`.
    Range(Feature, i128, i128),
    /// A feature.
    Feature(Feature),
    /// A subscope (`call:`, `span of calls:`, `basic block:`, …); turned into its own rule by
    /// the rule set.
    Subscope(Scope, Box<Node>),
}

/// Rule metadata shown with every match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    /// `authors`.
    pub authors: Vec<String>,
    /// `att&ck` entries (`Tactic::Technique [T1234.001]`).
    pub attack: Vec<String>,
    /// `mbc` entries.
    pub mbc: Vec<String>,
    /// `references`.
    pub references: Vec<String>,
    /// `lib: true`: evaluated only as a dependency, never reported.
    pub lib: bool,
}

/// One parsed rule.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedRule {
    /// `meta.name`.
    pub name: String,
    /// `meta.namespace` (`None` when absent or empty).
    pub namespace: Option<String>,
    /// `meta.scopes`.
    pub scopes: Scopes,
    /// Other metadata.
    pub meta: Meta,
    /// The single top-level statement.
    pub root: Node,
}

type R<T> = Result<T, String>;

/// Parses a loaded rule document.
///
/// # Errors
/// Why capa would refuse the rule (or crash on it).
pub fn parse_rule(doc: &Yaml) -> R<ParsedRule> {
    if !matches!(doc, Yaml::Map(_)) || doc.get("rule").is_none() {
        return Err("empty or invalid YAML document".into());
    }
    let rule = doc.get("rule").unwrap_or(&Yaml::Null);
    let meta = rule.get("meta").ok_or("missing rule.meta")?;
    let name = meta
        .get("name")
        .ok_or("missing rule.meta.name")?
        .as_str()
        .ok_or("rule.meta.name must be a string")?
        .to_owned();
    if meta.get("scope").is_some() {
        return Err(format!(
            "legacy rule detected (rule.meta.scope), please update to the new syntax: {name}"
        ));
    }
    let scopes = parse_scopes(
        meta.get("scopes")
            .ok_or("please specify at least one of this rule's (static/dynamic) scopes")?,
    )?;
    let statements = rule.get("features").ok_or("missing rule.features")?;
    let Yaml::Seq(statements) = statements else {
        return Err("rule must begin with a single top level statement".into());
    };
    let [first] = statements.as_slice() else {
        return Err("rule must begin with a single top level statement".into());
    };
    let namespace = match meta.get("namespace") {
        None | Some(Yaml::Null) => None,
        Some(Yaml::Str(s)) => (!s.is_empty()).then(|| s.clone()),
        Some(_) => return Err("rule.meta.namespace must be a string".into()),
    };
    let meta = parse_meta(meta)?;
    let root = build_statements(first, scopes)?;
    if matches!(root, Node::Subscope(..)) {
        // capa accepts this at load time and fails when matching (`Subscope.evaluate`).
        return Err("top level statement may not be a subscope".into());
    }
    Ok(ParsedRule {
        name,
        namespace,
        scopes,
        meta,
        root,
    })
}

fn string_list(meta: &Yaml, key: &str, required: bool) -> R<Vec<String>> {
    match meta.get(key) {
        None if !required => Ok(Vec::new()),
        None => Err(format!("rule.meta.{key} is required")),
        Some(Yaml::Seq(items)) => items
            .iter()
            .map(|i| {
                i.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("rule.meta.{key} must be a list of strings"))
            })
            .collect(),
        Some(_) => Err(format!("rule.meta.{key} must be a list of strings")),
    }
}

/// The metadata checks of capa's `RuleMetadata` model that matter here.
fn parse_meta(meta: &Yaml) -> R<Meta> {
    if matches!(meta.get("description"), Some(d) if d.as_str().is_none()) {
        return Err("rule.meta.description must be a string".into());
    }
    let _examples = string_list(meta, "examples", false)?;
    let lib = match meta.get("lib") {
        None => false,
        Some(Yaml::Bool(b)) => *b,
        Some(_) => return Err("rule.meta.lib must be a boolean".into()),
    };
    Ok(Meta {
        authors: string_list(meta, "authors", true)?,
        attack: string_list(meta, "att&ck", false)
            .map_err(|_| "ATT&CK mapping must be a list".to_owned())?,
        mbc: string_list(meta, "mbc", false)
            .map_err(|_| "MBC mapping must be a list".to_owned())?,
        references: string_list(meta, "references", false)?,
        lib,
    })
}

fn parse_scopes(v: &Yaml) -> R<Scopes> {
    let Yaml::Map(entries) = v else {
        return Err("the scopes field must contain a dictionary specifying the scopes".into());
    };
    let stat = v.get("static").ok_or("static scope must be provided")?;
    let dyn_ = v.get("dynamic").ok_or("dynamic scope must be provided")?;
    if entries.len() != 2 {
        return Err("scope flavors can be either static or dynamic".into());
    }
    let one = |value: &Yaml, parse: fn(&str) -> Option<Scope>, flavor: &str| -> R<Option<Scope>> {
        if !value.truthy() || value.as_str() == Some("unsupported") {
            return Ok(None);
        }
        let s = value
            .as_str()
            .ok_or_else(|| format!("{flavor} scope must be a string"))?;
        parse(s)
            .map(Some)
            .ok_or_else(|| format!("{s} is not a valid {flavor} scope"))
    };
    let scopes = Scopes {
        static_scope: one(stat, Scope::parse_static, "static")?,
        dynamic_scope: one(dyn_, Scope::parse_dynamic, "dynamic")?,
    };
    if scopes.static_scope.is_none() && scopes.dynamic_scope.is_none() {
        return Err("invalid scopes value. At least one scope must be specified".into());
    }
    Ok(scopes)
}

/// Python `int(s, base)` for base 10 and 16 (whitespace, sign, `0x` prefix for 16, single
/// underscores between digits).
fn py_int(s: &str, radix: u32) -> Option<i128> {
    let t = s.trim();
    let (negative, t) = match t.as_bytes().first() {
        Some(b'-') => (true, t.get(1..)?),
        Some(b'+') => (false, t.get(1..)?),
        _ => (false, t),
    };
    let (t, prefixed) = if radix == 16 {
        t.strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .map_or((t, false), |rest| (rest, true))
    } else {
        (t, false)
    };
    let t = if prefixed {
        t.strip_prefix('_').unwrap_or(t)
    } else {
        t
    };
    if t.is_empty() || t.starts_with('_') || t.ends_with('_') || t.contains("__") {
        return None;
    }
    let digits = t.replace('_', "");
    if !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    let v = i128::from_str_radix(&digits, radix).ok()?;
    if negative { v.checked_neg() } else { Some(v) }
}

/// capa `parse_int`.
fn parse_int(s: &str) -> Option<i128> {
    if s.starts_with("0x") || s.starts_with("-0x") {
        py_int(s, 16)
    } else {
        py_int(s, 10)
    }
}

/// capa `parse_bytes` (`bytes.fromhex` after removing spaces).
fn parse_bytes(s: &str) -> R<Vec<u8>> {
    let bad = || format!("unexpected bytes value: must be a valid hex sequence: \"{s}\"");
    let mut out = Vec::new();
    let mut chars = s.chars().filter(|c| *c != ' ').peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_whitespace() {
            continue;
        }
        let hi = c.to_digit(16).ok_or_else(bad)?;
        let lo = chars.next().and_then(|d| d.to_digit(16)).ok_or_else(bad)?;
        out.push(
            hi.checked_mul(16)
                .and_then(|h| h.checked_add(lo))
                .and_then(|b| u8::try_from(b).ok())
                .ok_or_else(bad)?,
        );
    }
    if out.len() > MAX_BYTES_FEATURE {
        return Err(format!(
            "unexpected bytes value: byte sequences must be no larger than {MAX_BYTES_FEATURE} bytes"
        ));
    }
    Ok(out)
}

/// A parsed feature value.
enum Value {
    Str(String),
    Int(i128),
    Bytes(Vec<u8>),
    Other(&'static str),
}

fn yaml_value(v: &Yaml) -> Value {
    match v {
        Yaml::Str(s) => Value::Str(s.clone()),
        Yaml::Int(i) => Value::Int(*i),
        // Python's `bool` is an `int`.
        Yaml::Bool(b) => Value::Int(i128::from(*b)),
        other => Value::Other(other.type_name()),
    }
}

fn is_number_type(value_type: &str) -> bool {
    value_type == "number"
        || value_type == "offset"
        || value_type.starts_with("number/")
        || value_type.starts_with("offset/")
        || (value_type.starts_with("operand[")
            && (value_type.ends_with("].number") || value_type.ends_with("].offset")))
}

/// capa `parse_description` (only its value; descriptions are not kept).
fn parse_description(s: &Yaml, value_type: &str, description: Option<&Yaml>) -> R<Value> {
    if value_type == "string" {
        return Ok(yaml_value(s));
    }
    let Yaml::Str(text) = s else {
        return Ok(yaml_value(s));
    };
    let value = match text.split_once(" = ") {
        Some((value, desc)) => {
            if description.is_some_and(Yaml::truthy) {
                return Err(format!(
                    "unexpected value: \"{text}\", only one description allowed (inline \
                     description with ` = `)"
                ));
            }
            if desc.is_empty() {
                return Err(format!(
                    "unexpected value: \"{text}\", description cannot be empty"
                ));
            }
            value
        }
        None => text.as_str(),
    };
    if value_type == "bytes" {
        return parse_bytes(value).map(Value::Bytes);
    }
    if is_number_type(value_type) {
        return parse_int(value).map(Value::Int).ok_or_else(|| {
            format!("unexpected value: \"{value}\", must begin with numerical value")
        });
    }
    Ok(Value::Str(value.to_owned()))
}

/// capa `trim_dll_part`.
fn trim_dll_part(api: &str) -> String {
    if api.contains(".#") {
        return api.to_owned();
    }
    if api.matches('.').count() == 1
        && !api.contains("::")
        && let Some((_, name)) = api.split_once('.')
    {
        return name.to_owned();
    }
    api.to_owned()
}

/// capa `StringFactory`.
fn string_feature(s: String) -> Feature {
    if s.starts_with('/') && (s.ends_with('/') || s.ends_with("/i")) {
        Feature::Regex(s)
    } else {
        Feature::String(s)
    }
}

/// The OS names capa accepts (`VALID_OS`).
const VALID_OS: &[&str] = &[
    "windows",
    "linux",
    "macos",
    "any",
    "android",
    "hpux",
    "netbsd",
    "hurd",
    "86open",
    "solaris",
    "aix",
    "irix",
    "freebsd",
    "tru64",
    "modesto",
    "openbsd",
    "openvms",
    "nsk",
    "aros",
    "fenixos",
    "cloud",
    "syllable",
    "nacl",
    "dragonfly BSD",
    "illumos",
    "z/os",
    "unix",
];
const VALID_ARCH: &[&str] = &["i386", "amd64", "aarch64", "any"];
const VALID_FORMAT: &[&str] = &["pe", "elf", "dotnet"];

/// Which feature classes capa allows at a scope (`SUPPORTED_FEATURES`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Api,
    String,
    Bytes,
    Number,
    Section,
    Import,
    Export,
    Global,
    Match,
    Mnemonic,
    Offset,
    Operand,
    BasicBlock,
    FunctionName,
    DotnetName,
    Property,
}

fn class_of(f: &Feature) -> Option<Class> {
    Some(match f {
        Feature::Api(_) => Class::Api,
        Feature::String(_) | Feature::Substring(_) | Feature::Regex(_) => Class::String,
        Feature::Bytes(_) => Class::Bytes,
        Feature::Number(_) => Class::Number,
        Feature::Section(_) => Class::Section,
        Feature::Import(_) => Class::Import,
        Feature::Export(_) => Class::Export,
        Feature::Os(_) | Feature::Arch(_) | Feature::Format(_) => Class::Global,
        Feature::Match(_) => Class::Match,
        Feature::Mnemonic(_) => Class::Mnemonic,
        Feature::Offset(_) => Class::Offset,
        Feature::OperandNumber(..) | Feature::OperandOffset(..) => Class::Operand,
        Feature::BasicBlock => Class::BasicBlock,
        Feature::FunctionName(_) => Class::FunctionName,
        Feature::Class(_) | Feature::Namespace(_) => Class::DotnetName,
        Feature::Property(..) => Class::Property,
        Feature::Characteristic(_) | Feature::Com(..) => return None,
    })
}

fn classes_at(scope: Scope) -> &'static [Class] {
    use Class as C;
    match scope {
        Scope::Global => &[C::Global],
        Scope::File => &[
            C::Global,
            C::Match,
            C::Export,
            C::Import,
            C::Section,
            C::FunctionName,
            C::String,
            C::DotnetName,
        ],
        Scope::Process | Scope::Thread | Scope::SpanOfCalls | Scope::Call => {
            &[C::Global, C::Match, C::String, C::Api, C::Number]
        }
        Scope::Instruction => &[
            C::Global,
            C::Match,
            C::Api,
            C::Property,
            C::Number,
            C::String,
            C::Bytes,
            C::Offset,
            C::Mnemonic,
            C::Operand,
            C::DotnetName,
        ],
        Scope::BasicBlock => &[
            C::Global,
            C::Match,
            C::Api,
            C::Property,
            C::Number,
            C::String,
            C::Bytes,
            C::Offset,
            C::Mnemonic,
            C::Operand,
            C::DotnetName,
        ],
        Scope::Function => &[
            C::Global,
            C::Match,
            C::Api,
            C::Property,
            C::Number,
            C::String,
            C::Bytes,
            C::Offset,
            C::Mnemonic,
            C::Operand,
            C::DotnetName,
            C::BasicBlock,
        ],
    }
}

fn characteristics_at(scope: Scope) -> &'static [&'static str] {
    const INSN: &[&str] = &[
        "nzxor",
        "peb access",
        "fs access",
        "gs access",
        "indirect call",
        "call $+5",
        "cross section flow",
        "unmanaged call",
    ];
    const BB: &[&str] = &[
        "nzxor",
        "peb access",
        "fs access",
        "gs access",
        "indirect call",
        "call $+5",
        "cross section flow",
        "unmanaged call",
        "tight loop",
        "stack string",
    ];
    const FUNCTION: &[&str] = &[
        "nzxor",
        "peb access",
        "fs access",
        "gs access",
        "indirect call",
        "call $+5",
        "cross section flow",
        "unmanaged call",
        "tight loop",
        "stack string",
        "calls from",
        "calls to",
        "loop",
        "recursive call",
    ];
    match scope {
        Scope::File => &["embedded pe", "mixed mode", "forwarded export"],
        Scope::Instruction => INSN,
        Scope::BasicBlock => BB,
        Scope::Function => FUNCTION,
        _ => &[],
    }
}

/// capa `ensure_feature_valid_for_scopes`.
fn ensure_valid(scopes: Scopes, f: &Feature) -> R<()> {
    let list = [scopes.static_scope, scopes.dynamic_scope];
    let ok = match f {
        Feature::Characteristic(c) => list
            .iter()
            .flatten()
            .any(|s| characteristics_at(*s).contains(&c.as_str())),
        // COM features are translated into `or(string, bytes)` statements by capa, which are
        // not checked against the scopes.
        Feature::Com(..) => true,
        _ => class_of(f).is_some_and(|class| {
            list.iter()
                .flatten()
                .any(|s| classes_at(*s).contains(&class))
        }),
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "feature {} not supported for scopes {}",
            f.kind(),
            scopes_text(scopes)
        ))
    }
}

/// `static-scope: …, dynamic-scope: …` for messages.
#[must_use]
pub fn scopes_text(scopes: Scopes) -> String {
    let s = scopes.static_scope.map_or("unsupported", Scope::as_str);
    let d = scopes.dynamic_scope.map_or("unsupported", Scope::as_str);
    format!("static {s}, dynamic {d}")
}

/// capa `build_feature` (the plain-feature part; `count(…)` included).
fn build_feature(key: &str, value: &Yaml, description: Option<&Yaml>) -> R<Node> {
    if let Some(term) = key.strip_prefix("count(").and_then(|k| k.strip_suffix(')')) {
        return build_count(term, value);
    }
    if key == "string" && value.as_str().is_none() {
        return Err(format!(
            "ambiguous string value {}, must be defined as explicit string",
            value.type_name()
        ));
    }
    if let Some(index) = key.strip_prefix("operand[").and_then(|k| {
        k.strip_suffix("].number")
            .or_else(|| k.strip_suffix("].offset"))
    }) {
        let index = py_int(index, 10).ok_or("operand index must be an integer")?;
        let Value::Int(v) = parse_description(value, key, description)? else {
            return Err(format!("{key} value must be a number"));
        };
        return Ok(Node::Feature(if key.ends_with("].number") {
            Feature::OperandNumber(index, v)
        } else {
            Feature::OperandOffset(index, v)
        }));
    }
    for (name, valid) in [
        ("os", VALID_OS),
        ("format", VALID_FORMAT),
        ("arch", VALID_ARCH),
    ] {
        if key == name && !value.as_str().is_some_and(|v| valid.contains(&v)) {
            return Err(format!("unexpected {key} value"));
        }
    }
    if let Some(access) = key.strip_prefix("property/") {
        if access != "read" && access != "write" {
            return Err(format!("unexpected {key} access {access}"));
        }
        let Value::Str(v) = parse_description(value, key, description)? else {
            return Err(format!("unexpected {key} value type"));
        };
        return Ok(Node::Feature(Feature::Property(Some(access.to_owned()), v)));
    }
    if let Some(kind) = key.strip_prefix("com/") {
        if kind != "class" && kind != "interface" {
            return Err(format!("unexpected COM type: {kind}"));
        }
        let Value::Str(v) = parse_description(value, key, description)? else {
            return Err(format!("unexpected {key} value type"));
        };
        return Ok(Node::Feature(Feature::Com(kind.to_owned(), v)));
    }
    let parsed = parse_description(value, key, description)?;
    plain_feature(key, parsed).map(Node::Feature)
}

/// The constructor part of `build_feature` for a parsed value.
fn plain_feature(key: &str, parsed: Value) -> R<Feature> {
    let wrong = |what: &str| format!("unexpected {key} value: must be {what}");
    let text = |v: Value| match v {
        Value::Str(s) => Ok(s),
        _ => Err(wrong("a string")),
    };
    Ok(match key {
        "api" => Feature::Api(trim_dll_part(&text(parsed)?)),
        "string" => string_feature(text(parsed)?),
        "substring" => Feature::Substring(text(parsed)?),
        "bytes" => match parsed {
            Value::Bytes(b) => Feature::Bytes(b),
            _ => return Err(wrong("a hex string")),
        },
        "number" | "offset" => {
            let Value::Int(v) = parsed else {
                return Err(wrong("an integer"));
            };
            if key == "number" {
                Feature::Number(v)
            } else {
                Feature::Offset(v)
            }
        }
        "mnemonic" => Feature::Mnemonic(text(parsed)?),
        "basic blocks" => Feature::BasicBlock,
        "characteristic" => Feature::Characteristic(text(parsed)?),
        "export" => Feature::Export(text(parsed)?),
        "import" => Feature::Import(text(parsed)?),
        "section" => Feature::Section(text(parsed)?),
        "match" => Feature::Match(text(parsed)?),
        "function-name" => Feature::FunctionName(text(parsed)?),
        "os" => Feature::Os(text(parsed)?),
        "format" => Feature::Format(text(parsed)?),
        "arch" => Feature::Arch(text(parsed)?),
        "class" => Feature::Class(text(parsed)?),
        "namespace" => Feature::Namespace(text(parsed)?),
        "property" => Feature::Property(None, text(parsed)?),
        _ => {
            if let Value::Other(t) = parsed {
                return Err(format!("unexpected statement: {key} ({t})"));
            }
            return Err(format!("unexpected statement: {key}"));
        }
    })
}

/// `count(term(arg))` / `count(term)` with its range value.
fn build_count(term: &str, value: &Yaml) -> R<Node> {
    let (term, arg) = match term.split_once('(') {
        Some((t, a)) => (t, Some(a.get(..a.len().saturating_sub(1)).unwrap_or(""))),
        None => (term, None),
    };
    let feature = match arg {
        None if term == "basic blocks" => Feature::BasicBlock,
        None => return Err(format!("count({term}) needs a value")),
        // `count(string(…))` takes the argument verbatim (no inline description).
        Some(arg) if term == "string" => string_feature(arg.to_owned()),
        Some(arg) => {
            let parsed = parse_description(&Yaml::Str(arg.to_owned()), term, None)?;
            match term {
                "basic blocks" => Feature::BasicBlock,
                _ => plain_feature(term, parsed)?,
            }
        }
    };
    let (min, max) = parse_count_value(value)?;
    Ok(Node::Range(feature, min, max))
}

/// The value of a `count(…)`: `N`, `"N"`, `"N or more"`, `"N or fewer"`, `"(min, max)"`.
fn parse_count_value(value: &Yaml) -> R<(i128, i128)> {
    const INFINITY: i128 = (1_i128 << 64) - 1;
    let text = match value {
        Yaml::Int(i) => return Ok((*i, *i)),
        Yaml::Bool(b) => return Ok((i128::from(*b), i128::from(*b))),
        Yaml::Str(s) => s.as_str(),
        other => return Err(format!("unexpected range: {}", other.type_name())),
    };
    let bad = || format!("unexpected range: {text}");
    if let Some(n) = text.strip_suffix(" or more") {
        return Ok((parse_int(n).ok_or_else(bad)?, INFINITY));
    }
    if let Some(n) = text.strip_suffix(" or fewer") {
        return Ok((0, parse_int(n).ok_or_else(bad)?));
    }
    if text.starts_with('(') {
        let inner = text
            .strip_prefix('(')
            .and_then(|t| t.strip_suffix(')'))
            .ok_or_else(|| format!("invalid range: {text}"))?;
        let (lo, hi) = inner.split_once(',').unwrap_or((inner, ""));
        let (lo, hi) = (lo.trim(), hi.trim());
        let min = if lo.is_empty() {
            None
        } else {
            Some(parse_int(lo).ok_or_else(bad)?)
        };
        let max = if hi.is_empty() {
            None
        } else {
            Some(parse_int(hi).ok_or_else(bad)?)
        };
        if min.is_some_and(|m| m < 0) {
            return Err("range min less than zero".into());
        }
        if max.is_some_and(|m| m < 0) {
            return Err("range max less than zero".into());
        }
        if let (Some(lo), Some(hi)) = (min, max)
            && hi < lo
        {
            return Err("range max less than min".into());
        }
        return Ok((min.unwrap_or(0), max.unwrap_or(INFINITY)));
    }
    let n = parse_int(text).ok_or_else(bad)?;
    Ok((n, n))
}

/// capa `pop_statement_description_entry`: the children without the one `description` entry.
fn statement_children(v: &Yaml) -> R<Vec<&Yaml>> {
    let Yaml::Seq(items) = v else {
        return Err(format!(
            "statement children must be a list, not a {}",
            v.type_name()
        ));
    };
    let is_desc =
        |c: &&Yaml| matches!(c, Yaml::Map(m) if m.len() == 1 && c.get("description").is_some());
    if items.iter().filter(is_desc).count() > 1 {
        return Err("statements can only have one description".into());
    }
    let mut removed = false;
    Ok(items
        .iter()
        .filter(|c| {
            if !removed && is_desc(c) {
                removed = true;
                false
            } else {
                true
            }
        })
        .collect())
}

/// capa `unique`: feature children de-duplicated by value (statements never are).
fn unique(children: Vec<Node>) -> Vec<Node> {
    let mut out: Vec<Node> = Vec::with_capacity(children.len());
    for child in children {
        if let Node::Feature(f) = &child
            && out.iter().any(|o| matches!(o, Node::Feature(g) if g == f))
        {
            continue;
        }
        out.push(child);
    }
    out
}

/// capa `is_subscope_compatible`.
fn subscope_compatible(scope: Option<Scope>, sub: Scope) -> bool {
    const STATIC: [Scope; 4] = [
        Scope::File,
        Scope::Function,
        Scope::BasicBlock,
        Scope::Instruction,
    ];
    const DYNAMIC: [Scope; 5] = [
        Scope::File,
        Scope::Process,
        Scope::Thread,
        Scope::SpanOfCalls,
        Scope::Call,
    ];
    let Some(scope) = scope else { return false };
    let order: &[Scope] = if STATIC.contains(&sub) {
        &STATIC
    } else {
        &DYNAMIC
    };
    let pos = |s: Scope| order.iter().position(|o| *o == s);
    matches!((pos(sub), pos(scope)), (Some(a), Some(b)) if a >= b)
}

/// capa `build_statements`.
fn build_statements(d: &Yaml, scopes: Scopes) -> R<Node> {
    let Yaml::Map(entries) = d else {
        return Err(format!(
            "a statement must be a mapping, not a {}",
            d.type_name()
        ));
    };
    if entries.len() > 2 {
        return Err("too many statements".into());
    }
    let (key, value) = entries.first().ok_or("empty statement")?;
    let key = key.as_str().ok_or("statement keys must be strings")?;
    let children = |v: &Yaml, scopes: Scopes| -> R<Vec<Node>> {
        statement_children(v)?
            .into_iter()
            .map(|c| build_statements(c, scopes))
            .collect::<R<Vec<_>>>()
            .map(unique)
    };
    let dynamic_sub = |sub: Scope, what: &str| -> R<Node> {
        if !subscope_compatible(scopes.dynamic_scope, sub) {
            return Err(format!(
                "`{}` subscope not supported here ({what})",
                sub.as_str()
            ));
        }
        let inner = Scopes {
            static_scope: None,
            dynamic_scope: Some(sub),
        };
        let kids = statement_children(value)?;
        let [child] = kids.as_slice() else {
            return Err("subscope must have exactly one child statement".into());
        };
        Ok(Node::Subscope(
            sub,
            Box::new(build_statements(child, inner)?),
        ))
    };
    let static_sub = |sub: Scope, what: &str| -> R<Node> {
        if !subscope_compatible(scopes.static_scope, sub) {
            return Err(format!(
                "`{}` subscope not supported here ({what})",
                sub.as_str()
            ));
        }
        let inner = Scopes {
            static_scope: Some(sub),
            dynamic_scope: None,
        };
        let kids = statement_children(value)?;
        if sub == Scope::Instruction && kids.len() != 1 {
            // Shorthand: an implied `and` of the children.
            let all = kids
                .into_iter()
                .map(|c| build_statements(c, inner))
                .collect::<R<Vec<_>>>()?;
            return Ok(Node::Subscope(sub, Box::new(Node::And(unique(all)))));
        }
        let [child] = kids.as_slice() else {
            return Err("subscope must have exactly one child statement".into());
        };
        Ok(Node::Subscope(
            sub,
            Box::new(build_statements(child, inner)?),
        ))
    };
    match key {
        "and" => Ok(Node::And(children(value, scopes)?)),
        "or" => Ok(Node::Or(children(value, scopes)?)),
        "not" => {
            let kids = statement_children(value)?;
            let [child] = kids.as_slice() else {
                return Err("not statement must have exactly one child statement".into());
            };
            Ok(Node::Not(Box::new(build_statements(child, scopes)?)))
        }
        "optional" => Ok(Node::Some(0, children(value, scopes)?)),
        "process" => dynamic_sub(Scope::Process, "file scope only"),
        "thread" => dynamic_sub(Scope::Thread, "process scope"),
        "span of calls" => dynamic_sub(Scope::SpanOfCalls, "process and thread scopes"),
        "call" => dynamic_sub(Scope::Call, "process, thread and call scopes"),
        "function" => static_sub(Scope::Function, "file scope only"),
        "basic block" => static_sub(Scope::BasicBlock, "function scope"),
        "instruction" => static_sub(Scope::Instruction, "function and basic block scopes"),
        _ if key.ends_with(" or more") => {
            let n = key
                .strip_suffix("or more")
                .and_then(|n| py_int(n, 10))
                .ok_or_else(|| format!("invalid statement: {key}"))?;
            Ok(Node::Some(n, children(value, scopes)?))
        }
        _ => {
            let node = build_feature(key, value, d.get("description"))?;
            match &node {
                Node::Range(f, ..) | Node::Feature(f) => ensure_valid(scopes, f)?,
                _ => {}
            }
            Ok(node)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capa::yaml::load;

    fn rule(features: &str, scopes: &str) -> R<ParsedRule> {
        let text = format!(
            "rule:\n  meta:\n    name: t\n    namespace: a/b\n    authors: [x]\n    scopes:\n{scopes}\n  features:\n{features}"
        );
        parse_rule(&load(&text)?)
    }

    const FILE: &str = "      static: file\n      dynamic: file";
    const SPAN: &str = "      static: function\n      dynamic: span of calls";

    #[test]
    fn statements_and_features_follow_capa() {
        let r = rule(
            "    - or:\n      - description: d\n      - api: kernel32.CreateFileA\n      - api: \
             CreateFileA\n      - number: 0x40 = PAGE_EXECUTE_READWRITE\n      - substring: \"a = b\"\n      - \
             string: \"x = y\"\n      - string: /ab+c/i\n      - count(api(VirtualAlloc)): 2 or more\n      - \
             2 or more:\n        - api: A\n        - api: A\n        - api: B\n      - optional:\n        - api: C",
            SPAN,
        )
        .unwrap();
        let Node::Or(kids) = r.root else { panic!() };
        assert_eq!(
            kids,
            vec![
                Node::Feature(Feature::Api("CreateFileA".into())),
                Node::Feature(Feature::Number(0x40)),
                Node::Feature(Feature::Substring("a".into())),
                Node::Feature(Feature::String("x = y".into())),
                Node::Feature(Feature::Regex("/ab+c/i".into())),
                Node::Range(Feature::Api("VirtualAlloc".into()), 2, (1 << 64) - 1),
                Node::Some(
                    2,
                    vec![
                        Node::Feature(Feature::Api("A".into())),
                        Node::Feature(Feature::Api("B".into()))
                    ]
                ),
                Node::Some(0, vec![Node::Feature(Feature::Api("C".into()))]),
            ]
        );
        assert_eq!(r.namespace.as_deref(), Some("a/b"));
    }

    #[test]
    fn invalid_rules_are_refused_with_capa_reasons() {
        // A number is not a file-scope feature.
        assert!(
            rule("    - number: 1", FILE)
                .unwrap_err()
                .contains("not supported for scopes")
        );
        assert!(
            rule("    - string: 1", FILE)
                .unwrap_err()
                .contains("ambiguous")
        );
        assert!(
            rule("    - os: plan9", FILE)
                .unwrap_err()
                .contains("unexpected os")
        );
        assert!(
            rule("    - number: 1 = a\n      description: b", SPAN)
                .unwrap_err()
                .contains("only one description")
        );
        assert!(rule("    - not:\n      - api: a\n      - api: b", SPAN).is_err());
        assert!(rule("    - api: a\n    - api: b", SPAN).is_err());
        assert!(
            rule(
                "    - bytes: 0G",
                "      static: function\n      dynamic: call"
            )
            .is_err()
        );
        assert!(
            rule("    - api: a", "      static: file")
                .unwrap_err()
                .contains("dynamic scope")
        );
        assert!(
            rule(
                "    - api: a",
                "      static: unsupported\n      dynamic: unsupported"
            )
            .unwrap_err()
            .contains("At least one")
        );
        // A `span of calls` subscope is not allowed below a `call` scope.
        assert!(
            rule(
                "    - span of calls:\n      - api: a",
                "      static: unsupported\n      dynamic: call"
            )
            .is_err()
        );
        assert!(
            rule(
                "    - count(characteristic(nzxor)): (3, 1)",
                "      static: function\n      dynamic: unsupported"
            )
            .unwrap_err()
            .contains("max less than min")
        );
    }

    #[test]
    fn quirks_are_kept() {
        // The second key of a statement mapping is ignored (capa uses the first).
        let r = rule("    - api: a\n      number: 5", SPAN).unwrap();
        assert_eq!(r.root, Node::Feature(Feature::Api("a".into())));
        // `count(string(/re/))` builds a regex child.
        let r = rule("    - count(string(/x/)): 0", FILE).unwrap();
        assert_eq!(r.root, Node::Range(Feature::Regex("/x/".into()), 0, 0));
        // Ordinal APIs keep their DLL; .NET names are untouched.
        assert_eq!(trim_dll_part("ws2_32.#1"), "ws2_32.#1");
        assert_eq!(
            trim_dll_part("System.Convert::FromBase64String"),
            "System.Convert::FromBase64String"
        );
        assert_eq!(trim_dll_part("a.b.c"), "a.b.c");
        assert_eq!(parse_int("0x10"), Some(16));
        assert_eq!(parse_int("-0x10"), Some(-16));
        assert_eq!(parse_int(" 1_0 "), Some(10));
        assert_eq!(parse_int("0x"), None);
        assert_eq!(parse_bytes("01 0A\tff").unwrap(), vec![1, 10, 255]);
    }
}
