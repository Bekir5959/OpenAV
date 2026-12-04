// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The update manifest: a bounded, canonical binary format (D-163).
//!
//! All integers little-endian. A manifest file is the **body** followed by the **signature
//! block**; nothing may follow the signature block.
//!
//! ```text
//! body:
//!   magic          8   "OAVUPDM1"
//!   format         u16 = 1
//!   flags          u16   bit 0: a next keyset follows; other bits must be 0
//!   channel_len    u8    1..=32, then channel bytes [a-z0-9-]
//!   counter        u64   release counter, >= 1
//!   issued_at      i64   Unix seconds
//!   expires_at     i64   Unix seconds, > issued_at
//!   [flag 0] next keyset:
//!     version      u64
//!     threshold    u8    1..=count
//!     count        u8    1..=8, then count x 32-byte Ed25519 public keys
//!   artefact_count u16   1..=64, then per artefact:
//!     kind         u8    ArtefactKind
//!     name_len     u8    1..=64, then name bytes [a-z0-9._-], unique, not starting with '.'
//!     length       u64   <= 4 GiB
//!     sha256       32
//! signature block:
//!   magic          8   "OAVSIGS1"
//!   count          u8    1..=8, then per signature:
//!     key_id       32    SHA-256 of the signer's public key, unique
//!     signature    64    Ed25519 over SIGNING_CONTEXT || body
//! ```
//!
//! Signatures cover the domain-separation string [`SIGNING_CONTEXT`] followed by the body, so a
//! signature over a manifest can never be valid for another kind of message. The whole file is
//! at most [`MAX_MANIFEST_LEN`] bytes.

use std::fmt;

/// Body magic.
pub const BODY_MAGIC: &[u8; 8] = b"OAVUPDM1";
/// Signature block magic.
pub const SIG_MAGIC: &[u8; 8] = b"OAVSIGS1";
/// Format version.
pub const FORMAT_VERSION: u16 = 1;
/// Prefix of every signed message.
pub const SIGNING_CONTEXT: &[u8] = b"OpenAV update manifest v1\0";
/// Largest manifest file.
pub const MAX_MANIFEST_LEN: usize = 64 * 1024;
/// Most artefacts in one manifest.
pub const MAX_ARTEFACTS: usize = 64;
/// Largest artefact.
pub const MAX_ARTEFACT_LEN: u64 = 4 * 1024 * 1024 * 1024;
/// Most signatures.
pub const MAX_SIGNATURES: usize = 8;
const MAX_CHANNEL: usize = 32;
const MAX_NAME: usize = 64;
const FLAG_NEXT_KEYSET: u16 = 1;

/// What an artefact is (how the engine uses it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArtefactKind {
    /// A YARA rule file (`*.yar` / `*.yara`); any number.
    Yara,
    /// The malicious hash database (text or `AVHASHDB` v2); at most one.
    HashDb,
    /// The clean-hash list; at most one.
    CleanHashDb,
    /// The signer list (TOML); at most one.
    Signers,
    /// The TLSH family list; at most one.
    FuzzyFamilies,
    /// The icon reference set; at most one.
    IconReferences,
    /// The main static ML model (`.oavm`); together with the other two ML kinds.
    MlMain,
    /// The monotone static ML model (`.oavm`).
    MlMonotone,
    /// The thresholds calibrated for exactly these two models (TOML).
    MlThresholds,
}

impl ArtefactKind {
    /// Every kind, in code order.
    pub const ALL: [Self; 9] = [
        Self::Yara,
        Self::HashDb,
        Self::CleanHashDb,
        Self::Signers,
        Self::FuzzyFamilies,
        Self::IconReferences,
        Self::MlMain,
        Self::MlMonotone,
        Self::MlThresholds,
    ];

    /// The wire code.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Yara => 1,
            Self::HashDb => 2,
            Self::CleanHashDb => 3,
            Self::Signers => 4,
            Self::FuzzyFamilies => 5,
            Self::IconReferences => 6,
            Self::MlMain => 7,
            Self::MlMonotone => 8,
            Self::MlThresholds => 9,
        }
    }

    /// The kind for a wire code.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.code() == code)
    }

    /// The command-line / text name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Yara => "yara",
            Self::HashDb => "hashdb",
            Self::CleanHashDb => "clean-hashdb",
            Self::Signers => "signers",
            Self::FuzzyFamilies => "fuzzy-families",
            Self::IconReferences => "icon-references",
            Self::MlMain => "ml-main",
            Self::MlMonotone => "ml-monotone",
            Self::MlThresholds => "ml-thresholds",
        }
    }

    /// The kind for a text name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == name)
    }
}

/// One artefact of a definition set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artefact {
    /// What it is.
    pub kind: ArtefactKind,
    /// File name inside the set (`[a-z0-9._-]`, ≤ 64 bytes, not starting with `.`).
    pub name: String,
    /// Exact length in bytes.
    pub length: u64,
    /// SHA-256 of the content.
    pub sha256: [u8; 32],
}

/// The signed body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Update channel (`stable`, `test`, …).
    pub channel: String,
    /// Release counter (anti-rollback).
    pub counter: u64,
    /// Issue time, Unix seconds.
    pub issued_at: i64,
    /// Expiry time, Unix seconds.
    pub expires_at: i64,
    /// Rotation: the keyset that becomes trusted when this manifest is accepted
    /// (`version`, `threshold`, raw public keys).
    pub next_keyset: Option<(u64, u8, Vec<[u8; 32]>)>,
    /// The artefacts.
    pub artefacts: Vec<Artefact>,
}

/// A parsed manifest file: body, its exact bytes, and the signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedManifest {
    /// The parsed body.
    pub manifest: Manifest,
    /// The exact body bytes (what the signatures cover after [`SIGNING_CONTEXT`]).
    pub body: Vec<u8>,
    /// `(key id, signature)` pairs.
    pub signatures: Vec<([u8; 32], [u8; 64])>,
}

/// Why a manifest is malformed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// The file is larger than [`MAX_MANIFEST_LEN`].
    TooLarge,
    /// The file ends early.
    Truncated,
    /// A magic number or the format version is wrong.
    BadMagic,
    /// A field violates its rule (named).
    BadField(&'static str),
    /// Bytes follow the signature block.
    TrailingBytes,
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "manifest larger than {MAX_MANIFEST_LEN} bytes"),
            Self::Truncated => f.write_str("manifest truncated"),
            Self::BadMagic => f.write_str("not an OpenAV update manifest (magic/version)"),
            Self::BadField(name) => write!(f, "invalid manifest field: {name}"),
            Self::TrailingBytes => f.write_str("bytes after the signature block"),
        }
    }
}

impl std::error::Error for ManifestError {}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ManifestError> {
        let end = self.pos.checked_add(n).ok_or(ManifestError::Truncated)?;
        let bytes = self
            .data
            .get(self.pos..end)
            .ok_or(ManifestError::Truncated)?;
        self.pos = end;
        Ok(bytes)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ManifestError> {
        self.take(N)?
            .try_into()
            .map_err(|_| ManifestError::Truncated)
    }

    fn u8(&mut self) -> Result<u8, ManifestError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, ManifestError> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, ManifestError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn i64(&mut self) -> Result<i64, ManifestError> {
        Ok(i64::from_le_bytes(self.array()?))
    }
}

fn valid_channel(c: &[u8]) -> bool {
    (1..=MAX_CHANNEL).contains(&c.len())
        && c.iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Whether `name` is a valid artefact file name.
#[must_use]
pub fn valid_name(name: &[u8]) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name.first() != Some(&b'.')
        // Windows drops a trailing dot, so `a.` would alias `a` (D-258).
        && name.last() != Some(&b'.')
        && name.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        && name != b"manifest.bin"
        && !is_reserved_device_name(name)
}

/// Windows device names (`con`, `nul`, `com1`, …) open the device whatever extension follows
/// (`nul.yar`), so an artefact with such a stem never creates the file it describes (D-258).
fn is_reserved_device_name(name: &[u8]) -> bool {
    let stem = name.split(|b| *b == b'.').next().unwrap_or(name);
    matches!(stem, b"con" | b"prn" | b"aux" | b"nul")
        || (stem.len() == 4
            && (stem.starts_with(b"com") || stem.starts_with(b"lpt"))
            && stem.get(3).is_some_and(u8::is_ascii_digit))
}

impl Manifest {
    /// Checks the semantic rules shared by the parser and the encoder.
    fn check(&self) -> Result<(), ManifestError> {
        if !valid_channel(self.channel.as_bytes()) {
            return Err(ManifestError::BadField("channel"));
        }
        if self.counter == 0 {
            return Err(ManifestError::BadField("counter"));
        }
        if self.expires_at <= self.issued_at {
            return Err(ManifestError::BadField("expires_at"));
        }
        if let Some((_, threshold, keys)) = &self.next_keyset
            && (keys.is_empty()
                || keys.len() > crate::keyset::MAX_KEYS
                || *threshold == 0
                || usize::from(*threshold) > keys.len())
        {
            return Err(ManifestError::BadField("next_keyset"));
        }
        if self.artefacts.is_empty() || self.artefacts.len() > MAX_ARTEFACTS {
            return Err(ManifestError::BadField("artefact_count"));
        }
        for (i, a) in self.artefacts.iter().enumerate() {
            if !valid_name(a.name.as_bytes()) {
                return Err(ManifestError::BadField("artefact name"));
            }
            if a.length > MAX_ARTEFACT_LEN {
                return Err(ManifestError::BadField("artefact length"));
            }
            if self.artefacts.iter().take(i).any(|b| b.name == a.name) {
                return Err(ManifestError::BadField("duplicate artefact name"));
            }
            let single = a.kind != ArtefactKind::Yara;
            if single && self.artefacts.iter().take(i).any(|b| b.kind == a.kind) {
                return Err(ManifestError::BadField("artefact kind given twice"));
            }
            if a.kind == ArtefactKind::Yara
                && !(a.name.ends_with(".yar") || a.name.ends_with(".yara"))
            {
                return Err(ManifestError::BadField("yara artefact name"));
            }
        }
        let ml = [
            ArtefactKind::MlMain,
            ArtefactKind::MlMonotone,
            ArtefactKind::MlThresholds,
        ]
        .map(|k| self.artefacts.iter().any(|a| a.kind == k));
        if ml.iter().any(|&p| p) && !ml.iter().all(|&p| p) {
            return Err(ManifestError::BadField(
                "ML models and thresholds must be delivered together",
            ));
        }
        Ok(())
    }

    /// The canonical body bytes.
    ///
    /// # Errors
    /// The manifest violates a field rule.
    pub fn encode(&self) -> Result<Vec<u8>, ManifestError> {
        self.check()?;
        let mut b = Vec::with_capacity(256);
        b.extend_from_slice(BODY_MAGIC);
        b.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        let flags = if self.next_keyset.is_some() {
            FLAG_NEXT_KEYSET
        } else {
            0
        };
        b.extend_from_slice(&flags.to_le_bytes());
        b.push(u8::try_from(self.channel.len()).map_err(|_| ManifestError::BadField("channel"))?);
        b.extend_from_slice(self.channel.as_bytes());
        b.extend_from_slice(&self.counter.to_le_bytes());
        b.extend_from_slice(&self.issued_at.to_le_bytes());
        b.extend_from_slice(&self.expires_at.to_le_bytes());
        if let Some((version, threshold, keys)) = &self.next_keyset {
            b.extend_from_slice(&version.to_le_bytes());
            b.push(*threshold);
            b.push(u8::try_from(keys.len()).map_err(|_| ManifestError::BadField("next_keyset"))?);
            for k in keys {
                b.extend_from_slice(k);
            }
        }
        b.extend_from_slice(
            &u16::try_from(self.artefacts.len())
                .map_err(|_| ManifestError::BadField("artefact_count"))?
                .to_le_bytes(),
        );
        for a in &self.artefacts {
            b.push(a.kind.code());
            b.push(
                u8::try_from(a.name.len()).map_err(|_| ManifestError::BadField("artefact name"))?,
            );
            b.extend_from_slice(a.name.as_bytes());
            b.extend_from_slice(&a.length.to_le_bytes());
            b.extend_from_slice(&a.sha256);
        }
        Ok(b)
    }

    fn parse_body(r: &mut Reader<'_>) -> Result<Self, ManifestError> {
        if r.take(8)? != BODY_MAGIC || r.u16()? != FORMAT_VERSION {
            return Err(ManifestError::BadMagic);
        }
        let flags = r.u16()?;
        if flags & !FLAG_NEXT_KEYSET != 0 {
            return Err(ManifestError::BadField("flags"));
        }
        let clen = usize::from(r.u8()?);
        let channel = r.take(clen)?;
        if !valid_channel(channel) {
            return Err(ManifestError::BadField("channel"));
        }
        let channel =
            String::from_utf8(channel.to_vec()).map_err(|_| ManifestError::BadField("channel"))?;
        let counter = r.u64()?;
        let issued_at = r.i64()?;
        let expires_at = r.i64()?;
        let next_keyset = if flags & FLAG_NEXT_KEYSET != 0 {
            let version = r.u64()?;
            let threshold = r.u8()?;
            let count = usize::from(r.u8()?);
            if count == 0 || count > crate::keyset::MAX_KEYS {
                return Err(ManifestError::BadField("next_keyset"));
            }
            let mut keys = Vec::with_capacity(count);
            for _ in 0..count {
                keys.push(r.array::<32>()?);
            }
            Some((version, threshold, keys))
        } else {
            None
        };
        let count = usize::from(r.u16()?);
        if count == 0 || count > MAX_ARTEFACTS {
            return Err(ManifestError::BadField("artefact_count"));
        }
        let mut artefacts = Vec::with_capacity(count);
        for _ in 0..count {
            let kind =
                ArtefactKind::from_code(r.u8()?).ok_or(ManifestError::BadField("artefact kind"))?;
            let nlen = usize::from(r.u8()?);
            let name = r.take(nlen)?;
            if !valid_name(name) {
                return Err(ManifestError::BadField("artefact name"));
            }
            let name = String::from_utf8(name.to_vec())
                .map_err(|_| ManifestError::BadField("artefact name"))?;
            let length = r.u64()?;
            let sha256 = r.array::<32>()?;
            artefacts.push(Artefact {
                kind,
                name,
                length,
                sha256,
            });
        }
        let m = Self {
            channel,
            counter,
            issued_at,
            expires_at,
            next_keyset,
            artefacts,
        };
        m.check()?;
        Ok(m)
    }

    /// The artefact named `name`.
    #[must_use]
    pub fn artefact(&self, name: &str) -> Option<&Artefact> {
        self.artefacts.iter().find(|a| a.name == name)
    }
}

impl SignedManifest {
    /// Parses a manifest file (no signature check; see [`crate::verify::verify_manifest`]).
    ///
    /// # Errors
    /// The first structural problem found.
    pub fn parse(file: &[u8]) -> Result<Self, ManifestError> {
        if file.len() > MAX_MANIFEST_LEN {
            return Err(ManifestError::TooLarge);
        }
        let mut r = Reader { data: file, pos: 0 };
        let manifest = Manifest::parse_body(&mut r)?;
        let body = file.get(..r.pos).ok_or(ManifestError::Truncated)?.to_vec();
        if r.take(8)? != SIG_MAGIC {
            return Err(ManifestError::BadMagic);
        }
        let count = usize::from(r.u8()?);
        if count == 0 || count > MAX_SIGNATURES {
            return Err(ManifestError::BadField("signature count"));
        }
        let mut signatures: Vec<([u8; 32], [u8; 64])> = Vec::with_capacity(count);
        for _ in 0..count {
            let id = r.array::<32>()?;
            let sig = r.array::<64>()?;
            if signatures.iter().any(|(other, _)| other == &id) {
                return Err(ManifestError::BadField("duplicate signature key id"));
            }
            signatures.push((id, sig));
        }
        if r.pos != file.len() {
            return Err(ManifestError::TrailingBytes);
        }
        Ok(Self {
            manifest,
            body,
            signatures,
        })
    }

    /// The canonical file bytes.
    ///
    /// # Errors
    /// No signatures, too many, or duplicate key ids.
    pub fn encode(&self) -> Result<Vec<u8>, ManifestError> {
        if self.signatures.is_empty() || self.signatures.len() > MAX_SIGNATURES {
            return Err(ManifestError::BadField("signature count"));
        }
        let mut out = self.body.clone();
        out.extend_from_slice(SIG_MAGIC);
        out.push(
            u8::try_from(self.signatures.len())
                .map_err(|_| ManifestError::BadField("signature count"))?,
        );
        for (id, sig) in &self.signatures {
            out.extend_from_slice(id);
            out.extend_from_slice(sig);
        }
        if out.len() > MAX_MANIFEST_LEN {
            return Err(ManifestError::TooLarge);
        }
        Ok(out)
    }

    /// The message a signature covers.
    #[must_use]
    pub fn signed_message(body: &[u8]) -> Vec<u8> {
        let mut m = Vec::with_capacity(SIGNING_CONTEXT.len().saturating_add(body.len()));
        m.extend_from_slice(SIGNING_CONTEXT);
        m.extend_from_slice(body);
        m
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn device_names_and_trailing_dots_are_not_artefact_names() {
        for bad in [
            &b"nul"[..],
            b"con.yar",
            b"aux.txt",
            b"prn",
            b"com1",
            b"lpt9.bin",
            b"a.",
            b"rules.",
        ] {
            assert!(!valid_name(bad), "{}", String::from_utf8_lossy(bad));
        }
        for good in [
            &b"rules.yar"[..],
            b"console.txt",
            b"com10",
            b"nulls",
            b"a.b",
            b"compile.bin",
        ] {
            assert!(valid_name(good), "{}", String::from_utf8_lossy(good));
        }
    }

    pub(crate) fn sample() -> Manifest {
        Manifest {
            channel: "stable".into(),
            counter: 7,
            issued_at: 1_000,
            expires_at: 2_000,
            next_keyset: None,
            artefacts: vec![
                Artefact {
                    kind: ArtefactKind::Yara,
                    name: "a.yar".into(),
                    length: 10,
                    sha256: [1; 32],
                },
                Artefact {
                    kind: ArtefactKind::HashDb,
                    name: "hashes.txt".into(),
                    length: 0,
                    sha256: [2; 32],
                },
            ],
        }
    }

    fn signed(m: &Manifest) -> Vec<u8> {
        SignedManifest {
            manifest: m.clone(),
            body: m.encode().unwrap(),
            signatures: vec![([3; 32], [4; 64])],
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn round_trip_is_canonical() {
        let mut m = sample();
        m.next_keyset = Some((3, 1, vec![[9; 32], [8; 32]]));
        let file = signed(&m);
        let p = SignedManifest::parse(&file).unwrap();
        assert_eq!(p.manifest, m);
        assert_eq!(p.encode().unwrap(), file);
        assert_eq!(p.signatures, vec![([3; 32], [4; 64])]);
        assert_eq!(p.manifest.artefact("a.yar").unwrap().length, 10);
        assert!(SignedManifest::signed_message(&p.body).starts_with(SIGNING_CONTEXT));
    }

    #[test]
    fn every_structural_error_is_rejected() {
        let file = signed(&sample());
        for cut in 0..file.len() {
            assert!(SignedManifest::parse(&file[..cut]).is_err(), "cut at {cut}");
        }
        let mut extra = file.clone();
        extra.push(0);
        assert_eq!(
            SignedManifest::parse(&extra).unwrap_err(),
            ManifestError::TrailingBytes
        );
        let mut bad = file.clone();
        bad[0] = b'X';
        assert_eq!(
            SignedManifest::parse(&bad).unwrap_err(),
            ManifestError::BadMagic
        );
        let mut flags = file.clone();
        flags[10] = 2;
        assert_eq!(
            SignedManifest::parse(&flags).unwrap_err(),
            ManifestError::BadField("flags")
        );
        assert_eq!(
            SignedManifest::parse(&vec![0; MAX_MANIFEST_LEN + 1]).unwrap_err(),
            ManifestError::TooLarge
        );
    }

    #[test]
    fn field_rules() {
        let check = |f: &dyn Fn(&mut Manifest)| {
            let mut m = sample();
            f(&mut m);
            m.encode().unwrap_err()
        };
        assert_eq!(
            check(&|m| m.channel = "Stable".into()),
            ManifestError::BadField("channel")
        );
        assert_eq!(
            check(&|m| m.counter = 0),
            ManifestError::BadField("counter")
        );
        assert_eq!(
            check(&|m| m.expires_at = m.issued_at),
            ManifestError::BadField("expires_at")
        );
        assert_eq!(
            check(&|m| m.artefacts.clear()),
            ManifestError::BadField("artefact_count")
        );
        assert_eq!(
            check(&|m| m.artefacts[0].name = "../x.yar".into()),
            ManifestError::BadField("artefact name")
        );
        assert_eq!(
            check(&|m| m.artefacts[0].name = ".x.yar".into()),
            ManifestError::BadField("artefact name")
        );
        assert_eq!(
            check(&|m| m.artefacts[1].name = "manifest.bin".into()),
            ManifestError::BadField("artefact name")
        );
        assert_eq!(
            check(&|m| m.artefacts[1].name = "a.yar".into()),
            ManifestError::BadField("duplicate artefact name")
        );
        assert_eq!(
            check(&|m| m.artefacts[0].name = "a.txt".into()),
            ManifestError::BadField("yara artefact name")
        );
        assert_eq!(
            check(&|m| m.artefacts[1].length = MAX_ARTEFACT_LEN + 1),
            ManifestError::BadField("artefact length")
        );
        assert_eq!(
            check(&|m| {
                let mut a = m.artefacts[1].clone();
                a.name = "other.txt".into();
                m.artefacts.push(a);
            }),
            ManifestError::BadField("artefact kind given twice")
        );
        assert!(matches!(
            check(&|m| m.artefacts[1].kind = ArtefactKind::MlMain),
            ManifestError::BadField(_)
        ));
        assert_eq!(
            check(&|m| m.next_keyset = Some((1, 2, vec![[1; 32]]))),
            ManifestError::BadField("next_keyset")
        );
        for k in ArtefactKind::ALL {
            assert_eq!(ArtefactKind::from_code(k.code()), Some(k));
            assert_eq!(ArtefactKind::from_name(k.name()), Some(k));
        }
        assert_eq!(ArtefactKind::from_code(0), None);
    }
}
