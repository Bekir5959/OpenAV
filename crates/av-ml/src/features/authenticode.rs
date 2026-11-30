// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! thrember's `AuthenticodeSignature` group: what signify 0.7.1's
//! `SignedPEFile.iter_signed_datas()` yields, reduced to the eight features.
//!
//! The certificate-table walk follows signify exactly (`SignedPEParseError` silently ends the
//! walk). The PKCS#7 / Authenticode structure is read with a small bounded BER reader (definite
//! lengths) and the structural checks signify performs while parsing (content types, exactly one
//! accepted digest algorithm without parameters, one signer, no CRLs, issuer-and-serial signer
//! ids, required and single-valued attributes, nested signatures, PKCS#9 countersignatures and
//! RFC 3161 timestamps, TSTInfo version and hash algorithm). A failed check is a parse error
//! (`parse_error = 1`, counters keep what was counted before), like signify's `ParseError`.
//! Known differences (asn1crypto's deeper field decoding, indefinite lengths, name comparison by
//! encoding) are listed in `docs/PHASE7_FEATURES.md`.

use super::raw::Authenticode;

/// Nesting limit for nested signatures and countersignatures (signify recurses without one).
const MAX_DEPTH: u32 = 8;
/// At most this many signatures are counted (bounded work on hostile tables).
const MAX_SIGNATURES: u64 = 64;

const OID_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const OID_SPC_INDIRECT: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
const OID_SPC_PE_IMAGE: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0F];
const OID_SPC_OPUS: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0C];
const OID_SPC_STATEMENT: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0B];
const OID_NESTED: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];
const OID_MS_TIMESTAMP: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01];
const OID_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];
const OID_SIGNING_TIME: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05];
const OID_COUNTER_SIGNATURE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06];
const OID_TST_INFO: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04,
];
const DIGEST_OIDS: [&[u8]; 5] = [
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05],
    &[0x2B, 0x0E, 0x03, 0x02, 0x1A],
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
    &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
];

/// A signify `ParseError` (or an asn1crypto `ValueError`/`KeyError`).
#[derive(Debug)]
struct ParseError;

type R<T> = Result<T, ParseError>;

/// One BER element (definite length).
#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    /// First identifier octet (class, constructed bit, low tag number or 0x1F).
    id: u8,
    content: &'a [u8],
}

impl Tlv<'_> {
    fn is(&self, id: u8) -> bool {
        self.id == id
    }
}

/// Reads one element; returns it and the rest.
fn read_tlv(d: &[u8]) -> R<(Tlv<'_>, &[u8])> {
    let (&id, mut rest) = d.split_first().ok_or(ParseError)?;
    let mut number = u32::from(id & 0x1F);
    if number == 0x1F {
        number = 0;
        loop {
            let (&b, r) = rest.split_first().ok_or(ParseError)?;
            rest = r;
            number = number
                .checked_mul(128)
                .and_then(|n| n.checked_add(u32::from(b & 0x7F)))
                .ok_or(ParseError)?;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let (&first, r) = rest.split_first().ok_or(ParseError)?;
    rest = r;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7F);
        // 0x80 = indefinite length (not supported), more than four length octets is absurd here.
        if n == 0 || n > 4 {
            return Err(ParseError);
        }
        let (octets, r) = rest.split_at_checked(n).ok_or(ParseError)?;
        rest = r;
        octets
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b))
    };
    let (content, rest) = rest.split_at_checked(len).ok_or(ParseError)?;
    Ok((Tlv { id, content }, rest))
}

/// All elements of a constructed content (must be consumed completely).
fn children(content: &[u8]) -> R<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let (t, r) = read_tlv(rest)?;
        out.push(t);
        rest = r;
        if out.len() > 4096 {
            return Err(ParseError);
        }
    }
    Ok(out)
}

fn expect<'a>(t: Option<&Tlv<'a>>, id: u8) -> R<Tlv<'a>> {
    match t {
        Some(t) if t.is(id) => Ok(*t),
        _ => Err(ParseError),
    }
}

/// `_get_digest_algorithm`: one of md5/sha1/sha256/sha384/sha512, parameters absent or NULL.
fn check_digest_algorithm(alg: &Tlv<'_>) -> R<()> {
    if !alg.is(0x30) {
        return Err(ParseError);
    }
    let parts = children(alg.content)?;
    let oid = expect(parts.first(), 0x06)?;
    if !DIGEST_OIDS.contains(&oid.content) {
        return Err(ParseError);
    }
    match parts.get(1) {
        None => Ok(()),
        Some(p) if p.is(0x05) && p.content.is_empty() && parts.len() == 2 => Ok(()),
        Some(_) => Err(ParseError),
    }
}

/// Attributes as signify's dict: OID -> values of the **last** attribute of that type.
fn attributes<'a>(content: &'a [u8]) -> R<Vec<(&'a [u8], Vec<Tlv<'a>>)>> {
    let mut out: Vec<(&[u8], Vec<Tlv<'_>>)> = Vec::new();
    for attr in children(content)? {
        if !attr.is(0x30) {
            return Err(ParseError);
        }
        let parts = children(attr.content)?;
        let oid = expect(parts.first(), 0x06)?;
        let values = children(expect(parts.get(1), 0x31)?.content)?;
        if let Some(slot) = out.iter_mut().find(|(k, _)| *k == oid.content) {
            slot.1 = values;
        } else {
            out.push((oid.content, values));
        }
    }
    Ok(out)
}

fn attr<'a, 'b>(attrs: &'b [(&'a [u8], Vec<Tlv<'a>>)], oid: &[u8]) -> Option<&'b [Tlv<'a>]> {
    attrs
        .iter()
        .find(|(k, _)| *k == oid)
        .map(|(_, v)| v.as_slice())
}

/// The single value of an attribute that must occur exactly once (if present).
fn single<'a>(attrs: &[(&'a [u8], Vec<Tlv<'a>>)], oid: &[u8]) -> R<Option<Tlv<'a>>> {
    match attr(attrs, oid) {
        None => Ok(None),
        Some([v]) => Ok(Some(*v)),
        Some(_) => Err(ParseError),
    }
}

/// Which kind of SignerInfo is parsed (signify's subclasses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignerKind {
    Authenticode,
    CounterSigner,
    Rfc3161,
}

/// What thrember reads from one SignerInfo.
#[derive(Debug, Default)]
struct SignerFacts {
    program_name: bool,
    /// Signing time (seconds since the epoch) of the countersigner, if any.
    countersigner_time: Option<f64>,
    /// Signing time attribute of this signer (countersigners).
    signing_time: Option<f64>,
    nested: Vec<SignedFacts>,
}

/// What thrember reads from one Authenticode SignedData.
#[derive(Debug, Default)]
struct SignedFacts {
    certificates: CertNames,
    signer: SignerFacts,
}

fn parse_signer(si: &Tlv<'_>, kind: SignerKind, depth: u32) -> R<SignerFacts> {
    if depth > MAX_DEPTH || !si.is(0x30) {
        return Err(ParseError);
    }
    let parts = children(si.content)?;
    let mut it = parts.iter().peekable();
    expect(it.next(), 0x02)?; // version
    let sid = it.next().ok_or(ParseError)?;
    if !sid.is(0x30) {
        // [0] subjectKeyIdentifier: "Cannot handle SignerInfo.sid with a subject_key_identifier"
        return Err(ParseError);
    }
    let digest_alg = it.next().ok_or(ParseError)?;
    let mut signed = None;
    if it.peek().is_some_and(|t| t.is(0xA0)) {
        signed = it.next().copied();
    }
    expect(it.next(), 0x30)?; // signatureAlgorithm
    expect(it.next(), 0x04)?; // signature
    let mut unsigned = None;
    if it.peek().is_some_and(|t| t.is(0xA1)) {
        unsigned = it.next().copied();
    }
    if it.next().is_some() {
        return Err(ParseError);
    }
    let signed = match signed {
        Some(s) => attributes(s.content)?,
        None => Vec::new(),
    };
    let unsigned = match unsigned {
        Some(u) => attributes(u.content)?,
        None => Vec::new(),
    };
    let required: &[&[u8]] = match kind {
        SignerKind::CounterSigner => &[OID_CONTENT_TYPE, OID_SIGNING_TIME, OID_MESSAGE_DIGEST],
        _ => &[OID_CONTENT_TYPE, OID_MESSAGE_DIGEST],
    };
    if required.iter().any(|oid| attr(&signed, oid).is_none()) {
        return Err(ParseError);
    }
    check_digest_algorithm(digest_alg)?;
    single(&signed, OID_MESSAGE_DIGEST)?;
    if let Some(ct) = single(&signed, OID_CONTENT_TYPE)? {
        let expected = match kind {
            SignerKind::Authenticode => Some(OID_SPC_INDIRECT),
            SignerKind::Rfc3161 => Some(OID_TST_INFO),
            SignerKind::CounterSigner => None,
        };
        if !ct.is(0x06) {
            return Err(ParseError);
        }
        if expected.is_some_and(|e| e != ct.content) {
            return Err(ParseError);
        }
    }
    let mut facts = SignerFacts::default();
    if let Some(t) = single(&signed, OID_SIGNING_TIME)? {
        facts.signing_time = Some(parse_time(&t)?);
    }
    let mut countersigner: Option<SignerFacts> = None;
    if let Some(cs) = single(&unsigned, OID_COUNTER_SIGNATURE)? {
        if kind == SignerKind::Rfc3161 {
            // signify asserts a countersigner class here (thrember would crash).
            return Err(ParseError);
        }
        countersigner = Some(parse_signer(
            &cs,
            SignerKind::CounterSigner,
            depth.saturating_add(1),
        )?);
    }
    if kind == SignerKind::Authenticode {
        single(&signed, OID_SPC_STATEMENT)?;
        if let Some(opus) = single(&signed, OID_SPC_OPUS)? {
            if !opus.is(0x30) {
                return Err(ParseError);
            }
            facts.program_name = children(opus.content)?.iter().any(|t| t.is(0xA0));
        }
        if let Some(values) = attr(&unsigned, OID_NESTED) {
            for ci in values {
                let content = content_info(ci)?;
                facts
                    .nested
                    .push(parse_signed_data(&content, depth.saturating_add(1))?);
            }
        }
        let ms_ts = attr(&unsigned, OID_MS_TIMESTAMP);
        if attr(&unsigned, OID_COUNTER_SIGNATURE).is_some() && ms_ts.is_some() {
            return Err(ParseError);
        }
        if ms_ts.is_some() {
            let ts = single(&unsigned, OID_MS_TIMESTAMP)?.ok_or(ParseError)?;
            let content = content_info(&ts)?;
            facts.countersigner_time = Some(parse_rfc3161(&content, depth.saturating_add(1))?);
        }
    }
    if let Some(cs) = countersigner {
        // `.signing_time` of a countersigner is its signingTime attribute (required).
        facts.countersigner_time = Some(cs.signing_time.ok_or(ParseError)?);
    }
    Ok(facts)
}

/// `ContentInfo` whose content type must be signedData; returns the `[0]` content.
fn content_info<'a>(ci: &Tlv<'a>) -> R<Tlv<'a>> {
    if !ci.is(0x30) {
        return Err(ParseError);
    }
    let parts = children(ci.content)?;
    let oid = expect(parts.first(), 0x06)?;
    if oid.content != OID_SIGNED_DATA {
        return Err(ParseError);
    }
    let wrapper = expect(parts.get(1), 0xA0)?;
    let (inner, _) = read_tlv(wrapper.content)?;
    Ok(inner)
}

/// The generic `SignedData._parse` part; returns (certificates, signer infos, eContent).
/// (issuer, subject) encodings of the certificates of a SignedData.
type CertNames = Vec<(Vec<u8>, Vec<u8>)>;

/// The parts of a SignedData that the callers need.
type SignedDataParts<'a> = (CertNames, Vec<Tlv<'a>>, Option<Tlv<'a>>, bool);

fn signed_data_common<'a>(sd: &Tlv<'a>, expected_content: &[u8]) -> R<SignedDataParts<'a>> {
    if !sd.is(0x30) {
        return Err(ParseError);
    }
    let parts = children(sd.content)?;
    let mut it = parts.iter().peekable();
    expect(it.next(), 0x02)?;
    let algs = children(expect(it.next(), 0x31)?.content)?;
    if algs.len() != 1 {
        return Err(ParseError);
    }
    check_digest_algorithm(algs.first().ok_or(ParseError)?)?;
    let encap = children(expect(it.next(), 0x30)?.content)?;
    let ctype = expect(encap.first(), 0x06)?;
    if ctype.content != expected_content {
        return Err(ParseError);
    }
    let econtent = match encap.get(1) {
        Some(w) if w.is(0xA0) => Some(read_tlv(w.content)?.0),
        Some(_) => return Err(ParseError),
        None => None,
    };
    let mut certificates = Vec::new();
    if it.peek().is_some_and(|t| t.is(0xA0)) {
        let set = it.next().ok_or(ParseError)?;
        for c in children(set.content)? {
            if c.is(0x30) {
                certificates.push(certificate_names(&c)?);
            }
        }
    }
    let mut crls_present = false;
    if it.peek().is_some_and(|t| t.is(0xA1)) {
        let set = it.next().ok_or(ParseError)?;
        crls_present = !children(set.content)?.is_empty();
    }
    let signer_infos = children(expect(it.next(), 0x31)?.content)?;
    if it.next().is_some() {
        return Err(ParseError);
    }
    Ok((certificates, signer_infos, econtent, crls_present))
}

/// The (issuer, subject) encodings of an X.509 certificate.
fn certificate_names(cert: &Tlv<'_>) -> R<(Vec<u8>, Vec<u8>)> {
    let parts = children(cert.content)?;
    let tbs = expect(parts.first(), 0x30)?;
    expect(parts.get(1), 0x30)?;
    expect(parts.get(2), 0x03)?;
    let fields = children(tbs.content)?;
    let mut it = fields.iter().peekable();
    if it.peek().is_some_and(|t| t.is(0xA0)) {
        it.next();
    }
    expect(it.next(), 0x02)?; // serialNumber
    expect(it.next(), 0x30)?; // signature
    let issuer = expect(it.next(), 0x30)?;
    expect(it.next(), 0x30)?; // validity
    let subject = expect(it.next(), 0x30)?;
    Ok((issuer.content.to_vec(), subject.content.to_vec()))
}

/// `AuthenticodeSignedData(...)`.
fn parse_signed_data(sd: &Tlv<'_>, depth: u32) -> R<SignedFacts> {
    if depth > MAX_DEPTH {
        return Err(ParseError);
    }
    let (certificates, signer_infos, econtent, crls_present) =
        signed_data_common(sd, OID_SPC_INDIRECT)?;
    let mut signers = Vec::new();
    for si in &signer_infos {
        signers.push(parse_signer(si, SignerKind::Authenticode, depth)?);
    }
    // SpcInfo: SpcIndirectDataContent { data { type = SpcPeImageData, value }, messageDigest }.
    let mut content = econtent.ok_or(ParseError)?;
    if content.is(0x04) {
        content = read_tlv(content.content)?.0;
    }
    if !content.is(0x30) {
        return Err(ParseError);
    }
    let spc = children(content.content)?;
    let data = children(expect(spc.first(), 0x30)?.content)?;
    if expect(data.first(), 0x06)?.content != OID_SPC_PE_IMAGE {
        return Err(ParseError);
    }
    let md = children(expect(spc.get(1), 0x30)?.content)?;
    check_digest_algorithm(md.first().ok_or(ParseError)?)?;
    expect(md.get(1), 0x04)?;
    if signers.len() != 1 || crls_present {
        return Err(ParseError);
    }
    Ok(SignedFacts {
        certificates,
        signer: signers.pop().ok_or(ParseError)?,
    })
}

/// `RFC3161SignedData(...)`: the TSTInfo genTime.
fn parse_rfc3161(sd: &Tlv<'_>, depth: u32) -> R<f64> {
    if depth > MAX_DEPTH {
        return Err(ParseError);
    }
    let (_, signer_infos, econtent, _) = signed_data_common(sd, OID_TST_INFO)?;
    for si in &signer_infos {
        parse_signer(si, SignerKind::Rfc3161, depth)?;
    }
    let mut content = econtent.ok_or(ParseError)?;
    if content.is(0x04) {
        content = read_tlv(content.content)?.0;
    }
    if !content.is(0x30) {
        return Err(ParseError);
    }
    let fields = children(content.content)?;
    let version = expect(fields.first(), 0x02)?;
    if version.content != [1] {
        return Err(ParseError);
    }
    expect(fields.get(1), 0x06)?; // policy
    let imprint = children(expect(fields.get(2), 0x30)?.content)?;
    check_digest_algorithm(imprint.first().ok_or(ParseError)?)?;
    expect(imprint.get(1), 0x04)?;
    expect(fields.get(3), 0x02)?; // serialNumber
    let gen_time = expect(fields.get(4), 0x18)?;
    let t = parse_time(&gen_time)?;
    if signer_infos.len() != 1 {
        return Err(ParseError);
    }
    Ok(t)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y.saturating_sub(1) } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m.saturating_add(9)).rem_euclid(12);
    let doy = (153i64.saturating_mul(mp).saturating_add(2) / 5).saturating_add(d.saturating_sub(1));
    let doe = yoe
        .saturating_mul(365)
        .saturating_add(yoe / 4)
        .saturating_sub(yoe / 100)
        .saturating_add(doy);
    era.saturating_mul(146_097)
        .saturating_add(doe)
        .saturating_sub(719_468)
}

fn digits(s: &[u8]) -> R<i64> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return Err(ParseError);
    }
    Ok(s.iter().fold(0i64, |a, b| {
        a.saturating_mul(10)
            .saturating_add(i64::from(b.wrapping_sub(b'0')))
    }))
}

/// UTCTime / GeneralizedTime -> `datetime.timestamp()` (seconds since the epoch, microsecond
/// resolution, computed like CPython's `timedelta.total_seconds()`).
fn parse_time(t: &Tlv<'_>) -> R<f64> {
    let s = t.content;
    let (year, rest) = match t.id {
        0x17 => {
            let yy = digits(s.get(..2).ok_or(ParseError)?)?;
            (
                if yy < 50 {
                    yy.saturating_add(2000)
                } else {
                    yy.saturating_add(1900)
                },
                s.get(2..).ok_or(ParseError)?,
            )
        }
        0x18 => (
            digits(s.get(..4).ok_or(ParseError)?)?,
            s.get(4..).ok_or(ParseError)?,
        ),
        _ => return Err(ParseError),
    };
    let field =
        |a: usize| -> R<i64> { digits(rest.get(a..a.saturating_add(2)).ok_or(ParseError)?) };
    let (month, day, hour, minute) = (field(0)?, field(2)?, field(4)?, field(6)?);
    let mut pos = 8usize;
    let mut second = 0i64;
    if rest.get(pos).is_some_and(u8::is_ascii_digit) {
        second = field(pos)?;
        pos = pos.saturating_add(2);
    }
    let mut micros = 0i64;
    if matches!(rest.get(pos), Some(b'.' | b',')) {
        pos = pos.saturating_add(1);
        let start = pos;
        while rest.get(pos).is_some_and(u8::is_ascii_digit) {
            pos = pos.saturating_add(1);
        }
        let frac = rest.get(start..pos).ok_or(ParseError)?;
        let mut six = [b'0'; 6];
        for (d, s) in six.iter_mut().zip(frac) {
            *d = *s;
        }
        micros = digits(&six)?;
    }
    let mut offset_secs = 0i64;
    match rest.get(pos..) {
        Some(b"Z") | Some(b"") => {}
        Some([sign @ (b'+' | b'-'), h1, h2, m1, m2]) => {
            let off = digits(&[*h1, *h2])?
                .saturating_mul(3600)
                .saturating_add(digits(&[*m1, *m2])?.saturating_mul(60));
            offset_secs = if *sign == b'+' {
                off
            } else {
                0i64.saturating_sub(off)
            };
        }
        _ => return Err(ParseError),
    }
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(ParseError);
    }
    let secs = days_from_civil(year, month, day)
        .saturating_mul(86_400)
        .saturating_add(hour.saturating_mul(3600))
        .saturating_add(minute.saturating_mul(60))
        .saturating_add(second)
        .saturating_sub(offset_secs);
    let total_micros = secs.saturating_mul(1_000_000).saturating_add(micros);
    Ok(total_micros as f64 / 1e6)
}

/// signify's `_parse_cert_table` (only the type/revision/blob of each entry), stopping where
/// signify raises `SignedPEParseError` (which `iter_signed_datas` swallows).
fn cert_table_entries(data: &[u8]) -> Vec<(u16, u16, &[u8])> {
    let mut out = Vec::new();
    let len = data.len() as u64;
    let rd16 = |o: u64| -> Option<u16> {
        let o = usize::try_from(o).ok()?;
        let b = data.get(o..o.checked_add(2)?)?;
        Some(u16::from_le_bytes([*b.first()?, *b.get(1)?]))
    };
    let rd32 = |o: u64| -> Option<u32> {
        let o = usize::try_from(o).ok()?;
        let b = data.get(o..o.checked_add(4)?)?;
        Some(u32::from_le_bytes([
            *b.first()?,
            *b.get(1)?,
            *b.get(2)?,
            *b.get(3)?,
        ]))
    };
    // _parse_pe_header_locations (struct.error on short reads -> None -> no table).
    if data.get(..2) != Some(b"MZ") {
        return out;
    }
    let Some(pe_offset) = rd32(0x3C).map(u64::from) else {
        return out;
    };
    if pe_offset >= len {
        return out;
    }
    if data
        .get(usize::try_from(pe_offset).unwrap_or(usize::MAX)..)
        .and_then(|d| d.get(..4))
        != Some(b"PE\0\0")
    {
        return out;
    }
    let Some(opt_size) = rd16(pe_offset.saturating_add(20)).map(u64::from) else {
        return out;
    };
    let opt_off = pe_offset.saturating_add(24);
    if opt_size.saturating_add(opt_off) > len || opt_size < 68 {
        return out;
    }
    let (rva_base, cert_base) = match rd16(opt_off) {
        Some(0x10B) => (opt_off.saturating_add(92), opt_off.saturating_add(128)),
        Some(0x20B) => (opt_off.saturating_add(108), opt_off.saturating_add(144)),
        _ => return out,
    };
    if opt_off.saturating_add(opt_size) < rva_base.saturating_add(4) {
        return out;
    }
    let Some(number_of_rva) = rd32(rva_base) else {
        return out;
    };
    if number_of_rva < 5 || opt_off.saturating_add(opt_size) < cert_base.saturating_add(8) {
        return out;
    }
    let (Some(address), Some(size)) = (rd32(cert_base), rd32(cert_base.saturating_add(4))) else {
        return out;
    };
    let (address, size) = (u64::from(address), u64::from(size));
    if size == 0 || address < opt_size.saturating_add(opt_off) || address.saturating_add(size) > len
    {
        return out;
    }
    let end = address.saturating_add(size);
    let mut position = address;
    while position < end && out.len() < 4096 {
        if position.saturating_add(8) > len {
            break;
        }
        let (Some(length), Some(revision), Some(kind)) = (
            rd32(position),
            rd16(position.saturating_add(4)),
            rd16(position.saturating_add(6)),
        ) else {
            break;
        };
        let length = u64::from(length);
        if length <= 8 || position.saturating_add(length) > end {
            break;
        }
        let start = usize::try_from(position.saturating_add(8)).unwrap_or(usize::MAX);
        let stop = usize::try_from(position.saturating_add(length)).unwrap_or(usize::MAX);
        let Some(blob) = data.get(start..stop) else {
            break;
        };
        out.push((revision, kind, blob));
        position = position
            .saturating_add(length)
            .saturating_add(8u64.saturating_sub(length % 8) % 8);
    }
    out
}

/// thrember's `AuthenticodeSignature.raw_features` (`pe_timestamp` = COFF TimeDateStamp).
pub(crate) fn features(data: &[u8], pe_timestamp: u32) -> Authenticode {
    let mut raw = Authenticode::default();
    let mut on_signed = |raw: &mut Authenticode, sd: &SignedFacts| {
        raw.num_certs = raw.num_certs.saturating_add(1);
        if !sd.signer.program_name {
            raw.empty_program_name = 1;
        }
        if let Some(t) = sd.signer.countersigner_time {
            if t >= raw.latest_signing_time {
                raw.latest_signing_time = t;
            }
            raw.signing_time_diff = t - f64::from(pe_timestamp);
        } else {
            raw.no_countersigner = 1;
        }
        let n = sd.certificates.len() as u64;
        if n > raw.chain_max_depth {
            raw.chain_max_depth = n;
        }
        let upto = sd.certificates.len().saturating_sub(1);
        if sd
            .certificates
            .iter()
            .take(upto)
            .any(|(issuer, subject)| issuer == subject)
        {
            raw.self_signed = 1;
        }
    };
    // Depth-first like `recursive_nested`: the outer signature, then its nested ones.
    fn walk(
        raw: &mut Authenticode,
        sd: &SignedFacts,
        f: &mut dyn FnMut(&mut Authenticode, &SignedFacts),
    ) {
        if raw.num_certs >= MAX_SIGNATURES {
            return;
        }
        f(raw, sd);
        for n in &sd.signer.nested {
            walk(raw, n, f);
        }
    }
    for (revision, kind, blob) in cert_table_entries(data) {
        if revision != 0x200 {
            break;
        }
        if kind != 2 {
            continue;
        }
        let parsed = read_tlv(blob)
            .and_then(|(ci, _)| content_info(&ci))
            .and_then(|sd| parse_signed_data(&sd, 0));
        match parsed {
            Ok(sd) => walk(&mut raw, &sd, &mut on_signed),
            Err(ParseError) => {
                raw.parse_error = 1;
                break;
            }
        }
    }
    raw
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let utc = Tlv {
            id: 0x17,
            content: b"230810072050Z",
        };
        assert_eq!(parse_time(&utc).unwrap(), 1_691_652_050.0);
        let gtime = Tlv {
            id: 0x18,
            content: b"20230810072050.595Z",
        };
        assert_eq!(parse_time(&gtime).unwrap(), 1_691_652_050.595);
        let old = Tlv {
            id: 0x17,
            content: b"991231235959Z",
        };
        assert_eq!(parse_time(&old).unwrap(), 946_684_799.0);
    }

    #[test]
    fn not_a_pe_has_no_table() {
        assert!(cert_table_entries(b"MZ").is_empty());
        assert_eq!(features(b"", 0), Authenticode::default());
    }
}
