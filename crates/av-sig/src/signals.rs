// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Mapping of signature facts to [`av_core::Signal`]s.

use av_core::{Signal, SignalSource};
use serde::{Deserialize, Serialize};

use crate::pure::{SigInfo, sanitize};

/// The embedded Authenticode digest does not match the file content (SigThief, patched binary).
pub const SIG_HASH_MISMATCH: &str = "SIG-HASH-MISMATCH";
/// The OS rejected the signature for a reason other than a digest mismatch.
pub const SIG_INVALID: &str = "SIG-INVALID";
/// A certificate table is present but cannot be parsed as an Authenticode signature.
pub const SIG_MALFORMED: &str = "SIG-MALFORMED";
/// No signature (informational).
pub const SIG_UNSIGNED: &str = "SIG-UNSIGNED";
/// An embedded signature is present but was not verified by the OS (informational).
pub const SIG_PRESENT: &str = "SIG-PRESENT";
/// OS-verified signature that chains to a Microsoft root, or a system catalog signature.
pub const SIG_VALID_MICROSOFT: &str = "SIG-VALID-MICROSOFT";
/// OS-verified signature of another signer.
pub const SIG_VALID: &str = "SIG-VALID";

/// `TRUST_E_BAD_DIGEST` (0x80096010): the OS computed a different Authenticode digest.
pub const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32.cast_signed();

/// MITRE ATT&CK: Subvert Trust Controls — Code Signing.
const ATTACK_CODE_SIGNING: &str = "T1553.002";

/// Platform-neutral form of the OS trust decision, so that [`to_signals`] (and reports produced
/// on Windows) can be used on every platform. On Windows it is produced from
/// `TrustResult` (`OsTrust::from`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum OsTrust {
    /// The OS verified the signature.
    Signed {
        /// Display name of the signer certificate, if it could be read.
        signer: Option<String>,
        /// The signature comes from the system catalog database, not from the file itself.
        catalog: bool,
        /// The signer chain ends in a Microsoft root (`CERT_CHAIN_POLICY_MICROSOFT_ROOT`).
        microsoft_root: bool,
        /// SHA-256 of the signer certificate's DER bytes (lower-case hex), if it could be read
        /// (D-64). For a catalog signature it is the catalog signer's certificate.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thumbprint_sha256: Option<String>,
        /// Trustworthy signing time: the time of a counter-signature (timestamp) that the OS
        /// verified, in seconds since the Unix epoch (UTC). `None` without such a timestamp.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp_unix: Option<i64>,
    },
    /// Neither an embedded signature nor a catalog entry was found.
    Unsigned,
    /// A signature exists but the OS rejected it (a trust verdict: `TRUST_E_*`, `CERT_E_*`,
    /// `CRYPT_E_*`).
    Invalid {
        /// The `WinVerifyTrust` status (an `HRESULT`).
        hresult: i32,
        /// SHA-256 of the signer certificate's DER bytes, read for certificate-status
        /// rejections ([`is_certificate_status`]: revoked, expired, untrusted root, explicit
        /// distrust, …) where the provider state holds the signer (D-64).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        thumbprint_sha256: Option<String>,
        /// Trustworthy signing time as for [`OsTrust::Signed`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp_unix: Option<i64>,
    },
    /// The OS check itself failed (access denied, out of memory, catalog machinery failure …).
    /// This is an operational problem, not evidence: it produces **no signal**; callers report
    /// it as a partial scan (D-21).
    Error {
        /// The failing status (an `HRESULT`).
        hresult: i32,
    },
}

/// Whether an `HRESULT` from `WinVerifyTrust` is a trust verdict (facility `CERT` 0x0B or
/// `SECURITY` 0x09, which covers `TRUST_E_*`, `CERT_E_*` and `CRYPT_E_*`) rather than an
/// operational failure (e.g. `E_ACCESSDENIED`, Win32 errors).
#[must_use]
pub const fn is_trust_hresult(hresult: i32) -> bool {
    let facility = (hresult.cast_unsigned() >> 16) & 0x1FFF;
    hresult < 0 && (facility == 0x0B || facility == 0x09)
}

/// Whether a `WinVerifyTrust` rejection is about the **certificate** rather than about the
/// signature or the file: `CERT_E_EXPIRED` (0x800B0101) through `CERT_E_UNTRUSTEDCA`
/// (0x800B0112), which includes `CERT_E_REVOKED`, `CERT_E_UNTRUSTEDROOT`, `CERT_E_CHAINING` and
/// `TRUST_E_EXPLICIT_DISTRUST`, but not the generic `TRUST_E_FAIL` (0x800B010B).
///
/// The Authenticode policy reports these only after the message, the file digest and the
/// signature value were checked, so such a signature still **binds** the file to its signer
/// certificate (D-64): a block-listed signer is then an exact block-list hit.
#[must_use]
pub const fn is_certificate_status(hresult: i32) -> bool {
    let code = hresult.cast_unsigned();
    code >= 0x800B_0101 && code <= 0x800B_0112 && code != 0x800B_010B
}

/// Converts the pure inspection result and the optional OS trust decision into signals.
///
/// All signals have source [`SignalSource::Signature`] and a `SIG-` id.
///
/// | Input | Signal |
/// |---|---|
/// | OS: signed, Microsoft root (embedded or catalog) | [`SIG_VALID_MICROSOFT`] — Benign, −30 |
/// | OS: signed, catalog without Microsoft root | [`SIG_VALID`] — Benign, −10 |
/// | OS: signed, other signer | [`SIG_VALID`] — Benign, −10 |
/// | OS: `TRUST_E_BAD_DIGEST` | [`SIG_HASH_MISMATCH`] — Suspicious, +60 |
/// | OS: invalid, other reason | [`SIG_INVALID`] — Suspicious, +20 |
/// | OS: unsigned | [`SIG_UNSIGNED`] — Info |
/// | pure: digest mismatch (OS did not confirm a valid signature) | [`SIG_HASH_MISMATCH`] — Suspicious, +30 |
/// | pure: table present but unparseable (no OS result, or OS says unsigned) | [`SIG_MALFORMED`] — Suspicious, +15 |
/// | pure only: no certificate table in a PE | [`SIG_UNSIGNED`] — Info |
/// | pure only: signature present, nothing wrong found | [`SIG_PRESENT`] — Info |
///
/// The OS decision is authoritative: when it says `Signed`, pure findings are ignored (a
/// disagreement would be a defect of the pure parser). Without an OS result **no Benign signal is
/// ever emitted**: a matching digest proves that the file was not modified after signing, not
/// that the signer is trustworthy — anybody can sign with a self-made certificate.
///
/// When `info` describes something that is not a PE image (`present == false` with a
/// `parse_error`) and there is no OS result, nothing is emitted.
#[must_use]
pub fn to_signals(info: &SigInfo, trust: Option<&OsTrust>) -> Vec<Signal> {
    to_signals_inner(info, trust, false)
}

/// [`to_signals`]; with `suppress_benign` an OS-verified signature yields no
/// [`SIG_VALID`] / [`SIG_VALID_MICROSOFT`] (D-64, K-2: the signer is on a `pua` or
/// `revoked-malicious` list, so its signature must not lower the score).
pub(crate) fn to_signals_inner(
    info: &SigInfo,
    trust: Option<&OsTrust>,
    suppress_benign: bool,
) -> Vec<Signal> {
    let mut out = Vec::new();
    let pure_mismatch = info.present && info.digest_match == Some(false);
    let pure_malformed = info.present && info.parse_error.is_some();

    match trust {
        Some(OsTrust::Signed {
            signer,
            catalog,
            microsoft_root,
            ..
        }) => {
            if suppress_benign {
                return out;
            }
            let who = signer.as_deref().map_or_else(
                || String::from("unknown signer"),
                |s| format!("\"{}\"", sanitize(s)),
            );
            let how = if *catalog { "catalog" } else { "embedded" };
            if *microsoft_root {
                out.push(Signal::benign(
                    SignalSource::Signature,
                    100,
                    30,
                    SIG_VALID_MICROSOFT,
                    format!(
                        "valid {how} signature verified by the OS ({who}, Microsoft root: {microsoft_root})"
                    ),
                ));
            } else {
                out.push(Signal::benign(
                    SignalSource::Signature,
                    90,
                    10,
                    SIG_VALID,
                    format!("valid {how} signature verified by the OS ({who})"),
                ));
            }
            return out;
        }
        Some(OsTrust::Error { .. }) => {
            // Operational failure: no evidence either way; fall through to the pure findings
            // (which never produce Benign signals).
        }
        Some(OsTrust::Invalid { hresult, .. }) if *hresult == TRUST_E_BAD_DIGEST => {
            out.push(
                Signal::suspicious(
                    SignalSource::Signature,
                    95,
                    60,
                    SIG_HASH_MISMATCH,
                    "the OS reports that the file content does not match its signature (TRUST_E_BAD_DIGEST)",
                )
                .with_attack([ATTACK_CODE_SIGNING]),
            );
            return out;
        }
        Some(OsTrust::Invalid { hresult, .. }) => {
            out.push(
                Signal::suspicious(
                    SignalSource::Signature,
                    80,
                    20,
                    SIG_INVALID,
                    format!(
                        "the OS rejected the signature (HRESULT 0x{:08X})",
                        hresult.cast_unsigned()
                    ),
                )
                .with_attack([ATTACK_CODE_SIGNING]),
            );
            if pure_mismatch {
                out.push(pure_mismatch_signal(info));
            }
            return out;
        }
        Some(OsTrust::Unsigned) => {
            out.push(Signal::info(
                SignalSource::Signature,
                SIG_UNSIGNED,
                "no valid embedded or catalog signature according to the OS",
            ));
        }
        None => {}
    }

    // Pure findings: no OS result, or the OS found no signature it could evaluate.
    if pure_mismatch {
        out.push(pure_mismatch_signal(info));
    }
    if pure_malformed {
        out.push(Signal::suspicious(
            SignalSource::Signature,
            60,
            15,
            SIG_MALFORMED,
            format!(
                "certificate table present but not a parseable Authenticode signature: {}",
                info.parse_error
                    .as_deref()
                    .map(sanitize)
                    .unwrap_or_default()
            ),
        ));
    }
    if trust.is_none() {
        if info.present {
            if !pure_mismatch && !pure_malformed {
                out.push(Signal::info(
                    SignalSource::Signature,
                    SIG_PRESENT,
                    format!(
                        "embedded signature present, not verified by the OS (digest match: {}, signer: {})",
                        match info.digest_match {
                            Some(true) => "yes",
                            Some(false) => "no",
                            None => "not checked",
                        },
                        info.signers
                            .first()
                            .map_or("unknown", |s| s.subject.as_str()),
                    ),
                ));
            }
        } else if info.parse_error.is_none() {
            out.push(Signal::info(
                SignalSource::Signature,
                SIG_UNSIGNED,
                "no embedded signature (catalog signatures can only be checked by the OS)",
            ));
        }
    }
    out
}

fn pure_mismatch_signal(info: &SigInfo) -> Signal {
    Signal::suspicious(
        SignalSource::Signature,
        70,
        30,
        SIG_HASH_MISMATCH,
        format!(
            "computed Authenticode digest ({}) differs from the digest in the embedded signature",
            info.digest_alg.as_deref().unwrap_or("unknown algorithm")
        ),
    )
    .with_attack([ATTACK_CODE_SIGNING])
}

#[cfg(test)]
// Test code: plain arithmetic and casts on small constants keep the builders readable.
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use av_core::{Direction, Policy, Verdict, decide};

    use super::*;
    use crate::pure::SignerMeta;

    fn info(present: bool, digest_match: Option<bool>, parse_error: Option<&str>) -> SigInfo {
        SigInfo {
            present,
            digest_alg: present.then(|| "sha256".to_owned()),
            digest_match,
            signers: if present && parse_error.is_none() {
                vec![SignerMeta {
                    subject: "CN=Test".into(),
                    issuer: "CN=Test CA".into(),
                    serial_hex: "01".into(),
                    cert_sha256: None,
                    ambiguous_cert_sha256: Vec::new(),
                    digest_match,
                }]
            } else {
                Vec::new()
            },
            parse_error: parse_error.map(str::to_owned),
            incomplete: None,
        }
    }

    fn signed(catalog: bool, microsoft_root: bool) -> OsTrust {
        OsTrust::Signed {
            signer: Some("Some Signer".into()),
            catalog,
            microsoft_root,
            thumbprint_sha256: None,
            timestamp_unix: None,
        }
    }

    /// (id, direction, score) of every emitted signal.
    fn summary(info: &SigInfo, trust: Option<&OsTrust>) -> Vec<(String, Direction, i32)> {
        let signals = to_signals(info, trust);
        for s in &signals {
            assert_eq!(s.source, SignalSource::Signature);
            assert!(s.id.starts_with("SIG-"));
            if matches!(s.id.as_str(), SIG_HASH_MISMATCH | SIG_INVALID) {
                assert_eq!(s.attack, ["T1553.002"]);
            }
        }
        signals
            .into_iter()
            .map(|s| (s.id, s.direction, s.score))
            .collect()
    }

    fn e(id: &str, direction: Direction, score: i32) -> (String, Direction, i32) {
        (id.to_owned(), direction, score)
    }

    #[test]
    fn trust_hresult_classification() {
        assert!(is_trust_hresult(TRUST_E_BAD_DIGEST));
        assert!(is_trust_hresult(0x800B_0100_u32.cast_signed())); // TRUST_E_NOSIGNATURE
        assert!(is_trust_hresult(0x800B_010A_u32.cast_signed())); // CERT_E_CHAINING
        assert!(!is_trust_hresult(0x8007_0005_u32.cast_signed())); // E_ACCESSDENIED
        assert!(!is_trust_hresult(0x8007_000E_u32.cast_signed())); // E_OUTOFMEMORY
        assert!(!is_trust_hresult(0));
    }

    #[test]
    fn os_error_yields_no_signal_and_never_benign() {
        let info = SigInfo {
            present: false,
            digest_alg: None,
            digest_match: None,
            signers: vec![],
            parse_error: None,
            incomplete: None,
        };
        let s = to_signals(
            &info,
            Some(&OsTrust::Error {
                hresult: 0x8007_0005_u32.cast_signed(),
            }),
        );
        assert!(s.iter().all(|s| s.direction != av_core::Direction::Benign));
        assert!(s.iter().all(|s| s.id != SIG_INVALID));
    }

    #[test]
    fn table_pure_only() {
        use Direction::{Info, Suspicious};
        let cases = [
            // (present, digest_match, parse_error) → expected
            (info(false, None, None), vec![e(SIG_UNSIGNED, Info, 0)]),
            // Not a PE at all: nothing to say.
            (info(false, None, Some("not a PE image")), vec![]),
            (info(true, Some(true), None), vec![e(SIG_PRESENT, Info, 0)]),
            // Unsupported digest algorithm.
            (info(true, None, None), vec![e(SIG_PRESENT, Info, 0)]),
            (
                info(true, Some(false), None),
                vec![e(SIG_HASH_MISMATCH, Suspicious, 30)],
            ),
            (
                info(true, None, Some("bad DER")),
                vec![e(SIG_MALFORMED, Suspicious, 15)],
            ),
            // Two signatures: one mismatching, one unparseable.
            (
                info(true, Some(false), Some("bad DER")),
                vec![
                    e(SIG_HASH_MISMATCH, Suspicious, 30),
                    e(SIG_MALFORMED, Suspicious, 15),
                ],
            ),
        ];
        for (i, expected) in cases {
            assert_eq!(summary(&i, None), expected, "{i:?}");
        }
    }

    #[test]
    fn pure_only_never_benign() {
        for present in [false, true] {
            for digest_match in [None, Some(true), Some(false)] {
                for err in [None, Some("x")] {
                    let i = info(present, digest_match, err);
                    assert!(
                        to_signals(&i, None)
                            .iter()
                            .all(|s| s.direction != Direction::Benign && s.score >= 0),
                        "{i:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn table_os_signed() {
        use Direction::Benign;
        let all_infos = [
            info(false, None, None),
            info(true, Some(true), None),
            // The OS is authoritative: pure findings are ignored when it says "signed".
            info(true, Some(false), None),
            info(true, None, Some("bad DER")),
        ];
        for i in &all_infos {
            for (trust, expected) in [
                (signed(false, true), e(SIG_VALID_MICROSOFT, Benign, -30)),
                (signed(true, true), e(SIG_VALID_MICROSOFT, Benign, -30)),
                // Catalog-signed without a Microsoft root (e.g. admin-installed catalog): -10 only.
                (signed(true, false), e(SIG_VALID, Benign, -10)),
                (signed(false, false), e(SIG_VALID, Benign, -10)),
            ] {
                assert_eq!(summary(i, Some(&trust)), vec![expected], "{i:?} {trust:?}");
            }
        }
        let anonymous = OsTrust::Signed {
            signer: None,
            catalog: false,
            microsoft_root: false,
            thumbprint_sha256: None,
            timestamp_unix: None,
        };
        assert_eq!(
            summary(&all_infos[1], Some(&anonymous)),
            vec![e(SIG_VALID, Benign, -10)]
        );
    }

    #[test]
    fn table_os_invalid() {
        use Direction::Suspicious;
        let bad_digest = OsTrust::Invalid {
            hresult: TRUST_E_BAD_DIGEST,
            thumbprint_sha256: None,
            timestamp_unix: None,
        };
        // CERT_E_UNTRUSTEDROOT
        let other = OsTrust::Invalid {
            hresult: 0x800B_0109_u32.cast_signed(),
            thumbprint_sha256: None,
            timestamp_unix: None,
        };
        for i in [
            info(true, Some(true), None),
            info(true, Some(false), None),
            info(true, None, Some("bad DER")),
            info(false, None, None),
        ] {
            // One signal only: the pure +30 is not added on top of the OS +60 (same id anyway).
            assert_eq!(
                summary(&i, Some(&bad_digest)),
                vec![e(SIG_HASH_MISMATCH, Suspicious, 60)],
                "{i:?}"
            );
        }
        assert_eq!(
            summary(&info(true, Some(true), None), Some(&other)),
            vec![e(SIG_INVALID, Suspicious, 20)]
        );
        assert_eq!(
            summary(&info(true, None, Some("bad DER")), Some(&other)),
            vec![e(SIG_INVALID, Suspicious, 20)]
        );
        assert_eq!(
            summary(&info(true, Some(false), None), Some(&other)),
            vec![
                e(SIG_INVALID, Suspicious, 20),
                e(SIG_HASH_MISMATCH, Suspicious, 30)
            ]
        );
        let reason = &to_signals(&info(true, Some(true), None), Some(&other))[0].reason;
        assert!(reason.contains("0x800B0109"), "{reason}");
    }

    #[test]
    fn table_os_unsigned() {
        use Direction::{Info, Suspicious};
        let t = OsTrust::Unsigned;
        assert_eq!(
            summary(&info(false, None, None), Some(&t)),
            vec![e(SIG_UNSIGNED, Info, 0)]
        );
        assert_eq!(
            summary(&info(false, None, Some("not a PE image")), Some(&t)),
            vec![e(SIG_UNSIGNED, Info, 0)]
        );
        // The OS saw nothing it could evaluate, but the file carries a certificate table.
        assert_eq!(
            summary(&info(true, None, Some("bad DER")), Some(&t)),
            vec![e(SIG_UNSIGNED, Info, 0), e(SIG_MALFORMED, Suspicious, 15)]
        );
        assert_eq!(
            summary(&info(true, Some(false), None), Some(&t)),
            vec![
                e(SIG_UNSIGNED, Info, 0),
                e(SIG_HASH_MISMATCH, Suspicious, 30)
            ]
        );
        assert_eq!(
            summary(&info(true, Some(true), None), Some(&t)),
            vec![e(SIG_UNSIGNED, Info, 0)]
        );
    }

    #[test]
    fn signals_stay_below_the_decision_thresholds() {
        // A signature problem alone is a risk input, never a Malicious verdict (source cap 60).
        let policy = Policy::default();
        let worst = to_signals(
            &info(true, Some(false), Some("x")),
            Some(&OsTrust::Invalid {
                hresult: TRUST_E_BAD_DIGEST,
                thumbprint_sha256: None,
                timestamp_unix: None,
            }),
        );
        let d = decide(&worst, &policy);
        assert_eq!((d.verdict, d.score), (Verdict::Suspicious, 60));
        let d = decide(&to_signals(&info(true, Some(false), None), None), &policy);
        assert_eq!((d.verdict, d.score), (Verdict::Clean, 30));
    }

    #[test]
    fn hostile_strings_are_sanitized_in_reasons() {
        let t = OsTrust::Signed {
            signer: Some("Evil\u{202e}\n\x1b[31mCorp".into()),
            catalog: false,
            microsoft_root: false,
            thumbprint_sha256: None,
            timestamp_unix: None,
        };
        let reason = &to_signals(&info(true, Some(true), None), Some(&t))[0].reason;
        assert!(!reason.chars().any(|c| c.is_control() || c == '\u{202e}'));
    }

    #[test]
    fn os_trust_serde_roundtrip() {
        for t in [
            signed(true, false),
            OsTrust::Unsigned,
            OsTrust::Invalid {
                hresult: -1,
                thumbprint_sha256: None,
                timestamp_unix: None,
            },
        ] {
            let json = serde_json::to_string(&t).unwrap();
            assert_eq!(serde_json::from_str::<OsTrust>(&json).unwrap(), t);
        }
    }
}
