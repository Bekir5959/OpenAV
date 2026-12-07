// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded DNS message parser (RFC 1035 §4.1, AAAA from RFC 3596).
//!
//! Reads the header, the questions and the A / AAAA / CNAME records of the answer section;
//! other answer types are counted, the authority and additional sections are not read.
//! Names: labels of at most 63 bytes, at most 255 bytes in total, compression pointers that
//! point strictly backwards (so no loop is possible) and at most [`MAX_POINTER_HOPS`] of them.
//! Bytes outside printable ASCII in a label are written as `\DDD` (as `dig` does), so a name
//! can never smuggle control characters into a report.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::reader::Reader;

/// Largest DNS message accepted (the TCP length prefix limit).
pub const MAX_MESSAGE: usize = 65_535;
/// Most questions accepted (real messages carry one).
pub const MAX_QUESTIONS: usize = 16;
/// Most answer records read; the rest are counted in [`DnsMessage::answers_skipped`].
pub const MAX_ANSWERS: usize = 64;
/// Most compression pointers followed while reading one name.
pub const MAX_POINTER_HOPS: usize = 32;

/// Record type A.
pub const TYPE_A: u16 = 1;
/// Record type CNAME.
pub const TYPE_CNAME: u16 = 5;
/// Record type AAAA.
pub const TYPE_AAAA: u16 = 28;

/// Why a message was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsError(pub &'static str);

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "malformed DNS message: {}", self.0)
    }
}

impl std::error::Error for DnsError {}

/// One question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Question {
    /// Lower-case name without the trailing dot (`.` for the root).
    pub name: String,
    /// Query type.
    pub qtype: u16,
}

/// The data of an answer record the parser understands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RData {
    /// IPv4 address.
    A(Ipv4Addr),
    /// IPv6 address.
    Aaaa(Ipv6Addr),
    /// Canonical name.
    Cname(String),
}

/// One answer record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Answer {
    /// Owner name.
    pub name: String,
    /// Time to live in seconds.
    pub ttl: u32,
    /// The record data.
    pub data: RData,
}

/// A parsed message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DnsMessage {
    /// Transaction id.
    pub id: u16,
    /// QR bit: a response.
    pub response: bool,
    /// Response code (low 4 bits of the flags).
    pub rcode: u8,
    /// Questions.
    pub questions: Vec<Question>,
    /// A / AAAA / CNAME answers, in order.
    pub answers: Vec<Answer>,
    /// Answer records not returned (other types, or beyond [`MAX_ANSWERS`]).
    pub answers_skipped: u16,
}

/// Parses one DNS message (UDP payload, or a TCP message without its length prefix).
///
/// # Errors
/// [`DnsError`] with a static reason.
pub fn parse_message(msg: &[u8]) -> Result<DnsMessage, DnsError> {
    if msg.len() > MAX_MESSAGE {
        return Err(DnsError("message too large"));
    }
    let mut r = Reader::new(msg);
    let id = r.u16().ok_or(DnsError("header"))?;
    let flags = r.u16().ok_or(DnsError("header"))?;
    let qd = usize::from(r.u16().ok_or(DnsError("header"))?);
    let an = r.u16().ok_or(DnsError("header"))?;
    r.skip(4).ok_or(DnsError("header"))?;
    if flags & 0x7800 != 0 && flags >> 11 & 0x0f > 2 {
        // Opcodes other than QUERY/IQUERY/STATUS carry other section layouts.
        return Err(DnsError("opcode"));
    }
    if qd > MAX_QUESTIONS {
        return Err(DnsError("too many questions"));
    }
    let mut questions = Vec::with_capacity(qd);
    for _ in 0..qd {
        let name = read_name(msg, &mut r)?;
        let qtype = r.u16().ok_or(DnsError("question"))?;
        r.skip(2).ok_or(DnsError("question"))?;
        questions.push(Question { name, qtype });
    }
    let mut answers = Vec::new();
    let mut skipped: u16 = 0;
    for _ in 0..an {
        if answers.len() >= MAX_ANSWERS {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let name = read_name(msg, &mut r)?;
        let rtype = r.u16().ok_or(DnsError("answer"))?;
        let _class = r.u16().ok_or(DnsError("answer"))?;
        let ttl = r.u32().ok_or(DnsError("answer"))?;
        let rdlen = usize::from(r.u16().ok_or(DnsError("answer"))?);
        let start = r.pos();
        let mut rd = r.sub(rdlen).ok_or(DnsError("answer data"))?;
        let data = match rtype {
            TYPE_A => {
                let b: [u8; 4] = rd
                    .bytes(4)
                    .and_then(|b| b.try_into().ok())
                    .filter(|_| rdlen == 4)
                    .ok_or(DnsError("A record"))?;
                RData::A(Ipv4Addr::from(b))
            }
            TYPE_AAAA => {
                let b: [u8; 16] = rd
                    .bytes(16)
                    .and_then(|b| b.try_into().ok())
                    .filter(|_| rdlen == 16)
                    .ok_or(DnsError("AAAA record"))?;
                RData::Aaaa(Ipv6Addr::from(b))
            }
            TYPE_CNAME => {
                // The name may use pointers into the whole message; read it at its offset and
                // require it to end inside the record data.
                let mut at = Reader::new(msg);
                at.skip(start).ok_or(DnsError("CNAME record"))?;
                let target = read_name(msg, &mut at)?;
                if at.pos() > start.saturating_add(rdlen) {
                    return Err(DnsError("CNAME record"));
                }
                RData::Cname(target)
            }
            _ => {
                skipped = skipped.saturating_add(1);
                continue;
            }
        };
        answers.push(Answer { name, ttl, data });
    }
    Ok(DnsMessage {
        id,
        response: flags & 0x8000 != 0,
        rcode: u8::try_from(flags & 0x000f).unwrap_or(0),
        questions,
        answers,
        answers_skipped: skipped,
    })
}

/// Reads a (possibly compressed) name at `r`, advancing `r` past its in-place encoding.
fn read_name<'a>(msg: &'a [u8], r: &mut Reader<'a>) -> Result<String, DnsError> {
    let mut out = String::new();
    let mut wire_len: usize = 1;
    let mut hops = 0usize;
    // The reader that follows pointers; `r` only advances over the in-place part.
    let mut cur = *r;
    let mut jumped = false;
    // Every pointer must target an offset below the previous pointer's target (and below its
    // own position), so the targets strictly decrease and the walk always ends.
    let mut limit = usize::MAX;
    loop {
        let label_start = cur.pos();
        let len = cur.u8().ok_or(DnsError("name"))?;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    break;
                }
                let label = cur.bytes(usize::from(len)).ok_or(DnsError("name"))?;
                wire_len = wire_len.saturating_add(usize::from(len)).saturating_add(1);
                if wire_len > 255 {
                    return Err(DnsError("name too long"));
                }
                if !out.is_empty() {
                    out.push('.');
                }
                push_label(&mut out, label);
            }
            0xc0 => {
                let lo = cur.u8().ok_or(DnsError("name pointer"))?;
                let target = usize::from(u16::from_be_bytes([len & 0x3f, lo]));
                // Strictly backwards: before the pointer itself and before the previous target.
                if target >= label_start || target >= limit {
                    return Err(DnsError("name pointer"));
                }
                hops = hops.saturating_add(1);
                if hops > MAX_POINTER_HOPS {
                    return Err(DnsError("name pointer"));
                }
                if !jumped {
                    *r = cur;
                    jumped = true;
                }
                limit = target;
                let mut next = Reader::new(msg);
                next.skip(target).ok_or(DnsError("name pointer"))?;
                cur = next;
            }
            _ => return Err(DnsError("label type")),
        }
    }
    if !jumped {
        *r = cur;
    }
    if out.is_empty() {
        out.push('.');
    }
    Ok(out)
}

fn push_label(out: &mut String, label: &[u8]) {
    use std::fmt::Write as _;
    for &b in label {
        if b.is_ascii_graphic() && b != b'.' && b != b'\\' {
            out.push(char::from(b.to_ascii_lowercase()));
        } else {
            let _ = write!(out, "\\{b:03}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use av_testkit::net::{dns_name as name, dns_query as query, dns_response as response};

    use super::*;

    #[test]
    fn query_and_response() {
        let q = parse_message(&query(7, "WWW.Example.com")).unwrap();
        assert_eq!(q.id, 7);
        assert!(!q.response);
        assert_eq!(
            q.questions,
            vec![Question {
                name: "www.example.com".into(),
                qtype: 1
            }]
        );
        assert!(q.answers.is_empty());

        let r = parse_message(&response(
            7,
            "www.example.com",
            "cdn.example.net",
            [192, 0, 2, 7],
        ))
        .unwrap();
        assert!(r.response);
        assert_eq!(r.rcode, 0);
        assert_eq!(
            r.answers,
            vec![
                Answer {
                    name: "www.example.com".into(),
                    ttl: 60,
                    data: RData::Cname("cdn.example.net".into())
                },
                Answer {
                    name: "cdn.example.net".into(),
                    ttl: 256,
                    data: RData::A(Ipv4Addr::new(192, 0, 2, 7))
                },
                Answer {
                    name: "cdn.example.net".into(),
                    ttl: 5,
                    data: RData::Aaaa("2001:db8::1".parse().unwrap())
                },
            ]
        );
    }

    #[test]
    fn every_truncation_is_an_error_not_a_panic() {
        let full = response(1, "a.example", "b.example", [192, 0, 2, 1]);
        for n in 0..full.len() {
            assert!(parse_message(&full[..n]).is_err(), "prefix {n}");
        }
    }

    #[test]
    fn pointer_loops_and_forward_pointers_are_rejected() {
        let mut m = query(1, "x");
        // question name replaced by a pointer to itself
        m.truncate(12);
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(parse_message(&m), Err(DnsError("name pointer")));
        // a forward pointer
        let mut m = query(1, "x");
        m.truncate(12);
        m.extend_from_slice(&[0xc0, 14, 1, b'a', 0, 0, 1, 0, 1]);
        assert_eq!(parse_message(&m), Err(DnsError("name pointer")));
        // a label followed by a pointer back to it: the second visit repeats the target
        let mut m = Vec::from(&query(1, "x")[..12]);
        m.extend_from_slice(&[1, b'a', 0xc0, 12, 0, 1, 0, 1]);
        assert_eq!(parse_message(&m), Err(DnsError("name pointer")));
    }

    #[test]
    fn names_are_bounded_and_escaped() {
        let long = vec!["a".repeat(63); 4].join(".");
        assert_eq!(
            parse_message(&query(1, &long)),
            Err(DnsError("name too long"))
        );
        let ok = vec!["a".repeat(63); 3].join(".");
        assert!(parse_message(&query(1, &ok)).is_ok());
        let mut m = Vec::from(&query(1, "x")[..12]);
        m.extend_from_slice(&[3, b'a', 0x01, b'.', 0, 0, 1, 0, 1]);
        assert_eq!(parse_message(&m).unwrap().questions[0].name, "a\\001\\046");
        // Extended label types (0x40, 0x80) are not supported.
        let mut m = Vec::from(&query(1, "x")[..12]);
        m.extend_from_slice(&[0x41, 0, 0, 1, 0, 1]);
        assert_eq!(parse_message(&m), Err(DnsError("label type")));
    }

    #[test]
    fn counts_are_bounded() {
        let mut m = query(1, "x");
        m[4..6].copy_from_slice(&17u16.to_be_bytes());
        assert_eq!(parse_message(&m), Err(DnsError("too many questions")));
        // 70 A answers: 64 returned, 6 skipped.
        let mut m = Vec::new();
        m.extend_from_slice(&[0, 1, 0x81, 0x80, 0, 1, 0, 70, 0, 0, 0, 0]);
        m.extend_from_slice(&name("x.test"));
        m.extend_from_slice(&[0, 1, 0, 1]);
        for i in 0..70u8 {
            m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 198, 51, 100, i]);
        }
        let r = parse_message(&m).unwrap();
        assert_eq!(r.answers.len(), MAX_ANSWERS);
        assert_eq!(r.answers_skipped, 6);
    }

    #[test]
    fn single_byte_mutations_never_panic() {
        let base = response(9, "www.example.com", "cdn.example.net", [192, 0, 2, 7]);
        for i in 0..base.len() {
            for v in [0u8, 1, 12, 0x3f, 0x40, 0xc0, 0xff] {
                let mut m = base.clone();
                m[i] = v;
                let _ = parse_message(&m);
            }
        }
    }

    #[test]
    fn bad_record_lengths_are_rejected() {
        let mut m = Vec::new();
        m.extend_from_slice(&[0, 1, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0]);
        m.extend_from_slice(&name("x.test"));
        m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 1, 0, 5, 1, 2, 3, 4, 5]);
        assert_eq!(parse_message(&m), Err(DnsError("A record")));
    }
}
