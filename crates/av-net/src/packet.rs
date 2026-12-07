// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Bounded link / IP / TCP / UDP header decoding (WP C).
//!
//! Link types (pcap `LINKTYPE_*`): Ethernet (1, with up to two 802.1Q/802.1ad tags), BSD
//! null/loopback (0 and 108), raw IP (101, 12, 14), IPv4 (228), IPv6 (229), Linux cooked v1 (113).
//! IPv4 fragments and IPv6 fragment headers are reported as [`Decoded::Fragment`] and not
//! reassembled (the first bytes of a TLS or DNS exchange are never fragmented in practice;
//! skipped fragments are counted by the caller). The IPv6 extension-header walk is bounded by
//! [`MAX_IPV6_EXT_HEADERS`]. A frame shorter than its IP total length (snap length) yields the
//! bytes that are present.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::reader::Reader;

/// Most IPv6 extension headers walked.
pub const MAX_IPV6_EXT_HEADERS: usize = 8;

/// Transport payload of a decoded packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport<'a> {
    /// A TCP segment.
    Tcp {
        /// Source port.
        sport: u16,
        /// Destination port.
        dport: u16,
        /// Sequence number.
        seq: u32,
        /// Flags byte (FIN 0x01, SYN 0x02, RST 0x04, ACK 0x10).
        flags: u8,
        /// Segment payload.
        payload: &'a [u8],
    },
    /// A UDP datagram.
    Udp {
        /// Source port.
        sport: u16,
        /// Destination port.
        dport: u16,
        /// Payload.
        payload: &'a [u8],
    },
}

/// TCP FIN flag.
pub const TCP_FIN: u8 = 0x01;
/// TCP SYN flag.
pub const TCP_SYN: u8 = 0x02;
/// TCP RST flag.
pub const TCP_RST: u8 = 0x04;
/// TCP ACK flag.
pub const TCP_ACK: u8 = 0x10;

/// An IP packet with a TCP or UDP payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// TCP or UDP.
    pub transport: Transport<'a>,
}

/// Result of decoding one frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoded<'a> {
    /// A TCP or UDP packet.
    Packet(Packet<'a>),
    /// An IP fragment (not reassembled).
    Fragment,
    /// A frame that is valid but not IP/TCP/UDP (ARP, ICMP, an unknown link type, …).
    Unsupported,
    /// A malformed frame.
    Malformed(&'static str),
}

/// Decodes a frame of pcap link type `link`.
#[must_use]
pub fn decode(link: u32, frame: &[u8]) -> Decoded<'_> {
    let mut r = Reader::new(frame);
    match link {
        1 => ethernet(&mut r),
        0 | 108 => {
            // 4-byte address family in host order of the capturing machine; IPv4 is 2 on every
            // system, IPv6 differs (24, 28, 30) — decide by the IP version nibble instead.
            if r.skip(4).is_none() {
                return Decoded::Malformed("loopback header");
            }
            ip_by_version(&mut r)
        }
        12 | 14 | 101 => ip_by_version(&mut r),
        228 => ipv4(&mut r),
        229 => ipv6(&mut r),
        113 => {
            // Linux cooked v1: 16 bytes, protocol type in the last two.
            if r.skip(16).is_none() {
                return Decoded::Malformed("linux cooked header");
            }
            match frame.get(14..16) {
                Some([a, b]) => ethertype(u16::from_be_bytes([*a, *b]), &mut r),
                _ => Decoded::Malformed("linux cooked header"),
            }
        }
        _ => Decoded::Unsupported,
    }
}

fn ethernet<'a>(r: &mut Reader<'a>) -> Decoded<'a> {
    if r.skip(12).is_none() {
        return Decoded::Malformed("ethernet header");
    }
    let Some(mut et) = r.u16() else {
        return Decoded::Malformed("ethernet header");
    };
    for _ in 0..2 {
        if et == 0x8100 || et == 0x88a8 {
            let (Some(_tci), Some(next)) = (r.u16(), r.u16()) else {
                return Decoded::Malformed("vlan tag");
            };
            et = next;
        }
    }
    ethertype(et, r)
}

fn ethertype<'a>(et: u16, r: &mut Reader<'a>) -> Decoded<'a> {
    match et {
        0x0800 => ipv4(r),
        0x86dd => ipv6(r),
        _ => Decoded::Unsupported,
    }
}

fn ip_by_version<'a>(r: &mut Reader<'a>) -> Decoded<'a> {
    let mut peek = *r;
    match peek.u8().map(|b| b >> 4) {
        Some(4) => ipv4(r),
        Some(6) => ipv6(r),
        Some(_) => Decoded::Unsupported,
        None => Decoded::Malformed("empty packet"),
    }
}

fn ipv4<'a>(r: &mut Reader<'a>) -> Decoded<'a> {
    let start = *r;
    let (Some(vihl), Some(_tos), Some(total), Some(_id), Some(frag), Some(_ttl), Some(proto)) =
        (r.u8(), r.u8(), r.u16(), r.u16(), r.u16(), r.u8(), r.u8())
    else {
        return Decoded::Malformed("ipv4 header");
    };
    if vihl >> 4 != 4 {
        return Decoded::Malformed("ipv4 version");
    }
    let ihl = usize::from(vihl & 0x0f).saturating_mul(4);
    let total = usize::from(total);
    if ihl < 20 || total < ihl {
        return Decoded::Malformed("ipv4 header length");
    }
    let (Some(_csum), Some(src), Some(dst)) = (r.u16(), r.u32(), r.u32()) else {
        return Decoded::Malformed("ipv4 header");
    };
    // More-fragments flag or a non-zero offset.
    if frag & 0x3fff != 0 {
        return Decoded::Fragment;
    }
    let mut whole = start;
    if whole.skip(ihl).is_none() {
        return Decoded::Malformed("ipv4 options");
    }
    let len = total.saturating_sub(ihl).min(whole.remaining());
    let Some(mut payload) = whole.sub(len) else {
        return Decoded::Malformed("ipv4 payload");
    };
    transport(
        IpAddr::V4(Ipv4Addr::from(src)),
        IpAddr::V4(Ipv4Addr::from(dst)),
        proto,
        &mut payload,
    )
}

fn ipv6<'a>(r: &mut Reader<'a>) -> Decoded<'a> {
    let (Some(vtc), Some(_), Some(plen), Some(mut next), Some(_hop)) =
        (r.u8(), r.bytes(3), r.u16(), r.u8(), r.u8())
    else {
        return Decoded::Malformed("ipv6 header");
    };
    if vtc >> 4 != 6 {
        return Decoded::Malformed("ipv6 version");
    }
    let (Some(src), Some(dst)) = (r.bytes(16), r.bytes(16)) else {
        return Decoded::Malformed("ipv6 header");
    };
    let (Ok(src), Ok(dst)) = (<[u8; 16]>::try_from(src), <[u8; 16]>::try_from(dst)) else {
        return Decoded::Malformed("ipv6 header");
    };
    let len = usize::from(plen).min(r.remaining());
    let Some(mut body) = r.sub(len) else {
        return Decoded::Malformed("ipv6 payload");
    };
    for _ in 0..=MAX_IPV6_EXT_HEADERS {
        match next {
            0 | 43 | 60 => {
                let (Some(n), Some(hlen)) = (body.u8(), body.u8()) else {
                    return Decoded::Malformed("ipv6 extension header");
                };
                let skip = usize::from(hlen)
                    .saturating_add(1)
                    .saturating_mul(8)
                    .saturating_sub(2);
                if body.skip(skip).is_none() {
                    return Decoded::Malformed("ipv6 extension header");
                }
                next = n;
            }
            51 => {
                let (Some(n), Some(hlen)) = (body.u8(), body.u8()) else {
                    return Decoded::Malformed("ipv6 extension header");
                };
                let skip = usize::from(hlen)
                    .saturating_add(2)
                    .saturating_mul(4)
                    .saturating_sub(2);
                if body.skip(skip).is_none() {
                    return Decoded::Malformed("ipv6 extension header");
                }
                next = n;
            }
            44 => return Decoded::Fragment,
            _ => {
                return transport(
                    IpAddr::V6(Ipv6Addr::from(src)),
                    IpAddr::V6(Ipv6Addr::from(dst)),
                    next,
                    &mut body,
                );
            }
        }
    }
    Decoded::Malformed("too many ipv6 extension headers")
}

fn transport<'a>(src: IpAddr, dst: IpAddr, proto: u8, r: &mut Reader<'a>) -> Decoded<'a> {
    let transport = match proto {
        6 => {
            let start = *r;
            let (Some(sport), Some(dport), Some(seq), Some(_ack), Some(off), Some(flags)) =
                (r.u16(), r.u16(), r.u32(), r.u32(), r.u8(), r.u8())
            else {
                return Decoded::Malformed("tcp header");
            };
            let hlen = usize::from(off >> 4).saturating_mul(4);
            if hlen < 20 {
                return Decoded::Malformed("tcp data offset");
            }
            let mut seg = start;
            if seg.skip(hlen).is_none() {
                return Decoded::Malformed("tcp options");
            }
            let Some(payload) = seg.bytes(seg.remaining()) else {
                return Decoded::Malformed("tcp payload");
            };
            Transport::Tcp {
                sport,
                dport,
                seq,
                flags,
                payload,
            }
        }
        17 => {
            let (Some(sport), Some(dport), Some(len), Some(_csum)) =
                (r.u16(), r.u16(), r.u16(), r.u16())
            else {
                return Decoded::Malformed("udp header");
            };
            let len = usize::from(len);
            if len < 8 {
                return Decoded::Malformed("udp length");
            }
            let n = len.saturating_sub(8).min(r.remaining());
            let Some(payload) = r.bytes(n) else {
                return Decoded::Malformed("udp payload");
            };
            Transport::Udp {
                sport,
                dport,
                payload,
            }
        }
        _ => return Decoded::Unsupported,
    };
    Decoded::Packet(Packet {
        src,
        dst,
        transport,
    })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use av_testkit::net::{ipv4, ipv4_tcp};

    use super::*;

    fn eth(et: u16, body: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&et.to_be_bytes());
        f.extend_from_slice(body);
        f
    }

    #[test]
    fn ethernet_ipv4_tcp() {
        let p = ipv4_tcp(
            [10, 0, 0, 1],
            [192, 0, 2, 1],
            50000,
            443,
            7,
            TCP_ACK,
            b"hello",
        );
        let frame = eth(0x0800, &p);
        let Decoded::Packet(pk) = decode(1, &frame) else {
            panic!("not decoded");
        };
        assert_eq!(pk.src, IpAddr::from([10, 0, 0, 1]));
        assert_eq!(
            pk.transport,
            Transport::Tcp {
                sport: 50000,
                dport: 443,
                seq: 7,
                flags: TCP_ACK,
                payload: b"hello"
            }
        );
        // Ethernet padding after the IP total length is not payload.
        let mut padded = eth(0x0800, &p);
        padded.extend_from_slice(&[0; 6]);
        assert!(matches!(
            decode(1, &padded),
            Decoded::Packet(Packet {
                transport: Transport::Tcp {
                    payload: b"hello",
                    ..
                },
                ..
            })
        ));
        // A frame cut by the snap length gives the bytes present.
        let cut = &eth(0x0800, &p)[..14 + 20 + 20 + 2];
        assert!(matches!(
            decode(1, cut),
            Decoded::Packet(Packet {
                transport: Transport::Tcp { payload: b"he", .. },
                ..
            })
        ));
    }

    #[test]
    fn vlan_raw_null_and_cooked() {
        let p = ipv4_tcp([10, 0, 0, 1], [192, 0, 2, 1], 1, 2, 0, 0, b"x");
        let mut tagged = vec![0u8; 12];
        tagged.extend_from_slice(&[0x88, 0xa8, 0, 1, 0x81, 0x00, 0, 2, 0x08, 0x00]);
        tagged.extend_from_slice(&p);
        assert!(matches!(decode(1, &tagged), Decoded::Packet(_)));
        assert!(matches!(decode(101, &p), Decoded::Packet(_)));
        assert!(matches!(decode(228, &p), Decoded::Packet(_)));
        let mut null = vec![2, 0, 0, 0];
        null.extend_from_slice(&p);
        assert!(matches!(decode(0, &null), Decoded::Packet(_)));
        let mut sll = vec![0u8; 14];
        sll.extend_from_slice(&[0x08, 0x00]);
        sll.extend_from_slice(&p);
        assert!(matches!(decode(113, &sll), Decoded::Packet(_)));
        assert_eq!(decode(147, &p), Decoded::Unsupported);
        assert_eq!(decode(1, &eth(0x0806, &[0; 28])), Decoded::Unsupported);
    }

    #[test]
    fn ipv6_udp_with_extension_headers_and_fragments() {
        let mut udp = vec![0xc0, 0x00, 0, 53, 0, 11, 0, 0];
        udp.extend_from_slice(b"abc");
        let v6 = |next: u8, body: &[u8]| {
            let mut p = vec![0x60, 0, 0, 0];
            p.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            p.extend_from_slice(&[next, 64]);
            p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
            p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
            p.extend_from_slice(body);
            p
        };
        let frame = v6(17, &udp);
        let Decoded::Packet(pk) = decode(229, &frame) else {
            panic!()
        };
        assert_eq!(
            pk.transport,
            Transport::Udp {
                sport: 0xc000,
                dport: 53,
                payload: b"abc"
            }
        );
        // Hop-by-hop (8 bytes) then UDP.
        let mut hbh = vec![17, 0, 0, 0, 0, 0, 0, 0];
        hbh.extend_from_slice(&udp);
        assert!(matches!(decode(229, &v6(0, &hbh)), Decoded::Packet(_)));
        assert_eq!(
            decode(229, &v6(44, &[17, 0, 0, 1, 0, 0, 0, 0])),
            Decoded::Fragment
        );
        // A chain longer than the limit.
        let mut chain = Vec::new();
        for _ in 0..=MAX_IPV6_EXT_HEADERS {
            chain.extend_from_slice(&[60, 0, 0, 0, 0, 0, 0, 0]);
        }
        assert_eq!(
            decode(229, &v6(60, &chain)),
            Decoded::Malformed("too many ipv6 extension headers")
        );
        let mut frag4 = ipv4([1, 1, 1, 1], [2, 2, 2, 2], 17, &udp);
        frag4[6] = 0x20; // more fragments
        assert_eq!(decode(228, &frag4), Decoded::Fragment);
    }

    #[test]
    fn truncations_and_mutations_never_panic() {
        let p = ipv4_tcp([10, 0, 0, 1], [192, 0, 2, 1], 1, 2, 0, 0, b"payload");
        let f = eth(0x0800, &p);
        for n in 0..f.len() {
            let _ = decode(1, &f[..n]);
        }
        for i in 0..f.len() {
            for v in [0u8, 0x0f, 0x45, 0x60, 0xff] {
                let mut m = f.clone();
                m[i] = v;
                for link in [0, 1, 101, 113, 229] {
                    let _ = decode(link, &m);
                }
            }
        }
        assert_eq!(decode(228, &[0x45]), Decoded::Malformed("ipv4 header"));
        let mut bad = p.clone();
        bad[0] = 0x44; // IHL 16 bytes
        assert_eq!(decode(228, &bad), Decoded::Malformed("ipv4 header length"));
    }
}
