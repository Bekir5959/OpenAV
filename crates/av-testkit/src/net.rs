// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Synthetic network data for the network sub-phase tests (`docs/NETWORK_PLAN.md`): TLS
//! ClientHellos (record streams), DNS messages, Ethernet / IPv4 / IPv6 / TCP / UDP frames and
//! classic pcap / pcapng writers. Everything is generated at run time; no captured traffic is
//! ever stored in the repository.

/// TLS extension types used by the builders.
pub mod ext {
    /// server_name.
    pub const SERVER_NAME: u16 = 0x0000;
    /// supported_groups.
    pub const SUPPORTED_GROUPS: u16 = 0x000a;
    /// ec_point_formats.
    pub const EC_POINT_FORMATS: u16 = 0x000b;
    /// signature_algorithms.
    pub const SIGNATURE_ALGORITHMS: u16 = 0x000d;
    /// ALPN.
    pub const ALPN: u16 = 0x0010;
    /// supported_versions.
    pub const SUPPORTED_VERSIONS: u16 = 0x002b;
}

/// Builds a ClientHello handshake message and its TLS record stream.
#[derive(Debug, Clone)]
pub struct HelloBuilder {
    /// `legacy_version`.
    pub version: u16,
    /// Cipher suites in order.
    pub ciphers: Vec<u16>,
    /// Extensions `(type, body)` in order.
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl HelloBuilder {
    /// The handshake message (type 1, 24-bit length, body).
    #[must_use]
    pub fn message(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&self.version.to_be_bytes());
        body.extend_from_slice(&[7u8; 32]);
        body.push(32);
        body.extend_from_slice(&[9u8; 32]);
        let cs: Vec<u8> = self.ciphers.iter().flat_map(|c| c.to_be_bytes()).collect();
        body.extend_from_slice(&u16::try_from(cs.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&cs);
        body.extend_from_slice(&[1, 0]);
        let mut ext = Vec::new();
        for (t, b) in &self.extensions {
            ext.extend_from_slice(&t.to_be_bytes());
            ext.extend_from_slice(&u16::try_from(b.len()).unwrap().to_be_bytes());
            ext.extend_from_slice(b);
        }
        body.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&ext);
        let mut msg = vec![1u8];
        msg.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        msg.extend_from_slice(&body);
        msg
    }

    /// The message in handshake records of at most `record_size` bytes each.
    #[must_use]
    pub fn records(&self, record_size: usize) -> Vec<u8> {
        let msg = self.message();
        let mut out = Vec::new();
        for chunk in msg.chunks(record_size) {
            out.extend_from_slice(&[22, 3, 1]);
            out.extend_from_slice(&u16::try_from(chunk.len()).unwrap().to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }
}

/// A server_name extension body with one host name.
#[must_use]
pub fn sni(name: &str) -> Vec<u8> {
    let n = name.as_bytes();
    let mut v = Vec::new();
    v.extend_from_slice(&u16::try_from(n.len() + 3).unwrap().to_be_bytes());
    v.push(0);
    v.extend_from_slice(&u16::try_from(n.len()).unwrap().to_be_bytes());
    v.extend_from_slice(n);
    v
}

/// A list of u16 values with a 2-byte (`prefix2`) or 1-byte length prefix.
#[must_use]
pub fn u16s(prefix2: bool, vals: &[u16]) -> Vec<u8> {
    let mut v = Vec::new();
    let len = vals.len() * 2;
    if prefix2 {
        v.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    } else {
        v.push(u8::try_from(len).unwrap());
    }
    for x in vals {
        v.extend_from_slice(&x.to_be_bytes());
    }
    v
}

/// An ALPN extension body.
#[must_use]
pub fn alpn(protos: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for p in protos {
        list.push(u8::try_from(p.len()).unwrap());
        list.extend_from_slice(p);
    }
    let mut v = u16::try_from(list.len()).unwrap().to_be_bytes().to_vec();
    v.extend_from_slice(&list);
    v
}

/// The Chrome ClientHello of the JA4 specification (`technical_details/JA4.md`, whose `JA4_ro`
/// gives the original order), with GREASE values added the way Chrome sends them and
/// `server_name` = `host`. Its JA4 is `t13d1516h2_8daaf6152771_e5627efa2ab1`.
#[must_use]
pub fn chrome_example(host: &str) -> HelloBuilder {
    let ciphers = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let mut c = vec![0x8a8a];
    c.extend_from_slice(&ciphers);
    let sigs = [
        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
    ];
    let body = |t: u16| -> Vec<u8> {
        match t {
            ext::SERVER_NAME => sni(host),
            ext::ALPN => alpn(&[b"h2", b"http/1.1"]),
            ext::SUPPORTED_GROUPS => u16s(true, &[0x4a4a, 0x001d, 0x0017, 0x0018]),
            ext::EC_POINT_FORMATS => vec![1, 0],
            ext::SIGNATURE_ALGORITHMS => u16s(true, &sigs),
            ext::SUPPORTED_VERSIONS => u16s(false, &[0xdada, 0x0304, 0x0303]),
            _ => vec![],
        }
    };
    let order = [
        0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012,
        0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
    ];
    let mut extensions = vec![(0x0a0a, vec![])];
    extensions.extend(order.iter().map(|t| (*t, body(*t))));
    extensions.push((0x1a1a, vec![0]));
    HelloBuilder {
        version: 0x0303,
        ciphers: c,
        extensions,
    }
}

/// The JA4 of [`chrome_example`].
pub const CHROME_EXAMPLE_JA4: &str = "t13d1516h2_8daaf6152771_e5627efa2ab1";

/// A DNS name in wire format, without compression.
#[must_use]
pub fn dns_name(n: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for l in n.split('.').filter(|l| !l.is_empty()) {
        v.push(u8::try_from(l.len()).unwrap());
        v.extend_from_slice(l.as_bytes());
    }
    v.push(0);
    v
}

/// A DNS query for `qname` (type A, recursion desired).
#[must_use]
pub fn dns_query(id: u16, qname: &str) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    m.extend_from_slice(&dns_name(qname));
    m.extend_from_slice(&[0, 1, 0, 1]);
    m
}

/// A DNS response: `qname` CNAME `cname` (compressed), `cname` A `a` (TTL 256), `cname` AAAA
/// `2001:db8::1` (TTL 5).
#[must_use]
pub fn dns_response(id: u16, qname: &str, cname: &str, a: [u8; 4]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0]);
    m.extend_from_slice(&dns_name(qname));
    m.extend_from_slice(&[0, 1, 0, 1]);
    m.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60]);
    let cn = dns_name(cname);
    let cname_at = m.len() + 2;
    m.extend_from_slice(&u16::try_from(cn.len()).unwrap().to_be_bytes());
    m.extend_from_slice(&cn);
    let at = u8::try_from(cname_at).unwrap();
    m.extend_from_slice(&[0xc0, at, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4]);
    m.extend_from_slice(&a);
    m.extend_from_slice(&[0xc0, at, 0, 28, 0, 1, 0, 0, 0, 5, 0, 16]);
    m.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    m
}

/// TCP flags.
pub mod tcp {
    /// FIN.
    pub const FIN: u8 = 0x01;
    /// SYN.
    pub const SYN: u8 = 0x02;
    /// RST.
    pub const RST: u8 = 0x04;
    /// PSH.
    pub const PSH: u8 = 0x08;
    /// ACK.
    pub const ACK: u8 = 0x10;
}

/// A TCP header (no options) followed by `payload`.
#[must_use]
pub fn tcp_segment(sport: u16, dport: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&sport.to_be_bytes());
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&0u32.to_be_bytes());
    t.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    t.extend_from_slice(payload);
    t
}

/// A UDP header followed by `payload`.
#[must_use]
pub fn udp_datagram(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    u
}

/// An IPv4 packet (no options, DF set) carrying `body` of protocol `proto`.
#[must_use]
pub fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&u16::try_from(20 + body.len()).unwrap().to_be_bytes());
    p.extend_from_slice(&[0, 1, 0x40, 0, 64, proto, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(body);
    p
}

/// An IPv6 packet whose first next-header is `next`.
#[must_use]
pub fn ipv6(src: [u8; 16], dst: [u8; 16], next: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    p.extend_from_slice(&[next, 64]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(body);
    p
}

/// An IPv4 TCP packet.
#[must_use]
pub fn ipv4_tcp(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    ipv4(src, dst, 6, &tcp_segment(sport, dport, seq, flags, payload))
}

/// An Ethernet II frame with an optional 802.1Q tag.
#[must_use]
pub fn ethernet(ethertype: u16, vlan: Option<u16>, body: &[u8]) -> Vec<u8> {
    let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
    if let Some(tag) = vlan {
        f.extend_from_slice(&[0x81, 0x00]);
        f.extend_from_slice(&tag.to_be_bytes());
    }
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(body);
    f
}

/// A classic pcap file (byte order by `big`, microsecond timestamps) of `frames`.
#[must_use]
pub fn pcap_classic(big: bool, link: u32, frames: &[Vec<u8>]) -> Vec<u8> {
    let w = |v: u32| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut f = Vec::new();
    f.extend_from_slice(&w(0xa1b2_c3d4));
    f.extend_from_slice(&(if big { [0, 2, 0, 4] } else { [2, 0, 4, 0] }));
    f.extend_from_slice(&[0; 8]);
    f.extend_from_slice(&w(262_144));
    f.extend_from_slice(&w(link));
    for (i, d) in frames.iter().enumerate() {
        f.extend_from_slice(&w(u32::try_from(i).unwrap()));
        f.extend_from_slice(&w(0));
        f.extend_from_slice(&w(u32::try_from(d.len()).unwrap()));
        f.extend_from_slice(&w(u32::try_from(d.len()).unwrap()));
        f.extend_from_slice(d);
    }
    f
}

/// One pcapng block.
#[must_use]
pub fn pcapng_block(big: bool, kind: u32, body: &[u8]) -> Vec<u8> {
    let w = |v: u32| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut body = body.to_vec();
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    let len = u32::try_from(body.len() + 12).unwrap();
    let mut b = Vec::new();
    b.extend_from_slice(&w(kind));
    b.extend_from_slice(&w(len));
    b.extend_from_slice(&body);
    b.extend_from_slice(&w(len));
    b
}

/// A pcapng file: a section header, one interface of `link`, a name-resolution block (to be
/// skipped) and the frames as alternating enhanced and simple packet blocks.
#[must_use]
pub fn pcapng(big: bool, link: u16, frames: &[Vec<u8>]) -> Vec<u8> {
    let w = |v: u32| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let h = |v: u16| {
        if big {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let mut shb = Vec::new();
    shb.extend_from_slice(&w(0x1a2b_3c4d));
    shb.extend_from_slice(&h(1));
    shb.extend_from_slice(&h(0));
    shb.extend_from_slice(&[0xff; 8]);
    let mut f = pcapng_block(big, 0x0a0d_0d0a, &shb);
    let mut idb = Vec::new();
    idb.extend_from_slice(&h(link));
    idb.extend_from_slice(&h(0));
    idb.extend_from_slice(&w(0));
    f.extend(pcapng_block(big, 1, &idb));
    f.extend(pcapng_block(big, 4, &[0, 0, 0, 0]));
    for (i, d) in frames.iter().enumerate() {
        let len = u32::try_from(d.len()).unwrap();
        if i % 2 == 0 {
            let mut epb = Vec::new();
            epb.extend_from_slice(&w(0));
            epb.extend_from_slice(&[0; 8]);
            epb.extend_from_slice(&w(len));
            epb.extend_from_slice(&w(len));
            epb.extend_from_slice(d);
            f.extend(pcapng_block(big, 6, &epb));
        } else {
            let mut spb = Vec::new();
            spb.extend_from_slice(&w(len));
            spb.extend_from_slice(d);
            f.extend(pcapng_block(big, 3, &spb));
        }
    }
    f
}
