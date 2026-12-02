// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Network telemetry (network sub-phase, `docs/NETWORK_PLAN.md`, P-5, D-50, D-400..).
//!
//! | Module | Role |
//! |---|---|
//! | [`tls`] | bounded TLS record / ClientHello parser |
//! | [`fingerprint`] | JA3 and JA4 (client) fingerprints of a ClientHello |
//! | [`dns`] | bounded DNS message parser (questions, A/AAAA/CNAME answers) |
//! | [`packet`] | bounded link / IPv4 / IPv6 / TCP / UDP decoding |
//! | [`pcap`] | streaming classic pcap / pcapng reader |
//! | [`flow`] | TCP ClientHello reassembly and DNS over UDP from decoded packets |
//! | [`capture`] | live frames from the in-box NDIS packet-capture ETW provider (Windows) |
//! | [`analyze`] | frames → flow events → monitor observations → report records |
//! | [`exposure`] | passive exposure checks (SMBv1, RDP without NLA, SMB signing) |
//! | [`intel`] | indicator lists: CIDR prefixes, domain names, JA3 / JA4 fingerprints |
//! | [`monitor`] | attributed observations → per-process findings and `Network` decision |
//!
//! Detect and report only: nothing here blocks traffic, and no packet content is stored or sent
//! anywhere; only derived facts (fingerprints, names, addresses) leave a parser. Every parser
//! treats its input as hostile (checked offsets, capped counts) and has a fuzz target.

#![deny(clippy::indexing_slicing)]

pub mod analyze;
pub mod capture;
pub mod dns;
pub mod exposure;
pub mod fingerprint;
pub mod flow;
pub mod intel;
pub mod monitor;
pub mod packet;
pub mod pcap;
mod reader;
pub mod tls;
