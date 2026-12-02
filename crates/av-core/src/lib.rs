// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Shared types: verdict, signal, risk score, scan limits, scan status and signal combination.
//! No layer decides on its own; every layer emits [`Signal`]s and [`decide`] combines them.
//!
//! ## Signal ID convention
//!
//! `Signal::id` is stable and carries a source prefix; each module defines its own IDs as
//! `pub const` items:
//!
//! | Prefix | Source |
//! |---|---|
//! | `HASH-` | hash database |
//! | YARA rule name (`Y_...` / `EICAR_...`) | YARA-X |
//! | `FT-` | file type |
//! | `ARCHIVE-` | archive / container |
//! | `PE-` | PE analysis (incl. `PE-ICON-MASQUERADE`, the icon pHash match, D-77) |
//! | `FUZZY-` | fuzzy hashing (TLSH family list, source `Fuzzy`, D-75) |
//! | `SIG-` | Authenticode (`SIG-SIGNER-*`: signer lists; only `SIG-SIGNER-BLOCKLIST` has the decisive `SignerList` source) |
//! | `NAME-` | file name tricks |
//! | `LIMIT-` | scan limits |
//! | `B-` | behaviour rules (`av-behavior`) |
//! | `EMU-` | emulation facts (`av-scan` emulation stage, source `Emulation`, D-110) |
//! | `CAPA-` | capability rules (capa-rules matched by `av-scan::capa`, source `Capability`, `Info`, D-114) |
//! | `MEM-` | process memory heuristics (`av-memscan`, source `Memory`; YARA hits in memory keep their rule name) |
//! | `RANSOM-` | ransomware indicators (`av-ransom`, source `Ransom`, D-138) |
//!
//! Other IDs are not signal IDs: `S-` AMSI script rules (`av-amsi` findings log), `USB-`
//! removable-volume findings (`av-cli watch --devices`), and the entry IDs of the signer list
//! (`SL-…`), the TLSH family list and the icon reference set, which appear only as a signal's
//! reason or evidence label.
//!
//! [`Reputation`] (known / unknown, D-64) is a separate axis next to [`Verdict`] and
//! [`ScanStatus`]: it never changes a verdict and is never a signal.
//!
//! [`Entropy`] is the only type that carries an entropy value across crates (bits per byte,
//! D-137). [`plan_response`] is the response policy (P-VK-1 (b), D-144), separate from
//! [`decide`].
//!
//! Signals may carry bounded [`Evidence`] (byte ranges relative to the scanned object, never the
//! bytes; D-60); [`decide`] ignores it.
//!
//! Platform-independent.

mod decision;
mod entropy;
mod event;
mod limits;
mod reputation;
mod response;
mod signal;
mod status;

pub use decision::{
    Breakdown, Contribution, Decision, Explanation, Policy, PolicyError, SignalNote, SourceTotal,
    Verdict, decide, explain,
};
pub use entropy::{Entropy, EntropyOutOfRange};
pub use event::{ChangeEvent, ChangeReason, FileRef, Sensor, VolumeKind};
pub use limits::{
    BoundedRead, Budget, BudgetReader, LIMIT_ID_PREFIX, LimitHit, ScanLimits, limit_signal,
    read_bounded,
};
pub use reputation::{Reputation, ReputationBasis};
pub use response::{
    INTERPRETERS, ResponseFacts, ResponseMode, ResponsePlan, ResponseTaken, StopAction,
    is_interpreter, plan_response,
};
pub use signal::{
    Confidence, ConfidenceOutOfRange, Direction, Evidence, MAX_EVIDENCE_LABEL,
    MAX_EVIDENCE_PER_OBJECT, MAX_EVIDENCE_PER_SIGNAL, Signal, SignalSource, cap_object_evidence,
};
pub use status::ScanStatus;
