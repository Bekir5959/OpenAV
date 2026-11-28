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
//! | `PE-` | PE analysis |
//! | `SIG-` | Authenticode |
//! | `NAME-` | file name tricks |
//! | `LIMIT-` | scan limits |
//! | `B-` | behaviour rules (`av-behavior`) |
//!
//! Platform-independent.

mod decision;
mod event;
mod limits;
mod signal;
mod status;

pub use decision::{Decision, Policy, PolicyError, Verdict, decide};
pub use event::{ChangeEvent, ChangeReason, FileRef, Sensor, VolumeKind};
pub use limits::{
    BoundedRead, Budget, BudgetReader, LIMIT_ID_PREFIX, LimitHit, ScanLimits, limit_signal,
    read_bounded,
};
pub use signal::{Confidence, ConfidenceOutOfRange, Direction, Signal, SignalSource};
pub use status::ScanStatus;
