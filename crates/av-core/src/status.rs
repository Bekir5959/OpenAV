// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Scan completeness status — independent of the [`Verdict`](crate::Verdict).
//!
//! Operational problems (access denied, locked file, size limit, timeout) do not affect the
//! score; they are only reported as status. Attacker-controlled evasion (password-protected
//! archive, bomb, lying sizes) additionally emits a `Suspicious` signal.

use serde::{Deserialize, Serialize};

/// How much of the object could be scanned.
// No `Default`: a forgotten status must not silently mean "complete" (fail-open).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ScanStatus {
    /// The content was fully scanned.
    Complete,
    /// Only part of it was scanned (limit hit, unsupported entry, corrupt stream).
    Partial {
        /// Reasons.
        reasons: Vec<String>,
    },
    /// Nothing could be scanned.
    Unscanned {
        /// Reasons.
        reasons: Vec<String>,
    },
}

impl ScanStatus {
    /// A `Partial` status with one reason.
    pub fn partial(reason: impl Into<String>) -> Self {
        Self::Partial {
            reasons: vec![reason.into()],
        }
    }

    /// An `Unscanned` status with one reason.
    pub fn unscanned(reason: impl Into<String>) -> Self {
        Self::Unscanned {
            reasons: vec![reason.into()],
        }
    }

    /// Merges two statuses: the worse state wins (`Unscanned` > `Partial` > `Complete`) and all
    /// reasons from both sides are kept, in order.
    #[must_use]
    pub fn merge(self, other: Self) -> Self {
        use ScanStatus::{Complete, Partial, Unscanned};
        let rank = |s: &Self| match s {
            Complete => 0,
            Partial { .. } => 1,
            Unscanned { .. } => 2,
        };
        let worst = rank(&self).max(rank(&other));
        let mut reasons = self.into_reasons();
        reasons.extend(other.into_reasons());
        match worst {
            0 => Complete,
            1 => Partial { reasons },
            _ => Unscanned { reasons },
        }
    }

    /// The reasons (empty for `Complete`).
    #[must_use]
    pub fn reasons(&self) -> &[String] {
        match self {
            Self::Complete => &[],
            Self::Partial { reasons } | Self::Unscanned { reasons } => reasons,
        }
    }

    fn into_reasons(self) -> Vec<String> {
        match self {
            Self::Complete => Vec::new(),
            Self::Partial { reasons } | Self::Unscanned { reasons } => reasons,
        }
    }

    /// Adds a partial-scan reason.
    #[must_use]
    pub fn with_partial(self, reason: impl Into<String>) -> Self {
        self.merge(Self::Partial {
            reasons: vec![reason.into()],
        })
    }

    /// Whether the scan is complete.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_rules() {
        let p = ScanStatus::Complete.with_partial("a").with_partial("b");
        assert_eq!(
            p,
            ScanStatus::Partial {
                reasons: vec!["a".into(), "b".into()]
            }
        );
        let u = p.merge(ScanStatus::unscanned("x"));
        assert_eq!(
            u,
            ScanStatus::Unscanned {
                reasons: vec!["a".into(), "b".into(), "x".into()]
            }
        );
        let uu = ScanStatus::unscanned("1").merge(ScanStatus::unscanned("2"));
        assert_eq!(uu.reasons(), ["1".to_string(), "2".to_string()]);
        assert!(
            ScanStatus::Complete
                .merge(ScanStatus::Complete)
                .is_complete()
        );
    }
}
