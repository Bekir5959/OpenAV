//! Signals emitted by detection layers.

use serde::{Deserialize, Serialize};

/// The layer that produced a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalSource {
    /// SHA-256 hash database.
    Hash,
    /// YARA-X rule.
    Yara,
    /// File type / extension consistency.
    FileType,
    /// Archive / container extraction.
    Archive,
    /// PE structural analysis.
    Pe,
    /// Authenticode signature.
    Signature,
    /// File name tricks (RTLO, double extension, look-alike names).
    Name,
    /// A scan limit was hit or the scan could not complete.
    Limits,
    /// Static ML model.
    Ml,
    /// Behaviour rule engine (`av-behavior`): a rule matched the runtime activity of a process.
    Behavior,
    /// Process memory heuristics (`av-memscan`): private/RWX/unbacked executable memory,
    /// modified code sections. YARA hits in memory keep the `Yara` source.
    Memory,
}

/// Direction of a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Direct evidence of maliciousness (e.g. a hash match).
    Malicious,
    /// An indicator that raises suspicion.
    Suspicious,
    /// An indicator of cleanliness (e.g. a valid Microsoft signature). Its effect is capped.
    Benign,
    /// Informational only; no effect on the score.
    Info,
}

/// Confidence in the range 0–100. An integer so that decisions are deterministic.
///
/// Deserialization rejects values above 100 (the invariant holds for untrusted input too).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct Confidence(u8);

/// Error for a confidence value above 100.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfidenceOutOfRange(pub u8);

impl std::fmt::Display for ConfidenceOutOfRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "confidence {} is out of range 0..=100", self.0)
    }
}

impl std::error::Error for ConfidenceOutOfRange {}

impl TryFrom<u8> for Confidence {
    type Error = ConfidenceOutOfRange;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value > 100 {
            Err(ConfidenceOutOfRange(value))
        } else {
            Ok(Self(value))
        }
    }
}

impl From<Confidence> for u8 {
    fn from(c: Confidence) -> Self {
        c.0
    }
}

impl Confidence {
    /// Maximum confidence.
    pub const CERTAIN: Self = Self(100);

    /// Values above 100 are clamped to 100.
    #[must_use]
    pub const fn new(value: u8) -> Self {
        if value > 100 { Self(100) } else { Self(value) }
    }

    /// Raw value.
    #[must_use]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// A single observation made by one layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signal {
    /// Producing layer.
    pub source: SignalSource,
    /// Direction.
    pub direction: Direction,
    /// Confidence.
    pub confidence: Confidence,
    /// Score contribution: positive for `Malicious`/`Suspicious`, negative for `Benign`, zero for
    /// `Info`. [`Signal::new`] normalizes the sign; [`crate::decide`] ignores wrong signs.
    pub score: i32,
    /// Stable identifier (e.g. `HASH-SHA256`, `PE-WX-SECTION`, a YARA rule name).
    pub id: String,
    /// Human-readable reason.
    pub reason: String,
    /// Related MITRE ATT&CK technique IDs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    /// Location inside containers (outermost first). Empty for the top-level file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
}

impl Signal {
    /// Creates a signal with empty `attack` and `path`.
    ///
    /// The score sign is normalized from `direction`: `Malicious`/`Suspicious` → `|score|`,
    /// `Benign` → `-|score|`, `Info` → 0. A sign mistake therefore cannot silently invert a signal.
    #[must_use]
    pub fn new(
        source: SignalSource,
        direction: Direction,
        confidence: Confidence,
        score: i32,
        id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        let magnitude = score.saturating_abs();
        let score = match direction {
            Direction::Malicious | Direction::Suspicious => magnitude,
            Direction::Benign => magnitude.saturating_neg(),
            Direction::Info => 0,
        };
        Self {
            source,
            direction,
            confidence,
            score,
            id: id.into(),
            reason: reason.into(),
            attack: Vec::new(),
            path: Vec::new(),
        }
    }

    /// Direct evidence of maliciousness. Only sources listed in `Policy::decisive_sources`
    /// can make a verdict `Malicious` on their own.
    #[must_use]
    pub fn malicious(
        source: SignalSource,
        confidence: u8,
        score: u16,
        id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::new(
            source,
            Direction::Malicious,
            Confidence::new(confidence),
            score.into(),
            id,
            reason,
        )
    }

    /// Suspicion-raising indicator worth `score` points.
    #[must_use]
    pub fn suspicious(
        source: SignalSource,
        confidence: u8,
        score: u16,
        id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::new(
            source,
            Direction::Suspicious,
            Confidence::new(confidence),
            score.into(),
            id,
            reason,
        )
    }

    /// Cleanliness indicator that reduces the score by up to `reduction` points (capped by policy).
    #[must_use]
    pub fn benign(
        source: SignalSource,
        confidence: u8,
        reduction: u16,
        id: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::new(
            source,
            Direction::Benign,
            Confidence::new(confidence),
            reduction.into(),
            id,
            reason,
        )
    }

    /// Informational signal; no effect on the verdict.
    #[must_use]
    pub fn info(source: SignalSource, id: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::new(source, Direction::Info, Confidence::CERTAIN, 0, id, reason)
    }

    /// Adds ATT&CK technique IDs.
    #[must_use]
    pub fn with_attack<I, S>(mut self, ids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.attack.extend(ids.into_iter().map(Into::into));
        self
    }

    /// Prepends a parent container name to the location path.
    pub fn push_parent(&mut self, parent: impl Into<String>) {
        self.path.insert(0, parent.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_deserialization_rejects_out_of_range() {
        assert!(serde_json::from_str::<Confidence>("100").is_ok());
        assert!(serde_json::from_str::<Confidence>("101").is_err());
        assert!(serde_json::from_str::<Confidence>("255").is_err());
        assert_eq!(serde_json::to_string(&Confidence::new(42)).unwrap(), "42");
    }

    #[test]
    fn new_normalizes_score_sign() {
        let c = Confidence::new(50);
        assert_eq!(
            Signal::new(SignalSource::Pe, Direction::Suspicious, c, -10, "a", "").score,
            10
        );
        assert_eq!(
            Signal::new(SignalSource::Pe, Direction::Malicious, c, -10, "a", "").score,
            10
        );
        assert_eq!(
            Signal::new(SignalSource::Signature, Direction::Benign, c, 30, "a", "").score,
            -30
        );
        assert_eq!(
            Signal::new(SignalSource::Pe, Direction::Info, c, 99, "a", "").score,
            0
        );
        assert_eq!(
            Signal::new(
                SignalSource::Pe,
                Direction::Suspicious,
                c,
                i32::MIN,
                "a",
                ""
            )
            .score,
            i32::MAX
        );
    }

    #[test]
    fn named_constructors() {
        let s = Signal::benign(SignalSource::Signature, 100, 30, "SIG-MS", "x");
        assert_eq!((s.direction, s.score), (Direction::Benign, -30));
        let s = Signal::info(SignalSource::Pe, "PE-DOTNET", "x");
        assert_eq!((s.direction, s.score), (Direction::Info, 0));
    }
}
