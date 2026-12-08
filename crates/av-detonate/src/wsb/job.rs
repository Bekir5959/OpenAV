// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The job file: what the host asks the in-sandbox recorder to do (D-423).
//!
//! Written by the host into the read-only input folder, read by the recorder. It names the
//! sample's neutral file name (`sample.<ext>`), its SHA-256, how long to record and how to start
//! it. The recorder parses it with a size cap and a strict schema even though the folder is
//! read-only to the sandbox.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::report::is_sha256;

/// Job format version.
pub const JOB_VERSION: u32 = 1;
/// Largest job file accepted.
pub const MAX_JOB_BYTES: usize = 4096;
/// Allowed recording times in seconds.
pub const RUN_SECS_RANGE: std::ops::RangeInclusive<u32> = 10..=600;
/// Default recording time in seconds.
pub const DEFAULT_RUN_SECS: u32 = 60;

/// How the recorder starts the sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Launch {
    /// `CreateProcess` on the file (`exe`, `com`, `scr`).
    Direct,
    /// `cmd.exe /d /c <file>` (`bat`, `cmd`).
    Cmd,
    /// `powershell.exe -NoProfile -ExecutionPolicy Bypass -File <file>` (`ps1`).
    PowerShell,
    /// `wscript.exe <file>` (`js`, `jse`, `vbs`, `vbe`, `wsf`).
    WScript,
    /// `msiexec.exe /i <file> /qn` (`msi`).
    Msi,
}

impl Launch {
    /// The launch kind for a (lower-case) file extension; `None` = not supported (DLLs and
    /// anything without a reliable entry point are refused before the sandbox starts).
    #[must_use]
    pub fn for_extension(ext: &str) -> Option<Self> {
        Some(match ext {
            "exe" | "com" | "scr" => Self::Direct,
            "bat" | "cmd" => Self::Cmd,
            "ps1" => Self::PowerShell,
            "js" | "jse" | "vbs" | "vbe" | "wsf" => Self::WScript,
            "msi" => Self::Msi,
            _ => return None,
        })
    }
}

/// Whether `name` is `sample.<ext>` with `ext` in `[a-z0-9]{1,8}` and a supported launch kind.
#[must_use]
pub fn is_sample_name(name: &str) -> bool {
    name.strip_prefix("sample.").is_some_and(|ext| {
        (1..=8).contains(&ext.len())
            && ext
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && Launch::for_extension(ext).is_some()
    })
}

/// The job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// [`JOB_VERSION`].
    pub v: u32,
    /// The sample's file name in the input folder (`sample.<ext>`).
    pub sample: String,
    /// SHA-256 (hex, lower case) of the sample.
    pub sha256: String,
    /// Recording time in seconds.
    pub run_secs: u32,
    /// How to start the sample.
    pub launch: Launch,
}

/// Why a job was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobError {
    /// Larger than [`MAX_JOB_BYTES`].
    TooLarge(usize),
    /// Not the job schema.
    Malformed(String),
    /// A field failed validation.
    Invalid(&'static str),
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "job file of {n} bytes is larger than {MAX_JOB_BYTES}"),
            Self::Malformed(e) => write!(f, "malformed job file: {e}"),
            Self::Invalid(what) => write!(f, "invalid job file: {what}"),
        }
    }
}

impl std::error::Error for JobError {}

impl Job {
    /// A validated job for `extension` (lower-case).
    ///
    /// # Errors
    /// [`JobError::Invalid`] for an unsupported extension, a bad hash or run time.
    pub fn new(extension: &str, sha256: &str, run_secs: u32) -> Result<Self, JobError> {
        let launch = Launch::for_extension(extension).ok_or(JobError::Invalid(
            "file type not supported (exe, com, scr, bat, cmd, ps1, js, jse, vbs, vbe, wsf, msi)",
        ))?;
        let job = Self {
            v: JOB_VERSION,
            sample: format!("sample.{extension}"),
            sha256: sha256.to_ascii_lowercase(),
            run_secs,
            launch,
        };
        job.validate()?;
        Ok(job)
    }

    fn validate(&self) -> Result<(), JobError> {
        if self.v != JOB_VERSION {
            return Err(JobError::Invalid("unsupported version"));
        }
        if !is_sample_name(&self.sample) {
            return Err(JobError::Invalid("sample name"));
        }
        let ext = self.sample.strip_prefix("sample.").unwrap_or_default();
        if Launch::for_extension(ext) != Some(self.launch) {
            return Err(JobError::Invalid(
                "launch kind does not match the extension",
            ));
        }
        if !is_sha256(&self.sha256) || self.sha256.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err(JobError::Invalid("sha256"));
        }
        if !RUN_SECS_RANGE.contains(&self.run_secs) {
            return Err(JobError::Invalid("run_secs out of range"));
        }
        Ok(())
    }

    /// The job file content.
    ///
    /// # Errors
    /// Serialization failure (as a message).
    pub fn to_json(&self) -> Result<String, JobError> {
        serde_json::to_string(self).map_err(|e| JobError::Malformed(e.to_string()))
    }
}

/// Parses and validates a job file.
///
/// # Errors
/// [`JobError`].
pub fn parse_job(bytes: &[u8]) -> Result<Job, JobError> {
    if bytes.len() > MAX_JOB_BYTES {
        return Err(JobError::TooLarge(bytes.len()));
    }
    let job: Job = serde_json::from_slice(bytes).map_err(|e| JobError::Malformed(e.to_string()))?;
    job.validate()?;
    Ok(job)
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: &str = "ab00000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn round_trip_and_launch_kinds() {
        for (ext, launch) in [
            ("exe", Launch::Direct),
            ("scr", Launch::Direct),
            ("bat", Launch::Cmd),
            ("ps1", Launch::PowerShell),
            ("vbs", Launch::WScript),
            ("msi", Launch::Msi),
        ] {
            let job = Job::new(ext, &H.to_uppercase(), 60).unwrap();
            assert_eq!(job.launch, launch);
            assert_eq!(job.sha256, H);
            assert_eq!(job.sample, format!("sample.{ext}"));
            assert_eq!(parse_job(job.to_json().unwrap().as_bytes()).unwrap(), job);
        }
    }

    #[test]
    fn refusals() {
        assert!(Job::new("dll", H, 60).is_err());
        assert!(Job::new("", H, 60).is_err());
        assert!(Job::new("exe", "zz", 60).is_err());
        assert!(Job::new("exe", H, 9).is_err());
        assert!(Job::new("exe", H, 601).is_err());
        let ok = Job::new("exe", H, 60).unwrap().to_json().unwrap();
        for (from, to) in [
            ("sample.exe", "..\\\\x.exe"),
            ("sample.exe", "sample.EXE"),
            ("\"direct\"", "\"cmd\""),
            ("\"v\":1", "\"v\":2"),
            ("}", ",\"extra\":1}"),
        ] {
            let bad = ok.replacen(from, to, 1);
            assert_ne!(bad, ok);
            assert!(parse_job(bad.as_bytes()).is_err(), "{bad}");
        }
        let big = vec![b' '; MAX_JOB_BYTES + 1];
        assert_eq!(parse_job(&big), Err(JobError::TooLarge(MAX_JOB_BYTES + 1)));
        assert!(parse_job(b"").is_err());
    }
}
