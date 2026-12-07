// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The Windows Sandbox configuration file (`.wsb`, D-422).
//!
//! The file is generated from a validated [`WsbSpec`]; nothing in it comes from the sample. The
//! sandbox gets:
//!
//! - networking **disabled** unless the run explicitly asks for it (`--networking`, its own
//!   consent endpoint, D-421);
//! - vGPU, clipboard, audio input, video input and printer redirection disabled;
//! - `ProtectedClient` enabled (the host-side remote-desktop client runs in an AppContainer);
//! - two mapped folders at fixed sandbox paths: the input folder **read-only**
//!   ([`SANDBOX_IN`]: the sample, the recorder program and the job file) and the output folder
//!   writable ([`SANDBOX_OUT`]: only the result file is read from it);
//! - a `LogonCommand` that starts the recorder (`av-cli wsb-record`) — a fixed string.
//!
//! Host paths are validated (absolute drive path, no control characters, none of the characters
//! Windows forbids in file names, no alternate data stream) and XML-escaped.

use std::fmt;
use std::fmt::Write as _;

/// The read-only input folder inside the sandbox.
pub const SANDBOX_IN: &str = r"C:\OpenAV\in";
/// The writable output folder inside the sandbox.
pub const SANDBOX_OUT: &str = r"C:\OpenAV\out";
/// Where the recorder copies the sample before starting it (inside the sandbox only).
pub const SANDBOX_RUN: &str = r"C:\OpenAV\run";
/// File name of the recorder program in the input folder.
pub const RECORDER_EXE: &str = "av-cli.exe";
/// File name of the job file in the input folder.
pub const JOB_FILE: &str = "job.json";
/// File name of the result in the output folder.
pub const RESULT_FILE: &str = "result.json";
/// File name the recorder writes first and renames to [`RESULT_FILE`].
pub const RESULT_TEMP_FILE: &str = "result.tmp";

/// Smallest and largest sandbox memory accepted (MiB).
pub const MEMORY_MB_RANGE: std::ops::RangeInclusive<u32> = 2048..=16_384;
/// Default sandbox memory (MiB).
pub const DEFAULT_MEMORY_MB: u32 = 4096;
/// Longest host path accepted.
pub const MAX_HOST_PATH: usize = 1024;

/// What the generated `.wsb` file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsbSpec {
    /// Host folder mapped read-only to [`SANDBOX_IN`].
    pub input_dir: String,
    /// Host folder mapped writable to [`SANDBOX_OUT`].
    pub output_dir: String,
    /// Whether the sandbox gets a network adapter.
    pub networking: bool,
    /// Sandbox memory in MiB.
    pub memory_mb: u32,
}

/// Why a specification was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The host path is not an absolute drive path (`X:\…`).
    NotAbsolute(String),
    /// The host path holds a character that is not allowed.
    BadCharacter(char),
    /// The host path is empty or longer than [`MAX_HOST_PATH`].
    Length(usize),
    /// Input and output folders are the same.
    SameFolder,
    /// Memory outside [`MEMORY_MB_RANGE`].
    Memory(u32),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute(p) => write!(f, "sandbox folder {p:?} is not an absolute drive path"),
            Self::BadCharacter(c) => {
                write!(f, "sandbox folder path holds a forbidden character {c:?}")
            }
            Self::Length(n) => write!(f, "sandbox folder path length {n} is out of range"),
            Self::SameFolder => f.write_str("input and output folders must differ"),
            Self::Memory(m) => write!(
                f,
                "sandbox memory {m} MiB outside {}..={} MiB",
                MEMORY_MB_RANGE.start(),
                MEMORY_MB_RANGE.end()
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

fn is_drive_path(p: &str) -> bool {
    let b = p.as_bytes();
    matches!(b, [d, b':', b'\\', ..] if d.is_ascii_alphabetic())
}

/// Whether `p` is acceptable as a mapped host folder: an absolute drive path (`X:\…`; on
/// development builds outside Windows also an absolute `/` path, so the flow is testable), no
/// control characters, none of `< > " | ? *`, no `:` after the drive (alternate data streams),
/// at most [`MAX_HOST_PATH`] bytes.
///
/// # Errors
/// The first problem found.
pub fn validate_host_path(p: &str) -> Result<(), ConfigError> {
    if p.is_empty() || p.len() > MAX_HOST_PATH {
        return Err(ConfigError::Length(p.len()));
    }
    let absolute = is_drive_path(p) || (cfg!(not(windows)) && p.starts_with('/'));
    if !absolute {
        return Err(ConfigError::NotAbsolute(p.to_string()));
    }
    for (i, c) in p.char_indices() {
        if c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*') {
            return Err(ConfigError::BadCharacter(c));
        }
        if c == ':' && i != 1 {
            return Err(ConfigError::BadCharacter(c));
        }
    }
    Ok(())
}

/// XML text escaping (`& < > " '`).
#[must_use]
pub fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// The fixed logon command: starts the recorder from the read-only folder.
#[must_use]
pub fn logon_command() -> String {
    format!(
        r"{SANDBOX_IN}\{RECORDER_EXE} wsb-record --inside-windows-sandbox --job {SANDBOX_IN}\{JOB_FILE} --out {SANDBOX_OUT}"
    )
}

const fn on_off(on: bool) -> &'static str {
    if on { "Enable" } else { "Disable" }
}

/// Renders the `.wsb` XML.
///
/// # Errors
/// [`ConfigError`] for a refused path or memory size.
pub fn render(spec: &WsbSpec) -> Result<String, ConfigError> {
    validate_host_path(&spec.input_dir)?;
    validate_host_path(&spec.output_dir)?;
    if spec.input_dir.eq_ignore_ascii_case(&spec.output_dir) {
        return Err(ConfigError::SameFolder);
    }
    if !MEMORY_MB_RANGE.contains(&spec.memory_mb) {
        return Err(ConfigError::Memory(spec.memory_mb));
    }
    let mut x = String::new();
    // `write!` into a String cannot fail.
    let _ = write!(
        x,
        "<Configuration>\r\n\
  <vGPU>Disable</vGPU>\r\n\
  <Networking>{net}</Networking>\r\n\
  <AudioInput>Disable</AudioInput>\r\n\
  <VideoInput>Disable</VideoInput>\r\n\
  <PrinterRedirection>Disable</PrinterRedirection>\r\n\
  <ClipboardRedirection>Disable</ClipboardRedirection>\r\n\
  <ProtectedClient>Enable</ProtectedClient>\r\n\
  <MemoryInMB>{mem}</MemoryInMB>\r\n\
  <MappedFolders>\r\n\
    <MappedFolder>\r\n\
      <HostFolder>{input}</HostFolder>\r\n\
      <SandboxFolder>{sin}</SandboxFolder>\r\n\
      <ReadOnly>true</ReadOnly>\r\n\
    </MappedFolder>\r\n\
    <MappedFolder>\r\n\
      <HostFolder>{output}</HostFolder>\r\n\
      <SandboxFolder>{sout}</SandboxFolder>\r\n\
      <ReadOnly>false</ReadOnly>\r\n\
    </MappedFolder>\r\n\
  </MappedFolders>\r\n\
  <LogonCommand>\r\n\
    <Command>{cmd}</Command>\r\n\
  </LogonCommand>\r\n\
</Configuration>\r\n",
        net = on_off(spec.networking),
        mem = spec.memory_mb,
        input = xml_escape(&spec.input_dir),
        output = xml_escape(&spec.output_dir),
        sin = xml_escape(SANDBOX_IN),
        sout = xml_escape(SANDBOX_OUT),
        cmd = xml_escape(&logon_command()),
    );
    Ok(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> WsbSpec {
        WsbSpec {
            input_dir: r"C:\Users\u\AppData\Local\OpenAV\wsb\run1\in".into(),
            output_dir: r"C:\Users\u\AppData\Local\OpenAV\wsb\run1\out".into(),
            networking: false,
            memory_mb: DEFAULT_MEMORY_MB,
        }
    }

    /// The text of the one element `tag` inside `block` (the n-th occurrence).
    fn element<'a>(xml: &'a str, tag: &str, n: usize) -> &'a str {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let (at, _) = xml.match_indices(&open).nth(n).unwrap();
        let rest = &xml[at..][open.len()..];
        &rest[..rest.find(&close).unwrap()]
    }

    #[test]
    fn defaults_disable_network_gpu_clipboard_and_map_input_read_only() {
        let x = render(&spec()).unwrap();
        assert_eq!(element(&x, "Networking", 0), "Disable");
        assert_eq!(element(&x, "vGPU", 0), "Disable");
        assert_eq!(element(&x, "ClipboardRedirection", 0), "Disable");
        assert_eq!(element(&x, "AudioInput", 0), "Disable");
        assert_eq!(element(&x, "VideoInput", 0), "Disable");
        assert_eq!(element(&x, "PrinterRedirection", 0), "Disable");
        assert_eq!(element(&x, "ProtectedClient", 0), "Enable");
        assert_eq!(element(&x, "MemoryInMB", 0), "4096");
        assert_eq!(x.matches("<MappedFolder>").count(), 2);
        assert_eq!(element(&x, "HostFolder", 0), spec().input_dir);
        assert_eq!(element(&x, "SandboxFolder", 0), SANDBOX_IN);
        assert_eq!(element(&x, "ReadOnly", 0), "true");
        assert_eq!(element(&x, "HostFolder", 1), spec().output_dir);
        assert_eq!(element(&x, "SandboxFolder", 1), SANDBOX_OUT);
        assert_eq!(element(&x, "ReadOnly", 1), "false");
        assert_eq!(
            element(&x, "Command", 0),
            r"C:\OpenAV\in\av-cli.exe wsb-record --inside-windows-sandbox --job C:\OpenAV\in\job.json --out C:\OpenAV\out"
        );
        assert!(x.starts_with("<Configuration>") && x.ends_with("</Configuration>\r\n"));
    }

    #[test]
    fn networking_only_when_asked() {
        let x = render(&WsbSpec {
            networking: true,
            ..spec()
        })
        .unwrap();
        assert_eq!(element(&x, "Networking", 0), "Enable");
        assert_eq!(x.matches("<Networking>").count(), 1);
    }

    #[test]
    fn paths_are_escaped_and_validated() {
        let x = render(&WsbSpec {
            input_dir: r"C:\R&D\it's\in".into(),
            ..spec()
        })
        .unwrap();
        assert_eq!(element(&x, "HostFolder", 0), r"C:\R&amp;D\it&apos;s\in");
        for bad in [
            r"relative\in",
            r"\\server\share\in",
            r"C:in",
            "",
            r"C:\a<b",
            r"C:\a>b",
            r#"C:\a"b"#,
            r"C:\a|b",
            r"C:\a?b",
            r"C:\a*b",
            "C:\\a\nb",
            "C:\\a\u{7}b",
            r"C:\a\file.txt:stream",
        ] {
            let r = render(&WsbSpec {
                input_dir: bad.into(),
                ..spec()
            });
            assert!(r.is_err(), "{bad:?} accepted");
        }
        let long = format!(r"C:\{}", "a".repeat(MAX_HOST_PATH));
        assert!(matches!(
            validate_host_path(&long),
            Err(ConfigError::Length(_))
        ));
    }

    #[test]
    fn same_folder_and_memory_are_refused() {
        let s = spec();
        assert_eq!(
            render(&WsbSpec {
                output_dir: s.input_dir.to_uppercase(),
                ..s.clone()
            }),
            Err(ConfigError::SameFolder)
        );
        for m in [0, 2047, 16_385] {
            assert_eq!(
                render(&WsbSpec {
                    memory_mb: m,
                    ..spec()
                }),
                Err(ConfigError::Memory(m))
            );
        }
    }
}
