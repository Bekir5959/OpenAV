// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `multipart/form-data` request bodies (RFC 7578) for file uploads, with a random boundary that
//! is checked against the content.

use std::fmt;

/// Why a form could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultipartError {
    /// The OS random source failed.
    Random,
    /// A field name, file name or content type contains characters outside the allowed set.
    BadName,
    /// No boundary absent from the content was found (practically impossible).
    Boundary,
}

impl fmt::Display for MultipartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random => "the OS random source failed",
            Self::BadName => "invalid form field name, file name or content type",
            Self::Boundary => "no usable multipart boundary",
        })
    }
}

impl std::error::Error for MultipartError {}

/// One form part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part<'a> {
    /// A text field.
    Text {
        /// Field name.
        name: &'a str,
        /// Value.
        value: &'a str,
    },
    /// A file field.
    File {
        /// Field name.
        name: &'a str,
        /// File name sent to the server.
        filename: &'a str,
        /// Content type.
        content_type: &'a str,
        /// File content.
        data: &'a [u8],
    },
}

fn safe(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'+'))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A finished form: its `Content-Type` header value and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    /// `multipart/form-data; boundary=…`.
    pub content_type: String,
    /// The encoded body.
    pub body: Vec<u8>,
}

/// Encodes `parts`.
///
/// # Errors
/// See [`MultipartError`].
pub fn encode(parts: &[Part<'_>]) -> Result<Form, MultipartError> {
    for part in parts {
        let ok = match part {
            Part::Text { name, .. } => safe(name),
            Part::File {
                name,
                filename,
                content_type,
                ..
            } => safe(name) && safe(filename) && safe(content_type),
        };
        if !ok {
            return Err(MultipartError::BadName);
        }
    }
    for _ in 0..4 {
        let mut random = [0u8; 16];
        getrandom::fill(&mut random).map_err(|_| MultipartError::Random)?;
        let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let boundary = format!("openav-{hex}");
        let clash = parts.iter().any(|p| match p {
            Part::Text { value, .. } => contains(value.as_bytes(), boundary.as_bytes()),
            Part::File { data, .. } => contains(data, boundary.as_bytes()),
        });
        if clash {
            continue;
        }
        let mut body = Vec::new();
        for part in parts {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            match part {
                Part::Text { name, value } => {
                    body.extend_from_slice(
                        format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n")
                            .as_bytes(),
                    );
                    body.extend_from_slice(value.as_bytes());
                }
                Part::File {
                    name,
                    filename,
                    content_type,
                    data,
                } => {
                    body.extend_from_slice(
                        format!(
                            "Content-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n"
                        )
                        .as_bytes(),
                    );
                    body.extend_from_slice(data);
                }
            }
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        return Ok(Form {
            content_type: format!("multipart/form-data; boundary={boundary}"),
            body,
        });
    }
    Err(MultipartError::Boundary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_text_and_file_parts() {
        let form = encode(&[
            Part::Text {
                name: "timeout",
                value: "120",
            },
            Part::File {
                name: "file",
                filename: "sample.exe",
                content_type: "application/octet-stream",
                data: b"MZ\x00\x01",
            },
        ])
        .unwrap();
        let boundary = form
            .content_type
            .strip_prefix("multipart/form-data; boundary=")
            .unwrap();
        let text = String::from_utf8_lossy(&form.body);
        assert!(text.starts_with(&format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"timeout\"\r\n\r\n120\r\n"
        )));
        assert!(text.contains(
            "filename=\"sample.exe\"\r\nContent-Type: application/octet-stream\r\n\r\nMZ"
        ));
        assert!(text.ends_with(&format!("--{boundary}--\r\n")));
    }

    #[test]
    fn refuses_header_injection_in_names() {
        for bad in ["a\"b", "a\r\nX: y", "", "a b"] {
            assert_eq!(
                encode(&[Part::Text {
                    name: bad,
                    value: "1"
                }]),
                Err(MultipartError::BadName)
            );
            assert_eq!(
                encode(&[Part::File {
                    name: "file",
                    filename: bad,
                    content_type: "x/y",
                    data: b""
                }]),
                Err(MultipartError::BadName)
            );
        }
    }
}
