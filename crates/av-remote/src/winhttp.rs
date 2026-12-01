// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! The Windows transport (D-181): WinHTTP, i.e. the operating system's HTTP stack with SChannel
//! TLS (TLS 1.2/1.3 only), the system certificate store; never through a proxy (D-258).
//!
//! FFI rules (CLAUDE.md §5): every handle is owned by a [`Handle`] that closes it exactly once;
//! every `BOOL`/handle return is checked and mapped to [`HttpError::Backend`] with the Win32 error
//! code (never header values); lengths are passed explicitly; redirects are disabled on the
//! session and on the request; the response header block and body are capped by [`HttpLimits`].
//! WinHTTP decodes chunked bodies itself. No callbacks are registered (synchronous mode), so no
//! panic can cross the boundary.

use std::ffi::c_void;
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE,
    WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
    WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_OPTION_REDIRECT_POLICY,
    WINHTTP_OPTION_REDIRECT_POLICY_NEVER, WINHTTP_OPTION_SECURE_PROTOCOLS,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_QUERY_STATUS_CODE,
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
    WinHttpSetTimeouts,
};

use crate::endpoint::{Endpoint, Scheme};
use crate::http::{HttpError, HttpLimits, HttpTransport, MAX_HEADERS, Request, Response};
use crate::plain::USER_AGENT;

/// `ERROR_WINHTTP_TIMEOUT`.
const ERROR_WINHTTP_TIMEOUT: u32 = 12002;
/// `ERROR_INSUFFICIENT_BUFFER`.
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// The WinHTTP transport.
#[derive(Debug, Clone, Copy, Default)]
pub struct WinHttp;

/// An owned WinHTTP handle.
struct Handle(*mut c_void);

impl Handle {
    fn new(raw: *mut c_void, what: &str) -> Result<Self, HttpError> {
        if raw.is_null() {
            Err(last_error(what))
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null handle returned by WinHttpOpen/Connect/OpenRequest and
        // owned exclusively by this value; it is closed exactly once here.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn last_error(what: &str) -> HttpError {
    // SAFETY: GetLastError has no preconditions.
    let code = unsafe { GetLastError() };
    if code == ERROR_WINHTTP_TIMEOUT {
        HttpError::Timeout
    } else {
        HttpError::Backend(format!("{what} failed (Win32 error {code})"))
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn ms(d: Duration) -> i32 {
    i32::try_from(d.as_millis()).unwrap_or(i32::MAX).max(1)
}

fn check(ok: i32, what: &str) -> Result<(), HttpError> {
    if ok == 0 {
        Err(last_error(what))
    } else {
        Ok(())
    }
}

fn set_u32_option(handle: &Handle, option: u32, value: u32, what: &str) -> Result<(), HttpError> {
    // SAFETY: the handle is valid; the buffer is a live u32 and its exact size is passed.
    let ok = unsafe {
        WinHttpSetOption(
            handle.0,
            option,
            (&raw const value).cast(),
            u32::try_from(size_of::<u32>()).unwrap_or(4),
        )
    };
    check(ok, what)
}

fn query_status(request: &Handle) -> Result<u16, HttpError> {
    let mut status: u32 = 0;
    let mut len = u32::try_from(size_of::<u32>()).unwrap_or(4);
    // SAFETY: valid request handle after WinHttpReceiveResponse; the buffer is a live u32 whose
    // size is passed in `len`; the name and index pointers may be null for this info level.
    let ok = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            ptr::null(),
            (&raw mut status).cast(),
            &raw mut len,
            ptr::null_mut(),
        )
    };
    check(ok, "WinHttpQueryHeaders(status)")?;
    u16::try_from(status).map_err(|_| HttpError::Malformed("status code".to_string()))
}

fn query_headers(
    request: &Handle,
    limits: &HttpLimits,
) -> Result<Vec<(String, String)>, HttpError> {
    let mut len: u32 = 0;
    // SAFETY: size query: a null buffer with a zero length is the documented way to learn the
    // required size; WinHTTP writes only `len`.
    let ok = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_RAW_HEADERS_CRLF,
            ptr::null(),
            ptr::null_mut(),
            &raw mut len,
            ptr::null_mut(),
        )
    };
    if ok != 0 {
        return Ok(Vec::new());
    }
    // SAFETY: GetLastError has no preconditions.
    let code = unsafe { GetLastError() };
    if code != ERROR_INSUFFICIENT_BUFFER {
        return Err(HttpError::Backend(format!(
            "WinHttpQueryHeaders(size) failed (Win32 error {code})"
        )));
    }
    let bytes = usize::try_from(len).map_err(|_| HttpError::HeaderTooLarge)?;
    if bytes / 2 > limits.max_header_bytes {
        return Err(HttpError::HeaderTooLarge);
    }
    let mut buf = vec![0u16; bytes.div_ceil(2)];
    // SAFETY: `buf` holds at least `len` bytes; WinHTTP writes at most `len` bytes and updates it.
    let ok = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_RAW_HEADERS_CRLF,
            ptr::null(),
            buf.as_mut_ptr().cast(),
            &raw mut len,
            ptr::null_mut(),
        )
    };
    check(ok, "WinHttpQueryHeaders(headers)")?;
    let chars = usize::try_from(len).unwrap_or(0) / 2;
    let text = String::from_utf16_lossy(buf.get(..chars).unwrap_or_default());
    let mut headers = Vec::new();
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(HttpError::Malformed("too many header lines".to_string()));
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((
                name.trim().to_ascii_lowercase(),
                value.trim_matches([' ', '\t']).to_string(),
            ));
        }
    }
    Ok(headers)
}

impl HttpTransport for WinHttp {
    fn send(
        &self,
        endpoint: &Endpoint,
        request: &Request,
        limits: &HttpLimits,
    ) -> Result<Response, HttpError> {
        request.validate()?;
        let deadline = Instant::now()
            .checked_add(limits.timeout)
            .ok_or(HttpError::Timeout)?;
        let agent = wide(USER_AGENT);
        // SAFETY: `agent` is a NUL-terminated UTF-16 string that outlives the call; null proxy
        // name/bypass pointers are required with the no-proxy access type (D-258: no system or
        // auto-discovered proxy sees hashes, samples or tokens).
        let session = Handle::new(
            unsafe {
                WinHttpOpen(
                    agent.as_ptr(),
                    WINHTTP_ACCESS_TYPE_NO_PROXY,
                    ptr::null(),
                    ptr::null(),
                    0,
                )
            },
            "WinHttpOpen",
        )?;
        let total = ms(limits.timeout);
        // SAFETY: valid session handle; plain integer arguments.
        let ok = unsafe {
            WinHttpSetTimeouts(
                session.0,
                ms(limits.connect_timeout),
                ms(limits.connect_timeout),
                total,
                total,
            )
        };
        check(ok, "WinHttpSetTimeouts")?;
        set_u32_option(
            &session,
            WINHTTP_OPTION_REDIRECT_POLICY,
            WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
            "redirect policy",
        )?;
        if endpoint.scheme() == Scheme::Https {
            // TLS 1.3 is unknown to older Windows 10 builds: fall back to TLS 1.2 alone.
            let both = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
            if set_u32_option(
                &session,
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                both,
                "TLS versions",
            )
            .is_err()
            {
                set_u32_option(
                    &session,
                    WINHTTP_OPTION_SECURE_PROTOCOLS,
                    WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2,
                    "TLS versions",
                )?;
            }
        }
        let host = wide(endpoint.host());
        // SAFETY: valid session handle; `host` is NUL-terminated and outlives the call.
        let connect = Handle::new(
            unsafe { WinHttpConnect(session.0, host.as_ptr(), endpoint.port(), 0) },
            "WinHttpConnect",
        )?;
        let verb = wide(request.method.as_str());
        let path = wide(&request.path);
        let flags = if endpoint.scheme() == Scheme::Https {
            WINHTTP_FLAG_SECURE
        } else {
            0
        };
        // SAFETY: valid connect handle; verb and path are NUL-terminated and outlive the call;
        // null version (HTTP/1.1), referrer and accept types are allowed.
        let req = Handle::new(
            unsafe {
                WinHttpOpenRequest(
                    connect.0,
                    verb.as_ptr(),
                    path.as_ptr(),
                    ptr::null(),
                    ptr::null(),
                    ptr::null(),
                    flags,
                )
            },
            "WinHttpOpenRequest",
        )?;
        set_u32_option(
            &req,
            WINHTTP_OPTION_DISABLE_FEATURE,
            WINHTTP_DISABLE_REDIRECTS,
            "disable redirects",
        )?;
        let mut header_text = String::from("Accept-Encoding: identity\r\n");
        for h in &request.headers {
            header_text.push_str(&h.name);
            header_text.push_str(": ");
            header_text.push_str(&h.value);
            header_text.push_str("\r\n");
        }
        let header_wide: Vec<u16> = header_text.encode_utf16().collect();
        let header_len = u32::try_from(header_wide.len())
            .map_err(|_| HttpError::InvalidRequest("headers too long".to_string()))?;
        let body_len = u32::try_from(request.body.len())
            .map_err(|_| HttpError::InvalidRequest("body too long".to_string()))?;
        let body_ptr: *const c_void = if request.body.is_empty() {
            ptr::null()
        } else {
            request.body.as_ptr().cast()
        };
        // SAFETY: valid request handle; the header buffer has exactly `header_len` UTF-16 units
        // and the body exactly `body_len` bytes, both alive for the duration of the call.
        let ok = unsafe {
            WinHttpSendRequest(
                req.0,
                header_wide.as_ptr(),
                header_len,
                body_ptr,
                body_len,
                body_len,
                0,
            )
        };
        check(ok, "WinHttpSendRequest")?;
        // SAFETY: valid request handle after a successful send; the reserved pointer must be null.
        let ok = unsafe { WinHttpReceiveResponse(req.0, ptr::null_mut()) };
        check(ok, "WinHttpReceiveResponse")?;
        let status = query_status(&req)?;
        let headers = query_headers(&req, limits)?;

        let mut body = Vec::new();
        let mut chunk = vec![0u8; 64 * 1024];
        let chunk_len = u32::try_from(chunk.len()).unwrap_or(65_536);
        loop {
            if Instant::now() >= deadline {
                return Err(HttpError::Timeout);
            }
            let mut read: u32 = 0;
            // SAFETY: valid request handle; `chunk` has `chunk_len` writable bytes and `read` is a
            // live u32 that receives the count.
            let ok = unsafe {
                WinHttpReadData(req.0, chunk.as_mut_ptr().cast(), chunk_len, &raw mut read)
            };
            check(ok, "WinHttpReadData")?;
            let n = usize::try_from(read).unwrap_or(0);
            if n == 0 {
                break;
            }
            if n > limits.max_body_bytes.saturating_sub(body.len()) {
                return Err(HttpError::BodyTooLarge);
            }
            body.try_reserve(n).map_err(|_| HttpError::BodyTooLarge)?;
            body.extend_from_slice(chunk.get(..n).unwrap_or_default());
        }
        Ok(Response {
            status,
            headers,
            body,
        })
    }
}
