// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! In-process COM server: `IClassFactory` and `IAntimalwareProvider(2)` with hand-written
//! vtables over `windows-sys` (D-48), plus the four DLL exports.
//!
//! Every exported function and COM method runs inside [`guard`] (`catch_unwind`): a panic never
//! unwinds into the host (PowerShell, script hosts, Office, .NET all load AMSI providers). Every
//! HRESULT from the host's `IAmsiStream` is checked and every attribute is read with an explicit
//! buffer size.

use core::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Mutex, Once, OnceLock, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOINTERFACE, E_POINTER,
    E_UNEXPECTED, HMODULE, S_FALSE, S_OK,
};
use windows_sys::Win32::System::Antimalware::{
    AMSI_ATTRIBUTE, AMSI_ATTRIBUTE_APP_NAME, AMSI_ATTRIBUTE_CONTENT_ADDRESS,
    AMSI_ATTRIBUTE_CONTENT_NAME, AMSI_ATTRIBUTE_CONTENT_SIZE, AMSI_ATTRIBUTE_SESSION, AMSI_RESULT,
    AMSI_RESULT_DETECTED, AMSI_RESULT_NOT_DETECTED,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleFileNameW, GetModuleHandleExW,
};
use windows_sys::Win32::System::Ole::SELFREG_E_CLASS;
use windows_sys::core::{BOOL, GUID, HRESULT, PCWSTR, PWSTR};

use crate::record::{
    Meta, RateLimit, ScanInput, ScanRecord, bounded_name, evaluate_outcome, host_prefers_utf16,
};
use crate::script::{ContentScan, ScanLimits, ScanOutcome, ScriptEngine};
use crate::session::SessionMemory;
use crate::win::{Config, append_line, read_config, read_wstr, report_event};
use crate::{CLSID, PROVIDER_NAME};

const IID_IUNKNOWN: u128 = 0x00000000_0000_0000_c000_000000000046;
const IID_ICLASSFACTORY: u128 = 0x00000001_0000_0000_c000_000000000046;
const IID_IANTIMALWARE_PROVIDER: u128 = 0xb2cabfe3_fe04_42b1_a5df_08d483d4d125;
const IID_IANTIMALWARE_PROVIDER2: u128 = 0x7c1e6570_3f73_4e0f_8ad4_98b94cd3290f;
/// `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)`.
const E_NOT_SUFFICIENT_BUFFER: HRESULT = 0x8007_007A_u32 as HRESULT;
/// Chunk size for `IAmsiStream::Read`.
const READ_CHUNK: usize = 64 * 1024;
/// Initial / largest buffer for string attributes (bytes).
const NAME_BUF: usize = 2048;
const MAX_NAME_BUF: usize = 64 * 1024;
/// Longest NUL-terminated string read from a `Notify` argument (UTF-16 units).
const MAX_NOTIFY_NAME_UNITS: usize = 32 * 1024;
/// At most one `unscanned` record (no hit, content left unscanned) per interval and process.
const UNSCANNED_INTERVAL_MS: u64 = 10_000;
/// At most one event-log fallback event per interval and process.
const EVENT_INTERVAL_MS: u64 = 60_000;

/// Findings records of this process that could not be written to the log since the last
/// successful write (reported in the next record's `dropped` and in the event-log fallback).
static DROPPED: AtomicU64 = AtomicU64::new(0);
static UNSCANNED_LIMIT: RateLimit = RateLimit::new(UNSCANNED_INTERVAL_MS);
static EVENT_LIMIT: RateLimit = RateLimit::new(EVENT_INTERVAL_MS);

fn guid_u128(g: &GUID) -> u128 {
    (u128::from(g.data1) << 96)
        | (u128::from(g.data2) << 80)
        | (u128::from(g.data3) << 64)
        | u128::from(u64::from_be_bytes(g.data4))
}

/// Runs `f`, turning a panic into `on_panic`. Installs a silent panic hook once (the hook is
/// local to this DLL's copy of std), so a panic never writes to the host's console.
fn guard<T>(on_panic: T, f: impl FnOnce() -> T) -> T {
    static HOOK: Once = Once::new();
    // Not in unit tests: the test harness needs its panic messages.
    #[cfg(not(test))]
    HOOK.call_once(|| std::panic::set_hook(Box::new(|_| {})));
    #[cfg(test)]
    HOOK.call_once(|| {});
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(on_panic)
}

// ---------------------------------------------------------------------------------------------
// Vtables.

#[repr(C)]
struct IUnknownVtbl {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct IClassFactoryVtbl {
    base: IUnknownVtbl,
    create_instance: unsafe extern "system" fn(
        *mut c_void,
        *mut c_void,
        *const GUID,
        *mut *mut c_void,
    ) -> HRESULT,
    lock_server: unsafe extern "system" fn(*mut c_void, BOOL) -> HRESULT,
}

#[repr(C)]
struct IAmsiStreamVtbl {
    base: IUnknownVtbl,
    get_attribute:
        unsafe extern "system" fn(*mut c_void, AMSI_ATTRIBUTE, u32, *mut u8, *mut u32) -> HRESULT,
    read: unsafe extern "system" fn(*mut c_void, u64, u32, *mut u8, *mut u32) -> HRESULT,
}

/// `IAntimalwareProvider2` (a superset of `IAntimalwareProvider`'s layout).
#[repr(C)]
struct ProviderVtbl {
    base: IUnknownVtbl,
    scan: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut AMSI_RESULT) -> HRESULT,
    close_session: unsafe extern "system" fn(*mut c_void, u64),
    display_name: unsafe extern "system" fn(*mut c_void, *mut PWSTR) -> HRESULT,
    notify: unsafe extern "system" fn(
        *mut c_void,
        *const c_void,
        u32,
        PCWSTR,
        PCWSTR,
        *mut AMSI_RESULT,
    ) -> HRESULT,
}

/// Static class factory (no reference counting needed: it is never freed).
#[repr(C)]
struct Factory {
    vtbl: &'static IClassFactoryVtbl,
}

#[repr(C)]
struct Provider {
    vtbl: &'static ProviderVtbl,
    refs: AtomicU32,
}

static FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    base: IUnknownVtbl {
        query_interface: factory_query_interface,
        add_ref: factory_add_ref,
        release: factory_release,
    },
    create_instance: factory_create_instance,
    lock_server: factory_lock_server,
};

static FACTORY: Factory = Factory {
    vtbl: &FACTORY_VTBL,
};

static PROVIDER_VTBL: ProviderVtbl = ProviderVtbl {
    base: IUnknownVtbl {
        query_interface: provider_query_interface,
        add_ref: provider_add_ref,
        release: provider_release,
    },
    scan: provider_scan,
    close_session: provider_close_session,
    display_name: provider_display_name,
    notify: provider_notify,
};

/// `PROVIDER_NAME` as a NUL-terminated UTF-16 string with static lifetime.
/// `IAntimalwareProvider::DisplayName` documents no ownership transfer, and the Windows SDK's
/// AMSI sample provider returns a pointer to a static string that the caller does not free
/// (amsi.dll only reads it), so a static string — never freed — is the contract-conforming
/// choice; a `CoTaskMemAlloc` copy would leak on every call.
fn display_name_w() -> &'static [u16] {
    static NAME: OnceLock<Vec<u16>> = OnceLock::new();
    NAME.get_or_init(|| PROVIDER_NAME.encode_utf16().chain(Some(0)).collect())
}

// ---------------------------------------------------------------------------------------------
// Process-wide state: compiled rules + configuration, built once.

struct State {
    engine: ScriptEngine,
    config: Config,
    /// Condition memory per AMSI session (rules split across scans).
    sessions: Mutex<SessionMemory>,
}

fn state() -> Option<&'static State> {
    static STATE: OnceLock<Option<State>> = OnceLock::new();
    STATE
        .get_or_init(|| {
            let engine = crate::builtin::builtin_engine().ok()?;
            Some(State {
                engine,
                config: read_config(),
                sessions: Mutex::new(SessionMemory::new()),
            })
        })
        .as_ref()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Evaluates a finished scan (with the session memory), logs the record and returns the AMSI
/// result to report. `unscanned` records without hits are rate-limited.
fn handle(outcome: &ScanOutcome, input: &ScanInput, event: &'static str) -> AMSI_RESULT {
    let Some(st) = state() else {
        return AMSI_RESULT_NOT_DETECTED;
    };
    let meta = Meta {
        event,
        block_enabled: st.config.block,
        pid: std::process::id(),
        ts_unix_ms: now_ms(),
    };
    let ev = {
        let mut memory = st.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        evaluate_outcome(&st.engine, outcome, input, &meta, Some(&mut memory))
    };
    if let Some(mut rec) = ev.record {
        let allowed = if rec.findings.is_empty() {
            UNSCANNED_LIMIT
                .allow(meta.ts_unix_ms)
                .map(|n| rec.suppressed = n)
        } else {
            Some(())
        };
        if allowed.is_some() {
            write_record(rec, st.config.log_path.as_deref(), meta.ts_unix_ms);
        }
    }
    if ev.block {
        AMSI_RESULT_DETECTED
    } else {
        AMSI_RESULT_NOT_DETECTED
    }
}

/// Appends the record; a record that cannot be written (log missing, locked, not a plain file,
/// or full) is counted in [`DROPPED`] and reported — rate-limited, without any content — to the
/// Application event log, the fallback sink that users cannot clear or alter.
fn write_record(mut rec: ScanRecord, log: Option<&Path>, now_ms: u64) {
    let pending = DROPPED.load(Ordering::Acquire);
    rec.dropped = pending;
    let written = match (log, rec.to_line()) {
        (Some(path), Some(line)) => append_line(path, line.as_bytes()),
        _ => false,
    };
    if written {
        let _ = DROPPED.fetch_update(Ordering::AcqRel, Ordering::Acquire, |d| {
            Some(d.saturating_sub(pending))
        });
        return;
    }
    let lost = DROPPED.fetch_add(1, Ordering::AcqRel).saturating_add(1);
    if EVENT_LIMIT.allow(now_ms).is_some() {
        let rules: Vec<&str> = rec.findings.iter().map(|h| h.rule.as_str()).collect();
        let log = log.map_or_else(
            || "(none configured)".to_owned(),
            |p| bounded_name(&p.display().to_string()),
        );
        let message = format!(
            "{PROVIDER_NAME}: {lost} findings record(s) of process {} could not be written to the \
             log {log} (missing, locked by another process, not a plain file, or full). Latest: \
             event {}, action {}, rules [{}], app {}, sha256 {}.",
            rec.pid,
            rec.event,
            rec.action,
            rules.join(", "),
            rec.app,
            rec.sha256
        );
        let _ = report_event(&message);
    }
}

// ---------------------------------------------------------------------------------------------
// IAmsiStream access.

struct Stream(*mut c_void);

impl Stream {
    fn vtbl(&self) -> &IAmsiStreamVtbl {
        // SAFETY: `self.0` is a live COM object passed by AMSI for the duration of Scan; its
        // first field is the IAmsiStream vtable pointer.
        unsafe { &**self.0.cast::<*const IAmsiStreamVtbl>() }
    }

    /// `GetAttribute` into `buf`; `Err((hr, needed))` on failure.
    fn attr(&self, attr: AMSI_ATTRIBUTE, buf: &mut [u8]) -> Result<usize, (HRESULT, u32)> {
        let len = u32::try_from(buf.len()).map_err(|_| (E_INVALIDARG, 0))?;
        let mut ret = 0u32;
        // SAFETY: `buf` is valid for `len` bytes and `ret` is a valid out pointer.
        let hr =
            unsafe { (self.vtbl().get_attribute)(self.0, attr, len, buf.as_mut_ptr(), &mut ret) };
        if hr < 0 {
            return Err((hr, ret));
        }
        if ret > len {
            return Err((E_UNEXPECTED, ret));
        }
        usize::try_from(ret).map_err(|_| (E_UNEXPECTED, ret))
    }

    fn attr_u64(&self, attr: AMSI_ATTRIBUTE) -> Option<u64> {
        let mut b = [0u8; 8];
        match self.attr(attr, &mut b) {
            Ok(8) => Some(u64::from_ne_bytes(b)),
            _ => None,
        }
    }

    fn attr_string(&self, attr: AMSI_ATTRIBUTE) -> String {
        let mut buf = vec![0u8; NAME_BUF];
        let n = match self.attr(attr, &mut buf) {
            Ok(n) => n,
            Err((E_NOT_SUFFICIENT_BUFFER, need)) => {
                let need = usize::try_from(need).unwrap_or(usize::MAX);
                if need == 0 || need > MAX_NAME_BUF {
                    return String::new();
                }
                buf.resize(need, 0);
                match self.attr(attr, &mut buf) {
                    Ok(n) => n,
                    Err(_) => return String::new(),
                }
            }
            Err(_) => return String::new(),
        };
        let units: Vec<u16> = buf
            .get(..n)
            .unwrap_or(&[])
            .chunks_exact(2)
            .map(|p| match p {
                [a, b] => u16::from_le_bytes([*a, *b]),
                _ => 0,
            })
            .take_while(|&u| u != 0)
            .collect();
        String::from_utf16_lossy(&units)
    }

    /// Streams the content into `scan` with chunked `IAmsiStream::Read` calls into one reused
    /// buffer. Returns `false` when the content could not be read completely: a failing
    /// HRESULT, a reported length larger than the request, or an early end (zero-byte read
    /// before `size`). Stops early, returning `true`, once `scan` wants no more input (its
    /// outcome then reports the budget).
    fn read_into(&self, scan: &mut ContentScan<'_>, size: Option<u64>) -> bool {
        let mut buf = vec![0u8; READ_CHUNK];
        let mut pos = 0u64;
        loop {
            if size.is_some_and(|s| pos >= s) || !scan.wants_more() {
                return true;
            }
            let want = size.map_or(READ_CHUNK, |s| {
                usize::try_from(s.saturating_sub(pos)).map_or(READ_CHUNK, |r| r.min(READ_CHUNK))
            });
            let Some(dst) = buf.get_mut(..want) else {
                return false;
            };
            let Ok(len) = u32::try_from(dst.len()) else {
                return false;
            };
            let mut got = 0u32;
            // SAFETY: `dst` is valid for `len` bytes and `got` is a valid out pointer.
            let hr = unsafe { (self.vtbl().read)(self.0, pos, len, dst.as_mut_ptr(), &mut got) };
            let got_bytes = usize::try_from(got).unwrap_or(usize::MAX);
            if hr < 0 || got_bytes > want {
                return false;
            }
            if got_bytes == 0 {
                return size.is_none();
            }
            let Some(data) = dst.get(..got_bytes) else {
                return false;
            };
            scan.feed(data);
            pos = pos.saturating_add(u64::from(got));
        }
    }
}

/// Reads the scan request and scans the whole content in bounded chunks: in place when the host
/// exposes a content address, otherwise through chunked reads. Content beyond the size or time
/// budget, or that could not be read, makes the outcome/input partial.
fn collect(stream: &Stream, engine: &ScriptEngine, limits: ScanLimits) -> (ScanInput, ScanOutcome) {
    let size = stream.attr_u64(AMSI_ATTRIBUTE_CONTENT_SIZE);
    let mut input = ScanInput {
        app: stream.attr_string(AMSI_ATTRIBUTE_APP_NAME),
        content_name: stream.attr_string(AMSI_ATTRIBUTE_CONTENT_NAME),
        session: stream.attr_u64(AMSI_ATTRIBUTE_SESSION).unwrap_or(0),
        size: size.unwrap_or(0),
        partial: false,
    };
    let prefer_utf16 = host_prefers_utf16(&input.app);
    let address = size
        .and_then(|_| stream.attr_u64(AMSI_ATTRIBUTE_CONTENT_ADDRESS))
        .and_then(|a| usize::try_from(a).ok())
        .filter(|&a| a != 0);
    let outcome = match (address, size) {
        (Some(a), Some(s)) => {
            // Never form a slice longer than the scan budget (nor than isize::MAX).
            let cap = s.min(limits.max_bytes);
            let len = usize::try_from(cap).unwrap_or(0);
            if s > cap || u64::try_from(len).unwrap_or(0) < cap {
                input.partial = true;
            }
            // SAFETY: AMSI guarantees that CONTENT_ADDRESS points to CONTENT_SIZE readable bytes
            // for the duration of Scan; `len <= CONTENT_SIZE`; u8 needs no alignment.
            let content = unsafe { std::slice::from_raw_parts(a as *const u8, len) };
            engine.scan_content(content, prefer_utf16, limits)
        }
        _ => {
            let mut scan = engine.start(prefer_utf16, limits);
            if !stream.read_into(&mut scan, size) {
                input.partial = true;
            }
            scan.finish()
        }
    };
    (input, outcome)
}

fn scan_stream(stream: &Stream) -> AMSI_RESULT {
    let Some(st) = state() else {
        return AMSI_RESULT_NOT_DETECTED;
    };
    let (input, outcome) = collect(stream, &st.engine, ScanLimits::default());
    handle(&outcome, &input, "scan")
}

// ---------------------------------------------------------------------------------------------
// Class factory methods.

unsafe extern "system" fn factory_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    guard(E_UNEXPECTED, || {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` is a non-null out pointer supplied by the caller.
        unsafe { *ppv = std::ptr::null_mut() };
        if riid.is_null() {
            return E_POINTER;
        }
        // SAFETY: `riid` is a non-null GUID pointer supplied by the caller.
        let iid = guid_u128(unsafe { &*riid });
        if iid == IID_IUNKNOWN || iid == IID_ICLASSFACTORY {
            // SAFETY: as above; the factory is static, so no AddRef is needed.
            unsafe { *ppv = this };
            S_OK
        } else {
            E_NOINTERFACE
        }
    })
}

unsafe extern "system" fn factory_add_ref(_this: *mut c_void) -> u32 {
    2
}

unsafe extern "system" fn factory_release(_this: *mut c_void) -> u32 {
    1
}

unsafe extern "system" fn factory_create_instance(
    _this: *mut c_void,
    outer: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    guard(E_UNEXPECTED, || {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` is a non-null out pointer supplied by the caller.
        unsafe { *ppv = std::ptr::null_mut() };
        if !outer.is_null() {
            return CLASS_E_NOAGGREGATION;
        }
        if riid.is_null() {
            return E_POINTER;
        }
        let obj = Box::new(Provider {
            vtbl: &PROVIDER_VTBL,
            refs: AtomicU32::new(1),
        });
        let raw = Box::into_raw(obj).cast::<c_void>();
        // SAFETY: `raw` is our live object with refcount 1; QI adds a reference on success and
        // the release below drops the creation reference (freeing the object if QI failed).
        let hr = unsafe { provider_query_interface(raw, riid, ppv) };
        // SAFETY: as above.
        unsafe { provider_release(raw) };
        hr
    })
}

unsafe extern "system" fn factory_lock_server(_this: *mut c_void, _lock: BOOL) -> HRESULT {
    // The DLL is never unloaded (DllCanUnloadNow returns S_FALSE), so locking is a no-op.
    S_OK
}

// ---------------------------------------------------------------------------------------------
// Provider methods.

unsafe extern "system" fn provider_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    guard(E_UNEXPECTED, || {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` is a non-null out pointer supplied by the caller.
        unsafe { *ppv = std::ptr::null_mut() };
        if riid.is_null() || this.is_null() {
            return E_POINTER;
        }
        // SAFETY: `riid` is a non-null GUID pointer supplied by the caller.
        let iid = guid_u128(unsafe { &*riid });
        if iid == IID_IUNKNOWN
            || iid == IID_IANTIMALWARE_PROVIDER
            || iid == IID_IANTIMALWARE_PROVIDER2
        {
            // SAFETY: `this` is a live Provider (COM contract).
            unsafe { provider_add_ref(this) };
            // SAFETY: `ppv` checked above.
            unsafe { *ppv = this };
            S_OK
        } else {
            E_NOINTERFACE
        }
    })
}

unsafe extern "system" fn provider_add_ref(this: *mut c_void) -> u32 {
    guard(1, || {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` is a live Provider created by factory_create_instance.
        let p = unsafe { &*this.cast::<Provider>() };
        // Saturating: a misbehaving caller can never wrap the count to zero.
        let old = p
            .refs
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |r| {
                Some(r.saturating_add(1))
            })
            .unwrap_or(u32::MAX);
        old.saturating_add(1)
    })
}

unsafe extern "system" fn provider_release(this: *mut c_void) -> u32 {
    guard(1, || {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` is a live Provider created by factory_create_instance.
        let p = unsafe { &*this.cast::<Provider>() };
        // An extra Release on a count that is already 0 is ignored instead of underflowing
        // (and the object is freed exactly once, by the call that brought it from 1 to 0).
        let Ok(old) = p
            .refs
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |r| r.checked_sub(1))
        else {
            return 0;
        };
        if old == 1 {
            // SAFETY: the last reference is gone; the object came from Box::into_raw.
            drop(unsafe { Box::from_raw(this.cast::<Provider>()) });
        }
        old.saturating_sub(1)
    })
}

unsafe extern "system" fn provider_scan(
    _this: *mut c_void,
    stream: *mut c_void,
    result: *mut AMSI_RESULT,
) -> HRESULT {
    guard(E_UNEXPECTED, || {
        if stream.is_null() || result.is_null() {
            return E_POINTER;
        }
        // SAFETY: `result` is a non-null out pointer supplied by AMSI.
        unsafe { *result = AMSI_RESULT_NOT_DETECTED };
        let r = scan_stream(&Stream(stream));
        // SAFETY: as above.
        unsafe { *result = r };
        S_OK
    })
}

unsafe extern "system" fn provider_close_session(_this: *mut c_void, session: u64) {
    guard((), || {
        if let Some(st) = state() {
            st.sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .close(session);
        }
    });
}

unsafe extern "system" fn provider_display_name(_this: *mut c_void, name: *mut PWSTR) -> HRESULT {
    guard(E_UNEXPECTED, || {
        if name.is_null() {
            return E_POINTER;
        }
        // SAFETY: `name` is a non-null out pointer; the string is static and never freed.
        unsafe { *name = display_name_w().as_ptr().cast_mut() };
        S_OK
    })
}

unsafe extern "system" fn provider_notify(
    _this: *mut c_void,
    buffer: *const c_void,
    length: u32,
    content_name: PCWSTR,
    app_name: PCWSTR,
    result: *mut AMSI_RESULT,
) -> HRESULT {
    guard(E_UNEXPECTED, || {
        if result.is_null() || (buffer.is_null() && length != 0) {
            return E_POINTER;
        }
        // SAFETY: `result` is a non-null out pointer supplied by AMSI.
        unsafe { *result = AMSI_RESULT_NOT_DETECTED };
        let Some(st) = state() else {
            return S_OK;
        };
        let limits = ScanLimits::default();
        let len = usize::try_from(length).unwrap_or(0);
        let content: &[u8] = if len == 0 {
            &[]
        } else {
            // SAFETY: AMSI passes `buffer` valid for `length` bytes for the call (length is a
            // u32, far below isize::MAX).
            unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), len) }
        };
        let input = ScanInput {
            // SAFETY: AMSI passes NUL-terminated names (or null); reads are capped.
            app: unsafe { read_wstr(app_name, MAX_NOTIFY_NAME_UNITS) }
                .to_string_lossy()
                .into_owned(),
            // SAFETY: as above.
            content_name: unsafe { read_wstr(content_name, MAX_NOTIFY_NAME_UNITS) }
                .to_string_lossy()
                .into_owned(),
            session: 0,
            size: u64::from(length),
            partial: false,
        };
        let outcome = st
            .engine
            .scan_content(content, host_prefers_utf16(&input.app), limits);
        let r = handle(&outcome, &input, "notify");
        // SAFETY: as above.
        unsafe { *result = r };
        S_OK
    })
}

// ---------------------------------------------------------------------------------------------
// DLL exports.

/// COM entry point: returns the class factory for our CLSID.
///
/// # Safety
/// Called by COM/AMSI with valid pointers (checked for null).
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    guard(E_UNEXPECTED, || {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` is a non-null out pointer supplied by the caller.
        unsafe { *ppv = std::ptr::null_mut() };
        if rclsid.is_null() || riid.is_null() {
            return E_POINTER;
        }
        // SAFETY: non-null GUID pointer supplied by the caller.
        if guid_u128(unsafe { &*rclsid }) != CLSID {
            return CLASS_E_CLASSNOTAVAILABLE;
        }
        let factory = (&raw const FACTORY).cast_mut().cast::<c_void>();
        // SAFETY: `factory` is our static factory object; its methods never write through it.
        unsafe { factory_query_interface(factory, riid, ppv) }
    })
}

/// The DLL is never unloaded: Rust statics (rules, configuration) are not torn down safely
/// inside a foreign host process.
#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    S_FALSE
}

fn own_path() -> Option<std::path::PathBuf> {
    let mut module: HMODULE = std::ptr::null_mut();
    let addr = (own_path as fn() -> Option<std::path::PathBuf>) as *const u16;
    // SAFETY: `addr` lies inside this module; UNCHANGED_REFCOUNT means nothing to release.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            addr,
            &mut module,
        )
    };
    if ok == 0 {
        return None;
    }
    let mut buf = vec![0u16; 32 * 1024];
    let cap = u32::try_from(buf.len()).ok()?;
    // SAFETY: `buf` is valid for `cap` units.
    let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), cap) };
    let n = usize::try_from(n).ok()?;
    if n == 0 || n >= buf.len() {
        return None;
    }
    use std::os::windows::ffi::OsStringExt;
    Some(std::ffi::OsString::from_wide(buf.get(..n)?).into())
}

/// Self-registration (`regsvr32`): same as `av-cli amsi register` for this DLL, passive mode.
/// Only ever runs on an explicit administrator request.
#[unsafe(no_mangle)]
pub extern "system" fn DllRegisterServer() -> HRESULT {
    guard(E_UNEXPECTED, || match own_path() {
        Some(p) if crate::win::register(&p, false, false).is_ok() => S_OK,
        _ => SELFREG_E_CLASS,
    })
}

/// Self-unregistration (`regsvr32 /u`).
#[unsafe(no_mangle)]
pub extern "system" fn DllUnregisterServer() -> HRESULT {
    guard(E_UNEXPECTED, || match crate::win::unregister() {
        Ok(_) => S_OK,
        Err(_) => SELFREG_E_CLASS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_conversion_matches_layout() {
        let g = GUID::from_u128(IID_IANTIMALWARE_PROVIDER);
        assert_eq!(guid_u128(&g), IID_IANTIMALWARE_PROVIDER);
        assert_eq!(guid_u128(&GUID::from_u128(CLSID)), CLSID);
    }

    #[test]
    fn factory_creates_provider_and_refcounts() {
        let mut factory: *mut c_void = std::ptr::null_mut();
        let clsid = GUID::from_u128(CLSID);
        let iid_cf = GUID::from_u128(IID_ICLASSFACTORY);
        // SAFETY: valid pointers to locals.
        let hr = unsafe { DllGetClassObject(&clsid, &iid_cf, &mut factory) };
        assert_eq!(hr, S_OK);
        let other = GUID::from_u128(1);
        let mut none: *mut c_void = std::ptr::null_mut();
        // SAFETY: valid pointers to locals.
        let hr = unsafe { DllGetClassObject(&other, &iid_cf, &mut none) };
        assert_eq!(hr, CLASS_E_CLASSNOTAVAILABLE);
        let iid_p2 = GUID::from_u128(IID_IANTIMALWARE_PROVIDER2);
        let mut prov: *mut c_void = std::ptr::null_mut();
        // SAFETY: `factory` is our static factory.
        let hr =
            unsafe { factory_create_instance(factory, std::ptr::null_mut(), &iid_p2, &mut prov) };
        assert_eq!(hr, S_OK);
        assert!(!prov.is_null());
        let mut name: PWSTR = std::ptr::null_mut();
        // SAFETY: `prov` is a live provider.
        assert_eq!(unsafe { provider_display_name(prov, &mut name) }, S_OK);
        // SAFETY: static NUL-terminated string.
        let s = unsafe { read_wstr(name, 256) };
        assert_eq!(s.to_string_lossy(), PROVIDER_NAME);
        // Notify with clean UTF-16 text (nothing is logged): NOT_DETECTED.
        let text: Vec<u16> = "Write-Output 'hello'".encode_utf16().collect();
        let app: Vec<u16> = "PowerShell_test\0".encode_utf16().collect();
        let mut result = 0;
        // SAFETY: valid buffers for the given lengths.
        let hr = unsafe {
            provider_notify(
                prov,
                text.as_ptr().cast(),
                u32::try_from(text.len() * 2).unwrap(),
                std::ptr::null(),
                app.as_ptr(),
                &mut result,
            )
        };
        assert_eq!(hr, S_OK);
        assert_eq!(result, AMSI_RESULT_NOT_DETECTED);
        // SAFETY: `prov` is live; AddRef/Release pairs keep it alive.
        assert_eq!(unsafe { provider_add_ref(prov) }, 2);
        // SAFETY: as above.
        assert_eq!(unsafe { provider_release(prov) }, 1);
        // SAFETY: drops the reference returned by CreateInstance.
        assert_eq!(unsafe { provider_release(prov) }, 0);
        // Null `this` is rejected without a dereference.
        // SAFETY: null is checked first.
        assert_eq!(unsafe { provider_add_ref(std::ptr::null_mut()) }, 0);
        // SAFETY: null is checked first.
        assert_eq!(unsafe { provider_release(std::ptr::null_mut()) }, 0);
    }

    // -----------------------------------------------------------------------------------------
    // Mock IAmsiStream: the content-address path and the chunked Read path.

    use std::cell::Cell;
    use windows_sys::Win32::Foundation::{E_FAIL, E_NOTIMPL};

    /// A fake host stream; `vtbl` must stay the first field (COM layout).
    #[repr(C)]
    struct MockStream {
        vtbl: &'static IAmsiStreamVtbl,
        data: Vec<u8>,
        size: Option<u64>,
        address: bool,
        /// UTF-16LE app name including the terminating NUL.
        app: Vec<u8>,
        /// Largest number of bytes one Read returns (short reads below the request).
        max_read: usize,
        zero_at: Option<u64>,
        fail_at: Option<u64>,
        oversize_at: Option<u64>,
        /// Every Read returns a full buffer of `a`, whatever the offset.
        endless: bool,
        reads: Cell<u32>,
    }

    unsafe extern "system" fn mock_qi(
        _this: *mut c_void,
        _riid: *const GUID,
        _ppv: *mut *mut c_void,
    ) -> HRESULT {
        E_NOINTERFACE
    }

    unsafe extern "system" fn mock_ref(_this: *mut c_void) -> u32 {
        1
    }

    unsafe extern "system" fn mock_get_attribute(
        this: *mut c_void,
        attr: AMSI_ATTRIBUTE,
        len: u32,
        buf: *mut u8,
        ret: *mut u32,
    ) -> HRESULT {
        // SAFETY: `this` is a MockStream owned by the running test.
        let m = unsafe { &*this.cast::<MockStream>() };
        let value: Vec<u8> = match attr {
            AMSI_ATTRIBUTE_APP_NAME => m.app.clone(),
            AMSI_ATTRIBUTE_CONTENT_SIZE => match m.size {
                Some(s) => s.to_ne_bytes().to_vec(),
                None => return E_NOTIMPL,
            },
            AMSI_ATTRIBUTE_CONTENT_ADDRESS if m.address => {
                (m.data.as_ptr() as u64).to_ne_bytes().to_vec()
            }
            AMSI_ATTRIBUTE_SESSION => 7u64.to_ne_bytes().to_vec(),
            _ => return E_NOTIMPL,
        };
        let need = u32::try_from(value.len()).unwrap();
        // SAFETY: `ret` is a valid out pointer supplied by the provider.
        unsafe { *ret = need };
        if need > len {
            return E_NOT_SUFFICIENT_BUFFER;
        }
        // SAFETY: `buf` is valid for `len >= need` bytes.
        unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), buf, value.len()) };
        S_OK
    }

    unsafe extern "system" fn mock_read(
        this: *mut c_void,
        pos: u64,
        len: u32,
        buf: *mut u8,
        got: *mut u32,
    ) -> HRESULT {
        // SAFETY: `this` is a MockStream owned by the running test.
        let m = unsafe { &*this.cast::<MockStream>() };
        m.reads.set(m.reads.get().saturating_add(1));
        // SAFETY: `got` is a valid out pointer supplied by the provider.
        unsafe { *got = 0 };
        if m.fail_at.is_some_and(|f| pos >= f) {
            return E_FAIL;
        }
        if m.oversize_at.is_some_and(|f| pos >= f) {
            // SAFETY: as above.
            unsafe { *got = len.saturating_add(1) };
            return S_OK;
        }
        if m.zero_at.is_some_and(|f| pos >= f) {
            return S_OK;
        }
        if m.endless {
            let n = usize::try_from(len).unwrap();
            // SAFETY: `buf` is valid for `len` bytes.
            unsafe { std::ptr::write_bytes(buf, b'a', n) };
            // SAFETY: `got` is a valid out pointer.
            unsafe { *got = len };
            return S_OK;
        }
        let start = usize::try_from(pos).unwrap().min(m.data.len());
        let n = usize::try_from(len)
            .unwrap()
            .min(m.max_read)
            .min(m.data.len().saturating_sub(start));
        // SAFETY: `start + n <= data.len()` and `buf` is valid for `len >= n` bytes.
        unsafe { std::ptr::copy_nonoverlapping(m.data.as_ptr().add(start), buf, n) };
        // SAFETY: as above.
        unsafe { *got = u32::try_from(n).unwrap() };
        S_OK
    }

    static MOCK_VTBL: IAmsiStreamVtbl = IAmsiStreamVtbl {
        base: IUnknownVtbl {
            query_interface: mock_qi,
            add_ref: mock_ref,
            release: mock_ref,
        },
        get_attribute: mock_get_attribute,
        read: mock_read,
    };

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain(Some(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    /// UTF-16LE script with the test marker after more than two read chunks of padding.
    fn script() -> Vec<u8> {
        let marker = ["AV-AMSI-", "TEST-MARKER-", "6D1F0C"].concat();
        let text = format!(
            "{}\nWrite-Output '{marker}'",
            "# padding\n".repeat(READ_CHUNK / 8)
        );
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn mock(data: Vec<u8>) -> MockStream {
        MockStream {
            vtbl: &MOCK_VTBL,
            size: Some(u64::try_from(data.len()).unwrap()),
            data,
            address: false,
            app: utf16z("PowerShell_C:\\test\\powershell.exe_10.0"),
            max_read: usize::MAX,
            zero_at: None,
            fail_at: None,
            oversize_at: None,
            endless: false,
            reads: Cell::new(0),
        }
    }

    fn run(m: &MockStream, limits: ScanLimits) -> (ScanInput, ScanOutcome, bool) {
        let engine = crate::builtin::builtin_engine().unwrap();
        let stream = Stream((&raw const *m).cast_mut().cast());
        let (input, outcome) = collect(&stream, &engine, limits);
        let fired = engine.hits(&outcome).iter().any(|h| h.rule == "S-0001");
        (input, outcome, fired)
    }

    fn limits() -> ScanLimits {
        ScanLimits {
            time_budget: std::time::Duration::from_secs(600),
            ..ScanLimits::default()
        }
    }

    #[test]
    fn content_address_path_scans_in_place() {
        let mut m = mock(script());
        m.address = true;
        let (input, outcome, fired) = run(&m, limits());
        assert!(fired);
        assert_eq!(
            m.reads.get(),
            0,
            "no Read when the content address is available"
        );
        assert!(!input.partial && !outcome.budget_exhausted);
        assert_eq!(outcome.scanned, u64::try_from(m.data.len()).unwrap());
        assert_eq!(input.session, 7);
        assert!(input.app.starts_with("PowerShell_"));
        // Content larger than the size budget: only a budget-sized slice is formed.
        let small = ScanLimits {
            max_bytes: 4096,
            ..limits()
        };
        let (input, outcome, fired) = run(&m, small);
        assert!(!fired);
        assert!(input.partial);
        assert_eq!(outcome.scanned, 4096);
    }

    #[test]
    fn read_path_handles_short_reads_and_unknown_size() {
        let mut m = mock(script());
        m.max_read = 1000;
        let (input, outcome, fired) = run(&m, limits());
        assert!(fired);
        assert!(!input.partial && !outcome.budget_exhausted);
        assert_eq!(outcome.scanned, u64::try_from(m.data.len()).unwrap());
        assert!(m.reads.get() > 100, "{}", m.reads.get());
        // Without CONTENT_SIZE the stream is read until a zero-byte read.
        let mut m = mock(script());
        m.size = None;
        let (input, outcome, fired) = run(&m, limits());
        assert!(fired);
        assert!(!input.partial);
        assert_eq!(input.size, 0);
        assert_eq!(outcome.scanned, u64::try_from(m.data.len()).unwrap());
    }

    #[test]
    fn read_path_failures_mark_the_scan_partial() {
        let chunk = u64::try_from(READ_CHUNK).unwrap();
        // Zero-byte read before CONTENT_SIZE: early end.
        let mut m = mock(script());
        m.zero_at = Some(chunk);
        let (input, outcome, fired) = run(&m, limits());
        assert!(input.partial && !fired);
        assert_eq!(outcome.scanned, chunk);
        // Failing HRESULT after the first chunk.
        let mut m = mock(script());
        m.fail_at = Some(chunk);
        let (input, outcome, _) = run(&m, limits());
        assert!(input.partial);
        assert_eq!(outcome.scanned, chunk);
        // A reported length larger than the request is rejected, nothing of it is used.
        let mut m = mock(script());
        m.oversize_at = Some(0);
        let (input, outcome, _) = run(&m, limits());
        assert!(input.partial);
        assert_eq!(outcome.scanned, 0);
        // A host whose stream never ends is stopped by the size budget.
        let mut m = mock(script());
        m.size = None;
        m.endless = true;
        let small = ScanLimits {
            max_bytes: 3 * chunk,
            ..limits()
        };
        let (input, outcome, _) = run(&m, small);
        assert!(!input.partial);
        assert!(outcome.budget_exhausted);
        assert_eq!(outcome.scanned, 3 * chunk);
    }

    #[test]
    fn long_app_name_is_read_with_a_larger_buffer() {
        let mut m = mock(script());
        let long = format!("PowerShell_{}", "x".repeat(3000));
        m.app = utf16z(&long);
        let (input, _, fired) = run(&m, limits());
        assert_eq!(input.app, long);
        assert!(fired);
    }
}
