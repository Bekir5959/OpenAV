//! In-process COM server: `IClassFactory` and `IAntimalwareProvider(2)` with hand-written
//! vtables over `windows-sys` (D-48), plus the four DLL exports.
//!
//! Every exported function and COM method runs inside [`guard`] (`catch_unwind`): a panic never
//! unwinds into the host (PowerShell, script hosts, Office, .NET all load AMSI providers). Every
//! HRESULT from the host's `IAmsiStream` is checked and every attribute is read with an explicit
//! buffer size.

use core::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Once, OnceLock};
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

use crate::record::{ScanInput, evaluate};
use crate::script::{MAX_CONTENT_BYTES, ScriptEngine};
use crate::win::{Config, append_line, read_config, read_wstr};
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

/// `PROVIDER_NAME` as a NUL-terminated UTF-16 string with static lifetime (the AMSI sample
/// provider returns a static string from `DisplayName`; the caller does not free it).
fn display_name_w() -> &'static [u16] {
    static NAME: OnceLock<Vec<u16>> = OnceLock::new();
    NAME.get_or_init(|| PROVIDER_NAME.encode_utf16().chain(Some(0)).collect())
}

// ---------------------------------------------------------------------------------------------
// Process-wide state: compiled rules + configuration, built once.

struct State {
    engine: ScriptEngine,
    config: Config,
}

fn state() -> Option<&'static State> {
    static STATE: OnceLock<Option<State>> = OnceLock::new();
    STATE
        .get_or_init(|| {
            let engine = crate::builtin::builtin_engine().ok()?;
            Some(State {
                engine,
                config: read_config(),
            })
        })
        .as_ref()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Scans, logs findings and returns the AMSI result to report.
fn handle(content: &[u8], input: &ScanInput, event: &'static str) -> AMSI_RESULT {
    let Some(st) = state() else {
        return AMSI_RESULT_NOT_DETECTED;
    };
    let ev = evaluate(
        &st.engine,
        content,
        input,
        event,
        st.config.block,
        std::process::id(),
        now_ms(),
    );
    if let (Some(rec), Some(path)) = (&ev.record, &st.config.log_path)
        && let Some(line) = rec.to_line()
    {
        // A lost record cannot be reported anywhere from inside the host; the log size cap and
        // AppContainer hosts are documented limitations (THREAT_MODEL.md).
        let _ = append_line(path, line.as_bytes());
    }
    if ev.block {
        AMSI_RESULT_DETECTED
    } else {
        AMSI_RESULT_NOT_DETECTED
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

    /// Reads up to `want` bytes with chunked `IAmsiStream::Read`; `(bytes, complete)`.
    fn read_all(&self, want: usize) -> (Vec<u8>, bool) {
        let mut out: Vec<u8> = Vec::new();
        while out.len() < want {
            let chunk = READ_CHUNK.min(want.saturating_sub(out.len()));
            let start = out.len();
            out.resize(start.saturating_add(chunk), 0);
            let Some(dst) = out.get_mut(start..) else {
                return (Vec::new(), false);
            };
            let Ok(len) = u32::try_from(dst.len()) else {
                out.truncate(start);
                return (out, false);
            };
            let mut got = 0u32;
            // SAFETY: `dst` is valid for `len` bytes and `got` is a valid out pointer.
            let hr = unsafe {
                (self.vtbl().read)(
                    self.0,
                    u64::try_from(start).unwrap_or(u64::MAX),
                    len,
                    dst.as_mut_ptr(),
                    &mut got,
                )
            };
            let got = usize::try_from(got).unwrap_or(usize::MAX);
            if hr < 0 || got > chunk {
                out.truncate(start);
                return (out, false);
            }
            out.truncate(start.saturating_add(got));
            if got == 0 {
                return (out, true);
            }
        }
        (out, true)
    }
}

/// Reads the scan request and runs `handle` on the content (borrowed in place when the host
/// exposes a content address, otherwise copied with chunked reads).
fn scan_stream(stream: &Stream) -> AMSI_RESULT {
    let size = stream.attr_u64(AMSI_ATTRIBUTE_CONTENT_SIZE);
    let mut input = ScanInput {
        app: stream.attr_string(AMSI_ATTRIBUTE_APP_NAME),
        content_name: stream.attr_string(AMSI_ATTRIBUTE_CONTENT_NAME),
        session: stream.attr_u64(AMSI_ATTRIBUTE_SESSION).unwrap_or(0),
        size: size.unwrap_or(0),
        partial: false,
    };
    let want = size.map_or(MAX_CONTENT_BYTES, |s| {
        usize::try_from(s).map_or(MAX_CONTENT_BYTES, |s| s.min(MAX_CONTENT_BYTES))
    });
    if size.is_some_and(|s| s > u64::try_from(MAX_CONTENT_BYTES).unwrap_or(u64::MAX)) {
        input.partial = true;
    }
    let address = size
        .and_then(|_| stream.attr_u64(AMSI_ATTRIBUTE_CONTENT_ADDRESS))
        .and_then(|a| usize::try_from(a).ok())
        .filter(|&a| a != 0);
    match address {
        Some(a) => {
            // SAFETY: AMSI guarantees that CONTENT_ADDRESS points to CONTENT_SIZE readable bytes
            // for the duration of Scan; `want <= CONTENT_SIZE`; u8 needs no alignment.
            let content = unsafe { std::slice::from_raw_parts(a as *const u8, want) };
            handle(content, &input, "scan")
        }
        None => {
            let (content, complete) = stream.read_all(want);
            if !complete || (size.is_some() && content.len() < want) {
                input.partial = true;
            }
            handle(&content, &input, "scan")
        }
    }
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
        // SAFETY: `this` is a live Provider created by factory_create_instance.
        let p = unsafe { &*this.cast::<Provider>() };
        p.refs.fetch_add(1, Ordering::Relaxed).saturating_add(1)
    })
}

unsafe extern "system" fn provider_release(this: *mut c_void) -> u32 {
    guard(1, || {
        // SAFETY: `this` is a live Provider created by factory_create_instance.
        let p = unsafe { &*this.cast::<Provider>() };
        let left = p.refs.fetch_sub(1, Ordering::AcqRel).saturating_sub(1);
        if left == 0 {
            // SAFETY: the last reference is gone; the object came from Box::into_raw.
            drop(unsafe { Box::from_raw(this.cast::<Provider>()) });
        }
        left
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

unsafe extern "system" fn provider_close_session(_this: *mut c_void, _session: u64) {
    // No per-session state is kept.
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
        let len = usize::try_from(length).unwrap_or(usize::MAX);
        let want = len.min(MAX_CONTENT_BYTES);
        let content: &[u8] = if want == 0 {
            &[]
        } else {
            // SAFETY: AMSI passes `buffer` valid for `length` bytes for the call; want <= length.
            unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), want) }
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
            partial: want < len,
        };
        let r = handle(content, &input, "notify");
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
        Some(p) if crate::win::register(&p, false).is_ok() => S_OK,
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
        // SAFETY: drops the reference returned by CreateInstance.
        assert_eq!(unsafe { provider_release(prov) }, 0);
    }
}
