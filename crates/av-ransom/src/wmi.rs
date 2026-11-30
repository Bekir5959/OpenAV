// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Minimal read-only WMI queries through the `windows` crate's COM bindings (no new crate,
//! D-148): the event subscriptions in `ROOT\subscription` for the persistence baseline, and a
//! generic [`query`] for other read-only classes. Windows only; every property is read as a
//! string and bounded.

#![cfg(windows)]

use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
    CoInitializeSecurity, CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
    RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemContext, IWbemLocator, IWbemServices, WBEM_FLAG_FORWARD_ONLY,
    WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_GENERIC_FLAG_TYPE, WbemLocator,
};
use windows::core::{BSTR, PCWSTR};

/// Longest property value kept.
const MAX_VALUE: usize = 4096;
/// Most rows returned by one query.
const MAX_ROWS: usize = 10_000;

/// Runs `f` with COM initialised on this thread.
fn with_com<T>(f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    // SAFETY: COM initialisation for this thread; balanced by CoUninitialize below when it
    // succeeded (S_OK or S_FALSE). RPC_E_CHANGED_MODE (already an STA) is tolerated.
    let init = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let initialized = init.is_ok();
    // SAFETY: process-wide default security; RPC_E_TOO_LATE (already set) is tolerated.
    let _ = unsafe {
        CoInitializeSecurity(
            None,
            -1,
            None,
            None,
            RPC_C_AUTHN_LEVEL_DEFAULT,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
            None,
        )
    };
    let result = f();
    if initialized {
        // SAFETY: balances the successful CoInitializeEx above on this thread.
        unsafe { CoUninitialize() };
    }
    result
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Connects to `namespace` with impersonation set on the proxy. COM must be initialised on this
/// thread (`with_com`).
fn connect(namespace: &str) -> Result<IWbemServices, String> {
    // SAFETY: standard WMI client sequence; every interface is a reference-counted COM object
    // owned by the `windows` crate wrappers; all strings outlive the calls that use them.
    let locator: IWbemLocator =
        unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("CoCreateInstance(WbemLocator): {e}"))?;
    // SAFETY: as above; the BSTR arguments live for the call.
    let server = unsafe {
        locator.ConnectServer(
            &BSTR::from(namespace),
            &BSTR::new(),
            &BSTR::new(),
            &BSTR::new(),
            0,
            &BSTR::new(),
            None::<&IWbemContext>,
        )
    }
    .map_err(|e| format!("ConnectServer({namespace}): {e}"))?;
    // SAFETY: a valid proxy; null principal name; default capabilities.
    unsafe {
        CoSetProxyBlanket(
            &server,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
    }
    .map_err(|e| format!("CoSetProxyBlanket: {e}"))?;
    Ok(server)
}

/// Runs `wql` in `namespace` and returns the requested string properties of each row (`None`
/// for a missing or non-string property).
///
/// # Errors
/// A message with the failing COM call and its HRESULT.
pub fn query(
    namespace: &str,
    wql: &str,
    props: &[&str],
) -> Result<Vec<Vec<Option<String>>>, String> {
    with_com(|| run(namespace, wql, props))
}

fn run(namespace: &str, wql: &str, props: &[&str]) -> Result<Vec<Vec<Option<String>>>, String> {
    let server = connect(namespace)?;
    let flags = WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_FORWARD_ONLY.0 | WBEM_FLAG_RETURN_IMMEDIATELY.0);
    // SAFETY: a connected service; the BSTR arguments live for the call.
    let rows = unsafe {
        server.ExecQuery(
            &BSTR::from("WQL"),
            &BSTR::from(wql),
            flags,
            None::<&IWbemContext>,
        )
    }
    .map_err(|e| format!("ExecQuery: {e}"))?;
    let names: Vec<Vec<u16>> = props.iter().map(|p| wide(p)).collect();
    let mut out = Vec::new();
    while out.len() < MAX_ROWS {
        let mut row: [Option<IWbemClassObject>; 1] = [None];
        let mut returned = 0u32;
        // SAFETY: a valid enumerator; a one-element out array and an out counter.
        let hr = unsafe { rows.Next(30_000, &mut row, &raw mut returned) };
        if hr.is_err() {
            return Err(format!("IEnumWbemClassObject::Next: {hr:?}"));
        }
        if returned == 0 {
            break;
        }
        let Some(obj) = row.into_iter().next().flatten() else {
            break;
        };
        let mut values = Vec::with_capacity(names.len());
        for n in &names {
            let mut v = VARIANT::default();
            // SAFETY: a valid object; NUL-terminated property name; a VARIANT out value.
            let got = unsafe { obj.Get(PCWSTR(n.as_ptr()), 0, &raw mut v, None, None) };
            let s = got.ok().and_then(|()| BSTR::try_from(&v).ok()).map(|b| {
                let s = b.to_string();
                s.chars().take(MAX_VALUE).collect::<String>()
            });
            values.push(s);
        }
        out.push(values);
    }
    Ok(out)
}

/// WMI event subscriptions: `(relative path, description)` of every filter, consumer and
/// binding in `ROOT\subscription`.
///
/// # Errors
/// WMI errors.
pub fn subscriptions() -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for (class, props) in [
        ("__EventFilter", &["__RELPATH", "Query"][..]),
        (
            "CommandLineEventConsumer",
            &["__RELPATH", "CommandLineTemplate"][..],
        ),
        (
            "ActiveScriptEventConsumer",
            &["__RELPATH", "ScriptFileName"][..],
        ),
        ("__FilterToConsumerBinding", &["__RELPATH", "Consumer"][..]),
    ] {
        let rows = query(
            r"ROOT\subscription",
            &format!("SELECT * FROM {class}"),
            props,
        )?;
        for r in rows {
            let path = r.first().cloned().flatten().unwrap_or_default();
            let text = r.get(1).cloned().flatten().unwrap_or_default();
            out.push((path, format!("{class}: {text}")));
        }
    }
    Ok(out)
}
