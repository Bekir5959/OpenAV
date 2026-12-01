// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! ETW consumer callback: decodes `EVENT_RECORD`s into [`RawEvent`]s.
//!
//! Properties are fetched **by name**; no payload offset is hard-coded. The event's schema
//! (provider manifest or kernel MOF class) comes from **one** `TdhGetEventInformation` call per
//! (provider, event id, version, opcode, pointer size), kept in a small bounded cache
//! ([`MAX_SCHEMAS`]); the fuzzed walker [`crate::etw_decode::locate_properties`] then finds each
//! property in the payload. The first [`VERIFY_EVENTS`] events of every schema are also decoded
//! property by property through TDH (`TdhGetPropertySize` + `TdhGetProperty`) and compared; on
//! any difference — or a property the walker cannot locate — that schema (or property) uses TDH
//! only. Every property buffer is size-checked ([`MAX_PROPERTY_BYTES`]) and its bytes are decoded
//! by the bounds-checked, fuzzed [`crate::etw_decode`] functions. Only the event ids listed in
//! [`decode`] are decoded; everything else is counted as ignored without touching TDH.

use std::collections::HashMap;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_FOUND};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_PROPERTY_INFO, EVENT_RECORD, PROPERTY_DATA_DESCRIPTOR,
    ProcessGuid, TRACE_EVENT_INFO, TdhGetEventInformation, TdhGetProperty, TdhGetPropertySize,
};
use windows_sys::core::GUID;

use crate::etw::{KernelStart, ProcStart, RawEvent, RawKind};
use crate::etw_decode::{
    MAX_COMMAND_LINE_CHARS, MAX_LAYOUT_PROPERTIES, MAX_STRING_CHARS, PropLayout, ansi_bounded,
    integrity_from_label, ipv4, ipv6, locate_properties, overwrites_existing, port_be,
    registry_preview, sid_to_string, u32_le, uint_le, utf16_bounded, wbem_sid,
};
use crate::event::{EventSource, Transport};

/// Largest property buffer accepted from TDH (a maximal command line is 64 KiB).
pub(super) const MAX_PROPERTY_BYTES: u32 = 70 * 1024;
/// Most cached event schemas (the sensor decodes about 20 event types; beyond the bound,
/// uncached schemas are decoded through TDH property by property).
const MAX_SCHEMAS: usize = 64;
/// Largest `TRACE_EVENT_INFO` accepted.
const MAX_SCHEMA_BYTES: u32 = 64 * 1024;
/// Events per schema decoded both ways and compared before the walker is trusted.
const VERIFY_EVENTS: u32 = 4;
/// After that, every this many events of a schema are cross-checked again.
const VERIFY_PERIOD: u32 = 1024;

/// `Microsoft-Windows-Kernel-Process`.
pub(super) const KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
/// `Microsoft-Windows-Kernel-File`.
pub(super) const KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
/// `Microsoft-Windows-Kernel-Registry`.
pub(super) const KERNEL_REGISTRY: GUID = GUID::from_u128(0x70eb4f03_c1de_4f73_a051_33d13d5413bd);
/// `Microsoft-Windows-Kernel-Network`.
pub(super) const KERNEL_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
/// `Microsoft-Windows-DNS-Client`.
pub(super) const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
/// Real-time lost-event notifications (`RTLostEvent`, opcodes 32/33/34).
const RT_LOST_EVENT: GUID = GUID::from_u128(0x6a399ae0_4bc6_4de9_870b_3657f8947e7e);

pub(super) fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// State shared by both ProcessTrace threads and the consumer (all `Sync`).
#[derive(Debug)]
pub(super) struct CallbackCtx {
    pub tx: SyncSender<RawEvent>,
    pub records: AtomicU64,
    pub ignored: AtomicU64,
    pub decode_failures: AtomicU64,
    pub queue_full: AtomicU64,
    pub panics: AtomicU64,
    pub rt_lost: AtomicU64,
    schemas: Mutex<HashMap<SchemaKey, Arc<Schema>>>,
}

/// (provider, event id, version, opcode, pointer size).
type SchemaKey = (u128, u16, u8, u8, u8);

/// Cached layout of one event type's top-level properties.
#[derive(Debug)]
struct Schema {
    names: Vec<String>,
    layout: Vec<PropLayout>,
    /// Events that started decoding with this schema.
    used: AtomicU32,
    /// The walker disagreed with TDH (or the schema was unusable): TDH only.
    tdh_only: AtomicBool,
}

impl Schema {
    fn unusable() -> Self {
        Self {
            names: Vec::new(),
            layout: Vec::new(),
            used: AtomicU32::new(0),
            tdh_only: AtomicBool::new(true),
        }
    }

    fn index(&self, name: &str) -> Option<usize> {
        self.names.iter().position(|n| n.eq_ignore_ascii_case(name))
    }
}

impl CallbackCtx {
    pub(super) fn new(tx: SyncSender<RawEvent>) -> Self {
        Self {
            tx,
            records: AtomicU64::new(0),
            ignored: AtomicU64::new(0),
            decode_failures: AtomicU64::new(0),
            queue_full: AtomicU64::new(0),
            panics: AtomicU64::new(0),
            rt_lost: AtomicU64::new(0),
            schemas: Mutex::new(HashMap::new()),
        }
    }

    /// The cached schema of `rec`'s event type, loading it on first use. `None` when the cache
    /// is full or its lock is poisoned (TDH property by property then).
    fn schema(&self, rec: &EVENT_RECORD) -> Option<Arc<Schema>> {
        let d = &rec.EventHeader.EventDescriptor;
        let g = &rec.EventHeader.ProviderId;
        let guid = (u128::from(g.data1) << 96)
            | (u128::from(g.data2) << 80)
            | (u128::from(g.data3) << 64)
            | u128::from(u64::from_be_bytes(g.data4));
        let ptr = u8::try_from(pointer_size(rec)).unwrap_or(0);
        let key = (guid, d.Id, d.Version, d.Opcode, ptr);
        let mut map = self.schemas.lock().ok()?;
        if let Some(s) = map.get(&key) {
            return Some(Arc::clone(s));
        }
        if map.len() >= MAX_SCHEMAS {
            return None;
        }
        let s = Arc::new(load_schema(rec).unwrap_or_else(Schema::unusable));
        map.insert(key, Arc::clone(&s));
        Some(s)
    }

    fn handle(&self, rec: &EVENT_RECORD) {
        self.records.fetch_add(1, Ordering::Relaxed);
        match decode(rec, self) {
            Decoded::Ignored => {
                self.ignored.fetch_add(1, Ordering::Relaxed);
            }
            Decoded::Failed => {
                self.decode_failures.fetch_add(1, Ordering::Relaxed);
            }
            Decoded::Event(raw) => {
                if let RawKind::Lost { .. } = raw.kind {
                    self.rt_lost.fetch_add(1, Ordering::Relaxed);
                }
                match self.tx.try_send(raw) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                        self.queue_full.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

/// `EventRecordCallback` for both sessions. `UserContext` is the `CallbackCtx`.
pub(super) unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: ETW passes a valid, initialized EVENT_RECORD that stays alive for the duration of
    // the callback (checked non-null); it is only read.
    let rec = unsafe { &*record };
    let ctx_ptr = rec.UserContext;
    if ctx_ptr.is_null() {
        return;
    }
    // SAFETY: `UserContext` is the `Context` given to OpenTraceW: a `CallbackCtx` that the
    // sensor keeps alive (in its stack frame) until both ProcessTrace calls have returned and
    // CloseTrace was called; only shared access happens (atomics and a `SyncSender`).
    let ctx = unsafe { &*ctx_ptr.cast::<CallbackCtx>() };
    if catch_unwind(AssertUnwindSafe(|| ctx.handle(rec))).is_err() {
        ctx.panics.fetch_add(1, Ordering::Relaxed);
    }
}

enum Decoded {
    Ignored,
    Failed,
    Event(RawEvent),
}

/// A property that is missing, undecodable or too large.
struct Bad;

/// Reads a `u16`/`u32` at `off` of a TDH-written schema buffer.
fn schema_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes(<[u8; 2]>::try_from(s).ok()?))
}

fn schema_u32(b: &[u8], off: usize) -> Option<u32> {
    u32_le(b.get(off..off.checked_add(4)?)?)
}

/// Parses the top-level property names and layouts out of a `TRACE_EVENT_INFO` buffer (all
/// offsets bounds-checked against the buffer).
fn parse_schema(b: &[u8]) -> Option<Schema> {
    let top = usize::try_from(schema_u32(
        b,
        offset_of!(TRACE_EVENT_INFO, TopLevelPropertyCount),
    )?)
    .ok()?;
    let all = usize::try_from(schema_u32(b, offset_of!(TRACE_EVENT_INFO, PropertyCount))?).ok()?;
    if top > all || top > MAX_LAYOUT_PROPERTIES {
        return None;
    }
    let array = offset_of!(TRACE_EVENT_INFO, EventPropertyInfoArray);
    let size = size_of::<EVENT_PROPERTY_INFO>();
    let mut names = Vec::with_capacity(top);
    let mut layout = Vec::with_capacity(top);
    for i in 0..top {
        let base = array.checked_add(i.checked_mul(size)?)?;
        let flags = schema_u32(b, base.checked_add(offset_of!(EVENT_PROPERTY_INFO, Flags))?)?;
        let name_off = schema_u32(
            b,
            base.checked_add(offset_of!(EVENT_PROPERTY_INFO, NameOffset))?,
        )?;
        // `Anonymous1.nonStructType.InType` is the union's first u16.
        let in_type = schema_u16(
            b,
            base.checked_add(offset_of!(EVENT_PROPERTY_INFO, Anonymous1))?,
        )?;
        let count = schema_u16(
            b,
            base.checked_add(offset_of!(EVENT_PROPERTY_INFO, Anonymous2))?,
        )?;
        let length = schema_u16(
            b,
            base.checked_add(offset_of!(EVENT_PROPERTY_INFO, Anonymous3))?,
        )?;
        let name = b.get(usize::try_from(name_off).ok()?..)?;
        names.push(utf16_bounded(name, 128).0);
        layout.push(PropLayout {
            in_type,
            flags,
            count,
            length,
        });
    }
    Some(Schema {
        names,
        layout,
        used: AtomicU32::new(0),
        tdh_only: AtomicBool::new(false),
    })
}

/// One `TdhGetEventInformation` call pair for `rec`'s event type.
fn load_schema(rec: &EVENT_RECORD) -> Option<Schema> {
    let mut size = 0u32;
    // SAFETY: `rec` is the live event record; a null buffer with size 0 asks for the size only.
    let rc = unsafe {
        TdhGetEventInformation(
            ptr::from_ref(rec),
            0,
            ptr::null(),
            ptr::null_mut(),
            &raw mut size,
        )
    };
    if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 || size > MAX_SCHEMA_BYTES {
        return None;
    }
    let len = usize::try_from(size).ok()?;
    // u64 elements: TRACE_EVENT_INFO needs 8-byte alignment.
    let mut buf = vec![0u64; len.div_ceil(8)];
    let mut got = size;
    // SAFETY: `buf` is 8-byte aligned and has at least `size` writable bytes; TDH writes at most
    // `got` bytes and updates it.
    let rc = unsafe {
        TdhGetEventInformation(
            ptr::from_ref(rec),
            0,
            ptr::null(),
            buf.as_mut_ptr().cast::<TRACE_EVENT_INFO>(),
            &raw mut got,
        )
    };
    if rc != 0 || got > size {
        return None;
    }
    let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).take(len).collect();
    parse_schema(&bytes)
}

/// The event's payload (`UserData`, `UserDataLength` bytes).
fn user_data(rec: &EVENT_RECORD) -> &[u8] {
    let len = usize::from(rec.UserDataLength);
    if rec.UserData.is_null() || len == 0 {
        return &[];
    }
    // SAFETY: ETW guarantees `UserData` points to `UserDataLength` readable bytes for the
    // duration of the callback, which outlives this borrow of `rec`.
    unsafe { std::slice::from_raw_parts(rec.UserData.cast::<u8>(), len) }
}

/// Located `(offset, length)` of each top-level property.
type Spans = Vec<Option<(usize, usize)>>;

/// Property access for one event: the cached-schema walker, TDH as the fallback and verifier.
struct Props<'a> {
    rec: &'a EVENT_RECORD,
    walk: Option<(Arc<Schema>, Spans)>,
    verify: bool,
}

impl<'a> Props<'a> {
    fn tdh_only(rec: &'a EVENT_RECORD) -> Self {
        Self {
            rec,
            walk: None,
            verify: false,
        }
    }

    fn new(rec: &'a EVENT_RECORD, ctx: &CallbackCtx) -> Self {
        let Some(schema) = ctx.schema(rec) else {
            return Self {
                rec,
                walk: None,
                verify: false,
            };
        };
        if schema.tdh_only.load(Ordering::Relaxed) {
            return Self {
                rec,
                walk: None,
                verify: false,
            };
        }
        let used = schema.used.fetch_add(1, Ordering::Relaxed);
        // The first events, then a sample of every schema, are cross-checked against TDH.
        let verify = used < VERIFY_EVENTS || used % VERIFY_PERIOD == 0;
        let spans = locate_properties(&schema.layout, user_data(rec), pointer_size(rec));
        Self {
            rec,
            walk: Some((schema, spans)),
            verify,
        }
    }

    /// A property's bytes by name. `Ok(None)` if this event version has no such property.
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, Bad> {
        let Some((schema, spans)) = &self.walk else {
            return tdh_prop(self.rec, name);
        };
        let walked = match schema.index(name) {
            None => Some(None),
            Some(i) => match spans.get(i).copied().flatten() {
                Some((off, len)) => {
                    if u32::try_from(len).map_or(true, |l| l > MAX_PROPERTY_BYTES) {
                        return Err(Bad);
                    }
                    let end = off.checked_add(len).ok_or(Bad)?;
                    Some(Some(user_data(self.rec).get(off..end).ok_or(Bad)?.to_vec()))
                }
                // Not locatable in this event: TDH for this property.
                None => None,
            },
        };
        match walked {
            Some(w) if !self.verify => Ok(w),
            Some(w) => {
                let tdh = tdh_prop(self.rec, name);
                let same = match (&tdh, &w) {
                    (Ok(Some(a)), Some(b)) => trim_zeros(a) == trim_zeros(b),
                    (Ok(None), None) => true,
                    _ => false,
                };
                if !same {
                    schema.tdh_only.store(true, Ordering::Relaxed);
                }
                tdh
            }
            None => tdh_prop(self.rec, name),
        }
    }
}

/// Bytes without trailing zeros (TDH and the walker may differ only in string terminators).
fn trim_zeros(b: &[u8]) -> &[u8] {
    let end = b
        .iter()
        .rposition(|x| *x != 0)
        .map_or(0, |i| i.saturating_add(1));
    b.get(..end).unwrap_or_default()
}

/// Fetches a property's bytes by name through TDH. `Ok(None)` if the event has no such property.
fn tdh_prop(rec: &EVENT_RECORD, name: &str) -> Result<Option<Vec<u8>>, Bad> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let desc = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: wide.as_ptr() as usize as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut size = 0u32;
    // SAFETY: `rec` is the live event record; `desc` is one valid descriptor whose name points to
    // the NUL-terminated UTF-16 `wide` (alive for both calls); `size` is a valid out pointer.
    let rc = unsafe {
        TdhGetPropertySize(
            ptr::from_ref(rec),
            0,
            ptr::null(),
            1,
            &raw const desc,
            &raw mut size,
        )
    };
    if rc == ERROR_NOT_FOUND {
        return Ok(None);
    }
    if rc != 0 || size > MAX_PROPERTY_BYTES {
        return Err(Bad);
    }
    let len = usize::try_from(size).map_err(|_| Bad)?;
    let mut buf = vec![0u8; len];
    if len == 0 {
        return Ok(Some(buf));
    }
    // SAFETY: as above; `buf` has exactly `size` writable bytes, which TDH fills at most.
    let rc = unsafe {
        TdhGetProperty(
            ptr::from_ref(rec),
            0,
            ptr::null(),
            1,
            &raw const desc,
            size,
            buf.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(Bad);
    }
    Ok(Some(buf))
}

fn prop(p: &Props<'_>, name: &str) -> Result<Option<Vec<u8>>, Bad> {
    p.get(name)
}

fn req(p: &Props<'_>, name: &str) -> Result<Vec<u8>, Bad> {
    prop(p, name)?.ok_or(Bad)
}

fn req_u32(p: &Props<'_>, name: &str) -> Result<u32, Bad> {
    u32_le(&req(p, name)?).ok_or(Bad)
}

fn opt_u32(p: &Props<'_>, name: &str) -> Result<Option<u32>, Bad> {
    prop(p, name)?.map(|b| u32_le(&b).ok_or(Bad)).transpose()
}

/// Integer or pointer property (1, 2, 4 or 8 bytes).
fn req_uint(p: &Props<'_>, name: &str) -> Result<u64, Bad> {
    uint_le(&req(p, name)?).ok_or(Bad)
}

fn req_str(p: &Props<'_>, name: &str) -> Result<String, Bad> {
    Ok(utf16_bounded(&req(p, name)?, MAX_STRING_CHARS).0)
}

fn opt_str(p: &Props<'_>, name: &str) -> Result<String, Bad> {
    Ok(prop(p, name)?
        .map(|b| utf16_bounded(&b, MAX_STRING_CHARS).0)
        .unwrap_or_default())
}

fn pointer_size(rec: &EVENT_RECORD) -> usize {
    if u32::from(rec.EventHeader.Flags) & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 {
        4
    } else {
        8
    }
}

fn decode(rec: &EVENT_RECORD, ctx: &CallbackCtx) -> Decoded {
    let h = &rec.EventHeader;
    let provider = &h.ProviderId;
    let id = h.EventDescriptor.Id;
    let opcode = h.EventDescriptor.Opcode;
    let wanted = if guid_eq(provider, &ProcessGuid) {
        opcode == 1
    } else if guid_eq(provider, &KERNEL_PROCESS) {
        matches!(id, 1 | 2 | 5)
    } else if guid_eq(provider, &KERNEL_FILE) {
        matches!(id, 12 | 16 | 26 | 27 | 30)
    } else if guid_eq(provider, &KERNEL_REGISTRY) {
        matches!(id, 1 | 2 | 3 | 5 | 6)
    } else if guid_eq(provider, &KERNEL_NETWORK) {
        matches!(id, 12 | 28)
    } else if guid_eq(provider, &DNS_CLIENT) {
        id == 3008
    } else {
        guid_eq(provider, &RT_LOST_EVENT) && matches!(opcode, 32..=34)
    };
    if !wanted {
        return Decoded::Ignored;
    }
    let props = Props::new(rec, ctx);
    match decode_wanted(rec, &props) {
        Ok(raw) => Decoded::Event(raw),
        Err(Bad) => match &props.walk {
            // The walker may be wrong for this event type: TDH only from now on, and retry.
            Some((schema, _)) => {
                schema.tdh_only.store(true, Ordering::Relaxed);
                match decode_wanted(rec, &Props::tdh_only(rec)) {
                    Ok(raw) => Decoded::Event(raw),
                    Err(Bad) => Decoded::Failed,
                }
            }
            None => Decoded::Failed,
        },
    }
}

#[allow(clippy::too_many_lines)]
fn decode_wanted(rec: &EVENT_RECORD, p: &Props<'_>) -> Result<RawEvent, Bad> {
    let h = &rec.EventHeader;
    let provider = &h.ProviderId;
    let id = h.EventDescriptor.Id;
    let time = u64::try_from(h.TimeStamp).unwrap_or(0);
    let mut pid = h.ProcessId;
    let thread_id = Some(h.ThreadId);
    let kind = if guid_eq(provider, &RT_LOST_EVENT) {
        let reason = match h.EventDescriptor.Opcode {
            32 => "ETW real-time event lost",
            33 => "ETW real-time buffer lost",
            _ => "ETW real-time backing file lost",
        };
        RawKind::Lost {
            count: 0,
            reason: reason.to_owned(),
        }
    } else if guid_eq(provider, &ProcessGuid) {
        // Kernel system logger, Process/Start (MOF class Process_V*_TypeGroup1).
        pid = req_u32(p, "ProcessId")?;
        let (command_line, command_line_truncated) = match prop(p, "CommandLine")? {
            Some(b) => utf16_bounded(&b, MAX_COMMAND_LINE_CHARS),
            None => (String::new(), false),
        };
        RawKind::KernelStart(KernelStart {
            parent_pid: req_u32(p, "ParentId")?,
            session_id: opt_u32(p, "SessionId")?,
            image_file_name: prop(p, "ImageFileName")?
                .map(|b| ansi_bounded(&b, MAX_STRING_CHARS).0)
                .unwrap_or_default(),
            command_line,
            command_line_truncated,
            user_sid: prop(p, "UserSID")?.and_then(|b| wbem_sid(&b, pointer_size(rec))),
        })
    } else if guid_eq(provider, &KERNEL_PROCESS) {
        let creator = pid;
        pid = req_u32(p, "ProcessID")?;
        match id {
            1 => RawKind::ProcStart(ProcStart {
                parent_pid: req_u32(p, "ParentProcessID")?,
                creator_pid: creator,
                create_time: prop(p, "CreateTime")?
                    .and_then(|b| uint_le(&b))
                    .unwrap_or(0),
                session_id: opt_u32(p, "SessionID")?,
                image: req_str(p, "ImageName")?,
                integrity: prop(p, "MandatoryLabel")?
                    .and_then(|b| sid_to_string(&b))
                    .and_then(|s| integrity_from_label(&s)),
            }),
            2 => RawKind::ProcStop {
                exit_code: opt_u32(p, "ExitCode")?,
            },
            _ => RawKind::ImageLoad {
                path: req_str(p, "ImageName")?,
            },
        }
    } else if guid_eq(provider, &KERNEL_FILE) {
        match id {
            12 | 30 => RawKind::FileCreate {
                file_object: req_uint(p, "FileObject")?,
                path: req_str(p, "FileName")?,
                new_file: id == 30,
                truncates: id == 12
                    && opt_u32(p, "CreateOptions")?.is_some_and(overwrites_existing),
            },
            16 => RawKind::FileWrite {
                file_object: req_uint(p, "FileObject")?,
                file_key: req_uint(p, "FileKey")?,
            },
            26 => RawKind::FileDelete {
                path: req_str(p, "FilePath")?,
            },
            _ => RawKind::FileRename {
                file_object: req_uint(p, "FileObject")?,
                file_key: req_uint(p, "FileKey")?,
                path: req_str(p, "FilePath")?,
            },
        }
    } else if guid_eq(provider, &KERNEL_REGISTRY) {
        match id {
            1 | 2 => RawKind::RegistryOpen {
                key_object: req_uint(p, "KeyObject")?,
                base: opt_str(p, "BaseName")?,
                relative: opt_str(p, "RelativeName")?,
                status: req_u32(p, "Status")?,
                // REG_CREATED_NEW_KEY = 1
                created_new: id == 1 && opt_u32(p, "Disposition")? == Some(1),
            },
            5 => {
                let preview = match (opt_u32(p, "Type")?, prop(p, "CapturedData")?) {
                    (Some(t), Some(data)) => registry_preview(t, &data),
                    _ => None,
                };
                RawKind::RegistrySetValue {
                    key_object: req_uint(p, "KeyObject")?,
                    key_name: opt_str(p, "KeyName")?,
                    value: opt_str(p, "ValueName")?,
                    data_preview: preview,
                }
            }
            3 => RawKind::RegistryDelete {
                key_object: req_uint(p, "KeyObject")?,
                key_name: opt_str(p, "KeyName")?,
                value: None,
            },
            _ => RawKind::RegistryDelete {
                key_object: req_uint(p, "KeyObject")?,
                key_name: opt_str(p, "KeyName")?,
                value: Some(opt_str(p, "ValueName")?),
            },
        }
    } else if guid_eq(provider, &KERNEL_NETWORK) {
        pid = req_u32(p, "PID")?;
        let daddr = req(p, "daddr")?;
        let saddr = req(p, "saddr")?;
        let (remote_ip, local_ip): (IpAddr, IpAddr) = if id == 12 {
            (
                ipv4(&daddr).ok_or(Bad)?.into(),
                ipv4(&saddr).ok_or(Bad)?.into(),
            )
        } else {
            (
                ipv6(&daddr).ok_or(Bad)?.into(),
                ipv6(&saddr).ok_or(Bad)?.into(),
            )
        };
        let dport = port_be(&req(p, "dport")?).ok_or(Bad)?;
        let sport = port_be(&req(p, "sport")?).ok_or(Bad)?;
        RawKind::NetworkConnect {
            transport: Transport::Tcp,
            local: SocketAddr::new(local_ip, sport),
            remote: SocketAddr::new(remote_ip, dport),
        }
    } else {
        RawKind::Dns {
            name: req_str(p, "QueryName")?,
        }
    };
    Ok(RawEvent {
        time,
        pid,
        thread_id,
        source: EventSource::Etw,
        kind,
    })
}
