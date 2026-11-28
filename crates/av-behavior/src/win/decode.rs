//! ETW consumer callback: decodes `EVENT_RECORD`s into [`RawEvent`]s.
//!
//! Properties are fetched **by name** through TDH (`TdhGetPropertySize` + `TdhGetProperty`,
//! which use the provider manifest or the kernel MOF schema); no payload offset is hard-coded.
//! Every property buffer is size-checked (TDH-reported size, [`MAX_PROPERTY_BYTES`]) and its bytes
//! are decoded by the bounds-checked, fuzzed [`crate::etw_decode`] functions. Only the event ids
//! listed in [`decode`] are decoded; everything else is counted as ignored without touching TDH.

use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};

use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_HEADER_FLAG_32_BIT_HEADER, EVENT_RECORD, PROPERTY_DATA_DESCRIPTOR, ProcessGuid,
    TdhGetProperty, TdhGetPropertySize,
};
use windows_sys::core::{GUID, PCWSTR, w};

use crate::etw::{KernelStart, ProcStart, RawEvent, RawKind};
use crate::etw_decode::{
    MAX_COMMAND_LINE_CHARS, MAX_STRING_CHARS, ansi_bounded, integrity_from_label, ipv4, ipv6,
    port_be, registry_preview, sid_to_string, u32_le, uint_le, utf16_bounded, wbem_sid,
};
use crate::event::{EventSource, Transport};

/// Largest property buffer accepted from TDH (a maximal command line is 64 KiB).
pub(super) const MAX_PROPERTY_BYTES: u32 = 70 * 1024;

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
        }
    }

    fn handle(&self, rec: &EVENT_RECORD) {
        self.records.fetch_add(1, Ordering::Relaxed);
        match decode(rec) {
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

/// Fetches a property's bytes by name. `Ok(None)` if this event version has no such property.
fn prop(rec: &EVENT_RECORD, name: PCWSTR) -> Result<Option<Vec<u8>>, Bad> {
    let desc = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name as usize as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut size = 0u32;
    // SAFETY: `rec` is the live event record; `desc` is one valid descriptor whose name points to
    // a static NUL-terminated UTF-16 string (`w!`); `size` is a valid out pointer.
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

fn req(rec: &EVENT_RECORD, name: PCWSTR) -> Result<Vec<u8>, Bad> {
    prop(rec, name)?.ok_or(Bad)
}

fn req_u32(rec: &EVENT_RECORD, name: PCWSTR) -> Result<u32, Bad> {
    u32_le(&req(rec, name)?).ok_or(Bad)
}

fn opt_u32(rec: &EVENT_RECORD, name: PCWSTR) -> Result<Option<u32>, Bad> {
    prop(rec, name)?.map(|b| u32_le(&b).ok_or(Bad)).transpose()
}

/// Integer or pointer property (1, 2, 4 or 8 bytes).
fn req_uint(rec: &EVENT_RECORD, name: PCWSTR) -> Result<u64, Bad> {
    uint_le(&req(rec, name)?).ok_or(Bad)
}

fn req_str(rec: &EVENT_RECORD, name: PCWSTR) -> Result<String, Bad> {
    Ok(utf16_bounded(&req(rec, name)?, MAX_STRING_CHARS).0)
}

fn opt_str(rec: &EVENT_RECORD, name: PCWSTR) -> Result<String, Bad> {
    Ok(prop(rec, name)?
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

fn decode(rec: &EVENT_RECORD) -> Decoded {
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
    match decode_wanted(rec) {
        Ok(raw) => Decoded::Event(raw),
        Err(Bad) => Decoded::Failed,
    }
}

#[allow(clippy::too_many_lines)]
fn decode_wanted(rec: &EVENT_RECORD) -> Result<RawEvent, Bad> {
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
        pid = req_u32(rec, w!("ProcessId"))?;
        let (command_line, command_line_truncated) = match prop(rec, w!("CommandLine"))? {
            Some(b) => utf16_bounded(&b, MAX_COMMAND_LINE_CHARS),
            None => (String::new(), false),
        };
        RawKind::KernelStart(KernelStart {
            parent_pid: req_u32(rec, w!("ParentId"))?,
            session_id: opt_u32(rec, w!("SessionId"))?,
            image_file_name: prop(rec, w!("ImageFileName"))?
                .map(|b| ansi_bounded(&b, MAX_STRING_CHARS).0)
                .unwrap_or_default(),
            command_line,
            command_line_truncated,
            user_sid: prop(rec, w!("UserSID"))?.and_then(|b| wbem_sid(&b, pointer_size(rec))),
        })
    } else if guid_eq(provider, &KERNEL_PROCESS) {
        let creator = pid;
        pid = req_u32(rec, w!("ProcessID"))?;
        match id {
            1 => RawKind::ProcStart(ProcStart {
                parent_pid: req_u32(rec, w!("ParentProcessID"))?,
                creator_pid: creator,
                create_time: prop(rec, w!("CreateTime"))?
                    .and_then(|b| uint_le(&b))
                    .unwrap_or(0),
                session_id: opt_u32(rec, w!("SessionID"))?,
                image: req_str(rec, w!("ImageName"))?,
                integrity: prop(rec, w!("MandatoryLabel"))?
                    .and_then(|b| sid_to_string(&b))
                    .and_then(|s| integrity_from_label(&s)),
            }),
            2 => RawKind::ProcStop {
                exit_code: opt_u32(rec, w!("ExitCode"))?,
            },
            _ => RawKind::ImageLoad {
                path: req_str(rec, w!("ImageName"))?,
            },
        }
    } else if guid_eq(provider, &KERNEL_FILE) {
        match id {
            12 | 30 => RawKind::FileCreate {
                file_object: req_uint(rec, w!("FileObject"))?,
                path: req_str(rec, w!("FileName"))?,
                new_file: id == 30,
            },
            16 => RawKind::FileWrite {
                file_object: req_uint(rec, w!("FileObject"))?,
                file_key: req_uint(rec, w!("FileKey"))?,
            },
            26 => RawKind::FileDelete {
                path: req_str(rec, w!("FilePath"))?,
            },
            _ => RawKind::FileRename {
                file_object: req_uint(rec, w!("FileObject"))?,
                file_key: req_uint(rec, w!("FileKey"))?,
                path: req_str(rec, w!("FilePath"))?,
            },
        }
    } else if guid_eq(provider, &KERNEL_REGISTRY) {
        match id {
            1 | 2 => RawKind::RegistryOpen {
                key_object: req_uint(rec, w!("KeyObject"))?,
                base: opt_str(rec, w!("BaseName"))?,
                relative: opt_str(rec, w!("RelativeName"))?,
                status: req_u32(rec, w!("Status"))?,
                // REG_CREATED_NEW_KEY = 1
                created_new: id == 1 && opt_u32(rec, w!("Disposition"))? == Some(1),
            },
            5 => {
                let preview = match (opt_u32(rec, w!("Type"))?, prop(rec, w!("CapturedData"))?) {
                    (Some(t), Some(data)) => registry_preview(t, &data),
                    _ => None,
                };
                RawKind::RegistrySetValue {
                    key_object: req_uint(rec, w!("KeyObject"))?,
                    key_name: opt_str(rec, w!("KeyName"))?,
                    value: opt_str(rec, w!("ValueName"))?,
                    data_preview: preview,
                }
            }
            3 => RawKind::RegistryDelete {
                key_object: req_uint(rec, w!("KeyObject"))?,
                key_name: opt_str(rec, w!("KeyName"))?,
                value: None,
            },
            _ => RawKind::RegistryDelete {
                key_object: req_uint(rec, w!("KeyObject"))?,
                key_name: opt_str(rec, w!("KeyName"))?,
                value: Some(opt_str(rec, w!("ValueName"))?),
            },
        }
    } else if guid_eq(provider, &KERNEL_NETWORK) {
        pid = req_u32(rec, w!("PID"))?;
        let daddr = req(rec, w!("daddr"))?;
        let saddr = req(rec, w!("saddr"))?;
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
        let dport = port_be(&req(rec, w!("dport"))?).ok_or(Bad)?;
        let sport = port_be(&req(rec, w!("sport"))?).ok_or(Bad)?;
        RawKind::NetworkConnect {
            transport: Transport::Tcp,
            local: SocketAddr::new(local_ip, sport),
            remote: SocketAddr::new(remote_ip, dport),
        }
    } else {
        RawKind::Dns {
            name: req_str(rec, w!("QueryName"))?,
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
