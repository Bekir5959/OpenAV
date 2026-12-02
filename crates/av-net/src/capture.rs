// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Live packet capture through the in-box NDIS packet-capture ETW provider (WP D, D-405).
//!
//! Windows ships the `NdisCap` lightweight filter bound to every adapter; it logs the packets it
//! sees as ETW events of the provider `Microsoft-Windows-NDIS-PacketCapture` while a session has
//! that provider enabled. Event 1001 carries one fragment of a packet:
//!
//! ```text
//! u32 MiniportIfIndex, u32 LowerIfIndex, u32 FragmentSize, u8 Fragment[FragmentSize]
//! ```
//!
//! and the event keywords say where a packet starts and ends and which media it is
//! (`KW_PACKET_START`, `KW_PACKET_END`, `KW_MEDIA_*`). [`Assembler`] joins fragments into frames
//! per adapter (bounded by [`MAX_FRAME`] and [`MAX_ADAPTERS`]); [`run_capture`] runs a real-time
//! session `OpenAV-Net-Capture` on Windows and hands every frame to a sink, which parses it in
//! memory and drops it. Frames waiting for the sink are bounded in number and in bytes
//! ([`QueueBytes`], [`MAX_QUEUE_BYTES`]). Loopback
//! traffic never passes NDIS and is not seen. Needs an elevated administrator.
//!
//! Nothing is written to disk and no frame is kept after the sink returns.

use serde::Serialize;

/// Event id of a packet fragment.
pub const EVENT_FRAGMENT: u16 = 1001;
/// Keyword: Ethernet (802.3) media.
pub const KW_MEDIA_802_3: u64 = 0x1;
/// Keyword: mobile broadband (raw IP) media.
pub const KW_MEDIA_WWAN: u64 = 0x200;
/// Keyword: native 802.11 media (radio frames; not decoded).
pub const KW_MEDIA_NATIVE_802_11: u64 = 0x1_0000;
/// Keyword: first fragment of a packet.
pub const KW_PACKET_START: u64 = 0x4000_0000;
/// Keyword: last fragment of a packet.
pub const KW_PACKET_END: u64 = 0x8000_0000;
/// Largest frame assembled (jumbo frames and segmentation offload stay below it).
pub const MAX_FRAME: usize = 64 * 1024;
/// Adapters with a packet in assembly at the same time; beyond it the oldest partial packet is
/// abandoned (counted as a sequence error).
pub const MAX_ADAPTERS: usize = 32;
/// Bytes of frames waiting for the consumer at most (audit B-16).
pub const MAX_QUEUE_BYTES: usize = 32 * 1024 * 1024;

/// One fragment event's payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fragment<'a> {
    /// Miniport interface index.
    pub if_index: u32,
    /// The fragment bytes.
    pub data: &'a [u8],
}

/// Parses the user data of event 1001. `None` if it is too short or its size field disagrees
/// with the data that is present.
#[must_use]
pub fn parse_fragment(user_data: &[u8]) -> Option<Fragment<'_>> {
    let word = |i: usize| -> Option<u32> {
        let b = user_data.get(i..i.checked_add(4)?)?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    };
    let if_index = word(0)?;
    let size = usize::try_from(word(8)?).ok()?;
    let data = user_data.get(12..12usize.checked_add(size)?)?;
    Some(Fragment { if_index, data })
}

/// Capture counters (saturating).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct CaptureStats {
    /// Fragment events received.
    pub fragments: u64,
    /// Frames assembled and handed to the sink.
    pub frames: u64,
    /// Fragment events that did not parse.
    pub malformed_events: u64,
    /// Fragments outside a packet (no start seen) or packets cut short by a new start.
    pub sequence_errors: u64,
    /// Packets larger than [`MAX_FRAME`] (dropped).
    pub oversize: u64,
    /// Packets of media that is not decoded (native 802.11).
    pub unsupported_media: u64,
    /// Frames dropped because the consumer was behind (bounded queue full).
    pub queue_full: u64,
    /// Events the session lost (ETW buffers), as reported by the session.
    pub events_lost: u64,
    /// The session ended without being asked to (stopped from outside, provider failure).
    pub stopped_externally: bool,
}

impl CaptureStats {
    /// Whether the capture saw less than everything.
    #[must_use]
    pub fn lost_any(&self) -> bool {
        self.events_lost > 0 || self.queue_full > 0 || self.stopped_externally
    }
}

/// A packet in assembly on one adapter.
#[derive(Debug, Default)]
struct Partial {
    buf: Vec<u8>,
    oversize: bool,
}

/// Joins fragments into frames, separately per adapter (`MiniportIfIndex`), so fragments of
/// packets on two adapters that interleave do not corrupt each other (audit B-15).
#[derive(Debug, Default)]
pub struct Assembler {
    open: std::collections::BTreeMap<u32, Partial>,
    stats: CaptureStats,
}

impl Assembler {
    /// A new assembler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Counters so far.
    #[must_use]
    pub fn stats(&self) -> CaptureStats {
        self.stats
    }

    /// Feeds one event (`keywords`, `user_data`); returns a complete frame with its pcap link
    /// type when this fragment ended a packet.
    pub fn push(&mut self, keywords: u64, user_data: &[u8]) -> Option<(u32, Vec<u8>)> {
        let Some(frag) = parse_fragment(user_data) else {
            self.stats.malformed_events = self.stats.malformed_events.saturating_add(1);
            return None;
        };
        self.stats.fragments = self.stats.fragments.saturating_add(1);
        let key = frag.if_index;
        if keywords & KW_PACKET_START != 0 {
            if self.open.remove(&key).is_some() {
                self.stats.sequence_errors = self.stats.sequence_errors.saturating_add(1);
            }
            while self.open.len() >= MAX_ADAPTERS {
                if self.open.pop_first().is_none() {
                    break;
                }
                self.stats.sequence_errors = self.stats.sequence_errors.saturating_add(1);
            }
            self.open.insert(key, Partial::default());
        }
        let Some(partial) = self.open.get_mut(&key) else {
            self.stats.sequence_errors = self.stats.sequence_errors.saturating_add(1);
            return None;
        };
        if !partial.oversize {
            if partial.buf.len().saturating_add(frag.data.len()) > MAX_FRAME {
                partial.oversize = true;
                partial.buf = Vec::new();
            } else {
                partial.buf.extend_from_slice(frag.data);
            }
        }
        if keywords & KW_PACKET_END == 0 {
            return None;
        }
        let partial = self.open.remove(&key)?;
        if partial.oversize {
            self.stats.oversize = self.stats.oversize.saturating_add(1);
            return None;
        }
        let link = if keywords & KW_MEDIA_NATIVE_802_11 != 0 {
            self.stats.unsupported_media = self.stats.unsupported_media.saturating_add(1);
            return None;
        } else if keywords & KW_MEDIA_WWAN != 0 {
            101
        } else {
            1
        };
        self.stats.frames = self.stats.frames.saturating_add(1);
        Some((link, partial.buf))
    }

    /// Bytes held in packets still being assembled (at most `MAX_ADAPTERS * MAX_FRAME`).
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.open
            .values()
            .fold(0usize, |n, p| n.saturating_add(p.buf.len()))
    }

    /// Counts a frame the consumer could not take.
    pub fn count_queue_full(&mut self) {
        self.stats.queue_full = self.stats.queue_full.saturating_add(1);
    }
}

/// Bytes of frames between the ETW callback and the consumer, bounded by [`MAX_QUEUE_BYTES`]:
/// the callback reserves a frame's size before queueing it and the consumer releases it after
/// taking the frame off the queue (audit B-16).
#[derive(Debug, Default)]
pub struct QueueBytes(std::sync::atomic::AtomicUsize);

impl QueueBytes {
    /// Reserves `n` bytes; `false` (nothing reserved) when that would pass the bound.
    pub fn reserve(&self, n: usize) -> bool {
        use std::sync::atomic::Ordering;
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                held.checked_add(n)
                    .filter(|&total| total <= MAX_QUEUE_BYTES)
            })
            .is_ok()
    }

    /// Releases `n` bytes reserved earlier.
    pub fn release(&self, n: usize) {
        use std::sync::atomic::Ordering;
        let _ = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                Some(held.saturating_sub(n))
            });
    }

    /// Bytes reserved now.
    #[must_use]
    pub fn held(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// A captured frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedFrame {
    /// pcap link type.
    pub link: u32,
    /// Frame bytes.
    pub data: Vec<u8>,
}

/// Runs the NDIS capture session until `stop` is set or `sink` returns `false`.
///
/// # Errors
/// Not Windows, not elevated, or an ETW error, as a message.
pub fn run_capture(
    sink: &mut dyn FnMut(CapturedFrame) -> bool,
    stop: &std::sync::atomic::AtomicBool,
) -> Result<CaptureStats, String> {
    imp::run(sink, stop)
}

#[cfg(not(windows))]
mod imp {
    use super::{CaptureStats, CapturedFrame};

    pub(super) fn run(
        _sink: &mut dyn FnMut(CapturedFrame) -> bool,
        _stop: &std::sync::atomic::AtomicBool,
    ) -> Result<CaptureStats, String> {
        Err("packet capture uses the Windows NDIS capture provider (Windows only)".to_owned())
    }
}

#[cfg(windows)]
mod imp {
    use std::mem::{offset_of, size_of};
    use std::ptr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_WMI_INSTANCE_NOT_FOUND,
    };
    use windows_sys::Win32::System::Diagnostics::Etw::{
        CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
        EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES,
        EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
        PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW,
        WNODE_FLAG_TRACED_GUID,
    };
    use windows_sys::core::GUID;

    use super::{Assembler, CaptureStats, CapturedFrame, EVENT_FRAGMENT, QueueBytes};

    /// `Microsoft-Windows-NDIS-PacketCapture`.
    static NDIS_CAPTURE: GUID = GUID::from_u128(0x2ed6006e_4729_4609_b423_3ee7bcd678ef);
    /// This session's own GUID (fixed; one capture session per machine).
    const SESSION_GUID: GUID = GUID::from_u128(0x4f70_656e_4156_4e65_8001_6361_7074_7572);
    const SESSION_NAME: &str = "OpenAV-Net-Capture";
    /// Frames queued between the ETW callback and the consumer.
    const QUEUE: usize = 8192;

    #[repr(C)]
    struct PropsBuf {
        props: EVENT_TRACE_PROPERTIES,
        name: [u16; 64],
    }

    fn props_buf() -> Box<PropsBuf> {
        let mut b = Box::new(PropsBuf {
            props: EVENT_TRACE_PROPERTIES::default(),
            name: [0; 64],
        });
        b.props.Wnode.BufferSize = u32::try_from(size_of::<PropsBuf>()).unwrap_or(u32::MAX);
        b.props.LoggerNameOffset = u32::try_from(offset_of!(PropsBuf, name)).unwrap_or(0);
        b
    }

    fn err(call: &str, code: u32) -> String {
        if code == ERROR_ACCESS_DENIED {
            format!("{call}: access denied (elevated administrator needed)")
        } else {
            format!("{call} failed ({code})")
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn control(
        handle: CONTROLTRACE_HANDLE,
        name: Option<&[u16]>,
        code: u32,
    ) -> (u32, Box<PropsBuf>) {
        let mut b = props_buf();
        // SAFETY: `b` is a writable, correctly sized properties buffer; `name` is either null
        // (a handle is given) or NUL-terminated and alive for the call.
        let rc = unsafe {
            ControlTraceW(
                handle,
                name.map_or(ptr::null(), <[u16]>::as_ptr),
                &raw mut b.props,
                code,
            )
        };
        (rc, b)
    }

    /// The running session; stopped on drop.
    struct Session {
        handle: CONTROLTRACE_HANDLE,
        running: bool,
    }

    impl Session {
        fn start(name: &[u16]) -> Result<Self, String> {
            // A stale session of an earlier run is stopped first.
            let stale = CONTROLTRACE_HANDLE { Value: 0 };
            match control(stale, Some(name), EVENT_TRACE_CONTROL_STOP).0 {
                0 | ERROR_WMI_INSTANCE_NOT_FOUND => {}
                code => return Err(err("ControlTraceW(stop stale session)", code)),
            }
            let mut b = props_buf();
            b.props.Wnode.Guid = SESSION_GUID;
            b.props.Wnode.ClientContext = 1;
            b.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            b.props.BufferSize = 256; // KB
            b.props.MinimumBuffers = 16;
            b.props.MaximumBuffers = 512;
            b.props.FlushTimer = 1;
            b.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            let mut handle = CONTROLTRACE_HANDLE { Value: 0 };
            // SAFETY: valid out pointer, NUL-terminated name, writable properties buffer with
            // room for the name at `LoggerNameOffset`.
            let rc = unsafe { StartTraceW(&raw mut handle, name.as_ptr(), &raw mut b.props) };
            match rc {
                0 => Ok(Self {
                    handle,
                    running: true,
                }),
                ERROR_ALREADY_EXISTS => Err(err("StartTraceW (session still exists)", rc)),
                code => Err(err("StartTraceW", code)),
            }
        }

        fn enable(&self) -> Result<(), String> {
            // SAFETY: the provider GUID lives for the call; no enable parameters.
            let rc = unsafe {
                EnableTraceEx2(
                    self.handle,
                    &raw const NDIS_CAPTURE,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    5, // verbose
                    u64::MAX,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(err("EnableTraceEx2(NDIS capture)", rc))
            }
        }

        fn lost(&self) -> u64 {
            let (rc, b) = control(self.handle, None, EVENT_TRACE_CONTROL_QUERY);
            if rc == 0 {
                u64::from(b.props.EventsLost).saturating_add(u64::from(b.props.RealTimeBuffersLost))
            } else {
                0
            }
        }

        fn stop(&mut self) {
            if self.running {
                self.running = false;
                let _ = control(self.handle, None, EVENT_TRACE_CONTROL_STOP);
            }
        }
    }

    impl Drop for Session {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn guid_eq(a: &GUID, b: &GUID) -> bool {
        a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
    }

    /// State the ETW callback uses (on the `ProcessTrace` thread).
    struct Ctx {
        asm: Mutex<Assembler>,
        tx: SyncSender<CapturedFrame>,
        queued: QueueBytes,
    }

    unsafe extern "system" fn callback(rec: *mut EVENT_RECORD) {
        // Never unwind into ETW.
        let _ = std::panic::catch_unwind(|| {
            // SAFETY: ETW passes a valid record for the duration of the callback.
            let Some(rec) = (unsafe { rec.as_ref() }) else {
                return;
            };
            let h = &rec.EventHeader;
            if !guid_eq(&h.ProviderId, &NDIS_CAPTURE) || h.EventDescriptor.Id != EVENT_FRAGMENT {
                return;
            }
            // SAFETY: `UserContext` is the `Ctx` passed to OpenTraceW, which outlives the trace.
            let Some(ctx) = (unsafe { rec.UserContext.cast::<Ctx>().as_ref() }) else {
                return;
            };
            let user: &[u8] = if rec.UserData.is_null() || rec.UserDataLength == 0 {
                &[]
            } else {
                // SAFETY: ETW guarantees `UserDataLength` readable bytes at `UserData` for the
                // duration of the callback.
                unsafe {
                    std::slice::from_raw_parts(
                        rec.UserData.cast::<u8>(),
                        usize::from(rec.UserDataLength),
                    )
                }
            };
            let Ok(mut asm) = ctx.asm.lock() else {
                return;
            };
            if let Some((link, data)) = asm.push(h.EventDescriptor.Keyword, user) {
                let n = data.len();
                if !ctx.queued.reserve(n) {
                    asm.count_queue_full();
                } else if let Err(e) = ctx.tx.try_send(CapturedFrame { link, data }) {
                    ctx.queued.release(n);
                    if matches!(e, TrySendError::Full(_)) {
                        asm.count_queue_full();
                    }
                }
            }
        });
    }

    struct Trace {
        handle: PROCESSTRACE_HANDLE,
    }

    impl Trace {
        fn open(name: &[u16], ctx: &Ctx) -> Result<Self, String> {
            let mut n = name.to_vec();
            let mut logfile = EVENT_TRACE_LOGFILEW {
                LoggerName: n.as_mut_ptr(),
                Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                    ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME
                        | PROCESS_TRACE_MODE_EVENT_RECORD,
                },
                Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                    EventRecordCallback: Some(callback),
                },
                Context: ptr::from_ref(ctx).cast_mut().cast(),
                ..EVENT_TRACE_LOGFILEW::default()
            };
            // SAFETY: a fully initialised real-time consumer description; `n` is NUL-terminated
            // and alive for the call; `ctx` outlives the trace (the caller closes the trace and
            // joins the ProcessTrace thread before dropping it).
            let handle = unsafe { OpenTraceW(&raw mut logfile) };
            if handle.Value == u64::MAX || handle.Value == u64::from(u32::MAX) {
                let code = std::io::Error::last_os_error()
                    .raw_os_error()
                    .and_then(|c| u32::try_from(c).ok())
                    .unwrap_or(0);
                return Err(err("OpenTraceW", code));
            }
            Ok(Self { handle })
        }
    }

    impl Drop for Trace {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful OpenTraceW and is closed once.
            let _ = unsafe { CloseTrace(self.handle) };
        }
    }

    fn drain(
        rx: &Receiver<CapturedFrame>,
        queued: &QueueBytes,
        sink: &mut dyn FnMut(CapturedFrame) -> bool,
        open: &mut bool,
    ) -> bool {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(f) => {
                queued.release(f.data.len());
                if *open && !sink(f) {
                    *open = false;
                }
                for f in rx.try_iter().take(4096) {
                    queued.release(f.data.len());
                    if *open && !sink(f) {
                        *open = false;
                    }
                }
                true
            }
            Err(RecvTimeoutError::Timeout) => true,
            Err(RecvTimeoutError::Disconnected) => false,
        }
    }

    pub(super) fn run(
        sink: &mut dyn FnMut(CapturedFrame) -> bool,
        stop: &AtomicBool,
    ) -> Result<CaptureStats, String> {
        let name = wide(SESSION_NAME);
        let mut session = Session::start(&name)?;
        session.enable()?;
        let (tx, rx) = sync_channel(QUEUE);
        let ctx = Ctx {
            asm: Mutex::new(Assembler::new()),
            tx,
            queued: QueueBytes::default(),
        };
        let mut trace = Some(Trace::open(&name, &ctx)?);
        let handle = trace
            .as_ref()
            .map_or(PROCESSTRACE_HANDLE { Value: 0 }, |t| t.handle);
        let mut lost = 0u64;
        let mut stopped_externally = false;
        std::thread::scope(|s| {
            // SAFETY: one valid real-time handle; real-time traces take no time range.
            let worker = s.spawn(move || unsafe {
                ProcessTrace(&raw const handle, 1, ptr::null(), ptr::null())
            });
            let mut open = true;
            while !stop.load(Ordering::SeqCst) && open && !worker.is_finished() {
                drain(&rx, &ctx.queued, sink, &mut open);
            }
            // ProcessTrace returned although nobody asked: the session was stopped from outside.
            stopped_externally = worker.is_finished() && open && !stop.load(Ordering::SeqCst);
            lost = session.lost();
            session.stop();
            // Closing the consumer handle also unblocks ProcessTrace if it is still draining.
            drop(trace.take());
            let _ = worker.join();
        });
        // Frames still queued after the session ended are delivered too.
        let mut open = true;
        for f in rx.try_iter() {
            ctx.queued.release(f.data.len());
            if open && !sink(f) {
                open = false;
            }
        }
        let mut stats = ctx.asm.lock().map(|a| a.stats()).unwrap_or_default();
        stats.events_lost = lost;
        stats.stopped_externally = stopped_externally;
        Ok(stats)
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn ev(data: &[u8]) -> Vec<u8> {
        ev_on(7, data)
    }

    fn ev_on(if_index: u32, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&if_index.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(data);
        v
    }

    #[test]
    fn parses_fragments() {
        let e = ev(b"abc");
        assert_eq!(
            parse_fragment(&e),
            Some(Fragment {
                if_index: 7,
                data: b"abc"
            })
        );
        assert_eq!(
            parse_fragment(&e[..13]),
            None,
            "size disagrees with the data"
        );
        assert_eq!(parse_fragment(&e[..8]), None);
        let mut big = e.clone();
        big[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_fragment(&big), None);
    }

    #[test]
    fn assembles_single_and_multi_fragment_packets() {
        let mut a = Assembler::new();
        let one = KW_PACKET_START | KW_PACKET_END | KW_MEDIA_802_3;
        assert_eq!(a.push(one, &ev(b"frame")), Some((1, b"frame".to_vec())));
        assert_eq!(a.push(KW_PACKET_START | KW_MEDIA_802_3, &ev(b"ab")), None);
        assert_eq!(a.push(KW_MEDIA_802_3, &ev(b"cd")), None);
        assert_eq!(
            a.push(KW_PACKET_END | KW_MEDIA_802_3, &ev(b"ef")),
            Some((1, b"abcdef".to_vec()))
        );
        assert_eq!(
            a.push(KW_PACKET_START | KW_PACKET_END | KW_MEDIA_WWAN, &ev(b"ip")),
            Some((101, b"ip".to_vec()))
        );
        assert_eq!(a.stats().frames, 3);
        assert_eq!(a.stats().fragments, 5);
    }

    #[test]
    fn sequence_errors_oversize_and_media_are_counted() {
        let mut a = Assembler::new();
        // A middle fragment without a start.
        assert_eq!(a.push(KW_PACKET_END, &ev(b"x")), None);
        assert_eq!(a.stats().sequence_errors, 1);
        // A start while a packet is open: the open one is abandoned.
        a.push(KW_PACKET_START, &ev(b"a"));
        assert_eq!(
            a.push(KW_PACKET_START | KW_PACKET_END, &ev(b"b")),
            Some((1, b"b".to_vec()))
        );
        assert_eq!(a.stats().sequence_errors, 2);
        // Oversize.
        let chunk = vec![0u8; MAX_FRAME / 2 + 1];
        a.push(KW_PACKET_START, &ev(&chunk));
        assert_eq!(a.push(KW_PACKET_END, &ev(&chunk)), None);
        assert_eq!(a.stats().oversize, 1);
        // Native 802.11 radio frames are not decoded.
        assert_eq!(
            a.push(
                KW_PACKET_START | KW_PACKET_END | KW_MEDIA_NATIVE_802_11,
                &ev(b"r")
            ),
            None
        );
        assert_eq!(a.stats().unsupported_media, 1);
        // Malformed events.
        assert_eq!(a.push(KW_PACKET_START, &[1, 2, 3]), None);
        assert_eq!(a.stats().malformed_events, 1);
    }

    /// Audit B-15: fragments of packets on two adapters that interleave are assembled
    /// separately, and the number of adapters with a partial packet is bounded.
    #[test]
    fn interleaved_adapters_are_assembled_separately() {
        let mut a = Assembler::new();
        assert_eq!(a.push(KW_PACKET_START, &ev_on(1, b"a1")), None);
        assert_eq!(a.push(KW_PACKET_START, &ev_on(2, b"b1")), None);
        assert_eq!(a.push(0, &ev_on(1, b"a2")), None);
        assert_eq!(
            a.push(KW_PACKET_END, &ev_on(2, b"b2")),
            Some((1, b"b1b2".to_vec()))
        );
        assert_eq!(
            a.push(KW_PACKET_END, &ev_on(1, b"a3")),
            Some((1, b"a1a2a3".to_vec()))
        );
        assert_eq!(a.stats().sequence_errors, 0);
        assert_eq!(a.held_bytes(), 0);
        // More adapters with partial packets than the bound: the oldest are abandoned.
        let extra = 5u32;
        for i in 0..(MAX_ADAPTERS as u32 + extra) {
            a.push(KW_PACKET_START, &ev_on(100 + i, &[0u8; 1000]));
        }
        assert_eq!(a.stats().sequence_errors, u64::from(extra));
        assert!(a.held_bytes() <= MAX_ADAPTERS * 1000);
    }

    /// Audit B-16: queued frames are bounded in bytes.
    #[test]
    fn queued_bytes_are_bounded() {
        let q = QueueBytes::default();
        assert!(q.reserve(MAX_FRAME));
        let frames = MAX_QUEUE_BYTES / MAX_FRAME;
        for _ in 1..frames {
            assert!(q.reserve(MAX_FRAME));
        }
        assert_eq!(q.held(), frames * MAX_FRAME);
        assert!(!q.reserve(1), "the bound holds");
        assert_eq!(
            q.held(),
            frames * MAX_FRAME,
            "a refused reservation takes nothing"
        );
        q.release(MAX_FRAME);
        assert!(q.reserve(MAX_FRAME));
        q.release(usize::MAX);
        assert_eq!(q.held(), 0, "release saturates");
    }

    #[cfg(not(windows))]
    #[test]
    fn unavailable_outside_windows() {
        let stop = std::sync::atomic::AtomicBool::new(false);
        assert!(
            run_capture(&mut |_| true, &stop)
                .unwrap_err()
                .contains("Windows")
        );
    }
}
