// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! What the filter needs to know besides the request: its mode (the service key's
//! `Parameters\Mode` value, read once at load), the NT path of the Windows directory (the resolved
//! `\SystemRoot` link, needed for the allow list) and the image of the requesting process.

use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use av_driver_logic::disk::DiskMode;
use av_flt_sys::{
    _KEY_VALUE_INFORMATION_CLASS, _KEY_VALUE_PARTIAL_INFORMATION, _OBJECT_ATTRIBUTES,
    ExFreePoolWithTag, HANDLE, IoGetCurrentProcess, OPENAV_KEY_QUERY_VALUE,
    OPENAV_OBJ_CASE_INSENSITIVE, OPENAV_OBJ_KERNEL_HANDLE, OPENAV_REG_DWORD,
    OPENAV_SYMBOLIC_LINK_QUERY, PCUNICODE_STRING, PUNICODE_STRING, SeLocateProcessImageName,
    UNICODE_STRING, ZwClose, ZwOpenKey, ZwOpenSymbolicLinkObject, ZwQuerySymbolicLinkObject,
    ZwQueryValueKey,
};

/// `NT_SUCCESS`.
pub const fn nt_success(status: i32) -> bool {
    status >= 0
}

/// ASCII text as UTF-16, for the fixed names below.
fn utf16<const N: usize>(ascii: &[u8; N]) -> [u16; N] {
    core::array::from_fn(|i| ascii.get(i).map_or(0, |&byte| u16::from(byte)))
}

/// A counted string over a buffer the caller keeps alive. `Length` is in bytes.
fn counted(units: &[u16]) -> Option<UNICODE_STRING> {
    let bytes = u16::try_from(units.len().checked_mul(2)?).ok()?;
    Some(UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        // The routines this is passed to only read the name.
        Buffer: units.as_ptr().cast_mut(),
    })
}

/// Object attributes for a kernel handle to `name`, relative to `root` (or absolute).
fn attributes(name: &mut UNICODE_STRING, root: HANDLE) -> _OBJECT_ATTRIBUTES {
    _OBJECT_ATTRIBUTES {
        // 48 bytes.
        Length: u32::try_from(core::mem::size_of::<_OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
        RootDirectory: root,
        ObjectName: name,
        Attributes: OPENAV_OBJ_KERNEL_HANDLE | OPENAV_OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: ptr::null_mut(),
        SecurityQualityOfService: ptr::null_mut(),
    }
}

/// A kernel handle closed on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by a successful Zw open with OBJ_KERNEL_HANDLE and is
        // closed exactly once; a failed close leaves nothing to undo.
        let _ = unsafe { ZwClose(self.0) };
    }
}

fn open_key(name: &[u16], root: HANDLE) -> Option<Handle> {
    let mut text = counted(name)?;
    let mut attrs = attributes(&mut text, root);
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: `attrs` and `text` (and the name buffer) live for the call; `handle` is a valid out
    // pointer; PASSIVE_LEVEL (DriverEntry).
    let status = unsafe { ZwOpenKey(&mut handle, OPENAV_KEY_QUERY_VALUE, &mut attrs) };
    nt_success(status).then_some(Handle(handle))
}

/// 0 = audit, 1 = enforce (see [`DiskMode::from_registry`]).
static MODE_CELL: AtomicU8 = AtomicU8::new(0);

/// The mode read at load.
pub fn mode() -> DiskMode {
    match MODE_CELL.load(Ordering::Acquire) {
        1 => DiskMode::Enforce,
        _ => DiskMode::Audit,
    }
}

/// Reads `<service key>\Parameters\Mode` (a `REG_DWORD`); anything missing or malformed audits.
///
/// # Safety
/// `registry_path` is the service key path DriverEntry received; PASSIVE_LEVEL.
pub unsafe fn load_mode(registry_path: PCUNICODE_STRING) {
    // SAFETY: forwarded from the caller's guarantee.
    let mode = DiskMode::from_registry(unsafe { read_mode(registry_path) });
    MODE_CELL.store(u8::from(mode == DiskMode::Enforce), Ordering::Release);
}

/// The 8-byte aligned value buffer: the partial information header and one DWORD.
#[repr(C, align(8))]
struct ValueBuffer([u8; 24]);

/// # Safety
/// As for [`load_mode`].
unsafe fn read_mode(registry_path: PCUNICODE_STRING) -> Option<u32> {
    if registry_path.is_null() {
        return None;
    }
    // SAFETY: non-null; the I/O manager passes a valid counted string that lives for DriverEntry.
    let path = unsafe { *registry_path };
    if path.Buffer.is_null() {
        return None;
    }
    let units = usize::from(path.Length / 2);
    // SAFETY: `Buffer` holds `Length` bytes of the service key path for the duration of
    // DriverEntry; the slice is only read within this call.
    let service_name = unsafe { core::slice::from_raw_parts(path.Buffer, units) };
    let service = open_key(service_name, ptr::null_mut())?;
    let parameters = open_key(&utf16(b"Parameters"), service.0)?;
    let mode_name = utf16(b"Mode");
    let mut name = counted(&mode_name)?;
    let mut buffer = ValueBuffer([0; 24]);
    let mut returned = 0u32;
    // SAFETY: valid key handle, name and out pointers; `buffer` is 24 writable bytes and its
    // length is passed.
    let status = unsafe {
        ZwQueryValueKey(
            parameters.0,
            &mut name,
            _KEY_VALUE_INFORMATION_CLASS::KeyValuePartialInformation,
            buffer.0.as_mut_ptr().cast(),
            24,
            &mut returned,
        )
    };
    if !nt_success(status) {
        return None;
    }
    let header = core::mem::offset_of!(_KEY_VALUE_PARTIAL_INFORMATION, Data);
    let kind = u32::from_le_bytes(buffer.0.get(4..8)?.try_into().ok()?);
    let length = u32::from_le_bytes(buffer.0.get(8..12)?.try_into().ok()?);
    if kind != OPENAV_REG_DWORD || length != 4 {
        return None;
    }
    Some(u32::from_le_bytes(
        buffer
            .0
            .get(header..header.checked_add(4)?)?
            .try_into()
            .ok()?,
    ))
}

/// Longest NT path the filter keeps (UTF-16 units).
pub const MAX_PATH: usize = 260;

/// An NT path in a fixed buffer.
pub struct NtPath {
    units: [u16; MAX_PATH],
    len: usize,
}

impl NtPath {
    /// An empty path.
    pub const fn new() -> Self {
        Self {
            units: [0; MAX_PATH],
            len: 0,
        }
    }

    /// The path.
    pub fn as_slice(&self) -> &[u16] {
        self.units.get(..self.len).unwrap_or(&[])
    }

    fn set(&mut self, parts: &[&[u16]]) -> Option<()> {
        let mut len = 0usize;
        for part in parts {
            let end = len.checked_add(part.len())?;
            self.units.get_mut(len..end)?.copy_from_slice(part);
            len = end;
        }
        self.len = len;
        Some(())
    }
}

/// The target of the symbolic link `name`, if `name` is one.
fn link_target(name: &[u16], out: &mut NtPath) -> Option<()> {
    let mut text = counted(name)?;
    let mut attrs = attributes(&mut text, ptr::null_mut());
    let mut handle: HANDLE = ptr::null_mut();
    // SAFETY: as in `open_key`; PASSIVE_LEVEL (checked by the caller).
    let status =
        unsafe { ZwOpenSymbolicLinkObject(&mut handle, OPENAV_SYMBOLIC_LINK_QUERY, &mut attrs) };
    if !nt_success(status) {
        return None;
    }
    let link = Handle(handle);
    let capacity = u16::try_from(MAX_PATH * 2).ok()?;
    let mut target = UNICODE_STRING {
        Length: 0,
        MaximumLength: capacity,
        Buffer: out.units.as_mut_ptr(),
    };
    // SAFETY: valid link handle; `target` describes `out.units` (MAX_PATH units, its byte size
    // passed as MaximumLength), which the routine fills.
    let status = unsafe { ZwQuerySymbolicLinkObject(link.0, &mut target, ptr::null_mut()) };
    if !nt_success(status) {
        return None;
    }
    out.len = usize::from(target.Length / 2).min(MAX_PATH);
    Some(())
}

/// Resolves `\SystemRoot` through every symbolic link on its path (`\SystemRoot` →
/// `\Device\BootDevice\Windows` → `\Device\HarddiskVolumeN\Windows`), at most eight links deep.
fn resolve_system_root(out: &mut NtPath) -> Option<()> {
    out.set(&[&utf16(b"\\SystemRoot")])?;
    let mut target = NtPath::new();
    let mut next = NtPath::new();
    'links: for _ in 0..8 {
        let path = out.as_slice();
        // Prefixes that end at a component boundary, longest first.
        let mut end = path.len();
        while end > 1 {
            let prefix = path.get(..end)?;
            if link_target(prefix, &mut target).is_some() {
                next.set(&[target.as_slice(), path.get(end..)?])?;
                out.set(&[next.as_slice()])?;
                continue 'links;
            }
            end = prefix.iter().rposition(|&unit| unit == u16::from(b'\\'))?;
        }
        return Some(());
    }
    None
}

/// The resolved Windows directory, published once by the first request that needs it.
struct RootCell {
    state: AtomicU8,
    len: AtomicUsize,
    units: UnsafeCell<[u16; MAX_PATH]>,
}

// SAFETY: `units` is written only by the single thread that moved `state` from EMPTY to WRITING
// and read only after `state` is READY (release/acquire); it is never written again.
unsafe impl Sync for RootCell {}

const EMPTY: u8 = 0;
const WRITING: u8 = 1;
const READY: u8 = 2;

static ROOT: RootCell = RootCell {
    state: AtomicU8::new(EMPTY),
    len: AtomicUsize::new(0),
    units: UnsafeCell::new([0; MAX_PATH]),
};

/// The NT path of the Windows directory, into `scratch` when it is not published yet. Empty when
/// it cannot be resolved (then no image is allowed). PASSIVE_LEVEL only.
pub fn system_root(scratch: &mut NtPath) -> &[u16] {
    if ROOT.state.load(Ordering::Acquire) == READY {
        let len = ROOT.len.load(Ordering::Acquire).min(MAX_PATH);
        // SAFETY: READY means the buffer is fully written and never written again.
        let units = unsafe { &*ROOT.units.get() };
        return units.get(..len).unwrap_or(&[]);
    }
    if resolve_system_root(scratch).is_none() {
        return &[];
    }
    if ROOT
        .state
        .compare_exchange(EMPTY, WRITING, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let path = scratch.as_slice();
        // SAFETY: this thread won EMPTY -> WRITING, so it is the only writer and nobody reads
        // before READY.
        let units = unsafe { &mut *ROOT.units.get() };
        if let Some(slot) = units.get_mut(..path.len()) {
            slot.copy_from_slice(path);
            ROOT.len.store(path.len(), Ordering::Release);
        }
        ROOT.state.store(READY, Ordering::Release);
    }
    scratch.as_slice()
}

/// The image name of the current process, freed on drop.
pub struct Image(PUNICODE_STRING);

impl Image {
    /// The current process's image (`SeLocateProcessImageName`). PASSIVE_LEVEL only.
    pub fn current() -> Option<Self> {
        let mut name: PUNICODE_STRING = ptr::null_mut();
        // `name` is a valid out pointer; on success the routine allocates the string, freed in
        // `drop`.
        // SAFETY: no preconditions; the current process object stays valid while it runs us.
        let process = unsafe { IoGetCurrentProcess() };
        // SAFETY: as above.
        let status = unsafe { SeLocateProcessImageName(process, &mut name) };
        (nt_success(status) && !name.is_null()).then_some(Self(name))
    }

    /// The NT path (empty if the kernel returned none).
    pub fn as_slice(&self) -> &[u16] {
        // SAFETY: non-null (checked in `current`) and owned by this value until drop.
        let text = unsafe { *self.0 };
        if text.Buffer.is_null() {
            return &[];
        }
        // SAFETY: `Buffer` holds `Length` bytes and lives as long as the allocation, i.e. `self`.
        unsafe { core::slice::from_raw_parts(text.Buffer, usize::from(text.Length / 2)) }
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        // SAFETY: allocated by SeLocateProcessImageName, which documents ExFreePool (tag 0);
        // freed exactly once.
        unsafe { ExFreePoolWithTag(self.0.cast(), 0) };
    }
}
