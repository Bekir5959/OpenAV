// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Harmless behaviour simulators (Phase 4 acceptance: "all simulators are detected").
//!
//! **Never shipped** (`publish = false`, not part of any distribution package). Each subcommand
//! reproduces only the *observable trace* one behaviour rule looks for, with a harmless payload:
//!
//! | Subcommand | What it does | Rule |
//! |---|---|---|
//! | `office-child` | copies itself to `<dir>\WINWORD.EXE`; that copy runs `cmd.exe /c echo av-sim` | B-0001 |
//! | `shadow-list` | `vssadmin list shadows` (read-only; negative case) | none |
//! | `shadow-delete-dryrun` | `vssadmin delete shadows /for=Z: /quiet` — refused unless `Z:` does not exist, so it fails harmlessly | B-0002 |
//! | `run-key` | HKCU `…\CurrentVersion\Run` value `AvSimTest` = `cmd.exe /c echo av-sim` (via `reg.exe`; `--undo` deletes it only while it still holds exactly that data) | B-0003 |
//! | `encoded-ps` | `powershell -NoProfile -EncodedCommand <Write-Output av-sim>` | B-0004 |
//! | `rename-burst` | creates 25 marked files in `<dir>` and renames them to `*.avsimlocked` | B-0005 |
//! | `certutil-dryrun` | `certutil -urlcache -f http://127.0.0.1:9/av-sim <dir>\x` — refused if anything listens on that port | B-0006 |
//! | `raw-disk`, `driver-service`, `usb-autorun`, `smb-fanout`, `remote-service-dryrun`, `hidden-share-write` | rule pack 2 traces (Phase 8 WP 0; scratch virtual disk, throw-away service key, hidden share — CI runner / VM only, see [`pack2`]) | B-0007 … B-0012 |
//! | `ransom-sim` | fake ransomware on its own generated files: AES-256-GCM in place with a key that never leaves the process, rename, note; slow / Base64 / random-extension / application-data / multi-process modes (Phase 8 acceptance, [`ransom`]) | `RANSOM-*` + B-0005 |
//! | `remediation-sim` | Run value, scheduled task, service entry, hosts line, created and modified files (Phase 8 P-6 acceptance, [`remediation`]) | remediation baseline |
//! | `mem-decrypt` | decrypts the XOR-encrypted EICAR string into a private RW page and a private RX page, waits on stdin, then wipes and frees both (Phase 6, [`mem`]) | `EICAR_EMBEDDED` (memory YARA) + `MEM-PRIVATE-EXEC` |
//!
//! Safety rules (`simulators/README.md`): every subcommand refuses to run without
//! `--i-am-in-a-vm` and `--dir <existing test directory>`, touches only files it created itself
//! (marked with [`MARKER`] or a marked sidecar), and `--undo` reverses its change. Nothing here
//! executes a sample or downloads anything. Process spawning is Windows-only and uses absolute
//! System32 paths (`GetSystemDirectoryW`, never `PATH`); `rename-burst` (plain file operations)
//! also runs elsewhere.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub mod mem;
pub mod pack2;
pub mod ransom;
pub mod remediation;

/// First bytes of every file a simulator creates; only files starting with it are touched.
pub const MARKER: &[u8] = b"AV-SIM HARMLESS TEST FILE v1\n";
/// Number of files `rename-burst` creates (B-0005 needs 20 within 30 s).
pub const RENAME_BURST_FILES: usize = 25;
/// Extension `rename-burst` appends.
pub const LOCKED_EXTENSION: &str = "avsimlocked";
/// Name of the Office-like copy.
pub const OFFICE_COPY: &str = "WINWORD.EXE";
/// Run key used by `run-key` (HKCU only).
pub const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
/// Value name used by `run-key`.
pub const RUN_VALUE: &str = "AvSimTest";
/// Harmless command stored in the Run value and run by the Office-like copy.
pub const ECHO_COMMAND: &str = "cmd.exe /c echo av-sim";
/// Script passed (encoded) to PowerShell.
pub const PS_SCRIPT: &str = "Write-Output av-sim";
/// Closed local URL used by `certutil-dryrun`.
pub const CERTUTIL_URL: &str = "http://127.0.0.1:9/av-sim";
/// Child processes are killed after this long.
pub const CHILD_TIMEOUT: Duration = Duration::from_secs(60);

/// A simulator subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// Office-like parent spawning a script host (B-0001).
    OfficeChild,
    /// `vssadmin list shadows` (negative case for B-0002).
    ShadowList,
    /// `vssadmin delete shadows` against a non-existent volume (B-0002).
    ShadowDeleteDryrun,
    /// Reversible HKCU Run value (B-0003).
    RunKey,
    /// Encoded PowerShell that only echoes (B-0004).
    EncodedPs,
    /// Burst of renames to a new extension (B-0005).
    RenameBurst,
    /// certutil -urlcache against a closed local port (B-0006).
    CertutilDryrun,
    /// Internal: the second stage run by the `WINWORD.EXE` copy.
    OfficeChildStage2,
    /// Phase 6: payload decrypted only in memory (memory scanner acceptance, [`mem`]).
    MemDecrypt,
    /// Rule pack 2: one sector written to an own scratch virtual disk (B-0007).
    RawDisk,
    /// Rule pack 2: throw-away kernel-driver service key with a user-path image (B-0008).
    DriverService,
    /// Rule pack 2: autorun.inf at the root of an own scratch volume (B-0009).
    UsbAutorun,
    /// Rule pack 2: loopback connections to 12 hosts on port 135 (B-0010).
    SmbFanout,
    /// Rule pack 2: `sc.exe \\avsim.invalid create` that cannot reach any host (B-0011).
    RemoteServiceDryrun,
    /// Rule pack 2: an executable-named text file written through an own hidden share (B-0012).
    HiddenShareWrite,
}

impl Command {
    /// The Phase 4 behaviour subcommands, in acceptance-test order (`mem-decrypt` is driven by
    /// its own Phase 6 acceptance test).
    pub const ALL: [Self; 7] = [
        Self::OfficeChild,
        Self::ShadowList,
        Self::ShadowDeleteDryrun,
        Self::RunKey,
        Self::EncodedPs,
        Self::RenameBurst,
        Self::CertutilDryrun,
    ];

    /// The rule pack 2 subcommands (Phase 8 WP 0), in acceptance-test order.
    pub const PACK2: [Self; 6] = [
        Self::RawDisk,
        Self::DriverService,
        Self::UsbAutorun,
        Self::SmbFanout,
        Self::RemoteServiceDryrun,
        Self::HiddenShareWrite,
    ];

    /// The command-line name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::OfficeChild => "office-child",
            Self::ShadowList => "shadow-list",
            Self::ShadowDeleteDryrun => "shadow-delete-dryrun",
            Self::RunKey => "run-key",
            Self::EncodedPs => "encoded-ps",
            Self::RenameBurst => "rename-burst",
            Self::CertutilDryrun => "certutil-dryrun",
            Self::OfficeChildStage2 => "office-child-stage2",
            Self::MemDecrypt => "mem-decrypt",
            Self::RawDisk => "raw-disk",
            Self::DriverService => "driver-service",
            Self::UsbAutorun => "usb-autorun",
            Self::SmbFanout => "smb-fanout",
            Self::RemoteServiceDryrun => "remote-service-dryrun",
            Self::HiddenShareWrite => "hidden-share-write",
        }
    }

    /// Parses a command-line name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .chain([Self::OfficeChildStage2, Self::MemDecrypt])
            .chain(Self::PACK2)
            .find(|c| c.name() == s)
    }
}

/// A validated invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// Subcommand.
    pub command: Command,
    /// Test directory (as given; validate with [`validate_dir`]).
    pub dir: PathBuf,
    /// Reverse the change instead of making it.
    pub undo: bool,
}

/// Usage text.
pub const USAGE: &str = "usage: av-sim <office-child|shadow-list|shadow-delete-dryrun|run-key|encoded-ps|rename-burst|certutil-dryrun|mem-decrypt|raw-disk|driver-service|usb-autorun|smb-fanout|remote-service-dryrun|hidden-share-write> --i-am-in-a-vm --dir <TEST-DIR> [--undo] [--repeat N]\n\
Harmless behaviour simulators for testing the behaviour engine. Run only in a disposable VM.";

/// Most runs `--repeat` allows.
pub const MAX_REPEAT: u32 = 60;

/// Takes `--repeat N` (1..=[`MAX_REPEAT`], default 1) out of `args`: the simulator then runs
/// `N` times, one second apart, printing a line after each run. A test sees from the lines how
/// far a simulator got before a response stopped it (Phase 13 WP 3: the guard stops an
/// elevated unknown program at its first shadow-copy deletion).
///
/// # Errors
/// A usage message for a missing or out-of-range count.
pub fn split_repeat(args: Vec<String>) -> Result<(Vec<String>, u32), String> {
    let mut rest = Vec::with_capacity(args.len());
    let mut repeat = 1;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--repeat" {
            repeat = it
                .next()
                .and_then(|n| n.parse::<u32>().ok())
                .filter(|n| (1..=MAX_REPEAT).contains(n))
                .ok_or_else(|| format!("--repeat needs a count from 1 to {MAX_REPEAT}"))?;
        } else {
            rest.push(a);
        }
    }
    Ok((rest, repeat))
}

/// Parses the arguments (without the program name). Requires `--i-am-in-a-vm` and `--dir`.
///
/// # Errors
/// A usage message.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Invocation, String> {
    let mut command = None;
    let mut dir = None;
    let mut undo = false;
    let mut vm = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--i-am-in-a-vm" => vm = true,
            "--undo" => undo = true,
            "--dir" => match it.next() {
                Some(d) if !d.is_empty() => dir = Some(PathBuf::from(d)),
                _ => return Err("--dir needs a directory".to_owned()),
            },
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s => {
                if command.is_some() {
                    return Err(format!("unexpected argument {s}"));
                }
                command = Some(Command::parse(s).ok_or_else(|| format!("unknown simulator {s}"))?);
            }
        }
    }
    let command = command.ok_or_else(|| "missing simulator name".to_owned())?;
    if !vm {
        return Err("refusing to run without --i-am-in-a-vm".to_owned());
    }
    let dir = dir.ok_or_else(|| "refusing to run without --dir <test directory>".to_owned())?;
    Ok(Invocation { command, dir, undo })
}

/// Checks that `dir` is an existing directory (not a link) and not a filesystem root; returns
/// its canonical path.
///
/// # Errors
/// A message naming the problem.
pub fn validate_dir(dir: &Path) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "{} is not a directory (links are refused)",
            dir.display()
        ));
    }
    let canon = fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if canon.parent().is_none() {
        return Err(format!(
            "{} is a filesystem root; use a dedicated test directory",
            canon.display()
        ));
    }
    Ok(canon)
}

/// Whether `path` is a regular file starting with [`MARKER`].
#[must_use]
pub fn is_marked(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let mut head = vec![0u8; MARKER.len()];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut head))
        .is_ok()
        && head == MARKER
}

/// Writes a marked file. An existing file is replaced only if it is marked.
///
/// # Errors
/// I/O errors, or `AlreadyExists` for an unmarked existing file.
pub fn write_marked(path: &Path, body: &str) -> io::Result<()> {
    if fs::symlink_metadata(path).is_ok() && !is_marked(path) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists and is not an av-sim file", path.display()),
        ));
    }
    let mut f = fs::File::create(path)?;
    f.write_all(MARKER)?;
    f.write_all(body.as_bytes())?;
    f.sync_all()
}

fn burst_name(dir: &Path, i: usize) -> PathBuf {
    dir.join(format!("avsim-{i:02}.txt"))
}

fn locked_name(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".");
    s.push(LOCKED_EXTENSION);
    PathBuf::from(s)
}

/// Opens a file for appending; on Windows with write-through so the write is an IRP the
/// file-I/O sensor sees (not a cached fast-I/O write).
fn open_append(path: &Path) -> io::Result<fs::File> {
    let mut o = OpenOptions::new();
    o.append(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        /// `FILE_FLAG_WRITE_THROUGH`.
        const WRITE_THROUGH: u32 = 0x8000_0000;
        o.custom_flags(WRITE_THROUGH);
    }
    o.open(path)
}

/// `rename-burst`: creates [`RENAME_BURST_FILES`] marked files and renames each to
/// `<name>.avsimlocked`, then appends one line through the new name (as ransomware writes after
/// renaming; it also lets a sensor learn the new name when the rename event only carries the
/// old one). Returns the number of files renamed.
///
/// # Errors
/// I/O errors; refuses to overwrite unmarked files.
pub fn rename_burst(dir: &Path) -> io::Result<usize> {
    let mut done: usize = 0;
    for i in 0..RENAME_BURST_FILES {
        let from = burst_name(dir, i);
        let to = locked_name(&from);
        if fs::symlink_metadata(&to).is_ok() && !is_marked(&to) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not an av-sim file", to.display()),
            ));
        }
        write_marked(&from, &format!("file {i}\n"))?;
        fs::rename(&from, &to)?;
        let mut f = open_append(&to)?;
        f.write_all(b"renamed\n")?;
        done = done.saturating_add(1);
    }
    Ok(done)
}

/// `rename-burst --undo`: renames marked `*.avsimlocked` files back, then deletes every marked
/// burst file. Returns the number of files removed.
///
/// # Errors
/// I/O errors.
pub fn rename_burst_undo(dir: &Path) -> io::Result<usize> {
    let mut removed: usize = 0;
    for i in 0..RENAME_BURST_FILES {
        let orig = burst_name(dir, i);
        let locked = locked_name(&orig);
        if is_marked(&locked) && fs::symlink_metadata(&orig).is_err() {
            fs::rename(&locked, &orig)?;
        }
        for p in [&orig, &locked] {
            if is_marked(p) {
                fs::remove_file(p)?;
                removed = removed.saturating_add(1);
            }
        }
    }
    Ok(removed)
}

/// Standard base64 (RFC 4648, with padding).
#[must_use]
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sym = |v: u32| {
        let idx = usize::try_from(v & 63).unwrap_or(0);
        char::from(ALPHABET.get(idx).copied().unwrap_or(b'A'))
    };
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(sym(n >> 18));
        out.push(sym(n >> 12));
        out.push(if chunk.len() > 1 { sym(n >> 6) } else { '=' });
        out.push(if chunk.len() > 2 { sym(n) } else { '=' });
    }
    out
}

/// PowerShell's `-EncodedCommand` form of a script: base64 of UTF-16LE.
#[must_use]
pub fn encoded_command(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&bytes)
}

/// The external process a subcommand runs: `(program, arguments)`. `None` for subcommands that
/// run no external program (or for the undo of one that needs none).
#[must_use]
pub fn plan(command: Command, dir: &Path, undo: bool) -> Option<(&'static str, Vec<String>)> {
    let own = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    match (command, undo) {
        (Command::ShadowList, false) => Some(("vssadmin.exe", own(&["list", "shadows"]))),
        (Command::ShadowDeleteDryrun, false) => Some((
            "vssadmin.exe",
            own(&["delete", "shadows", "/for=Z:", "/quiet"]),
        )),
        (Command::RunKey, false) => Some((
            "reg.exe",
            own(&[
                "add",
                RUN_KEY,
                "/v",
                RUN_VALUE,
                "/t",
                "REG_SZ",
                "/d",
                ECHO_COMMAND,
                "/f",
            ]),
        )),
        (Command::RunKey, true) => {
            Some(("reg.exe", own(&["delete", RUN_KEY, "/v", RUN_VALUE, "/f"])))
        }
        (Command::EncodedPs, false) => Some((
            "powershell.exe",
            vec![
                "-NoProfile".to_owned(),
                "-NonInteractive".to_owned(),
                "-EncodedCommand".to_owned(),
                encoded_command(PS_SCRIPT),
            ],
        )),
        (Command::CertutilDryrun, false) => Some((
            "certutil.exe",
            vec![
                "-urlcache".to_owned(),
                "-f".to_owned(),
                CERTUTIL_URL.to_owned(),
                dir.join("x").to_string_lossy().into_owned(),
            ],
        )),
        (Command::OfficeChildStage2, false) => Some(("cmd.exe", own(&["/c", "echo", "av-sim"]))),
        _ => None,
    }
}

/// Fails if something accepts connections on the `certutil-dryrun` port (then the "download"
/// could succeed).
///
/// # Errors
/// A message if the port is open.
pub fn ensure_port_closed() -> Result<(), String> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
    match std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
        Ok(_) => Err("something listens on 127.0.0.1:9; refusing certutil-dryrun".to_owned()),
        Err(_) => Ok(()),
    }
}

/// Paths of the Office-like copy and its marked sidecar.
#[must_use]
pub fn office_paths(dir: &Path) -> (PathBuf, PathBuf) {
    (
        dir.join(OFFICE_COPY),
        dir.join(format!("{OFFICE_COPY}.avsim")),
    )
}

/// Runs an invocation and returns a one-line report.
///
/// # Errors
/// A message describing why the simulator refused or failed.
pub fn run(inv: &Invocation) -> Result<String, String> {
    let dir = validate_dir(&inv.dir)?;
    let name = inv.command.name();
    match (inv.command, inv.undo) {
        (Command::RawDisk, false) => pack2::raw_disk(&dir),
        (Command::RawDisk, true) => pack2::raw_disk_undo(&dir),
        (Command::DriverService, false) => pack2::driver_service(&dir),
        (Command::DriverService, true) => pack2::driver_service_undo(&dir),
        (Command::UsbAutorun, false) => pack2::usb_autorun(&dir),
        (Command::UsbAutorun, true) => pack2::usb_autorun_undo(&dir),
        (Command::SmbFanout, false) => pack2::smb_fanout()
            .map(|n| format!("{name}: completed {n} loopback connections to port 135")),
        (Command::RemoteServiceDryrun, false) => pack2::remote_service_dryrun(&dir),
        (Command::HiddenShareWrite, false) => pack2::hidden_share_write(&dir),
        (Command::HiddenShareWrite, true) => pack2::hidden_share_undo(&dir),
        (Command::SmbFanout | Command::RemoteServiceDryrun, true) => Ok(format!(
            "{name} --undo: nothing to undo (no persistent change)"
        )),
        (Command::MemDecrypt, false) => mem::run_interactive(),
        (Command::RenameBurst, false) => rename_burst(&dir)
            .map(|n| format!("{name}: renamed {n} marked files to .{LOCKED_EXTENSION}"))
            .map_err(|e| format!("{name}: {e}")),
        (Command::RenameBurst, true) => rename_burst_undo(&dir)
            .map(|n| format!("{name} --undo: removed {n} marked files"))
            .map_err(|e| format!("{name} --undo: {e}")),
        (Command::OfficeChild, true) => {
            let (copy, sidecar) = office_paths(&dir);
            if !is_marked(&sidecar) {
                return Ok(format!("{name} --undo: nothing to undo"));
            }
            if fs::symlink_metadata(&copy).is_ok() {
                fs::remove_file(&copy).map_err(|e| format!("{name} --undo: {e}"))?;
            }
            fs::remove_file(&sidecar).map_err(|e| format!("{name} --undo: {e}"))?;
            Ok(format!("{name} --undo: removed {OFFICE_COPY}"))
        }
        (
            Command::ShadowList
            | Command::ShadowDeleteDryrun
            | Command::EncodedPs
            | Command::CertutilDryrun
            | Command::OfficeChildStage2
            | Command::MemDecrypt,
            true,
        ) => Ok(format!(
            "{name} --undo: nothing to undo (no persistent change)"
        )),
        (Command::RunKey, true) => platform::run_undo_run_key(&dir),
        (command, false) => platform::run_external(command, &dir),
    }
}

#[cfg(windows)]
pub(crate) use platform::{spawn as platform_spawn, system_program as platform_system_program};

#[cfg(windows)]
mod platform {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command as Process, Stdio};
    use std::time::Instant;

    /// `FILE_ATTRIBUTE_REPARSE_POINT`.
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    use super::{
        CHILD_TIMEOUT, Command, ECHO_COMMAND, OFFICE_COPY, RUN_VALUE, ensure_port_closed,
        is_marked, office_paths, plan, write_marked,
    };

    /// `HKCU` sub key of [`super::RUN_KEY`].
    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The System32 directory from `GetSystemDirectoryW` (not from `PATH` or the environment).
    fn system_dir() -> Result<PathBuf, String> {
        let mut buf = vec![0u16; 1024];
        let cap = u32::try_from(buf.len()).unwrap_or(0);
        // SAFETY: `buf` has `cap` writable UTF-16 units; the call writes at most that many.
        let n = unsafe {
            windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(
                buf.as_mut_ptr(),
                cap,
            )
        };
        let n = usize::try_from(n).unwrap_or(0);
        match buf.get(..n) {
            Some(s) if n > 0 => Ok(PathBuf::from(OsString::from_wide(s))),
            _ => Err("GetSystemDirectoryW failed".to_owned()),
        }
    }

    /// Absolute path of a plan program inside System32 (never resolved through `PATH`).
    pub(crate) fn system_program(program: &str) -> Result<PathBuf, String> {
        let dir = system_dir()?;
        Ok(if program.eq_ignore_ascii_case("powershell.exe") {
            dir.join(r"WindowsPowerShell\v1.0").join(program)
        } else {
            dir.join(program)
        })
    }

    /// The current `HKCU\…\Run` `AvSimTest` value (`None` if absent).
    fn run_value() -> Result<Option<String>, String> {
        use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
        use windows_sys::Win32::System::Registry::{
            HKEY_CURRENT_USER, RRF_RT_REG_SZ, RegGetValueW,
        };
        let (key, value) = (wide(RUN_SUBKEY), wide(RUN_VALUE));
        let mut buf = vec![0u16; 512];
        let mut bytes = u32::try_from(buf.len().saturating_mul(2)).unwrap_or(0);
        // SAFETY: valid predefined key, NUL-terminated names alive for the call, and `buf` has
        // `bytes` writable bytes; RegGetValueW updates `bytes` to the size written.
        let rc = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &raw mut bytes,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != 0 {
            // Also ERROR_MORE_DATA: longer than anything av-sim writes, so not ours.
            return Err(format!("cannot read the {RUN_VALUE} value (error {rc})"));
        }
        let units = usize::try_from(bytes / 2).unwrap_or(0);
        let s = buf.get(..units).unwrap_or_default();
        let s = s.split(|c| *c == 0).next().unwrap_or_default();
        Ok(Some(String::from_utf16_lossy(s)))
    }

    /// Runs one program with a timeout; returns its exit code (killed → error).
    pub(crate) fn spawn(program: &Path, args: &[String]) -> Result<i32, String> {
        let program = program.display();
        let mut child = Process::new(program.to_string())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("cannot start {program}: {e}"))?;
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status.code().unwrap_or(-1)),
                Ok(None) if started.elapsed() < CHILD_TIMEOUT => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{program} timed out and was terminated"));
                }
                Err(e) => return Err(format!("waiting for {program}: {e}")),
            }
        }
    }

    fn run_plan(command: Command, dir: &Path, undo: bool) -> Result<String, String> {
        let name = command.name();
        let (program, args) = plan(command, dir, undo).ok_or_else(|| format!("{name}: no plan"))?;
        let code = spawn(&system_program(program)?, &args)?;
        Ok(format!(
            "{name}{}: ran {program} {} (exit code {code})",
            if undo { " --undo" } else { "" },
            args.join(" ")
        ))
    }

    pub(super) fn run_external(command: Command, dir: &Path) -> Result<String, String> {
        let name = command.name();
        match command {
            Command::OfficeChild => {
                let (copy, sidecar) = office_paths(dir);
                if let Ok(meta) = std::fs::symlink_metadata(&copy) {
                    if !is_marked(&sidecar) {
                        return Err(format!("{name}: {} exists and is not ours", copy.display()));
                    }
                    // Never write through a link: only our own plain file may be replaced.
                    if !meta.file_type().is_file()
                        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                    {
                        return Err(format!(
                            "{name}: {} is a link or reparse point; refusing",
                            copy.display()
                        ));
                    }
                    std::fs::remove_file(&copy).map_err(|e| format!("{name}: {e}"))?;
                }
                let me = std::env::current_exe().map_err(|e| format!("{name}: {e}"))?;
                write_marked(&sidecar, "sidecar of the av-sim WINWORD.EXE copy\n")
                    .map_err(|e| format!("{name}: {e}"))?;
                // `create_new` fails on anything that appeared at the path meanwhile (also links).
                let mut src = std::fs::File::open(&me).map_err(|e| format!("{name}: {e}"))?;
                let mut dst = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&copy)
                    .map_err(|e| format!("{name}: {e}"))?;
                std::io::copy(&mut src, &mut dst).map_err(|e| format!("{name}: {e}"))?;
                drop(dst);
                let dir_arg = dir.to_string_lossy().into_owned();
                let args = [
                    "office-child-stage2".to_owned(),
                    "--i-am-in-a-vm".to_owned(),
                    "--dir".to_owned(),
                    dir_arg,
                ];
                let code = spawn(&copy, &args)?;
                if code != 0 {
                    return Err(format!("{name}: {OFFICE_COPY} stage failed ({code})"));
                }
                Ok(format!(
                    "{name}: {OFFICE_COPY} copy ran cmd.exe /c echo av-sim"
                ))
            }
            Command::OfficeChildStage2 => {
                let me = std::env::current_exe().map_err(|e| format!("{name}: {e}"))?;
                let is_copy = me
                    .file_name()
                    .is_some_and(|n| n.eq_ignore_ascii_case(OFFICE_COPY));
                if !is_copy || !is_marked(&office_paths(dir).1) {
                    return Err(format!("{name}: internal stage of office-child only"));
                }
                run_plan(command, dir, false)
            }
            Command::ShadowDeleteDryrun => {
                // Only when Z: certainly does not exist (an error counts as "may exist").
                if !matches!(Path::new(r"Z:\").try_exists(), Ok(false)) {
                    return Err(format!("{name}: drive Z: exists or is unknown; refusing"));
                }
                run_plan(command, dir, false)
            }
            Command::CertutilDryrun => {
                ensure_port_closed().map_err(|e| format!("{name}: {e}"))?;
                run_plan(command, dir, false)
            }
            Command::RunKey | Command::ShadowList | Command::EncodedPs => {
                run_plan(command, dir, false)
            }
            _ => Err(format!("{name}: handled elsewhere")),
        }
    }

    /// Deletes `AvSimTest` only if it still holds exactly what `run-key` writes.
    pub(super) fn run_undo_run_key(dir: &Path) -> Result<String, String> {
        match run_value()? {
            None => Ok(format!(
                "run-key --undo: no {RUN_VALUE} value; nothing to undo"
            )),
            Some(v) if v == ECHO_COMMAND => run_plan(Command::RunKey, dir, true),
            Some(_) => Err(format!(
                "run-key --undo: {RUN_VALUE} holds data av-sim did not write; left alone"
            )),
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use std::path::Path;

    use super::Command;

    pub(super) fn run_external(command: Command, _dir: &Path) -> Result<String, String> {
        Err(format!(
            "{}: this simulator starts Windows programs and runs on Windows only",
            command.name()
        ))
    }

    pub(super) fn run_undo_run_key(_dir: &Path) -> Result<String, String> {
        Err("run-key: Windows only".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn arguments_require_vm_flag_and_dir() {
        assert!(
            parse_args(args(&["run-key", "--dir", "x"]))
                .unwrap_err()
                .contains("--i-am-in-a-vm")
        );
        assert!(
            parse_args(args(&["run-key", "--i-am-in-a-vm"]))
                .unwrap_err()
                .contains("--dir")
        );
        assert!(parse_args(args(&["--i-am-in-a-vm", "--dir", "x"])).is_err());
        assert!(parse_args(args(&["nope", "--i-am-in-a-vm", "--dir", "x"])).is_err());
        assert!(parse_args(args(&["run-key", "--i-am-in-a-vm", "--dir"])).is_err());
        assert!(
            parse_args(args(&[
                "run-key",
                "--force",
                "--i-am-in-a-vm",
                "--dir",
                "x"
            ]))
            .is_err()
        );
        let inv = parse_args(args(&[
            "rename-burst",
            "--i-am-in-a-vm",
            "--dir",
            "t",
            "--undo",
        ]))
        .unwrap();
        assert_eq!(
            inv,
            Invocation {
                command: Command::RenameBurst,
                dir: PathBuf::from("t"),
                undo: true
            }
        );
        for c in Command::ALL {
            assert_eq!(Command::parse(c.name()), Some(c));
        }
    }

    #[test]
    fn directory_must_exist_and_not_be_root() {
        let t = tempfile::tempdir().unwrap();
        assert!(validate_dir(t.path()).is_ok());
        assert!(validate_dir(&t.path().join("missing")).is_err());
        let f = t.path().join("file");
        fs::write(&f, b"x").unwrap();
        assert!(validate_dir(&f).is_err());
        assert!(validate_dir(Path::new("/")).is_err());
    }

    #[test]
    fn markers_protect_foreign_files() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("a.txt");
        fs::write(&p, b"user data").unwrap();
        assert!(!is_marked(&p));
        assert!(
            write_marked(&p, "x").is_err(),
            "unmarked file must not be replaced"
        );
        assert_eq!(fs::read(&p).unwrap(), b"user data");
        let q = t.path().join("b.txt");
        write_marked(&q, "x").unwrap();
        assert!(is_marked(&q));
        write_marked(&q, "y").unwrap();
    }

    #[test]
    fn rename_burst_and_undo_round_trip() {
        let t = tempfile::tempdir().unwrap();
        let foreign = t.path().join("keep.txt");
        fs::write(&foreign, b"mine").unwrap();
        assert_eq!(rename_burst(t.path()).unwrap(), RENAME_BURST_FILES);
        let locked: Vec<_> = fs::read_dir(t.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == LOCKED_EXTENSION))
            .collect();
        assert_eq!(locked.len(), RENAME_BURST_FILES);
        assert!(locked.iter().all(|p| is_marked(p)));
        assert!(
            fs::read_to_string(&locked[0])
                .unwrap()
                .ends_with("renamed\n")
        );
        assert_eq!(rename_burst_undo(t.path()).unwrap(), RENAME_BURST_FILES);
        let left: Vec<_> = fs::read_dir(t.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(left, vec![foreign.clone()]);
        assert_eq!(fs::read(&foreign).unwrap(), b"mine");
        // Undo twice is a no-op.
        assert_eq!(rename_burst_undo(t.path()).unwrap(), 0);
    }

    #[test]
    fn rename_burst_refuses_foreign_targets() {
        let t = tempfile::tempdir().unwrap();
        let target = locked_name(&burst_name(t.path(), 0));
        fs::write(&target, b"foreign").unwrap();
        assert!(rename_burst(t.path()).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"foreign");
    }

    #[test]
    fn encoded_command_matches_powershell() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        // `[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output av-sim'))`
        assert_eq!(
            encoded_command(PS_SCRIPT),
            "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIABhAHYALQBzAGkAbQA="
        );
    }

    #[test]
    fn plans_carry_the_exact_traces_the_rules_need() {
        let d = Path::new("t");
        let joined = |c, u| plan(c, d, u).map(|(p, a)| format!("{p} {}", a.join(" ")));
        assert_eq!(
            joined(Command::ShadowDeleteDryrun, false).unwrap(),
            "vssadmin.exe delete shadows /for=Z: /quiet"
        );
        assert_eq!(
            joined(Command::ShadowList, false).unwrap(),
            "vssadmin.exe list shadows"
        );
        let ps = joined(Command::EncodedPs, false).unwrap();
        assert!(
            ps.starts_with("powershell.exe -NoProfile -NonInteractive -EncodedCommand "),
            "{ps}"
        );
        let cu = joined(Command::CertutilDryrun, false).unwrap();
        assert!(
            cu.starts_with("certutil.exe -urlcache -f http://127.0.0.1:9/av-sim "),
            "{cu}"
        );
        let rk = joined(Command::RunKey, false).unwrap();
        assert!(
            rk.contains(r"add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v AvSimTest")
        );
        assert_eq!(
            joined(Command::RunKey, true).unwrap(),
            r"reg.exe delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v AvSimTest /f"
        );
        assert_eq!(
            joined(Command::OfficeChildStage2, false).unwrap(),
            "cmd.exe /c echo av-sim"
        );
        assert!(plan(Command::RenameBurst, d, false).is_none());
        assert!(plan(Command::EncodedPs, d, true).is_none());
    }

    #[test]
    fn undo_without_changes_is_harmless_and_office_undo_needs_sidecar() {
        let t = tempfile::tempdir().unwrap();
        let (copy, sidecar) = office_paths(t.path());
        fs::write(&copy, b"not ours").unwrap();
        let inv = Invocation {
            command: Command::OfficeChild,
            dir: t.path().to_owned(),
            undo: true,
        };
        assert!(run(&inv).unwrap().contains("nothing to undo"));
        assert!(copy.exists(), "unmarked copy is left alone");
        write_marked(&sidecar, "s").unwrap();
        run(&inv).unwrap();
        assert!(!copy.exists() && !sidecar.exists());
        let inv = Invocation {
            command: Command::CertutilDryrun,
            dir: t.path().to_owned(),
            undo: true,
        };
        assert!(run(&inv).unwrap().contains("nothing to undo"));
    }

    #[test]
    fn repeat_is_taken_out_of_the_arguments() {
        let args = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            split_repeat(args(&[
                "shadow-delete-dryrun",
                "--repeat",
                "5",
                "--dir",
                "d"
            ]))
            .unwrap(),
            (args(&["shadow-delete-dryrun", "--dir", "d"]), 5)
        );
        assert_eq!(split_repeat(args(&["x"])).unwrap(), (args(&["x"]), 1));
        for bad in [
            &["--repeat"][..],
            &["--repeat", "0"],
            &["--repeat", "61"],
            &["--repeat", "x"],
        ] {
            assert!(split_repeat(args(bad)).is_err(), "{bad:?}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn spawning_simulators_are_windows_only() {
        let t = tempfile::tempdir().unwrap();
        let inv = Invocation {
            command: Command::EncodedPs,
            dir: t.path().to_owned(),
            undo: false,
        };
        assert!(run(&inv).unwrap_err().contains("Windows only"));
    }
}
