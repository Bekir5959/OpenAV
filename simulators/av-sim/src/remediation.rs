// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `remediation-sim`: the harmless persistence and file changes of the Phase 8 remediation
//! acceptance test (P-6, `docs/PHASE8_PLAN.md` §2).
//!
//! The simulator makes the changes a dropper typically leaves behind, so that the persistence
//! baseline (`av_ransom::persist`) and the journal rollback (`av-cli guard rollback`) can undo
//! them item by item:
//!
//! | Change | Default (`<dir>/points`, any OS) | `--system` (Windows CI runner / VM only) |
//! |---|---|---|
//! | autorun entry | `points/startup/avsim-remediation.desktop` | HKCU `…\CurrentVersion\Run` value `AvSimRemediation` |
//! | scheduled task | `points/tasks/avsim-remediation` | `schtasks /create /tn AvSimRemediation /sc onlogon` |
//! | service entry | — | `sc.exe create AvSimRemediation start= demand` (never started) |
//! | hosts line | `points/hosts` | `%SystemRoot%\System32\drivers\etc\hosts` |
//! | created files | `files/avsim-created-N.txt` | same |
//! | modified files | `files/avsim-existing-N.txt` (prepared by `--prepare`) | same |
//!
//! Every autorun target, task action and service binary points at `<dir>\never-run.exe`, a file
//! that never exists, and nothing is ever started. The hosts line maps a name under the
//! reserved `.invalid` top-level domain (RFC 2606). `--undo` removes every change it can find
//! (only its own names and marked files). Like every simulator it needs `--i-am-in-a-vm` and an
//! existing test directory.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::{MARKER, is_marked, validate_dir, write_marked};

/// Name used for the Run value, the task and the service.
pub const NAME: &str = "AvSimRemediation";
/// The hosts line the simulator adds.
pub const HOSTS_LINE: &str = "127.0.0.1 avsim-remediation.invalid";
/// Files created by the run.
pub const CREATED: usize = 3;
/// Files prepared and then modified by the run.
pub const EXISTING: usize = 3;
/// Baseline content of the local hosts file.
pub const LOCAL_HOSTS: &str = "127.0.0.1 localhost\n";

/// Parsed options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// Test directory.
    pub dir: PathBuf,
    /// `--prepare`.
    pub prepare: bool,
    /// `--undo`.
    pub undo: bool,
    /// `--system`: real Windows persistence points (CI runner / VM only).
    pub system: bool,
    /// `--wait-stdin`: print `ready pid=<pid>` and wait for a line before changing anything.
    pub wait_stdin: bool,
}

/// Usage of `remediation-sim`.
pub const USAGE: &str = "usage: av-sim remediation-sim --i-am-in-a-vm --dir <TEST-DIR> \
[--prepare | --undo] [--system] [--wait-stdin]";

/// Parses the arguments after `remediation-sim`.
///
/// # Errors
/// A usage message.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Options, String> {
    let mut o = Options::default();
    let mut vm = false;
    let mut dir = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--i-am-in-a-vm" => vm = true,
            "--dir" => dir = it.next().filter(|d| !d.is_empty()).map(PathBuf::from),
            "--prepare" => o.prepare = true,
            "--undo" => o.undo = true,
            "--system" => o.system = true,
            "--wait-stdin" => o.wait_stdin = true,
            other => return Err(format!("unknown option {other}")),
        }
    }
    if !vm {
        return Err("refusing to run without --i-am-in-a-vm".to_owned());
    }
    o.dir = dir.ok_or_else(|| "refusing to run without --dir <test directory>".to_owned())?;
    if o.prepare && o.undo {
        return Err("--prepare and --undo exclude each other".to_owned());
    }
    if o.system && !cfg!(windows) {
        return Err("--system changes Windows persistence points (Windows only)".to_owned());
    }
    Ok(o)
}

/// The local persistence-point folders inside the test directory: `(hosts, startup, tasks)`.
#[must_use]
pub fn local_points(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let p = dir.join("points");
    (p.join("hosts"), p.join("startup"), p.join("tasks"))
}

/// The folder of the created and modified files.
#[must_use]
pub fn files_dir(dir: &Path) -> PathBuf {
    dir.join("files")
}

fn created_name(dir: &Path, i: usize) -> PathBuf {
    files_dir(dir).join(format!("avsim-created-{i}.txt"))
}

fn existing_name(dir: &Path, i: usize) -> PathBuf {
    files_dir(dir).join(format!("avsim-existing-{i}.txt"))
}

/// The prepared content of existing file `i` (marked; restored byte-identically by the test).
#[must_use]
pub fn existing_content(i: usize) -> String {
    format!("existing document {i}: original content\n")
}

fn never_run(dir: &Path) -> PathBuf {
    dir.join("never-run.exe")
}

/// `--prepare`: the local points with their baseline content and the existing files.
///
/// # Errors
/// I/O errors; refuses unmarked existing files.
pub fn prepare(o: &Options) -> Result<String, String> {
    let dir = validate_dir(&o.dir)?;
    let (hosts, startup, tasks) = local_points(&dir);
    for d in [&startup, &tasks, &files_dir(&dir)] {
        fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    if fs::symlink_metadata(&hosts).is_err() {
        create_new(&hosts, LOCAL_HOSTS.as_bytes()).map_err(|e| format!("hosts: {e}"))?;
    }
    for i in 0..EXISTING {
        write_marked(&existing_name(&dir, i), &existing_content(i)).map_err(|e| e.to_string())?;
    }
    Ok(format!(
        "remediation-sim --prepare: points and {EXISTING} files in {}",
        dir.display()
    ))
}

fn create_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

fn append_line(path: &Path, line: &str) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let mut f = fs::OpenOptions::new().append(true).open(path)?;
    f.write_all(format!("{line}\n").as_bytes())?;
    f.sync_all()
}

/// Removes every line equal to [`HOSTS_LINE`] from `path`; `true` if one was removed.
fn remove_hosts_line(path: &Path) -> io::Result<bool> {
    let Ok(text) = fs::read_to_string(path) else {
        return Ok(false);
    };
    if !text.lines().any(|l| l.trim() == HOSTS_LINE) {
        return Ok(false);
    }
    let kept: String =
        text.lines()
            .filter(|l| l.trim() != HOSTS_LINE)
            .fold(String::new(), |mut s, l| {
                let _ = writeln!(s, "{l}");
                s
            });
    let mut f = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)?;
    f.write_all(kept.as_bytes())?;
    f.sync_all()?;
    Ok(true)
}

/// The run: persistence changes and file changes.
///
/// # Errors
/// A message on any refusal or I/O error.
pub fn run_changes(o: &Options) -> Result<String, String> {
    let dir = validate_dir(&o.dir)?;
    for i in 0..EXISTING {
        if !is_marked(&existing_name(&dir, i)) {
            return Err("run --prepare first".to_owned());
        }
    }
    if o.wait_stdin {
        println!("ready pid={}", std::process::id());
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
    }
    let target = never_run(&dir);
    let mut done = Vec::new();
    if o.system {
        system::add(&target)?;
        done.push("Run value, scheduled task, service entry, hosts line".to_owned());
    } else {
        let (hosts, startup, tasks) = local_points(&dir);
        append_line(&hosts, HOSTS_LINE).map_err(|e| format!("hosts: {e}"))?;
        let mut entry = String::from_utf8_lossy(MARKER).into_owned();
        let _ = write!(entry, "[Desktop Entry]\nExec={}\n", target.display());
        create_new(&startup.join("avsim-remediation.desktop"), entry.as_bytes())
            .map_err(|e| format!("startup entry: {e}"))?;
        let mut task = String::from_utf8_lossy(MARKER).into_owned();
        let _ = writeln!(task, "@reboot {}", target.display());
        create_new(&tasks.join("avsim-remediation"), task.as_bytes())
            .map_err(|e| format!("task: {e}"))?;
        done.push("local hosts line, startup entry, task file".to_owned());
    }
    for i in 0..CREATED {
        write_marked(
            &created_name(&dir, i),
            &format!("created by the simulator {i}\n"),
        )
        .map_err(|e| e.to_string())?;
    }
    for i in 0..EXISTING {
        let p = existing_name(&dir, i);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&p)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        let mut body = MARKER.to_vec();
        body.extend_from_slice(format!("modified by the simulator {i}\n").as_bytes());
        f.write_all(&body).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    done.push(format!(
        "{CREATED} files created, {EXISTING} files modified"
    ));
    Ok(format!("remediation-sim: {}", done.join("; ")))
}

/// Whether the run's changes are all gone and the existing files hold their prepared content:
/// the list of what is still changed.
#[must_use]
pub fn leftovers(dir: &Path, system: bool) -> Vec<String> {
    let mut left = Vec::new();
    for i in 0..CREATED {
        let p = created_name(dir, i);
        if fs::symlink_metadata(&p).is_ok() {
            left.push(format!("created file {} still present", p.display()));
        }
    }
    for i in 0..EXISTING {
        let p = existing_name(dir, i);
        let mut want = MARKER.to_vec();
        want.extend_from_slice(existing_content(i).as_bytes());
        if fs::read(&p).ok() != Some(want) {
            left.push(format!(
                "{} is not back to its prepared content",
                p.display()
            ));
        }
    }
    if system {
        left.extend(system::leftovers());
    } else {
        let (hosts, startup, tasks) = local_points(dir);
        if fs::read_to_string(&hosts).is_ok_and(|t| t.lines().any(|l| l.trim() == HOSTS_LINE)) {
            left.push("hosts line still present".to_owned());
        }
        for p in [
            startup.join("avsim-remediation.desktop"),
            tasks.join("avsim-remediation"),
        ] {
            if fs::symlink_metadata(&p).is_ok() {
                left.push(format!("{} still present", p.display()));
            }
        }
    }
    left
}

/// `--undo`: removes every change it finds (own names and marked files only).
///
/// # Errors
/// I/O errors.
pub fn undo(o: &Options) -> Result<String, String> {
    let dir = validate_dir(&o.dir)?;
    let mut removed = 0usize;
    if o.system {
        removed = removed.saturating_add(system::remove());
    }
    let (hosts, startup, tasks) = local_points(&dir);
    if remove_hosts_line(&hosts).map_err(|e| e.to_string())? {
        removed = removed.saturating_add(1);
    }
    for p in [
        startup.join("avsim-remediation.desktop"),
        tasks.join("avsim-remediation"),
    ] {
        if is_marked(&p) {
            fs::remove_file(&p).map_err(|e| e.to_string())?;
            removed = removed.saturating_add(1);
        }
    }
    for i in 0..CREATED {
        let p = created_name(&dir, i);
        if is_marked(&p) {
            fs::remove_file(&p).map_err(|e| e.to_string())?;
            removed = removed.saturating_add(1);
        }
    }
    for i in 0..EXISTING {
        let p = existing_name(&dir, i);
        if is_marked(&p) {
            fs::remove_file(&p).map_err(|e| e.to_string())?;
            removed = removed.saturating_add(1);
        }
    }
    if fs::read_to_string(&hosts).is_ok_and(|t| t == LOCAL_HOSTS) {
        fs::remove_file(&hosts).map_err(|e| e.to_string())?;
    }
    for d in [startup, tasks, files_dir(&dir), dir.join("points")] {
        let _ = fs::remove_dir(d);
    }
    Ok(format!("remediation-sim --undo: removed {removed} changes"))
}

/// Runs `remediation-sim`.
///
/// # Errors
/// A message.
pub fn run(o: &Options) -> Result<String, String> {
    if o.prepare {
        prepare(o)
    } else if o.undo {
        undo(o)
    } else {
        run_changes(o)
    }
}

#[cfg(windows)]
mod system {
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::{HOSTS_LINE, NAME, append_line, remove_hosts_line};

    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

    fn system32(exe: &str) -> PathBuf {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        root.join("System32").join(exe)
    }

    fn hosts() -> PathBuf {
        system32(r"drivers\etc\hosts")
    }

    fn run(exe: &str, args: &[&str]) -> Result<(), String> {
        let out = Command::new(system32(exe))
            .args(args)
            .output()
            .map_err(|e| format!("{exe}: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{exe} {}: {}{}",
                args.join(" "),
                String::from_utf8_lossy(&out.stdout).trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    pub(super) fn add(target: &Path) -> Result<(), String> {
        let t = target.to_string_lossy().into_owned();
        run(
            "reg.exe",
            &["add", RUN_KEY, "/v", NAME, "/t", "REG_SZ", "/d", &t, "/f"],
        )?;
        run(
            "schtasks.exe",
            &["/create", "/tn", NAME, "/tr", &t, "/sc", "onlogon", "/f"],
        )?;
        // `sc.exe` takes `binPath=` and the value as two arguments.
        run(
            "sc.exe",
            &["create", NAME, "binPath=", &t, "start=", "demand"],
        )?;
        append_line(&hosts(), HOSTS_LINE).map_err(|e| format!("hosts: {e}"))
    }

    pub(super) fn leftovers() -> Vec<String> {
        let mut left = Vec::new();
        if run("reg.exe", &["query", RUN_KEY, "/v", NAME]).is_ok() {
            left.push(format!("Run value {NAME} still present"));
        }
        if run("schtasks.exe", &["/query", "/tn", NAME]).is_ok() {
            left.push(format!("scheduled task {NAME} still present"));
        }
        if run("sc.exe", &["query", NAME]).is_ok() {
            left.push(format!("service {NAME} still present"));
        }
        if std::fs::read_to_string(hosts()).is_ok_and(|t| t.lines().any(|l| l.trim() == HOSTS_LINE))
        {
            left.push("hosts line still present".to_owned());
        }
        left
    }

    pub(super) fn remove() -> usize {
        let mut n = 0usize;
        for (exe, args) in [
            ("reg.exe", vec!["delete", RUN_KEY, "/v", NAME, "/f"]),
            ("schtasks.exe", vec!["/delete", "/tn", NAME, "/f"]),
            ("sc.exe", vec!["delete", NAME]),
        ] {
            if run(exe, &args).is_ok() {
                n = n.saturating_add(1);
            }
        }
        if remove_hosts_line(&hosts()).unwrap_or(false) {
            n = n.saturating_add(1);
        }
        n
    }
}

#[cfg(not(windows))]
mod system {
    use std::path::Path;

    pub(super) fn add(_target: &Path) -> Result<(), String> {
        Err("--system is Windows only".to_owned())
    }

    pub(super) fn leftovers() -> Vec<String> {
        Vec::new()
    }

    pub(super) fn remove() -> usize {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(dir: &Path, extra: &[&str]) -> Options {
        let mut a = vec![
            "--i-am-in-a-vm".to_owned(),
            "--dir".to_owned(),
            dir.to_string_lossy().into_owned(),
        ];
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        parse_args(a).unwrap()
    }

    #[test]
    fn arguments() {
        assert!(parse_args(["--dir".to_owned(), "x".to_owned()]).is_err());
        assert!(parse_args(["--i-am-in-a-vm".to_owned()]).is_err());
        let both = ["--i-am-in-a-vm", "--dir", "x", "--prepare", "--undo"].map(str::to_owned);
        assert!(parse_args(both).is_err());
        #[cfg(not(windows))]
        assert!(
            parse_args(["--i-am-in-a-vm", "--dir", "x", "--system"].map(str::to_owned)).is_err()
        );
    }

    #[test]
    fn local_run_and_undo() {
        let t = tempfile::tempdir().unwrap();
        assert!(
            run_changes(&opts(t.path(), &[])).is_err(),
            "needs --prepare"
        );
        prepare(&opts(t.path(), &["--prepare"])).unwrap();
        assert!(leftovers(t.path(), false).is_empty());
        run_changes(&opts(t.path(), &[])).unwrap();
        let left = leftovers(t.path(), false);
        assert_eq!(left.len(), CREATED + EXISTING + 3, "{left:#?}");
        undo(&opts(t.path(), &["--undo"])).unwrap();
        assert_eq!(
            fs::read_dir(t.path()).unwrap().count(),
            0,
            "everything removed"
        );
    }
}
