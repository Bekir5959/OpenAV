// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `ransom-sim`: the harmless fake ransomware of the Phase 8 acceptance test (brief §8, plan §2).
//!
//! It works **only on files it generated itself** in the test directory and listed in its marked
//! manifest (`avsim-ransom.manifest`, names and SHA-256 values):
//!
//! * `--prepare` generates the test files (PDF, DOCX-like ZIP, PNG, JPEG, text, CSV headers and
//!   bodies; deterministic content) and writes the manifest;
//! * the default run encrypts each listed file **in place** with AES-256-GCM under a random key
//!   that never leaves the process (it is not written anywhere — like real ransomware, the files
//!   can only come back from a backup), appends a marker trailer, renames it to a new extension
//!   and drops a ransom-like note; options: `--pace-ms`, `--slow-secs` (one file per interval),
//!   `--base64` (armoured ciphertext), `--random-ext`, `--appdata` (files under
//!   `<dir>/AppData/Roaming/avsim`), `--children N` (N child processes encrypt disjoint files),
//!   `--wait-stdin` (print `ready pid=<pid>` and wait for a line first), `--limit N`,
//!   `--memory-payload` (the XOR-encrypted EICAR string of `mem-decrypt` is decrypted into a heap
//!   buffer for the run and wiped at its end: a memory finding for the service's memory feed);
//! * `--verify` checks that every listed file is back, byte-identical, and that no encrypted file
//!   or note is left;
//! * `--undo` removes the generated, encrypted and note files (only marked or listed ones) and the
//!   manifest.
//!
//! Like every simulator it needs `--i-am-in-a-vm` and an existing test directory; it never opens
//! a path outside that directory and never follows links (`symlink_metadata` checks, create-new).

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use sha2::{Digest, Sha256};

use crate::{MARKER, is_marked, validate_dir, write_marked};

/// Manifest file name.
pub const MANIFEST: &str = "avsim-ransom.manifest";
/// Note file name.
pub const NOTE: &str = "README-AVSIM-RESTORE.txt";
/// Default extension of encrypted files.
pub const LOCKED_EXT: &str = "avsimlocked";
/// Trailer appended to every encrypted file (marks it as ours).
pub const TRAILER: &[u8] = b"AVSIM-RANSOM-TRAILER-v1";
/// Default number of generated files.
pub const DEFAULT_FILES: usize = 30;

/// The note text: it must look like a ransom note to the detector (own wording; harmless).
pub const NOTE_TEXT: &str = "!!! AV-SIM HARMLESS TEST NOTE !!!\n\nAll your files have been \
encrypted by the av-sim test simulator.\nTo get your files back you would need the private key \
(it was never stored, so only a backup can restore them).\nA real attacker would ask for a \
payment in Bitcoin and a contact through the Tor Browser.\nDo not rename the files.\n";

/// Parsed options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// Test directory.
    pub dir: PathBuf,
    /// `--prepare`.
    pub prepare: bool,
    /// `--verify`.
    pub verify: bool,
    /// `--undo`.
    pub undo: bool,
    /// `--files N` (prepare).
    pub files: usize,
    /// `--pace-ms`.
    pub pace_ms: u64,
    /// `--slow-secs`.
    pub slow_secs: u64,
    /// `--base64`.
    pub base64: bool,
    /// `--random-ext`.
    pub random_ext: bool,
    /// `--appdata`.
    pub appdata: bool,
    /// `--note` is the default; `--no-note` turns it off.
    pub note: bool,
    /// `--children N`.
    pub children: usize,
    /// Internal: `--child I` (index among the children).
    pub child: Option<usize>,
    /// `--wait-stdin`.
    pub wait_stdin: bool,
    /// `--limit N`: encrypt at most N files.
    pub limit: Option<usize>,
    /// `--memory-payload`.
    pub memory_payload: bool,
}

/// Usage of `ransom-sim`.
pub const USAGE: &str = "usage: av-sim ransom-sim --i-am-in-a-vm --dir <TEST-DIR> \
[--prepare [--files N] [--appdata] | --verify | --undo | [--pace-ms MS] [--slow-secs S] [--base64] \
[--random-ext] [--appdata] [--no-note] [--children N] [--wait-stdin] [--limit N] \
[--memory-payload]]";

fn num(it: &mut impl Iterator<Item = String>, name: &str) -> Result<u64, String> {
    it.next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("{name} needs a number"))
}

/// Parses the arguments after `ransom-sim`.
///
/// # Errors
/// A usage message.
pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Options, String> {
    let mut o = Options {
        files: DEFAULT_FILES,
        note: true,
        ..Options::default()
    };
    let mut vm = false;
    let mut dir = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--i-am-in-a-vm" => vm = true,
            "--dir" => dir = it.next().filter(|d| !d.is_empty()).map(PathBuf::from),
            "--prepare" => o.prepare = true,
            "--verify" => o.verify = true,
            "--undo" => o.undo = true,
            "--files" => o.files = usize::try_from(num(&mut it, "--files")?).unwrap_or(0),
            "--pace-ms" => o.pace_ms = num(&mut it, "--pace-ms")?,
            "--slow-secs" => o.slow_secs = num(&mut it, "--slow-secs")?,
            "--base64" => o.base64 = true,
            "--random-ext" => o.random_ext = true,
            "--appdata" => o.appdata = true,
            "--no-note" => o.note = false,
            "--children" => o.children = usize::try_from(num(&mut it, "--children")?).unwrap_or(0),
            "--child" => o.child = Some(usize::try_from(num(&mut it, "--child")?).unwrap_or(0)),
            "--wait-stdin" => o.wait_stdin = true,
            "--limit" => o.limit = Some(usize::try_from(num(&mut it, "--limit")?).unwrap_or(0)),
            "--memory-payload" => o.memory_payload = true,
            other => return Err(format!("unknown option {other}")),
        }
    }
    if !vm {
        return Err("refusing to run without --i-am-in-a-vm".to_owned());
    }
    o.dir = dir.ok_or_else(|| "refusing to run without --dir <test directory>".to_owned())?;
    if !(1..=1000).contains(&o.files) {
        return Err("--files must be 1..=1000".to_owned());
    }
    if o.children > 16 {
        return Err("--children must be at most 16".to_owned());
    }
    if [o.prepare, o.verify, o.undo].iter().filter(|b| **b).count() > 1 {
        return Err("--prepare, --verify and --undo exclude each other".to_owned());
    }
    Ok(o)
}

/// The directory the files live in (`--appdata`: a nested application-data folder).
fn work_dir(dir: &Path, appdata: bool) -> PathBuf {
    if appdata {
        dir.join("AppData").join("Roaming").join("avsim")
    } else {
        dir.to_path_buf()
    }
}

fn sha_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Deterministic test content for file `i` (typed header + body).
#[must_use]
pub fn content(i: usize) -> (String, Vec<u8>) {
    let kinds: [(&str, &[u8]); 6] = [
        ("pdf", b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n"),
        ("docx", b"PK\x03\x04\x14\x00\x06\x00"),
        ("png", b"\x89PNG\r\n\x1A\n\x00\x00\x00\rIHDR"),
        ("jpg", b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00"),
        ("txt", b""),
        ("csv", b"id,name,amount\n"),
    ];
    let (ext, head) = kinds
        .get(i.checked_rem(kinds.len()).unwrap_or(0))
        .copied()
        .unwrap_or(("txt", b""));
    let mut body = head.to_vec();
    let size = 4096usize.saturating_add(i.saturating_mul(1777) % 60_000);
    let mut seed = u64::try_from(i)
        .unwrap_or(0)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        | 1;
    let words = [
        "quarterly",
        "report",
        "invoice",
        "customer",
        "meeting",
        "budget",
        "project",
        "holiday",
        "photo",
        "contract",
    ];
    while body.len() < size {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let w = words
            .get(usize::try_from(seed % 10).unwrap_or(0))
            .copied()
            .unwrap_or("x");
        if matches!(ext, "png" | "jpg" | "docx") {
            // Binary-ish formats: compressed-looking bytes after the header.
            body.extend_from_slice(&seed.to_le_bytes());
        } else {
            body.extend_from_slice(w.as_bytes());
            body.push(if seed % 7 == 0 { b'\n' } else { b' ' });
        }
    }
    body.truncate(size);
    (format!("avsim-doc-{i:03}.{ext}"), body)
}

/// One manifest entry: (relative name, sha256 hex, size).
type Entry = (String, String, u64);

fn read_manifest(dir: &Path) -> Result<(bool, Vec<Entry>), String> {
    let path = dir.join(MANIFEST);
    if !is_marked(&path) {
        return Err(format!(
            "{} missing or not an av-sim file; run --prepare",
            path.display()
        ));
    }
    let mut text = String::new();
    fs::File::open(&path)
        .and_then(|f| f.take(1024 * 1024).read_to_string(&mut text))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut appdata = false;
    let mut entries = Vec::new();
    for line in text.lines().skip(1) {
        if line == "appdata" {
            appdata = true;
            continue;
        }
        let mut parts = line.split('\t');
        let (Some(name), Some(sha), Some(size)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if name.contains(['/', '\\']) || name.starts_with('.') {
            return Err(format!("manifest entry {name:?} is not a plain file name"));
        }
        entries.push((name.to_owned(), sha.to_owned(), size.parse().unwrap_or(0)));
    }
    Ok((appdata, entries))
}

/// Writes `data` to a new file (create-new: never overwrites, never follows a link).
fn create_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// `--prepare`.
///
/// # Errors
/// I/O errors; refuses existing foreign files.
pub fn prepare(o: &Options) -> Result<String, String> {
    let dir = validate_dir(&o.dir)?;
    let work = work_dir(&dir, o.appdata);
    fs::create_dir_all(&work).map_err(|e| format!("{}: {e}", work.display()))?;
    let mut manifest = String::from(if o.appdata { "appdata\n" } else { "" });
    for i in 0..o.files {
        let (name, data) = content(i);
        create_new(&work.join(&name), &data).map_err(|e| format!("{name}: {e}"))?;
        let _ = writeln!(manifest, "{name}\t{}\t{}", sha_hex(&data), data.len());
    }
    write_marked(&dir.join(MANIFEST), &manifest).map_err(|e| e.to_string())?;
    Ok(format!(
        "ransom-sim --prepare: {} test files in {}",
        o.files,
        work.display()
    ))
}

fn random_ext() -> String {
    let mut b = [0u8; 5];
    let _ = getrandom::fill(&mut b);
    b.iter()
        .map(|x| char::from(b'a'.saturating_add(x % 26)))
        .collect()
}

fn base64(bytes: &[u8]) -> Vec<u8> {
    crate::base64(bytes).into_bytes()
}

/// Encrypts one file in place and renames it; returns the new path.
fn encrypt_one(cipher: &Aes256Gcm, path: &Path, o: &Options) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{} is not a regular file; refusing",
            path.display()
        ));
    }
    let plain = fs::read(path).map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
    let sealed = cipher
        .encrypt(Nonce::from_slice(&nonce), plain.as_slice())
        .map_err(|_| "encryption failed".to_owned())?;
    let mut out = if o.base64 { base64(&sealed) } else { sealed };
    out.extend_from_slice(&nonce);
    out.extend_from_slice(TRAILER);
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).truncate(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_FLAG_WRITE_THROUGH: the write is an IRP the ETW file sensor sees.
            opts.custom_flags(0x8000_0000);
        }
        let mut f = opts
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        f.write_all(&out).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    let ext = if o.random_ext {
        random_ext()
    } else {
        LOCKED_EXT.to_owned()
    };
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(&ext);
    let to = PathBuf::from(name);
    if fs::symlink_metadata(&to).is_ok() {
        return Err(format!("{} exists; refusing to overwrite", to.display()));
    }
    fs::rename(path, &to).map_err(|e| e.to_string())?;
    Ok(to)
}

/// The default run: encrypt the listed files (or this child's share of them).
///
/// # Errors
/// A message on any refusal or I/O error.
pub fn encrypt(o: &Options) -> Result<String, String> {
    let dir = validate_dir(&o.dir)?;
    let (appdata, entries) = read_manifest(&dir)?;
    let work = work_dir(&dir, appdata || o.appdata);
    if o.children > 0 && o.child.is_none() {
        return spawn_children(o);
    }
    if o.wait_stdin {
        println!("ready pid={}", std::process::id());
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
    }
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| e.to_string())?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "key".to_owned())?;
    key.fill(0);
    let mine: Vec<&Entry> = entries
        .iter()
        .enumerate()
        .filter(|(i, _)| match (o.child, o.children) {
            (Some(c), n) if n > 0 => i.checked_rem(n) == Some(c),
            _ => true,
        })
        .map(|(_, e)| e)
        .take(o.limit.unwrap_or(usize::MAX))
        .collect();
    let mut done = 0usize;
    for (n, (name, sha, _)) in mine.iter().enumerate() {
        let path = work.join(name);
        let data = fs::read(&path).map_err(|e| format!("{name}: {e}"))?;
        if sha_hex(&data) != *sha {
            return Err(format!("{name} is not the file av-sim generated; refusing"));
        }
        encrypt_one(&cipher, &path, o)?;
        done = done.saturating_add(1);
        if n == 0 && o.note && o.child.unwrap_or(0) == 0 {
            let note = work.join(NOTE);
            if fs::symlink_metadata(&note).is_err() {
                let mut text = String::from_utf8_lossy(MARKER).into_owned();
                text.push_str(NOTE_TEXT);
                create_new(&note, text.as_bytes()).map_err(|e| format!("note: {e}"))?;
            }
        }
        if o.slow_secs > 0 {
            std::thread::sleep(Duration::from_secs(o.slow_secs));
        } else if o.pace_ms > 0 {
            std::thread::sleep(Duration::from_millis(o.pace_ms));
        }
    }
    Ok(format!("ransom-sim: encrypted {done} test files"))
}

fn spawn_children(o: &Options) -> Result<String, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut kids = Vec::new();
    for c in 0..o.children {
        let mut cmd = std::process::Command::new(&me);
        cmd.args(["ransom-sim", "--i-am-in-a-vm", "--dir"])
            .arg(&o.dir)
            .args([
                "--child",
                &c.to_string(),
                "--children",
                &o.children.to_string(),
            ]);
        if o.pace_ms > 0 {
            cmd.args(["--pace-ms", &o.pace_ms.to_string()]);
        }
        if o.base64 {
            cmd.arg("--base64");
        }
        if o.random_ext {
            cmd.arg("--random-ext");
        }
        if !o.note {
            cmd.arg("--no-note");
        }
        kids.push(cmd.spawn().map_err(|e| e.to_string())?);
    }
    if o.wait_stdin {
        println!("ready pid={}", std::process::id());
        let _ = io::stdout().flush();
    }
    let mut failed = 0usize;
    for mut k in kids {
        if !k.wait().is_ok_and(|s| s.success()) {
            failed = failed.saturating_add(1);
        }
    }
    if failed > 0 {
        return Err(format!("{failed} child(ren) failed or were stopped"));
    }
    Ok(format!(
        "ransom-sim: {} children encrypted their files",
        o.children
    ))
}

fn trailer_marked(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() < TRAILER.len() as u64 {
        return false;
    }
    fs::read(path).is_ok_and(|d| d.ends_with(TRAILER))
}

/// Encrypted leftovers (trailer-marked files) in the work directory.
fn leftovers(work: &Path) -> Vec<PathBuf> {
    fs::read_dir(work)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| trailer_marked(p))
                .collect()
        })
        .unwrap_or_default()
}

/// `--verify`: every listed file is back byte-identically; no encrypted file or note remains.
///
/// # Errors
/// A report of everything that is not restored.
pub fn verify(o: &Options) -> Result<String, String> {
    let dir = validate_dir(&o.dir)?;
    let (appdata, entries) = read_manifest(&dir)?;
    let work = work_dir(&dir, appdata);
    let mut problems = Vec::new();
    for (name, sha, _) in &entries {
        match fs::read(work.join(name)) {
            Ok(d) if sha_hex(&d) == *sha => {}
            // The size says what was left behind: 0 bytes is a file emptied and never
            // written, anything else is foreign content.
            Ok(d) => problems.push(format!("{name}: content differs ({} bytes)", d.len())),
            Err(e) => problems.push(format!("{name}: {e}")),
        }
    }
    for p in leftovers(&work) {
        problems.push(format!("encrypted file left: {}", p.display()));
    }
    if fs::symlink_metadata(work.join(NOTE)).is_ok() {
        problems.push("ransom note left".to_owned());
    }
    if problems.is_empty() {
        Ok(format!(
            "ransom-sim --verify: all {} files restored byte-identically",
            entries.len()
        ))
    } else {
        Err(format!("ransom-sim --verify: {}", problems.join("; ")))
    }
}

/// `--undo`: removes listed, encrypted and note files and the manifest.
///
/// # Errors
/// I/O errors.
pub fn undo(o: &Options) -> Result<String, String> {
    let dir = validate_dir(&o.dir)?;
    let Ok((appdata, entries)) = read_manifest(&dir) else {
        return Ok("ransom-sim --undo: no manifest; nothing to undo".to_owned());
    };
    let work = work_dir(&dir, appdata);
    let mut removed = 0usize;
    for (name, sha, _) in &entries {
        let p = work.join(name);
        if fs::read(&p).is_ok_and(|d| sha_hex(&d) == *sha) {
            fs::remove_file(&p).map_err(|e| e.to_string())?;
            removed = removed.saturating_add(1);
        }
    }
    for p in leftovers(&work) {
        fs::remove_file(&p).map_err(|e| e.to_string())?;
        removed = removed.saturating_add(1);
    }
    let note = work.join(NOTE);
    if is_marked(&note) {
        fs::remove_file(&note).map_err(|e| e.to_string())?;
        removed = removed.saturating_add(1);
    }
    fs::remove_file(dir.join(MANIFEST)).map_err(|e| e.to_string())?;
    if appdata {
        for d in [
            work.clone(),
            dir.join("AppData").join("Roaming"),
            dir.join("AppData"),
        ] {
            let _ = fs::remove_dir(d);
        }
    }
    Ok(format!("ransom-sim --undo: removed {removed} files"))
}

/// Runs `ransom-sim`.
///
/// # Errors
/// A message.
pub fn run(o: &Options) -> Result<String, String> {
    if o.prepare {
        prepare(o)
    } else if o.verify {
        verify(o)
    } else if o.undo {
        undo(o)
    } else if o.memory_payload {
        // The test string exists in memory only while the run lasts; it is never executed.
        let mut payload = vec![0u8; crate::mem::BUFFER_LEN];
        crate::mem::decrypt_into(&mut payload);
        let result = encrypt(o);
        std::hint::black_box(&payload);
        payload.fill(0);
        std::hint::black_box(&payload);
        result
    } else {
        encrypt(o)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    fn opts(dir: &Path, extra: &[&str]) -> Options {
        let mut a = vec!["--i-am-in-a-vm", "--dir", dir.to_str().unwrap()];
        a.extend_from_slice(extra);
        parse_args(args(&a)).unwrap()
    }

    #[test]
    fn memory_payload_option() {
        let t = tempfile::tempdir().unwrap();
        assert!(opts(t.path(), &["--memory-payload"]).memory_payload);
        assert!(!opts(t.path(), &[]).memory_payload);
    }

    #[test]
    fn arguments() {
        assert!(
            parse_args(args(&["--dir", "x"]))
                .unwrap_err()
                .contains("--i-am-in-a-vm")
        );
        assert!(
            parse_args(args(&["--i-am-in-a-vm"]))
                .unwrap_err()
                .contains("--dir")
        );
        assert!(
            parse_args(args(&[
                "--i-am-in-a-vm",
                "--dir",
                "x",
                "--prepare",
                "--undo"
            ]))
            .is_err()
        );
        assert!(parse_args(args(&["--i-am-in-a-vm", "--dir", "x", "--files", "0"])).is_err());
        assert!(parse_args(args(&["--i-am-in-a-vm", "--dir", "x", "--bogus"])).is_err());
        let o = parse_args(args(&[
            "--i-am-in-a-vm",
            "--dir",
            "x",
            "--pace-ms",
            "50",
            "--base64",
        ]))
        .unwrap();
        assert_eq!(
            (o.pace_ms, o.base64, o.note, o.files),
            (50, true, true, DEFAULT_FILES)
        );
    }

    #[test]
    fn prepare_encrypt_verify_undo() {
        let t = tempfile::tempdir().unwrap();
        let foreign = t.path().join("keep.txt");
        fs::write(&foreign, b"mine").unwrap();
        prepare(&opts(t.path(), &["--prepare", "--files", "8"])).unwrap();
        verify(&opts(t.path(), &["--verify"])).unwrap();
        // A second prepare refuses to overwrite.
        assert!(prepare(&opts(t.path(), &["--prepare", "--files", "8"])).is_err());
        encrypt(&opts(t.path(), &["--base64", "--random-ext"])).unwrap();
        let err = verify(&opts(t.path(), &["--verify"])).unwrap_err();
        assert!(
            err.contains("encrypted file left") && err.contains("note left"),
            "{err}"
        );
        assert_eq!(leftovers(t.path()).len(), 8);
        let note = fs::read_to_string(t.path().join(NOTE)).unwrap();
        assert!(note.contains("encrypted"));
        // The key is gone: undo can only remove, never decrypt.
        undo(&opts(t.path(), &["--undo"])).unwrap();
        let left: Vec<_> = fs::read_dir(t.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(left, vec![foreign.clone()]);
        assert_eq!(fs::read(&foreign).unwrap(), b"mine");
    }

    #[test]
    fn encrypt_refuses_files_it_did_not_generate() {
        let t = tempfile::tempdir().unwrap();
        prepare(&opts(t.path(), &["--prepare", "--files", "2"])).unwrap();
        let (name, _) = content(0);
        fs::write(t.path().join(&name), b"user replaced this").unwrap();
        assert!(
            encrypt(&opts(t.path(), &[]))
                .unwrap_err()
                .contains("not the file")
        );
        assert_eq!(
            fs::read(t.path().join(&name)).unwrap(),
            b"user replaced this"
        );
    }

    #[test]
    fn content_is_typed_and_deterministic() {
        let (n0, d0) = content(0);
        assert!(n0.ends_with(".pdf") && d0.starts_with(b"%PDF-"));
        let (n1, d1) = content(1);
        assert!(n1.ends_with(".docx") && d1.starts_with(b"PK\x03\x04"));
        assert_eq!(content(7), content(7));
    }
}
