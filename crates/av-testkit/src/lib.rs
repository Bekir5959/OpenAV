// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Test-only helpers. **Never shipped** and never called from production code.
//!
//! - The EICAR string is never stored in one piece in the repository; it is assembled at run
//!   time (so Defender and repository scanners do not quarantine test sources).
//! - Archive builders work in memory; nothing is written to disk unless the caller does it.
//! - [`authenticode`] builds minimal PEs with synthetic (cryptographically meaningless)
//!   Authenticode signatures for chosen signer certificates (D-64).
//! - [`emu`] builds synthetic write → execute stubs (raw code and minimal PEs) for the emulator
//!   tests; they are only ever emulated (D-109).
//! - [`disk`] builds synthetic disk images (protective MBR + GPT, legacy MBR, FAT12/16/32 ESPs,
//!   NTFS-like boot sectors) for the boot-record tests (Phase 8 WP F).
//! - [`ntfs`] builds synthetic NTFS volume images (boot sector, `$MFT`, `$Bitmap`, live and
//!   deleted records) for the undelete tests of the recovery assistant (Phase 8 WP E).
//! - [`icons`] draws synthetic icons (no third-party icon files, ever), encodes them as DIB and
//!   PNG `RT_ICON` data and builds PEs with a `.rsrc` section (H-8, D-76..D-78).
//! - [`mock_http`] is a loopback HTTP/1.1 server that records requests: the mock CAPE and LLM
//!   servers of the Phase 11 tests (D-180).
//! - [`net`] builds TLS ClientHellos, DNS messages, IP/TCP/UDP frames and pcap / pcapng files
//!   for the network sub-phase tests; no captured traffic is stored anywhere.
//!
//! Panics are allowed (test code): failures surface immediately via `expect`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

pub mod authenticode;
pub mod disk;
pub mod emu;
pub mod icons;
pub mod mock_http;
pub mod net;
pub mod ntfs;

use std::io::{Cursor, Write};

/// The standard 68-byte EICAR test string.
#[must_use]
pub fn eicar() -> Vec<u8> {
    let a = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$";
    let b = "EICAR-STANDARD-";
    let c = "ANTIVIRUS-TEST-FILE!$H+H*";
    let mut v = Vec::with_capacity(68);
    v.extend_from_slice(a.as_bytes());
    v.extend_from_slice(b.as_bytes());
    v.extend_from_slice(c.as_bytes());
    debug_assert_eq!(v.len(), 68);
    v
}

/// Most directory levels above a test binary that are searched for a built program: the
/// profile directory is the second one in Cargo's classic layout
/// (`target/<profile>/deps/<test>`) and the fifth one in the per-package build directory
/// layout of newer toolchains (`target/<profile>/build/<package>/<hash>/<dir>/<test>`).
pub const BUILT_SEARCH_DEPTH: usize = 5;

/// Finds `relative` (a file below the profile directory, e.g. `av-worker` or
/// `examples/upx_target`) from the path of a test binary: the nearest of the
/// [`BUILT_SEARCH_DEPTH`] directories above `exe` that holds it.
///
/// # Errors
/// Every path that was tried, when none of them is a file.
pub fn find_built(
    exe: &std::path::Path,
    relative: &str,
) -> Result<std::path::PathBuf, Vec<std::path::PathBuf>> {
    let tried: Vec<std::path::PathBuf> = exe
        .ancestors()
        .skip(1)
        .take(BUILT_SEARCH_DEPTH)
        .map(|dir| dir.join(relative))
        .collect();
    match tried.iter().find(|path| path.is_file()) {
        Some(path) => Ok(path.clone()),
        None => Err(tried),
    }
}

/// Path of the program `name` that Cargo built for the profile of the running test binary
/// (`target/<profile>/<name>`, see [`find_built`]). `cargo test --workspace` builds every
/// program of the workspace. A missing program **fails** the test; it is never skipped.
#[must_use]
pub fn built_program(name: &str) -> std::path::PathBuf {
    let exe = std::env::current_exe().expect("path of the test binary");
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    find_built(&exe, &file).unwrap_or_else(|tried| {
        panic!(
            "the program {file} is missing (looked for {tried:?}): build it with \
             `cargo build -p {name}` (`cargo test --workspace` does)"
        )
    })
}

/// Path of the built `av-rar-worker` program for tests (D-80), see [`built_program`].
/// `cargo test --workspace` builds it (the worker crate has integration tests). A missing
/// program **fails** the test; it is never skipped.
#[must_use]
pub fn rar_worker_program() -> std::path::PathBuf {
    built_program("av-rar-worker")
}

/// In-memory ZIP (deflate).
#[must_use]
pub fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    zip_inner(entries, zip::CompressionMethod::Deflated)
}

/// In-memory ZIP (stored, uncompressed).
#[must_use]
pub fn zip_stored(entries: &[(&str, &[u8])]) -> Vec<u8> {
    zip_inner(entries, zip::CompressionMethod::Stored)
}

fn zip_inner(entries: &[(&str, &[u8])], method: zip::CompressionMethod) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default().compression_method(method);
    for (name, data) in entries {
        w.start_file(*name, opts).expect("zip start_file");
        w.write_all(data).expect("zip write");
    }
    w.finish().expect("zip finish").into_inner()
}

/// Nested ZIP: wrapped `levels` times, with `name`/`data` innermost.
#[must_use]
pub fn nested_zip(name: &str, data: &[u8], levels: usize) -> Vec<u8> {
    let mut cur = zip(&[(name, data)]);
    for i in 1..levels {
        let inner = format!("level{i}.zip");
        cur = zip(&[(inner.as_str(), cur.as_slice())]);
    }
    cur
}

/// In-memory 7z (LZMA2). Encrypted with AES-256 if `password` is given.
#[must_use]
pub fn sevenz(entries: &[(&str, &[u8])], password: Option<&str>) -> Vec<u8> {
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
    let mut w = ArchiveWriter::new(Cursor::new(Vec::new())).expect("7z writer");
    if let Some(p) = password {
        w.set_content_methods(vec![
            sevenz_rust2::encoder_options::AesEncoderOptions::new(p.into()).into(),
            sevenz_rust2::EncoderMethod::LZMA2.into(),
        ]);
    }
    for (name, data) in entries {
        let entry = ArchiveEntry::new_file(name);
        w.push_archive_entry(entry, Some(Cursor::new(data.to_vec())))
            .expect("7z push");
    }
    w.finish().expect("7z finish").into_inner()
}

/// In-memory tar.
#[must_use]
pub fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, name, *data).expect("tar append");
    }
    b.into_inner().expect("tar finish")
}

/// In-memory gzip.
#[must_use]
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).expect("gzip write");
    e.finish().expect("gzip finish")
}

/// Single-entry RAR5 archive with a stored (uncompressed) entry.
///
/// Built by hand from the documented RAR5 format; no UnRAR code is used. Test-only and never
/// shipped (respecting the spirit of the UnRAR license's "no RAR-compatible archiver" clause).
#[must_use]
pub fn rar5_stored(name: &str, payload: &[u8]) -> Vec<u8> {
    rar5(&[Rar5Entry::file(name, payload)])
}

/// One entry of a hand-built RAR5 archive (see [`rar5`]).
#[derive(Debug, Clone, Copy)]
pub struct Rar5Entry<'a> {
    /// Entry name (UTF-8, `/` separators).
    pub name: &'a str,
    /// Stored (uncompressed) data. Ignored for directories.
    pub payload: &'a [u8],
    /// Directory entry (no data).
    pub directory: bool,
    /// Adds a file-encryption record. The data is *not* actually encrypted; the entry is only
    /// marked as password-protected, which is all a scanner without the password can see.
    pub encrypted: bool,
    /// Dictionary size as `128 KiB << dict_log` (0..=15). Irrelevant for stored data, but
    /// readers still see the declared size.
    pub dict_log: u8,
    /// Stores a wrong CRC32 for the data (a "damaged" entry); the data itself is intact.
    pub bad_crc: bool,
    /// Marks the entry as continuing in the next volume (header flag only; nothing follows).
    pub split_after: bool,
}

impl<'a> Rar5Entry<'a> {
    /// A plain stored file.
    #[must_use]
    pub fn file(name: &'a str, payload: &'a [u8]) -> Self {
        Self {
            name,
            payload,
            directory: false,
            encrypted: false,
            dict_log: 0,
            bad_crc: false,
            split_after: false,
        }
    }

    /// A stored file whose header carries a wrong CRC32.
    #[must_use]
    pub fn file_bad_crc(name: &'a str, payload: &'a [u8]) -> Self {
        Self {
            bad_crc: true,
            ..Self::file(name, payload)
        }
    }

    /// A directory entry.
    #[must_use]
    pub fn dir(name: &'a str) -> Self {
        Self {
            directory: true,
            ..Self::file(name, &[])
        }
    }
}

/// Non-solid RAR5 archive with stored entries, built by hand from the documented format (no
/// UnRAR code; test-only, see [`rar5_stored`]).
#[must_use]
pub fn rar5(entries: &[Rar5Entry<'_>]) -> Vec<u8> {
    rar5_with_archive_flags(entries, 0)
}

/// Like [`rar5`], but the main header declares the archive to be the first volume of a
/// multi-volume set (archive flag `0x0001`). No further volume is produced.
#[must_use]
pub fn rar5_volume(entries: &[Rar5Entry<'_>]) -> Vec<u8> {
    rar5_with_archive_flags(entries, 0x0001)
}

fn rar5_with_archive_flags(entries: &[Rar5Entry<'_>], archive_flags: u64) -> Vec<u8> {
    fn vint(mut v: u64, o: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                o.push(b);
                break;
            }
            o.push(b | 0x80);
        }
    }
    fn block(body: &[u8], out: &mut Vec<u8>) {
        let mut h = Vec::new();
        vint(body.len() as u64, &mut h);
        h.extend_from_slice(body);
        out.extend_from_slice(&crc32(&h).to_le_bytes());
        out.extend_from_slice(&h);
    }
    let mut out = vec![0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00];
    // Main header: type 1, header flags 0, archive flags.
    let mut b = Vec::new();
    vint(1, &mut b);
    vint(0, &mut b);
    vint(archive_flags, &mut b);
    block(&b, &mut out);
    for e in entries {
        let payload: &[u8] = if e.directory { &[] } else { e.payload };
        // Optional extra area: file encryption record (type 1): AES-256, no flags, KDF count,
        // 16-byte salt, 16-byte IV.
        let mut extra = Vec::new();
        if e.encrypted {
            let mut record = Vec::new();
            vint(1, &mut record); // record type: file encryption
            vint(0, &mut record); // version: AES-256
            vint(0, &mut record); // flags: no password check value
            record.push(15); // log2 of the KDF iteration count
            record.extend_from_slice(&[0x11; 16]); // salt
            record.extend_from_slice(&[0x22; 16]); // IV
            vint(record.len() as u64, &mut extra);
            extra.extend_from_slice(&record);
        }
        // File header: type 2, header flags 0x02 (data area) | 0x01 (extra area) | 0x10 (data
        // continues in the next volume).
        let mut b = Vec::new();
        vint(2, &mut b);
        let split = if e.split_after { 0x10 } else { 0 };
        vint(split | if extra.is_empty() { 0x02 } else { 0x03 }, &mut b);
        if !extra.is_empty() {
            vint(extra.len() as u64, &mut b);
        }
        vint(payload.len() as u64, &mut b);
        vint(0x04 | u64::from(e.directory), &mut b); // file flags: CRC32 present, directory
        vint(payload.len() as u64, &mut b); // unpacked size
        vint(if e.directory { 0x10 } else { 0x20 }, &mut b); // attributes
        let crc = crc32(payload) ^ if e.bad_crc { 0x5a5a_5a5a } else { 0 };
        b.extend_from_slice(&crc.to_le_bytes());
        vint(u64::from(e.dict_log & 0x0f) << 10, &mut b); // compression info: stored
        vint(0, &mut b); // host OS: Windows
        vint(e.name.len() as u64, &mut b);
        b.extend_from_slice(e.name.as_bytes());
        b.extend_from_slice(&extra);
        block(&b, &mut out);
        out.extend_from_slice(payload);
    }
    // End of archive: type 5.
    let mut b = Vec::new();
    vint(5, &mut b);
    vint(0, &mut b);
    vint(0, &mut b);
    block(&b, &mut out);
    out
}

/// CRC-32 (IEEE).
#[must_use]
pub fn crc32(d: &[u8]) -> u32 {
    let mut c = !0u32;
    for &byte in d {
        c ^= u32::from(byte);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// Bomb-like high-ratio ZIP: `size` zero bytes, deflate.
#[must_use]
pub fn zip_zeros(name: &str, size: usize) -> Vec<u8> {
    zip(&[(name, &vec![0u8; size])])
}

/// ZIP whose entries are AES-256 encrypted with `password` (WinZip AE-2).
#[must_use]
pub fn zip_encrypted(entries: &[(&str, &[u8])], password: &str) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .with_aes_encryption(zip::AesMode::Aes256, password);
    for (name, data) in entries {
        w.start_file(*name, opts).expect("zip start_file");
        w.write_all(data).expect("zip write");
    }
    w.finish().expect("zip finish").into_inner()
}

/// ZIP with explicit directory entries followed by file entries.
#[must_use]
pub fn zip_with_dirs(dirs: &[&str], entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    for dir in dirs {
        w.add_directory(*dir, opts).expect("zip add_directory");
    }
    for (name, data) in entries {
        w.start_file(*name, opts).expect("zip start_file");
        w.write_all(data).expect("zip write");
    }
    w.finish().expect("zip finish").into_inner()
}

/// ZIP with `count` tiny entries (`f0`, `f1`, …): entry-flood fixture.
#[must_use]
pub fn zip_many(count: usize) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for i in 0..count {
        w.start_file(format!("f{i}"), opts).expect("zip start_file");
        w.write_all(b"x").expect("zip write");
    }
    w.finish().expect("zip finish").into_inner()
}

/// ZIP in which `copies` extra entries (`copy0`, `copy1`, …) point at the compressed data of
/// the first entry (overlapping-file bomb layout).
#[must_use]
pub fn zip_overlapping(name: &str, data: &[u8], copies: usize) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    w.start_file(name, opts).expect("zip start_file");
    w.write_all(data).expect("zip write");
    for i in 0..copies {
        w.shallow_copy_file(name, &format!("copy{i}"))
            .expect("zip shallow copy");
    }
    w.finish().expect("zip finish").into_inner()
}

/// Single-entry deflate ZIP whose headers declare `declared` as the uncompressed size while the
/// stream really unpacks to `data` ("lying size").
#[must_use]
pub fn zip_lying_size(name: &str, data: &[u8], declared: u32) -> Vec<u8> {
    let mut z = zip(&[(name, data)]);
    let patch = |z: &mut Vec<u8>, sig: &[u8; 4], offset: usize| {
        let pos = z
            .windows(4)
            .position(|w| w == sig)
            .expect("zip header signature");
        z[pos + offset..pos + offset + 4].copy_from_slice(&declared.to_le_bytes());
    };
    patch(&mut z, b"PK\x03\x04", 22); // local file header: uncompressed size
    patch(&mut z, b"PK\x01\x02", 24); // central directory header: uncompressed size
    z
}

/// Multi-member gzip: every part is compressed as its own member and the members are
/// concatenated (decompresses to the concatenation of the parts).
#[must_use]
pub fn gzip_multi(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|part| gzip(part)).collect()
}

/// Gzip with a file name in its header.
#[must_use]
pub fn gzip_named(name: &str, data: &[u8]) -> Vec<u8> {
    let mut e = flate2::GzBuilder::new()
        .filename(name)
        .write(Vec::new(), flate2::Compression::default());
    e.write_all(data).expect("gzip write");
    e.finish().expect("gzip finish")
}

/// `.tar.gz`: a tar of `entries`, gzip-compressed.
#[must_use]
pub fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    gzip(&tar(entries))
}

/// Tar with directory entries followed by file entries.
#[must_use]
pub fn tar_with_dirs(dirs: &[&str], entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for dir in dirs {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_size(0);
        h.set_mode(0o755);
        h.set_cksum();
        b.append_data(&mut h, dir, std::io::empty())
            .expect("tar append dir");
    }
    for (name, data) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, name, *data).expect("tar append");
    }
    b.into_inner().expect("tar finish")
}

/// Tar whose entry names are written verbatim into the header (the `tar` builder refuses `..`
/// and absolute paths through its checked API).
#[must_use]
pub fn tar_raw_names(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in entries {
        let mut h = tar::Header::new_gnu();
        let field = &mut h.as_old_mut().name;
        assert!(name.len() < field.len(), "name too long for a raw header");
        field[..name.len()].copy_from_slice(name.as_bytes());
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append(&h, *data).expect("tar append");
    }
    b.into_inner().expect("tar finish")
}

/// 7z with directory entries followed by file entries (LZMA2, not encrypted).
#[must_use]
pub fn sevenz_with_dirs(dirs: &[&str], entries: &[(&str, &[u8])]) -> Vec<u8> {
    use sevenz_rust2::{ArchiveEntry, ArchiveWriter};
    let mut w = ArchiveWriter::new(Cursor::new(Vec::new())).expect("7z writer");
    for dir in dirs {
        w.push_archive_entry::<&[u8]>(ArchiveEntry::new_directory(dir), None)
            .expect("7z push dir");
    }
    for (name, data) in entries {
        w.push_archive_entry(
            ArchiveEntry::new_file(name),
            Some(Cursor::new(data.to_vec())),
        )
        .expect("7z push");
    }
    w.finish().expect("7z finish").into_inner()
}

/// File offset where [`pe`] puts the overlay (end of the single section's raw data).
pub const PE_OVERLAY_OFFSET: usize = 0x400;
/// File offset of the single section header of the images built here (`.text`; `VirtualSize`
/// at +8, `SizeOfRawData` at +16, `PointerToRawData` at +20).
pub const PE_SECTION_HEADER: usize = 0x148;
/// File offset of the section's raw data in the images built here.
pub const PE_SECTION_RAW: usize = 0x200;

/// A minimal, valid PE32+ console executable (headers + one low-entropy `.text` section, no
/// imports, never meant to run) with `overlay` appended after the section data.
#[must_use]
pub fn pe(overlay: &[u8]) -> Vec<u8> {
    pe_signed(overlay, None, &[]).0
}

/// Like [`pe`], but the `.text` section holds `section` (its `VirtualSize` is
/// `section.len()`, its raw data is zero-padded to the 512-byte file alignment); `overlay`
/// follows the raw data. An empty `section` gives [`pe`]'s code section.
#[must_use]
pub fn pe_with_section(section: &[u8], overlay: &[u8]) -> Vec<u8> {
    build_pe(Some(section), overlay, None, &[]).0
}

/// Overwrites the `SizeOfRawData` field of the single section of an image built here.
pub fn pe_set_raw_size(image: &mut [u8], raw_size: u32) {
    let at = PE_SECTION_HEADER + 16;
    image[at..at + 4].copy_from_slice(&raw_size.to_le_bytes());
}

/// Points the security data directory of an image built here at `range`.
pub fn pe_set_cert_dir(image: &mut [u8], range: std::ops::Range<usize>) {
    let at = 0x44 + 20 + 112 + 4 * 8;
    image[at..at + 4].copy_from_slice(&u32::try_from(range.start).unwrap().to_le_bytes());
    image[at + 4..at + 8].copy_from_slice(&u32::try_from(range.len()).unwrap().to_le_bytes());
}

/// A DER `SEQUENCE` of exactly `total` bytes (minimal length encoding, `0x5A` filler content):
/// shaped like a PKCS#7 `SignedData` blob, but not a real signature.
#[must_use]
pub fn der_blob(total: usize) -> Vec<u8> {
    assert!(
        total >= 2,
        "a DER element has at least a tag and a length byte"
    );
    let header = |content: usize| match content {
        0..=127 => 2,
        128..=255 => 3,
        256..=65_535 => 4,
        _ => 5,
    };
    let content = (0..=total)
        .rev()
        .find(|&c| c + header(c) == total)
        .expect("no DER length encoding fits");
    let mut out = vec![0x30];
    match header(content) {
        2 => out.push(u8::try_from(content).unwrap()),
        3 => out.extend_from_slice(&[0x81, u8::try_from(content).unwrap()]),
        4 => {
            out.push(0x82);
            out.extend_from_slice(&u16::try_from(content).unwrap().to_be_bytes());
        }
        _ => {
            out.push(0x83);
            out.extend_from_slice(&u32::try_from(content).unwrap().to_be_bytes()[1..]);
        }
    }
    out.resize(total, 0x5A);
    out
}

/// One `WIN_CERTIFICATE` entry (revision 2.0, `WIN_CERT_TYPE_PKCS_SIGNED_DATA`): `dwLength` =
/// 8 + `body.len()`, zero-padded to the next multiple of 8 bytes.
#[must_use]
pub fn win_certificate(body: &[u8]) -> Vec<u8> {
    let len = 8 + body.len();
    let mut out = u32::try_from(len).unwrap().to_le_bytes().to_vec();
    out.extend_from_slice(&[0x00, 0x02, 0x02, 0x00]);
    out.extend_from_slice(body);
    out.resize(len.next_multiple_of(8), 0);
    out
}

/// Like [`pe`], plus an optional fake but **well-formed** certificate table of `cert_len`
/// bytes (one [`win_certificate`] whose body is a [`der_blob`] filling it exactly; not a real
/// signature) after the overlay, and `after_cert` appended behind it. Returns the image and
/// the certificate table's file range (empty at the overlay end when there is none).
#[must_use]
pub fn pe_signed(
    overlay: &[u8],
    cert_len: Option<usize>,
    after_cert: &[u8],
) -> (Vec<u8>, std::ops::Range<usize>) {
    let table = cert_len.map(|len| {
        assert!(len >= 16 && len % 8 == 0, "certificate table length");
        win_certificate(&der_blob(len - 8))
    });
    build_pe(None, overlay, table.as_deref(), after_cert)
}

/// Like [`pe`], with the security data directory pointing at `table` (raw bytes, any content)
/// placed after the overlay and followed by `after_cert`. Returns the image and the table's
/// file range.
#[must_use]
pub fn pe_with_cert_table(
    overlay: &[u8],
    table: &[u8],
    after_cert: &[u8],
) -> (Vec<u8>, std::ops::Range<usize>) {
    build_pe(None, overlay, Some(table), after_cert)
}

fn build_pe(
    section: Option<&[u8]>,
    overlay: &[u8],
    table: Option<&[u8]>,
    after_cert: &[u8],
) -> (Vec<u8>, std::ops::Range<usize>) {
    fn put16(b: &mut [u8], at: usize, v: u16) {
        b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    let code = [0x55u8, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
    let text: Vec<u8> = match section {
        Some(bytes) if !bytes.is_empty() => bytes.to_vec(),
        _ => (0..0x200).map(|i| code[i % code.len()]).collect(),
    };
    let raw_size = text.len().next_multiple_of(0x200);
    let virtual_size = text.len();
    let mut out = vec![0u8; PE_SECTION_RAW];
    out[..2].copy_from_slice(b"MZ");
    put32(&mut out, 0x3c, 0x40);
    out[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    put16(&mut out, coff, 0x8664); // AMD64
    put16(&mut out, coff + 2, 1); // one section
    put16(&mut out, coff + 16, 240); // optional header size
    put16(&mut out, coff + 18, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    let opt = coff + 20;
    put16(&mut out, opt, 0x20b); // PE32+
    out[opt + 2] = 14; // linker version
    put32(&mut out, opt + 4, u32::try_from(raw_size).unwrap()); // SizeOfCode
    put32(&mut out, opt + 16, 0x1000); // AddressOfEntryPoint
    put32(&mut out, opt + 20, 0x1000); // BaseOfCode
    out[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
    put32(&mut out, opt + 32, 0x1000); // SectionAlignment
    put32(&mut out, opt + 36, 0x200); // FileAlignment
    put16(&mut out, opt + 40, 6); // OS version
    put16(&mut out, opt + 48, 6); // subsystem version
    let image_size = (0x1000 + virtual_size).next_multiple_of(0x1000);
    put32(&mut out, opt + 56, u32::try_from(image_size).unwrap()); // SizeOfImage
    put32(&mut out, opt + 60, 0x200); // SizeOfHeaders
    put16(&mut out, opt + 68, 3); // console subsystem
    put16(&mut out, opt + 70, 0x8160); // DllCharacteristics
    out[opt + 72..opt + 80].copy_from_slice(&0x10_0000u64.to_le_bytes()); // stack reserve
    out[opt + 80..opt + 88].copy_from_slice(&0x1000u64.to_le_bytes()); // stack commit
    out[opt + 88..opt + 96].copy_from_slice(&0x10_0000u64.to_le_bytes()); // heap reserve
    out[opt + 96..opt + 104].copy_from_slice(&0x1000u64.to_le_bytes()); // heap commit
    put32(&mut out, opt + 108, 16); // NumberOfRvaAndSizes
    let header = opt + 240;
    assert_eq!(header, PE_SECTION_HEADER);
    out[header..header + 5].copy_from_slice(b".text");
    put32(&mut out, header + 8, u32::try_from(virtual_size).unwrap()); // VirtualSize
    put32(&mut out, header + 12, 0x1000); // VirtualAddress
    put32(&mut out, header + 16, u32::try_from(raw_size).unwrap()); // SizeOfRawData
    put32(
        &mut out,
        header + 20,
        u32::try_from(PE_SECTION_RAW).unwrap(),
    ); // PointerToRawData
    put32(&mut out, header + 36, 0x6000_0020); // CODE | EXECUTE | READ
    out.extend_from_slice(&text);
    out.resize(PE_SECTION_RAW + raw_size, 0);
    out.extend_from_slice(overlay);
    let start = out.len();
    if let Some(table) = table {
        out.extend_from_slice(table);
        pe_set_cert_dir(&mut out, start..start + table.len());
    }
    let cert = start..out.len();
    out.extend_from_slice(after_cert);
    (out, cert)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scratch directory of one test, removed when dropped.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("av-testkit-{test}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self, relative: &str) -> std::path::PathBuf {
            let path = self.0.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"x").unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn built_programs_are_found_in_both_cargo_layouts() {
        let tmp = Scratch::new("layouts");
        let program = tmp.file("debug/av-worker");
        let example = tmp.file("debug/examples/upx_target");
        // Classic layout: target/<profile>/deps/<test>.
        let classic = tmp.file("debug/deps/relay-0123");
        assert_eq!(find_built(&classic, "av-worker"), Ok(program.clone()));
        assert_eq!(find_built(&classic, "examples/upx_target"), Ok(example));
        // Per-package build directories: target/<profile>/build/<package>/<hash>/<dir>/<test>.
        let nested = tmp.file("debug/build/av-agent/43c49c7eb71f30ad/out/relay-0123");
        assert_eq!(find_built(&nested, "av-worker"), Ok(program.clone()));
        // The nearest directory wins: a program of the test's own profile is never replaced
        // by one further up.
        tmp.file("av-worker");
        assert_eq!(find_built(&classic, "av-worker"), Ok(program));
    }

    #[test]
    fn a_missing_built_program_is_an_error_naming_every_path_tried() {
        let tmp = Scratch::new("missing");
        // Deep enough that every directory searched lies inside the scratch directory.
        let exe = tmp.file("x/y/z/debug/deps/relay-0123");
        let tried = find_built(&exe, "av-worker").unwrap_err();
        assert_eq!(tried.len(), BUILT_SEARCH_DEPTH);
        assert_eq!(tried[0], tmp.0.join("x/y/z/debug/deps/av-worker"));
        assert_eq!(tried[1], tmp.0.join("x/y/z/debug/av-worker"));
        // A directory with the program's name is not the program.
        std::fs::create_dir(tmp.0.join("x/y/z/debug/av-worker")).unwrap();
        assert!(find_built(&exe, "av-worker").is_err());
        // The search is bounded: a program further up than the deepest known layout is not
        // taken.
        let far = tmp.file("target/debug/a/b/c/d/e/f/relay-0123");
        tmp.file("target/debug/av-emu-worker");
        assert!(find_built(&far, "av-emu-worker").is_err());
    }

    #[test]
    #[should_panic(expected = "the program av-no-such-program")]
    fn a_missing_program_fails_the_test() {
        let _ = built_program("av-no-such-program");
    }

    #[test]
    fn pe_builder_layout() {
        let image = pe(b"tail");
        assert!(image.starts_with(b"MZ"));
        assert_eq!(&image[PE_OVERLAY_OFFSET..], b"tail");
        let (signed, cert) = pe_signed(b"o", Some(16), b"x");
        assert_eq!(cert, PE_OVERLAY_OFFSET + 1..PE_OVERLAY_OFFSET + 17);
        assert_eq!(signed.last(), Some(&b'x'));
    }

    #[test]
    fn der_blobs_and_certificate_entries_have_exact_sizes() {
        for total in [2usize, 3, 129, 131, 258, 260, 4088, 70_000] {
            let blob = der_blob(total);
            assert_eq!(blob.len(), total);
            assert_eq!(blob[0], 0x30);
        }
        assert_eq!(&der_blob(5)[..2], &[0x30, 3]);
        assert_eq!(&der_blob(131)[..3], &[0x30, 0x81, 128]);
        let entry = win_certificate(&der_blob(37));
        assert_eq!(entry.len(), 48, "padded to 8 bytes");
        assert_eq!(&entry[..4], &45u32.to_le_bytes());
        assert!(entry[45..].iter().all(|&b| b == 0));
        let (signed, cert) = pe_signed(b"", Some(4096), b"");
        assert_eq!(cert.len(), 4096);
        assert_eq!(&signed[cert.start..cert.start + 4], &4096u32.to_le_bytes());
        // A section of exactly the file alignment and one that is rounded up.
        assert_eq!(pe_with_section(&[1; 0x200], b"").len(), 0x400);
        assert_eq!(pe_with_section(&[1; 0x201], b"x").len(), 0x601);
    }

    #[test]
    fn eicar_is_68_bytes() {
        let e = eicar();
        assert_eq!(e.len(), 68);
        assert!(e.starts_with(b"X5O!"));
    }

    #[test]
    fn crc32_known_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn builders_produce_magic() {
        assert!(zip(&[("a", b"b")]).starts_with(b"PK\x03\x04"));
        assert!(sevenz(&[("a", b"b")], None).starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]));
        assert!(gzip(b"x").starts_with(&[0x1f, 0x8b]));
        assert!(rar5_stored("a", b"b").starts_with(b"Rar!\x1a\x07\x01\x00"));
        assert_eq!(&tar(&[("a", b"b")])[257..262], b"ustar");
    }
}
