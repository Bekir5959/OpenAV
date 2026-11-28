//! Test-only helpers. **Never shipped** and never called from production code.
//!
//! - The EICAR string is never stored in one piece in the repository; it is assembled at run
//!   time (so Defender and repository scanners do not quarantine test sources).
//! - Archive builders work in memory; nothing is written to disk unless the caller does it.
//!
//! Panics are allowed (test code): failures surface immediately via `expect`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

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

#[cfg(test)]
mod tests {
    use super::*;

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
