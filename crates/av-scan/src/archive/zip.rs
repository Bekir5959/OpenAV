// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! ZIP and ZIP-based containers (OOXML, JAR, APK, MSIX) via the `zip` crate.
//!
//! The central directory is iterated lazily ([`ZipIterable`]), so an archive that declares
//! millions of entries costs no memory before the entry budget stops the walk.

use std::io::Cursor;

use ::zip::ZipArchive;
use ::zip::read::{Config, ZipReadOptions, read_zipfile_from_stream_with_options};
use ::zip::result::ZipError;
use ::zip::unstable::read::ZipIterable;
use av_core::BoundedRead;

use super::{EntryMeta, Next, Walker};

/// The overlap check loads every central-directory record; skip it for absurd entry counts
/// (those archives hit the entry limit anyway).
const OVERLAP_CHECK_MAX_ENTRIES: usize = 65_536;

pub(super) fn walk(w: &mut Walker<'_>, data: &[u8]) {
    let mut archive = match ZipIterable::try_new(Cursor::new(data), Config::default()) {
        Ok(archive) => archive,
        Err(e) => {
            open_error(w, &e);
            return;
        }
    };
    check_overlap(w, data, archive.len());

    let files = match archive.files() {
        Ok(files) => files,
        Err(e) => {
            open_error(w, &e);
            return;
        }
    };
    let mut body = Cursor::new(data);
    while let Some(item) = files.next() {
        let entry = match item {
            Ok(entry) => entry,
            Err(e) => {
                // The iterator cannot resynchronize after a broken record.
                w.malformed(format!("central directory: {e}"));
                return;
            }
        };
        if !w.begin_entry() {
            return;
        }
        let name_raw = entry.name_raw().to_vec();
        let name = match entry.name() {
            Ok(name) => name.into_owned(),
            Err(_) => String::from_utf8_lossy(&name_raw).into_owned(),
        };
        w.check_name(&name);
        if entry.is_dir() {
            continue;
        }
        let meta = EntryMeta {
            name_raw: &name_raw,
            name,
            declared_size: Some(entry.size()),
            compressed_size: Some(entry.compressed_size()),
            encrypted: entry.encrypted(),
            is_dir: false,
        };
        if meta.encrypted {
            w.encrypted("zip entry");
            continue;
        }
        let (header_start, compressed) = (entry.header_start(), entry.compressed_size());
        let file = match entry.with_reader(&mut body, ZipReadOptions::new()) {
            Ok(file) => file,
            Err(e) => {
                entry_error(w, &meta.name, &e);
                continue;
            }
        };
        let mut read = w.read_entry(file, meta.compressed_size);
        if read.hit.is_none() && read.error.is_some() {
            // The strict reader gives up as soon as the stream contradicts its header (e.g. it
            // is longer than the declared size), but lenient unpackers still produce the data.
            // Scan what they would see; the error stays attached, so the entry is reported as
            // malformed either way.
            if let Some(lenient) = lenient_read(w, data, header_start, compressed)
                && lenient.data.len() > read.data.len()
            {
                read.data = lenient.data;
                read.hit = lenient.hit;
            }
        }
        match w.deliver(&meta, read) {
            Next::Continue | Next::SkipRest => {}
            Next::Halt => return,
            Next::SinkStop => {
                w.stopped_by_sink(!files.is_empty());
                return;
            }
        }
    }
}

/// Second attempt at an entry whose stream contradicts its header: decode from the local header
/// without trusting the declared uncompressed size or the CRC. Still bounded by the budget and
/// by the declared compressed size.
fn lenient_read(
    w: &mut Walker<'_>,
    data: &[u8],
    header_start: u64,
    compressed: u64,
) -> Option<BoundedRead> {
    let mut stream = data.get(usize::try_from(header_start).ok()?..)?;
    let options = ZipReadOptions::new()
        .override_compressed_size(compressed)
        .override_uncompressed_size(u64::MAX)
        .ignore_crc32(true);
    let file = read_zipfile_from_stream_with_options(&mut stream, options).ok()??;
    if file.encrypted() {
        return None;
    }
    Some(w.read_entry(file, Some(compressed)))
}

/// `m` copies of one compressed block need O(m + n) archive bytes but unpack to `m * n`.
fn check_overlap(w: &mut Walker<'_>, data: &[u8], entries: usize) {
    if entries > OVERLAP_CHECK_MAX_ENTRIES {
        return;
    }
    // Errors are ignored here on purpose: the entry walk reports them with more context.
    if let Ok(mut archive) = ZipArchive::new(Cursor::new(data))
        && let Ok(true) = archive.has_overlapping_files()
    {
        w.overlap();
    }
}

fn open_error(w: &mut Walker<'_>, e: &ZipError) {
    match e {
        ZipError::UnsupportedArchive(what) => w.unsupported(what),
        ZipError::CompressionMethodNotSupported(method) => {
            w.unsupported(&format!("zip method {method}"));
        }
        other => w.malformed(format!("zip: {other}")),
    }
    w.unscanned("zip central directory could not be read".to_owned());
}

fn entry_error(w: &mut Walker<'_>, name: &str, e: &ZipError) {
    let name = super::short(name);
    match e {
        ZipError::InvalidPassword => w.encrypted("zip entry"),
        ZipError::UnsupportedArchive(what) if *what == ZipError::PASSWORD_REQUIRED => {
            w.encrypted("zip entry");
        }
        ZipError::UnsupportedArchive(what) => w.unsupported(&format!("entry '{name}': {what}")),
        ZipError::CompressionMethodNotSupported(method) => {
            w.unsupported(&format!("entry '{name}': zip method {method}"));
        }
        other => w.malformed(format!("entry '{name}': {other}")),
    }
}
