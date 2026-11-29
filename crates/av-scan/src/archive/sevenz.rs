// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! 7z via `sevenz-rust2`.
//!
//! Blocks are decoded one by one with [`BlockDecoder`] so that an encrypted, unsupported or
//! corrupt block does not hide the blocks after it. Unread data is never drained: when an entry
//! is cut short the rest of its (solid) block is abandoned, which is the per-block equivalent of
//! `EntryDecision::Stop`.

use std::io::Cursor;

use sevenz_rust2::{Archive, ArchiveEntry, BlockDecoder, EncoderMethod, Error, Password};

use super::{EntryMeta, MAX_DECODER_MEMORY_KB, Next, Walker};

/// How a library error is reported.
enum Problem {
    Encrypted,
    Unsupported(String),
    Malformed(String),
}

fn classify(e: Error) -> Problem {
    match e {
        Error::PasswordRequired | Error::MaybeBadPassword(_) => Problem::Encrypted,
        Error::UnsupportedCompressionMethod(m) => Problem::Unsupported(format!("7z method {m}")),
        Error::Unsupported(what) => Problem::Unsupported(format!("7z: {what}")),
        Error::ExternalUnsupported => Problem::Unsupported("7z external header".to_owned()),
        Error::UnsupportedVersion { major, minor } => {
            Problem::Unsupported(format!("7z format version {major}.{minor}"))
        }
        Error::MaxMemLimited { .. } => {
            Problem::Unsupported("7z decoder memory above the limit".to_owned())
        }
        other => Problem::Malformed(format!("7z: {other}")),
    }
}

fn report(w: &mut Walker<'_>, problem: Problem, what: &str) {
    match problem {
        Problem::Encrypted => w.encrypted(what),
        Problem::Unsupported(detail) => w.unsupported(&detail),
        Problem::Malformed(detail) => w.malformed(detail),
    }
}

/// Why the entry callback of one block returned early.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockEnd {
    /// All entries were visited.
    Done,
    /// An entry was cut short; the rest of the block is not decodable without draining.
    Abandoned,
    /// Walk-wide limit: stop everything.
    Halt,
    /// The sink asked to stop.
    SinkStop,
}

pub(super) fn walk(w: &mut Walker<'_>, data: &[u8]) {
    let memory_limit_kb = usize::try_from(MAX_DECODER_MEMORY_KB).unwrap_or(usize::MAX);
    let password = Password::empty();
    let mut source = Cursor::new(data);
    let archive = match Archive::read_with_memory_limit(&mut source, &password, memory_limit_kb) {
        Ok(archive) => archive,
        Err(e) => {
            report(w, classify(e), "7z headers");
            w.unscanned("7z headers could not be read".to_owned());
            return;
        }
    };
    let total = archive.files.len();
    let mut visited = 0usize;

    for (block_index, block) in archive.blocks.iter().enumerate() {
        let decoder = BlockDecoder::new_with_memory_limit(
            1,
            memory_limit_kb,
            block_index,
            &archive,
            &password,
            &mut source,
        );
        let in_block = decoder.entry_count();
        let encrypted = block
            .coders
            .iter()
            .any(|coder| coder.encoder_method_id() == EncoderMethod::ID_AES256_SHA256);
        if encrypted {
            // Not decodable without a password; count its entries and move on.
            for _ in 0..in_block {
                if !w.begin_entry() {
                    return;
                }
                visited = visited.saturating_add(1);
            }
            w.encrypted("7z block");
            continue;
        }

        let mut end = BlockEnd::Done;
        let mut seen_in_block = 0usize;
        let result = decoder.for_each_entries(&mut |entry: &ArchiveEntry, reader| {
            if !w.begin_entry() {
                end = BlockEnd::Halt;
                return Ok(false);
            }
            visited = visited.saturating_add(1);
            seen_in_block = seen_in_block.saturating_add(1);
            end = match visit(w, entry, reader) {
                Next::Continue => return Ok(true),
                Next::SkipRest => BlockEnd::Abandoned,
                Next::Halt => BlockEnd::Halt,
                Next::SinkStop => BlockEnd::SinkStop,
            };
            // `false` abandons the block without draining or validating unread data.
            Ok(false)
        });
        if let Err(e) = result {
            report(w, classify(e), "7z block");
        }
        match end {
            BlockEnd::Done => {}
            BlockEnd::Abandoned => {
                if seen_in_block < in_block {
                    w.partial(
                        "rest of a solid 7z block skipped after a truncated entry".to_owned(),
                    );
                }
            }
            BlockEnd::Halt => return,
            BlockEnd::SinkStop => {
                w.stopped_by_sink(visited < total);
                return;
            }
        }
    }

    // Entries that belong to no block: directories, empty files, anti-items.
    for (index, entry) in archive.files.iter().enumerate() {
        let no_block = matches!(archive.stream_map.file_block_index.get(index), Some(None));
        if !no_block {
            continue;
        }
        if !w.begin_entry() {
            return;
        }
        visited = visited.saturating_add(1);
        match visit(w, entry, &mut std::io::empty()) {
            Next::Continue | Next::SkipRest => {}
            Next::Halt => return,
            Next::SinkStop => {
                w.stopped_by_sink(visited < total);
                return;
            }
        }
    }
}

fn visit(w: &mut Walker<'_>, entry: &ArchiveEntry, reader: &mut dyn std::io::Read) -> Next {
    let name = entry.name();
    w.check_name(name);
    if entry.is_directory() || entry.is_anti_item() {
        return Next::Continue;
    }
    // Only the first file of a block carries the block's packed size; `0` means unknown.
    let compressed = (entry.compressed_size > 0).then_some(entry.compressed_size);
    let read = w.read_entry(reader, compressed);
    let meta = EntryMeta {
        name_raw: name.as_bytes(),
        name: name.to_owned(),
        declared_size: Some(entry.size()),
        compressed_size: compressed,
        encrypted: false,
        is_dir: false,
    };
    w.deliver(&meta, read)
}
