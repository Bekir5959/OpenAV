// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! TAR via the `tar` crate. Only regular-file content is read; links, devices and directories
//! carry no content and nothing is ever unpacked to disk.

use std::io::Cursor;

use super::{EntryMeta, Next, Walker};

pub(super) fn walk(w: &mut Walker<'_>, data: &[u8]) {
    let mut archive = ::tar::Archive::new(Cursor::new(data));
    let mut entries = match archive.entries_with_seek() {
        Ok(entries) => entries,
        Err(e) => {
            w.malformed(format!("tar: {e}"));
            w.unscanned("tar could not be read".to_owned());
            return;
        }
    };
    let mut any = false;
    while let Some(item) = entries.next() {
        let mut entry = match item {
            Ok(entry) => entry,
            Err(e) => {
                w.malformed(format!("tar header: {e}"));
                if !any {
                    w.unscanned("tar could not be read".to_owned());
                }
                return;
            }
        };
        any = true;
        if !w.begin_entry() {
            return;
        }
        let name_raw = entry.path_bytes().into_owned();
        let name = String::from_utf8_lossy(&name_raw).into_owned();
        w.check_name(&name);
        let kind = entry.header().entry_type();
        // Unknown type flags are extracted as regular files by common tools, so they are read.
        if kind.is_dir()
            || kind.is_symlink()
            || kind.is_hard_link()
            || kind.is_character_special()
            || kind.is_block_special()
            || kind.is_fifo()
        {
            continue;
        }
        let meta = EntryMeta {
            name_raw: &name_raw,
            name,
            declared_size: Some(entry.size()),
            // Tar does not compress; sparse entries are checked against the container length.
            compressed_size: None,
            encrypted: false,
            is_dir: false,
        };
        let read = w.read_entry(&mut entry, None);
        match w.deliver(&meta, read) {
            Next::Continue | Next::SkipRest => {}
            Next::Halt => return,
            Next::SinkStop => {
                drop(entry);
                w.stopped_by_sink(entries.next().is_some());
                return;
            }
        }
    }
}
