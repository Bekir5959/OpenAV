// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! GZIP via `flate2`: one entry holding the concatenation of all members.

use flate2::read::MultiGzDecoder;

use super::{EntryMeta, Next, Walker};

/// Entry name used when the gzip header carries no file name.
const DEFAULT_NAME: &[u8] = b"<gzip>";

pub(super) fn walk(w: &mut Walker<'_>, data: &[u8]) {
    if !w.begin_entry() {
        return;
    }
    let mut decoder = MultiGzDecoder::new(data);
    let compressed = Some(u64::try_from(data.len()).unwrap_or(u64::MAX));
    let read = w.read_entry(&mut decoder, compressed);
    let name_raw = decoder
        .header()
        .and_then(|header| header.filename())
        .filter(|name| !name.is_empty())
        .unwrap_or(DEFAULT_NAME)
        .to_vec();
    let name = String::from_utf8_lossy(&name_raw).into_owned();
    w.check_name(&name);
    if read.data.is_empty() && read.error.is_some() {
        w.unscanned("gzip stream could not be decoded".to_owned());
    }
    let meta = EntryMeta {
        name_raw: &name_raw,
        name,
        declared_size: None,
        compressed_size: compressed,
        encrypted: false,
        is_dir: false,
    };
    match w.deliver(&meta, read) {
        // A single entry: nothing can remain after it.
        Next::Continue | Next::SkipRest | Next::Halt | Next::SinkStop => {}
    }
}
