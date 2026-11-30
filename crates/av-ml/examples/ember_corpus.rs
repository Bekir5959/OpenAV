// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Writes the generated extraction-parity corpus (`tests/corpus`) to a directory, for
//! `tools/ember-golden/thrember_golden.py extract`. Development tool; nothing is executed.
//!
//! `cargo run -p av-ml --example ember_corpus -- <out-dir>`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[path = "../tests/corpus/mod.rs"]
mod corpus;

fn main() {
    let dir = std::env::args_os()
        .nth(1)
        .expect("usage: ember_corpus <out-dir>");
    let dir = std::path::PathBuf::from(dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, data) in corpus::corpus() {
        std::fs::write(dir.join(&name), &data).unwrap();
    }
}
