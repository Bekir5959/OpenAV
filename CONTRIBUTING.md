# Contributing

Thank you for your interest. Please read [CLAUDE.md](CLAUDE.md) §5 (non-negotiable rules) and
[SECURITY.md](SECURITY.md) first — never submit real malware.

## Licence of contributions

- The project is licensed under the **GNU AGPL-3.0-or-later** ([LICENSE](LICENSE)) with an
  additional permission under AGPL v3 §7 ([LICENSE-EXCEPTION](LICENSE-EXCEPTION)).
  Contributions are accepted under these same terms.
- Exception: the RAR worker and RAR protocol crates (planned: `av-rar-worker`, `av-rar-proto`;
  [docs/DECISIONS.md](docs/DECISIONS.md) D-63) are licensed `MIT OR Apache-2.0`; contributions to
  them are accepted under `MIT OR Apache-2.0`. They must never depend on an AGPL crate.
- There is **no CLA**. You keep the copyright on your contribution.

## Developer Certificate of Origin (DCO)

This rule is for outside contributors. The project's own commits (including those made by its
agents) carry the project's `Co-Authored-By:` trailer instead of a sign-off.

Every commit from an outside contributor must carry a `Signed-off-by:` line with your name and
e-mail address:

```sh
git commit -s
```

By signing off you certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/):
you wrote the change or otherwise have the right to submit it under the licence above.
Outside contributions without a sign-off cannot be merged.

## New files

Every new first-party file carries an SPDX header as its first lines (after a `#!` line, if any),
in the comment syntax of the file, for example in Rust:

<!-- REUSE-IgnoreStart -->

```rust
// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: <year> <your name> <your e-mail>
```

<!-- REUSE-IgnoreEnd -->

Files that cannot carry a comment (JSON, data files, images) are covered in
[REUSE.toml](REUSE.toml) instead. Third-party files keep their own licence and get no project
header. `reuse lint` must pass. Dependencies must stay free of GPL, AGPL and LGPL licences
(`cargo deny check`, D-04).
