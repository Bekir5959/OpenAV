// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! A harmless test program for the emulation acceptance test (Phase 6.5 WP C, D-110): the test
//! `upx_packed_test_program_unpacks_clean` packs this program's executable with the official
//! `upx` at test time and lets the real emulator worker unpack it. It is never executed by the
//! tests and never shipped; it only prints a marker line when run by hand.

fn main() {
    println!("OpenAV emulation test program (UPX acceptance, D-110)");
}
