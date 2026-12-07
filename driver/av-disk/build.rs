// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Kernel-image linker configuration (D-200, D-444): `wdk-build` emits the WDM arguments
//! (`/DRIVER /KERNEL /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB`, WDK library paths), plus
//! `/INTEGRITYCHECK` like the minifilter.

use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    wdk_build::configure_wdk_binary_build()?;
    println!("cargo::rustc-cdylib-link-arg=/INTEGRITYCHECK");
    Ok(())
}
