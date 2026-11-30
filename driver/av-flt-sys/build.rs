// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Generates the Filter Manager bindings from the installed WDK at build time (D-200).
//!
//! The WDK is located by `wdk-build` (the `WDKContentRoot` environment variable of an eWDK prompt,
//! otherwise the registry). The output goes to `OUT_DIR` only: bindgen output is derived from
//! Microsoft's headers and is never committed (docs/PHASE10_PLAN.md §9).

use std::env;
use std::error::Error;
use std::path::PathBuf;

use wdk_build::{ApiSubset, BuilderExt, Config};

include!("bindings_spec.rs");

fn main() -> Result<(), Box<dyn Error>> {
    // The bindings describe the x64 Windows kernel; any other target is a configuration error,
    // reported here instead of as thousands of type errors.
    let target_os = env::var("CARGO_CFG_TARGET_OS")?;
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH")?;
    if target_os != "windows" || target_arch != "x86_64" {
        return Err(format!(
            "av-flt-sys builds only for x86_64-pc-windows-msvc (got {target_arch}-{target_os}); \
             build the driver from driver/ with --target x86_64-pc-windows-msvc on a host with the WDK"
        )
        .into());
    }

    let config = Config::from_env_auto()?;
    config.configure_library_build()?;

    let mut builder = bindgen::Builder::wdk_default(&config)?
        .header_contents("openav-flt.h", HEADER)
        .clang_arg(format!("--define-macro=NTDDI_VERSION={NTDDI_WIN10_VB}"))
        .clang_arg("--define-macro=_WIN32_WINNT=0x0A00")
        .allowlist_recursively(true)
        .layout_tests(false)
        .generate_comments(false);
    for function in FUNCTIONS {
        builder = builder.allowlist_function(function);
    }
    for ty in TYPES {
        builder = builder.allowlist_type(ty);
    }
    for var in VARS {
        builder = builder.allowlist_var(var);
    }
    // Link the kernel import libraries `wdk-build` lists for a WDM driver, plus the Filter Manager.
    let mut raw_lines = config
        .bindgen_library_link_raw_lines(ApiSubset::Base)
        .unwrap_or_default();
    raw_lines.push_str(
        "#[link(name = \"fltMgr\", kind = \"static\", modifiers = \"-bundle\")]\nunsafe extern \"C\" {}\n",
    );
    builder = builder.raw_line(raw_lines);

    let bindings = builder.generate()?;
    let out = PathBuf::from(env::var("OUT_DIR")?).join("bindings.rs");
    bindings.write_to_file(&out)?;
    Ok(())
}
