// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Renders the app icon from the AV mark's path (D-306) into `icons/icon.ico` (generated, not
//! committed), then runs Tauri's build step (Windows targets only).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=tauri.conf.json");
    println!("cargo:rerun-if-changed=capabilities");
    println!("cargo:rerun-if-changed=web");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let ico = match av_desktop_model::mark::ico(&[16, 24, 32, 48, 64, 256]) {
        Ok(i) => i,
        Err(e) => {
            println!("cargo:warning=icon: {e}");
            std::process::exit(1);
        }
    };
    let dir = std::path::Path::new("icons");
    if let Err(e) =
        std::fs::create_dir_all(dir).and_then(|()| std::fs::write(dir.join("icon.ico"), &ico))
    {
        println!("cargo:warning=icon: {e}");
        std::process::exit(1);
    }
    tauri_build::build();
}
