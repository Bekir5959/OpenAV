---
name: web-ui-safety
description: Use when touching the desktop app's front end or its Tauri shell in `ui/` - the hand-written HTML/CSS/JS in `ui/av-desktop/web/`, `tauri.conf.json`, the capability files, Tauri commands in `ui/av-desktop/src/app.rs`, or the view models in `ui/av-desktop-model`. Covers the rules that keep attacker-controlled strings (file names, paths, signal reasons from the service) from becoming markup or code, the CSP, the privilege boundary and how to test changes.
---

# Web UI safety (desktop app)

## Overview

The desktop app (Phase 12 WP E, D-305) renders what the service reports, and much of that is
attacker-controlled: file names, paths, ATT&CK tags and the engine's reason texts come from the
files OpenAV scans. A WebView turns any string that reaches an HTML parser into potential script.
The app is therefore built so that no string can reach one, and the app itself holds no privilege.

**Core principle:** the web view draws view models; it never builds markup from strings, never
chooses a path or an address, and never asks for anything the agent role may not do.

## Rules

1. **DOM only through `createElement` and `textContent`.** Never `innerHTML`, `outerHTML`,
   `insertAdjacentHTML`, `document.write`, `DOMParser`, `createContextualFragment`, `srcdoc`,
   `eval`, `new Function`, string timers or `javascript:` URLs. The guard test
   `ui/av-desktop-model/tests/web_sources.rs` fails on each of them.
2. **No inline script, handler or style attribute.** `index.html` loads one module (`app.js`);
   styles live in `app.css`; per-element styles go through CSSOM (`el.style.cssText`), which the
   CSP allows, never `setAttribute("style", …)`, which it blocks.
3. **Strict CSP** in `tauri.conf.json`: `default-src 'self'`, `script-src 'self'`,
   `style-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, no
   `unsafe-*`, no remote origins. No remote content, no navigation away from the app.
4. **Capabilities:** only `core:` permissions; no Tauri plugin (shell, fs, http, opener,
   updater, dialog). New behaviour is a Rust command of our own.
5. **The web view names things by identifier only.** Commands take finding IDs, vault IDs,
   closed enums and the local UTC offset; paths the app acts on (show in folder) and the source
   link come from the service or Rust constants. Arguments to the elevated `av-cli` are fixed
   words, numbers and `[A-Za-z0-9-]` IDs (checked before `ShellExecuteExW`).
6. **Privilege:** the app is an agent-role IPC client. Anything that weakens protection
   (restore, delete, trust, settings switches) goes through the elevated, verified CLI after a
   UAC prompt (D-303, D-308, D-309). Never add an administrator verb to the agent role.
7. **Real data only.** View models are computed from service answers in `av-desktop-model`
   (testable on Linux); a value the service did not report is left out or called unknown,
   never invented. The decision line and reasons come from `av_core::explain`.
8. **Copy:** English, no exclamation marks, no full stops on labels or buttons, no marketing
   words; verdict words always with their colour; the alert's trust line stays.
9. **Brand:** the AV mark exists only as `av_desktop_model::mark::PATH`; the front end gets it
   from the `brand` command. No font or image files in the repository (D-306).

## Checks before committing

```sh
cargo fmt --manifest-path ui/Cargo.toml --check -p av-desktop-model -p av-desktop
cargo clippy --manifest-path ui/Cargo.toml -p av-desktop-model --all-targets -- -D warnings
cargo test --manifest-path ui/Cargo.toml -p av-desktop-model          # incl. the web-source guard
cargo clippy --manifest-path ui/Cargo.toml --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings
cargo deny --manifest-path ui/Cargo.toml --config ui/deny.toml check
(cd ui && cargo audit --deny warnings)
node --check ui/av-desktop/web/app.js
```

The Tauri shell builds and its tests run only on Windows (CI job `desktop`); screenshots come
from `.github/workflows/ui-screens.yml` in the public repository.
