// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Which host system DLLs a PE emulation needs (D-113).
//!
//! libmwemu 1.0.2 binds the import table **and the delay-load table** of every DLL it loads,
//! and loading a DLL binds that DLL's tables in turn. The Windows loader resolves delay loads
//! only when a function is first called; libmwemu resolves them all up front, so pointing it at
//! the whole `System32` folder pulls in the transitive delay-load closure — hundreds of DLLs,
//! more than 30 s in a debug build before the first instruction (Windows CI run 30).
//!
//! The worker therefore gives libmwemu a private folder holding only the **normal-import
//! closure**: the three core libraries libmwemu always maps, the image's own imports, the hosts
//! of the API set contracts among them, and everything those import in turn (normal imports
//! only), bounded by [`MAX_DLLS`] and the byte limits. A delay-loaded DLL outside that closure
//! is simply not there: libmwemu leaves its slots unresolved (a call through one is an
//! unsupported import, reported as a fact), which is the lazy behaviour of the real loader for a
//! function nobody calls.
//!
//! The import names come from the sample (hostile input) and from host DLLs; a name is used as
//! a file name only after [`normalize`] reduced it to a plain `[a-z0-9._-]` basename.

use std::collections::{BTreeSet, VecDeque};

/// The libraries libmwemu maps for every PE image before its imports (its `core_libraries`).
pub const CORE_DLLS: &[&str] = &["ntdll.dll", "kernel32.dll", "kernelbase.dll"];

/// Most DLLs in one closure (the core libraries included).
pub const MAX_DLLS: usize = 64;

/// Most import descriptors taken from one image.
pub const MAX_IMPORTS_PER_IMAGE: usize = 256;

/// Largest single DLL that is copied; a larger one is left out (and then reported missing by
/// libmwemu if something needs it).
pub const MAX_DLL_BYTES: u64 = 64 << 20;

/// Most bytes copied for one closure.
pub const MAX_TOTAL_BYTES: u64 = 256 << 20;

/// Longest accepted DLL file name.
pub const MAX_NAME: usize = 64;

/// `name` as libmwemu looks it up in its maps folder (`normalize_library_name` of 1.0.2: the
/// basename after the last `\` or `/`, lower-case, `.dll` appended unless present), or `None`
/// when it is not a plain file name this worker will open.
#[must_use]
pub fn normalize(name: &str) -> Option<String> {
    let base = name.trim().rsplit(['\\', '/']).next()?.to_ascii_lowercase();
    let mut dll = base;
    if !dll.ends_with(".dll") {
        dll.push_str(".dll");
    }
    let plain = dll
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    let stem_ok = dll.len() > ".dll".len() && !dll.starts_with('.') && !dll.contains("..");
    (plain && stem_ok && dll.len() <= MAX_NAME).then_some(dll)
}

/// Whether `dll` (normalized) names an API set contract (libmwemu 1.0.2
/// `is_api_set_contract`).
#[must_use]
pub fn is_api_set_contract(dll: &str) -> bool {
    dll.starts_with("api-ms-win-") || dll.starts_with("ext-ms-")
}

/// The DLLs libmwemu 1.0.2 resolves an API set contract to (its `api_set_hosts` table,
/// mirrored; libmwemu is pinned exactly, D-105).
#[must_use]
pub fn api_set_hosts(contract: &str) -> &'static [&'static str] {
    let prefix = |p: &str| contract.starts_with(p);
    if prefix("api-ms-win-crt-") {
        &["ucrtbase.dll", "msvcp_win.dll", "kernelbase.dll"]
    } else if prefix("api-ms-win-core-rtlsupport-") || prefix("api-ms-win-core-apiquery-") {
        &["ntdll.dll", "kernelbase.dll"]
    } else if prefix("api-ms-win-shcore-") {
        &["shcore.dll", "kernelbase.dll"]
    } else if prefix("api-ms-win-eventing-") {
        &["ntdll.dll", "kernelbase.dll", "advapi32.dll"]
    } else if prefix("api-ms-win-security-") {
        &["sechost.dll", "advapi32.dll", "kernelbase.dll"]
    } else if prefix("api-ms-win-service-") {
        &["sechost.dll", "kernelbase.dll"]
    } else {
        &["kernelbase.dll", "kernel32.dll"]
    }
}

/// The DLL names of the normal import table of the PE image `data` (not the delay-load
/// table), normalized, at most [`MAX_IMPORTS_PER_IMAGE`]; empty when `data` is not a PE image
/// goblin can parse. Names that are not plain file names are dropped.
#[must_use]
pub fn import_names(data: &[u8]) -> Vec<String> {
    let mut opts = goblin::pe::options::ParseOptions::default();
    opts.parse_attribute_certificates = false;
    opts.parse_tls_data = false;
    opts.parse_resources = false;
    let Ok(pe) = goblin::pe::PE::parse_with_opts(data, &opts) else {
        return Vec::new();
    };
    pe.libraries
        .iter()
        .take(MAX_IMPORTS_PER_IMAGE)
        .filter_map(|name| normalize(name))
        .collect()
}

/// The result of [`closure`]: the DLLs to provide and what was left out because of a limit.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Closure {
    /// DLL file names (normalized) in the order they were reached.
    pub dlls: Vec<String>,
    /// Names reached but not taken because [`MAX_DLLS`] was hit.
    pub over_limit: usize,
}

/// The normal-import closure of the image whose import names are `image_imports`: the core
/// libraries first, then breadth-first every import, with API set contracts replaced by their
/// hosts. `imports_of(dll)` returns the normalized import names of a host DLL (`None` when the
/// host has no such file — it is then not part of the closure; libmwemu reports it missing if it
/// is needed). Contract names themselves are never files.
pub fn closure<F>(image_imports: &[String], mut imports_of: F) -> Closure
where
    F: FnMut(&str) -> Option<Vec<String>>,
{
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut out = Closure::default();
    let push = |name: &str, seen: &mut BTreeSet<String>, queue: &mut VecDeque<String>| {
        if is_api_set_contract(name) {
            for host in api_set_hosts(name) {
                if seen.insert((*host).to_owned()) {
                    queue.push_back((*host).to_owned());
                }
            }
        } else if seen.insert(name.to_owned()) {
            queue.push_back(name.to_owned());
        }
    };
    for core in CORE_DLLS {
        push(core, &mut seen, &mut queue);
    }
    for name in image_imports {
        push(name, &mut seen, &mut queue);
    }
    while let Some(dll) = queue.pop_front() {
        if out.dlls.len() >= MAX_DLLS {
            out.over_limit = out.over_limit.saturating_add(1);
            continue;
        }
        let Some(imports) = imports_of(&dll) else {
            continue;
        };
        out.dlls.push(dll);
        for name in imports.iter().take(MAX_IMPORTS_PER_IMAGE) {
            push(name, &mut seen, &mut queue);
        }
    }
    out
}

/// A private folder with copies of the host's DLLs of one closure (Windows; D-113). Copies of
/// files on the same machine, made for one emulation and removed with the folder: nothing is
/// redistributed, and libmwemu still only reads them.
#[cfg(windows)]
#[derive(Debug)]
pub struct MapsFolder {
    dir: tempfile::TempDir,
    /// DLL names present in the folder.
    pub dlls: Vec<String>,
    /// Names left out because of a limit (count, size), for the report.
    pub left_out: Vec<String>,
}

#[cfg(windows)]
impl MapsFolder {
    /// Builds the folder for `sample` from the host folder `system`.
    ///
    /// # Errors
    /// When the folder cannot be created or a core library cannot be read or copied.
    pub fn build(sample: &[u8], system: &std::path::Path) -> std::io::Result<Self> {
        let dir = tempfile::Builder::new().prefix("av-emu-dlls-").tempdir()?;
        let mut total: u64 = 0;
        let mut left_out = Vec::new();
        let mut copy_error: Option<std::io::Error> = None;
        let image_imports = import_names(sample);
        let closure = closure(&image_imports, |dll| {
            let src = system.join(dll);
            let len = std::fs::metadata(&src).ok().filter(|m| m.is_file())?.len();
            if len > MAX_DLL_BYTES || total.saturating_add(len) > MAX_TOTAL_BYTES {
                left_out.push(dll.to_owned());
                return None;
            }
            let data = match std::fs::read(&src) {
                Ok(data) => data,
                Err(e) => {
                    if CORE_DLLS.contains(&dll) && copy_error.is_none() {
                        copy_error = Some(e);
                    }
                    return None;
                }
            };
            if let Err(e) = std::fs::write(dir.path().join(dll), &data) {
                if copy_error.is_none() {
                    copy_error = Some(e);
                }
                return None;
            }
            total = total.saturating_add(len);
            Some(import_names(&data))
        });
        if let Some(e) = copy_error {
            return Err(e);
        }
        if closure.over_limit > 0 {
            left_out.push(format!(
                "{} more (limit of {MAX_DLLS} DLLs)",
                closure.over_limit
            ));
        }
        Ok(Self {
            dir,
            dlls: closure.dlls,
            left_out,
        })
    }

    /// The folder (libmwemu's maps folder).
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        self.dir.path()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn names_are_normalized_like_libmwemu_and_only_plain_names_pass() {
        assert_eq!(normalize("KERNEL32.dll").as_deref(), Some("kernel32.dll"));
        assert_eq!(normalize("user32").as_deref(), Some("user32.dll"));
        assert_eq!(
            normalize(r"C:\Windows\System32\ADVAPI32.DLL").as_deref(),
            Some("advapi32.dll")
        );
        assert_eq!(normalize("a/b/ws2_32.dll").as_deref(), Some("ws2_32.dll"));
        for bad in [
            "",
            ".dll",
            "..",
            "..dll",
            "a..b.dll",
            ".hidden.dll",
            "c:evil.dll",
            "nul\0.dll",
            "sp ace.dll",
            "ümlaut.dll",
        ] {
            assert_eq!(normalize(bad), None, "{bad:?}");
        }
        assert_eq!(normalize(&"a".repeat(MAX_NAME)), None);
        assert!(normalize(&"a".repeat(MAX_NAME - 4)).is_some());
    }

    #[test]
    fn contracts_resolve_to_the_libmwemu_hosts() {
        assert!(is_api_set_contract("api-ms-win-core-synch-l1-2-0.dll"));
        assert!(is_api_set_contract("ext-ms-win-ntuser-window-l1-1-0.dll"));
        assert!(!is_api_set_contract("kernel32.dll"));
        assert_eq!(
            api_set_hosts("api-ms-win-crt-runtime-l1-1-0.dll"),
            ["ucrtbase.dll", "msvcp_win.dll", "kernelbase.dll"]
        );
        assert_eq!(
            api_set_hosts("api-ms-win-core-synch-l1-2-0.dll"),
            ["kernelbase.dll", "kernel32.dll"]
        );
    }

    /// The closure follows normal imports transitively, replaces contracts by their hosts,
    /// skips names the host does not have and never contains a delay-load-only DLL (the
    /// `imports_of` callback is the only source of edges, and it reports normal imports).
    #[test]
    fn closure_follows_normal_imports_only() {
        let host = |dll: &str| -> Option<Vec<String>> {
            Some(match dll {
                "ntdll.dll" => vec![],
                "kernelbase.dll" => names(&["ntdll.dll"]),
                "kernel32.dll" => names(&["kernelbase.dll", "api-ms-win-core-synch-l1-2-0.dll"]),
                "user32.dll" => names(&["win32u.dll", "gdi32.dll"]),
                "gdi32.dll" => names(&["win32u.dll"]),
                "win32u.dll" => vec![],
                "ucrtbase.dll" | "msvcp_win.dll" => names(&["kernelbase.dll"]),
                _ => return None,
            })
        };
        let c = closure(
            &names(&[
                "user32.dll",
                "api-ms-win-crt-heap-l1-1-0.dll",
                "missing.dll",
            ]),
            host,
        );
        assert_eq!(
            c.dlls,
            names(&[
                "ntdll.dll",
                "kernel32.dll",
                "kernelbase.dll",
                "user32.dll",
                "ucrtbase.dll",
                "msvcp_win.dll",
                "win32u.dll",
                "gdi32.dll",
            ])
        );
        assert_eq!(c.over_limit, 0);
    }

    #[test]
    fn closure_is_bounded() {
        let c = closure(&[], |dll| {
            // Every DLL imports two new ones: an unbounded tree.
            let n: u32 = dll
                .trim_start_matches('d')
                .trim_end_matches(".dll")
                .parse()
                .unwrap_or(0);
            Some(vec![
                format!("d{}.dll", n * 2 + 1),
                format!("d{}.dll", n * 2 + 2),
            ])
        });
        assert_eq!(c.dlls.len(), MAX_DLLS);
        assert!(c.over_limit > 0);
    }

    #[test]
    fn import_names_of_non_pe_input_are_empty() {
        assert!(import_names(b"").is_empty());
        assert!(import_names(b"MZ not a pe").is_empty());
        assert!(import_names(&[0xff; 4096]).is_empty());
    }

    /// The testkit write -> execute image has no import table: its closure is exactly the
    /// three core libraries, whatever else the host has.
    #[test]
    fn the_testkit_image_needs_only_the_core_libraries() {
        for bits in [
            av_testkit::authenticode::Bits::Pe64,
            av_testkit::authenticode::Bits::Pe32,
        ] {
            let pe = av_testkit::emu::write_execute_pe(bits);
            assert!(import_names(&pe).is_empty(), "{bits:?}");
            let c = closure(&import_names(&pe), |dll| {
                CORE_DLLS.contains(&dll).then(Vec::new)
            });
            assert_eq!(c.dlls, names(CORE_DLLS), "{bits:?}");
        }
    }
}
