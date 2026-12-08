// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Fuzz target: the engine paths of overlay carving and padding removal (Phase 1.5 WP A,
//! D-55..D-58) — `Engine::scan_bytes` on a minimal PE whose overlay, section slack or
//! certificate table is the fuzz input, with small limits so that caps, the trim and nested
//! carving are reached.
//!
//! Byte 0 selects the shape: 0 = overlay, 1 = section slack (`SizeOfRawData` raised over the
//! input), 2 = certificate table (security directory over the input), 3 = overlay followed by
//! padding (trim path), 4 = overlay of a PE with a writable and executable section (a packing
//! indication: the emulation stage runs), anything else = the raw input as the whole file.
//!
//! Invariants: never panics; at most `max_objects` carved objects and `max_bytes` carved bytes
//! per file; every carved child lies inside its parent; no parent has two identical carved
//! children; the object count is bounded; `hashed_bytes` never exceeds the object size; a scan
//! stopped by a carving cap is reported as incomplete. Phase 1.5 WP B (D-59, D-60): evidence
//! stays within the per-signal and per-object caps and inside its object; a duplicate has no
//! children, its `duplicate_of_index` names an earlier object with the same SHA-256, its
//! `duplicate_of` is bounded, and it is incomplete whenever that object (or anything below it)
//! is. D-62: the same input scanned without the duplicate cache gives the same report once
//! every duplicate is expanded into the subtree of the object it references (names, verdicts,
//! scores, signals, statuses up to the "identical to" reason, completeness), and the report
//! with the cache is at most [`DUPLICATE_REFERENCE_MAX_JSON`] bytes per duplicate larger than
//! the one without it (no report amplification through duplicate references). Both checks are
//! skipped when the deadline or a YARA timeout was involved (time-dependent by nature).
//!
//! Phase 1.5 WP D part 2 (H-1, D-84): without a clean-hash list nothing is ever skipped. The
//! input is then scanned again with a small clean-hash list holding the digests of the objects
//! of the first report selected by the last input byte (bit `i % 8` selects object `i` of the
//! pre-order walk), with and without the duplicate cache. Every object with `skipped_stages`
//! has an allow source (here: `clean_hash` reputation, which also means no `pua` /
//! `revoked-malicious` signer applies), a whole-object hash, no Malicious/Suspicious signal, a
//! `Complete` status, Clean and complete children, exactly the stages `fuzzy` and `icon`, and
//! no result of those stages; a Malicious object never has skipped stages; and the reports
//! with and without the cache are identical as above (skipped stages, TLSH and icon hash
//! included).
//!
//! Phase 6.5 WP C (D-110): the emulation stage is on, served by an in-process fake worker that
//! speaks the real protocol and answers every sample with two write → execute dumps taken from
//! its bytes (its overlay and its headers). At most `MAX_EMULATIONS` emulations per scan;
//! nothing at or below an `<emu-dump:…>` object carries an emulation signal (dumps are never
//! emulated again); the D-62 comparison above includes the dumps.
//!
//! Phase 6.5 WP E (D-117, D-118): the raw-input shape can form file-infector candidates; their
//! runs count against the same `MAX_EMULATIONS`, `VIRUS-SELF-DECRYPT` is Suspicious with 40
//! points wherever it appears, the `Emulation` source never adds more than its cap of 40 to an
//! object, and nothing at or below a dump carries it.
//!
//! Phase 6.5 WP D (D-114): the capability stage is on with the vendored capa-rules; the fake
//! worker also reports an API trace whose names are picked by the overlay bytes from the APIs
//! the rules use, so static and dynamic matches take part in the D-62 comparison. Every
//! capability signal is `Info` with 0 points, and an object whose stages were skipped carries
//! none.
#![no_main]

use std::io::{self, BufReader, PipeReader, PipeWriter};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use av_core::{
    Direction, MAX_EVIDENCE_PER_OBJECT, MAX_EVIDENCE_PER_SIGNAL, ReputationBasis, ScanLimits,
    SignalSource, Verdict,
};
use av_emu_proto::{
    ApiCall, Done, DumpStart, Event, FromWorker, MAX_DATA, Status, ToWorker, VERSION, read_message,
    write_message,
};
use av_scan::archive::{WorkerConnection, WorkerControl};
use av_scan::capa::CapaRules;
use av_scan::carve::{CarveKind, CarveLimits};
use av_scan::emu::{EmuWorker, EmuWorkerLauncher, VIRUS_SELF_DECRYPT_ID};
use av_scan::engine::{
    AllowSource, DUPLICATE_NAME_BYTES, DUPLICATE_PATH_NAMES, DedupLimits, EmulationConfig, Engine,
    EngineConfig, ObjectReport, Origin, Stage,
};
use av_scan::hashdb::{HashDb, parse_sha256_hex};
use av_scan::yara::{RuleSet, builtin_sources};
use libfuzzer_sys::fuzz_target;

const MAX_OBJECTS: u32 = 8;
const MAX_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ENTRIES: u64 = 64;
const MAX_EMULATIONS: u32 = 3;
const OVERLAY_AT: usize = 0x400;
/// Most JSON bytes a duplicate reference may add over listing the copy without the cache:
/// `duplicate_of` (≤ 4 names of ≤ 64 bytes plus `…`, each byte JSON-escaped to ≤ 6 bytes:
/// ≤ ~1.6 KiB), `duplicate_of_index` (≤ 45 bytes) and the "identical to object #N (…)"
/// reason quoting the same bounded path (≤ ~1.7 KiB).
const DUPLICATE_REFERENCE_MAX_JSON: usize = 4096;

/// The first-party built-in rules only (`eicar.yar`): this target exercises carving, padding,
/// deduplication, emulation and capabilities, not rule content. The imported third-party rules
/// (over 9,000, D-284) would push the instrumented process past the 512 MiB smoke-run limit.
fn rules() -> RuleSet {
    static RULES: OnceLock<RuleSet> = OnceLock::new();
    RULES
        .get_or_init(|| {
            let first_party: Vec<_> = builtin_sources()
                .into_iter()
                .filter(|s| !s.origin.contains("thirdparty"))
                .collect();
            assert!(!first_party.is_empty());
            RuleSet::compile(&first_party).unwrap()
        })
        .clone()
}

fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| Engine::new(config(), rules(), HashDb::new()).unwrap())
}

/// The same engine without the duplicate cache (D-62 differential check).
fn engine_without_cache() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let config = EngineConfig {
            dedup: DedupLimits {
                max_entries: 0,
                ..DedupLimits::default()
            },
            ..config()
        };
        Engine::new(config, rules(), HashDb::new()).unwrap()
    })
}

fn config() -> EngineConfig {
    EngineConfig {
        limits: ScanLimits {
            max_file_size: 256 * 1024,
            max_total_unpacked: 4 * 1024 * 1024,
            max_entry_size: 1024 * 1024,
            max_depth: 4,
            max_entries: MAX_ENTRIES,
            max_duration: Duration::from_secs(10),
            ..ScanLimits::default()
        },
        yara_timeout: Duration::from_secs(2),
        carve: CarveLimits {
            max_objects: MAX_OBJECTS,
            max_bytes: MAX_BYTES,
            search_window: 64 * 1024,
            min_padding: 4096,
            max_padding_scan: 1024 * 1024,
        },
        emu_worker: EmuWorker::Launcher(Arc::new(FakeWorker)),
        emulation: Some(EmulationConfig {
            max_per_scan: MAX_EMULATIONS,
            ..EmulationConfig::default()
        }),
        capabilities: CapaRules::bundled(),
        ..EngineConfig::default()
    }
}

/// API names the trace is built from (the overlay bytes pick them).
const TRACE_APIS: &[&str] = &[
    "kernel32!VirtualAlloc",
    "kernel32!VirtualProtect",
    "kernel32!CreateThread",
    "kernel32!CreateMutexA",
    "kernel32!WriteProcessMemory",
    "kernel32!CreateRemoteThread",
    "kernel32!OpenProcess",
    "kernel32!GetTickCount",
    "kernel32!IsDebuggerPresent",
    "kernel32!LoadLibraryA",
    "kernel32!GetProcAddress",
    "advapi32!RegSetValueExW",
    "winhttp!WinHttpOpen",
    "ws2_32!socket",
    "user32!SetWindowsHookExA",
    "kernel32!Sleep",
];

/// In-process stand-in for the emulator worker (D-110): one thread per emulation speaking the
/// real protocol; it answers with two write → execute dumps cut from the sample.
#[derive(Debug)]
struct FakeWorker;

impl EmuWorkerLauncher for FakeWorker {
    fn launch(&self) -> io::Result<WorkerConnection> {
        let (worker_in, client_out) = io::pipe()?;
        let (client_in, worker_out) = io::pipe()?;
        let handle = std::thread::spawn(move || serve(worker_in, worker_out));
        Ok(WorkerConnection {
            to_worker: Box::new(client_out),
            from_worker: Box::new(client_in),
            control: Box::new(FakeControl(Some(handle))),
        })
    }
}

struct FakeControl(Option<JoinHandle<()>>);

impl WorkerControl for FakeControl {
    fn try_wait(&mut self) -> Option<String> {
        self.0
            .as_ref()
            .is_none_or(JoinHandle::is_finished)
            .then(|| self.wait())
    }

    fn kill(&mut self) {}

    fn wait(&mut self) -> String {
        if let Some(handle) = self.0.take() {
            let _ = handle.join();
        }
        "exited".to_owned()
    }
}

fn serve(input: PipeReader, mut output: PipeWriter) {
    let mut input = BufReader::new(input);
    let mut recv = || read_message::<ToWorker, _>(&mut input).ok();
    let Some(ToWorker::Hello { .. }) = recv() else {
        return;
    };
    let mut send = |msg: FromWorker| write_message(&mut output, &msg).is_ok();
    send(FromWorker::HelloAck {
        version: VERSION,
        worker_version: "fuzz fake".to_owned(),
    });
    let Some(ToWorker::Request(request)) = recv() else {
        return;
    };
    let mut sample = Vec::new();
    loop {
        match recv() {
            Some(ToWorker::Data(chunk)) => sample.extend_from_slice(&chunk),
            Some(ToWorker::End) => break,
            _ => return,
        }
    }
    let overlay = sample.get(OVERLAY_AT..).unwrap_or_default();
    let overlay = &overlay[..overlay.len().min(64 * 1024)];
    let headers = &sample[..sample.len().min(0x200)];
    let mut dumps: Vec<(u64, &[u8])> = Vec::new();
    for (address, data) in [(0x1_4000_2000_u64, overlay), (0x1_4000_0000, headers)] {
        if !data.is_empty() && dumps.len() < request.limits.max_dumps as usize {
            dumps.push((address, data));
        }
    }
    for (address, data) in &dumps {
        send(FromWorker::Event(Event::WriteExecute {
            address: *address,
            size: data.len() as u64,
        }));
    }
    for (i, b) in overlay.iter().take(64).enumerate() {
        if let Some(name) = TRACE_APIS.get(usize::from(*b) % TRACE_APIS.len()) {
            send(FromWorker::ApiCall(ApiCall {
                caller: 0x1_4000_1000 + i as u64,
                name: (*name).to_owned(),
            }));
        }
    }
    for (address, data) in dumps {
        send(FromWorker::DumpStart(DumpStart {
            address,
            len: data.len() as u64,
        }));
        for chunk in data.chunks(MAX_DATA) {
            send(FromWorker::DumpData(chunk.to_vec()));
        }
    }
    send(FromWorker::Done(Done {
        status: Status::Exited,
        instructions: 1,
        detail: String::new(),
    }));
}

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// Minimal PE32+ (one `.text` section of 0x200 bytes at 0x200) followed by `tail`.
fn pe(tail: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; OVERLAY_AT];
    out[..2].copy_from_slice(b"MZ");
    put32(&mut out, 0x3c, 0x40);
    out[0x40..0x44].copy_from_slice(b"PE\0\0");
    put16(&mut out, 0x44, 0x8664);
    put16(&mut out, 0x46, 1);
    put16(&mut out, 0x54, 240);
    put16(&mut out, 0x56, 0x0022);
    let opt = 0x58;
    put16(&mut out, opt, 0x20b);
    put32(&mut out, opt + 16, 0x1000);
    out[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    put32(&mut out, opt + 32, 0x1000);
    put32(&mut out, opt + 36, 0x200);
    put32(&mut out, opt + 56, 0x2000);
    put32(&mut out, opt + 60, 0x200);
    put16(&mut out, opt + 68, 3);
    put32(&mut out, opt + 108, 16);
    let s = opt + 240;
    out[s..s + 5].copy_from_slice(b".text");
    put32(&mut out, s + 8, 0x200);
    put32(&mut out, s + 12, 0x1000);
    put32(&mut out, s + 16, 0x200);
    put32(&mut out, s + 20, 0x200);
    put32(&mut out, s + 36, 0x6000_0020);
    for b in &mut out[0x200..OVERLAY_AT] {
        *b = 0xC3;
    }
    out.extend_from_slice(tail);
    out
}

fn check(node: &ObjectReport, carved: &mut (u32, u64), objects: &mut usize) {
    *objects += 1;
    if let Some(hashed) = node.hashed_bytes {
        assert!(hashed <= node.size);
    }
    let mut evidence = 0usize;
    for s in &node.signals {
        if s.id.starts_with("CAPA-") {
            assert_eq!((s.direction, s.score), (Direction::Info, 0), "{}", s.id);
        }
        assert!(s.evidence.len() <= MAX_EVIDENCE_PER_SIGNAL);
        evidence += s.evidence.len();
        for e in &s.evidence {
            assert!(
                e.offset.saturating_add(e.length) <= node.size,
                "evidence outside its object"
            );
        }
    }
    assert!(evidence <= MAX_EVIDENCE_PER_OBJECT);
    if node.duplicate_of.is_some() {
        assert!(node.children.is_empty(), "a duplicate lists no children");
    }
    let mut seen = Vec::new();
    for child in &node.children {
        if let Some(c) = child.carved {
            assert!(
                c.offset.saturating_add(c.length) <= node.size,
                "carved child outside its parent"
            );
            assert_eq!(c.length, child.size);
            assert!(
                !seen.contains(&(c.kind, c.offset, c.length)),
                "duplicate carved child"
            );
            seen.push((c.kind, c.offset, c.length));
            if c.kind != CarveKind::Trimmed {
                carved.0 += 1;
                carved.1 += c.length;
            }
        }
        check(child, carved, objects);
    }
}

fn mentions(report: &ObjectReport, text: &str) -> bool {
    let mut found = false;
    report.walk(&mut |_, n| {
        found |= n.status.reasons().iter().any(|r| r.contains(text));
    });
    found
}

// The engines (rules, capability rules) are built once, before the first input, not inside
// libFuzzer's per-input timeout.
fuzz_target!(init: {
    engine();
    engine_without_cache();
}, |data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let input = match mode {
        0 => pe(rest),
        1 => {
            let mut d = pe(rest);
            let raw = u32::try_from(d.len() - 0x200).unwrap_or(u32::MAX);
            put32(&mut d, 0x58 + 240 + 16, raw);
            d
        }
        2 => {
            let mut d = pe(rest);
            let len = u32::try_from(rest.len()).unwrap_or(u32::MAX);
            put32(&mut d, 0x58 + 112 + 32, OVERLAY_AT as u32);
            put32(&mut d, 0x58 + 112 + 36, len);
            d
        }
        3 => {
            let mut d = pe(rest);
            let pad = usize::from(rest.first().copied().unwrap_or(0)) * 64 + 4097;
            d.resize(d.len() + pad, rest.last().copied().unwrap_or(0));
            d
        }
        4 => {
            let mut d = pe(rest);
            // `.text` characteristics: code | execute | read | write.
            put32(&mut d, 0x58 + 240 + 36, 0xE000_0020);
            d
        }
        _ => rest.to_vec(),
    };
    let e = engine();
    let mut scanner = e.scanner();
    let report = e.scan_bytes(&mut scanner, "x.exe", &input, Origin::default());

    let mut carved = (0u32, 0u64);
    let mut objects = 0usize;
    check(&report, &mut carved, &mut objects);
    assert!(carved.0 <= MAX_OBJECTS, "{} carved objects", carved.0);
    assert!(carved.1 <= MAX_BYTES, "{} carved bytes", carved.1);
    // Top level + carved objects + archive entries + two dumps per emulation, each possibly
    // with a `<trimmed>` child.
    let bound = 2 * (1 + MAX_OBJECTS as usize + MAX_ENTRIES as usize + 2 * MAX_EMULATIONS as usize);
    assert!(objects <= bound, "{objects} objects");
    if mentions(&report, "overlay carving stopped") {
        assert!(report.incomplete());
    }
    check_duplicates(&report);
    check_emulation(&report);

    // D-62: the cache changes nothing but the duplicate references and the statistics.
    let off_engine = engine_without_cache();
    let mut off_scanner = off_engine.scanner();
    let off = off_engine.scan_bytes(&mut off_scanner, "x.exe", &input, Origin::default());
    if time_dependent(&report) || time_dependent(&off) {
        return;
    }
    let duplicates = report.stats.as_ref().map_or(0, |s| s.duplicates);
    let on_len = serde_json::to_vec(&report).unwrap().len();
    let off_len = serde_json::to_vec(&off).unwrap().len();
    let allowed = usize::try_from(duplicates)
        .unwrap()
        .saturating_mul(DUPLICATE_REFERENCE_MAX_JSON)
        .saturating_add(off_len);
    assert!(
        on_len <= allowed,
        "report of {on_len} bytes with the cache, {off_len} without, {duplicates} duplicates"
    );
    compare(&report, &report, &off, &mut vec![report.name.clone()]);
    report.walk(&mut |_, n| assert!(n.skipped_stages.is_empty(), "skipped without an allow list"));

    // H-1 (D-84): the same input with a small clean-hash list.
    let mask = rest.last().copied().unwrap_or(0xFF);
    let mut clean = HashDb::new();
    let mut index = 0usize;
    report.walk(&mut |_, n| {
        if (mask >> (index % 8)) & 1 == 1
            && n.hashed_bytes.is_none()
            && let Some(digest) = parse_sha256_hex(&n.sha256)
        {
            clean.insert(digest, "fuzz");
        }
        index += 1;
    });
    let listed = e.clone().with_clean_hashdb(clean.clone());
    let mut listed_scanner = listed.scanner();
    let on = listed.scan_bytes(&mut listed_scanner, "x.exe", &input, Origin::default());
    on.walk(&mut |_, n| check_skip(n));
    let listed_off = off_engine.clone().with_clean_hashdb(clean);
    let mut listed_off_scanner = listed_off.scanner();
    let off = listed_off.scan_bytes(&mut listed_off_scanner, "x.exe", &input, Origin::default());
    off.walk(&mut |_, n| check_skip(n));
    if time_dependent(&on) || time_dependent(&off) {
        return;
    }
    compare(&on, &on, &off, &mut vec![on.name.clone()]);
});

/// The emulation stage's guarantees (D-110, D-118): bounded per scan, never below a dump,
/// `VIRUS-SELF-DECRYPT` Suspicious with 40 points, the source capped at 40.
fn check_emulation(report: &ObjectReport) {
    let started = report.stats.as_ref().map_or(0, |s| s.emulations);
    assert!(started <= u64::from(MAX_EMULATIONS), "{started} emulations");
    report.walk(&mut |path, n| {
        if path.iter().any(|p| p.starts_with("<emu-dump:")) {
            assert!(
                n.signals
                    .iter()
                    .all(|s| s.source != SignalSource::Emulation),
                "emulation below a dump: {path:?}"
            );
        }
        let mut emulation_points = 0i32;
        for s in n.signals.iter().filter(|s| s.source == SignalSource::Emulation) {
            if s.id == VIRUS_SELF_DECRYPT_ID {
                assert_eq!((s.direction, s.score), (Direction::Suspicious, 40));
            } else {
                assert_eq!((s.direction, s.score), (Direction::Info, 0), "{}", s.id);
            }
            emulation_points += s.score;
        }
        assert!(emulation_points <= 40, "{path:?}: {emulation_points}");
    });
}

/// The early-exit gate's guarantees for one object (D-84).
fn check_skip(n: &ObjectReport) {
    if n.verdict == Verdict::Malicious {
        assert!(
            n.skipped_stages.is_empty(),
            "a Malicious object skipped stages"
        );
    }
    if n.skipped_stages.is_empty() {
        return;
    }
    // No trust provider in this target: the only allow source is the clean-hash list, and a
    // `clean_hash` basis also means that no listed signer applies (D-66).
    assert_eq!(
        n.reputation_basis,
        Some(ReputationBasis::CleanHash),
        "{}",
        n.name
    );
    assert!(n.hashed_bytes.is_none(), "a prefix was allow-listed");
    let stages: Vec<Stage> = n.skipped_stages.iter().map(|s| s.stage).collect();
    assert_eq!(stages, Stage::SKIPPABLE_NOW);
    assert!(
        n.skipped_stages
            .iter()
            .all(|s| s.allow == AllowSource::CleanHash)
    );
    assert!(
        n.signals
            .iter()
            .all(|s| !matches!(s.direction, Direction::Malicious | Direction::Suspicious)),
        "skipped with a harmful signal: {:?}",
        n.signals
    );
    assert!(n.status.is_complete(), "skipped while incomplete");
    assert!(
        n.children
            .iter()
            .all(|c| c.verdict == Verdict::Clean && !c.incomplete())
    );
    assert_eq!(n.verdict, Verdict::Clean);
    assert!(
        n.tlsh.is_none() && n.icon_phash.is_none(),
        "a skipped stage ran"
    );
    assert!(
        n.signals.iter().all(|s| !s.id.starts_with("CAPA-")),
        "the skipped capability stage ran"
    );
    assert!(
        n.signals
            .iter()
            .all(|s| !s.id.starts_with("FUZZY-") && s.id != "PE-ICON-MASQUERADE")
    );
}

/// Whether a time limit (the deadline, a YARA timeout) shaped the report.
fn time_dependent(report: &ObjectReport) -> bool {
    let mut found = false;
    report.walk(&mut |_, n| {
        found |=
            n.status.reasons().iter().any(|r| {
                r.contains("time limit") || r.contains("deadline") || r.contains("timed out")
            });
    });
    found
}

/// Without the cache, the report equals the report with the cache once every duplicate is
/// expanded into the children of the object it references.
fn compare(root: &ObjectReport, on: &ObjectReport, off: &ObjectReport, path: &mut Vec<String>) {
    assert_eq!(on.name, off.name, "{path:?}");
    assert_eq!(on.sha256, off.sha256, "{path:?}");
    assert_eq!(on.verdict, off.verdict, "{path:?}");
    assert_eq!(on.score, off.score, "{path:?}");
    assert_eq!(on.signals, off.signals, "{path:?}");
    assert_eq!(on.incomplete(), off.incomplete(), "{path:?}");
    assert_eq!(on.skipped_stages, off.skipped_stages, "{path:?}");
    assert_eq!(on.tlsh, off.tlsh, "{path:?}");
    assert_eq!(on.icon_phash, off.icon_phash, "{path:?}");
    assert_eq!(on.reputation_basis, off.reputation_basis, "{path:?}");
    assert!(off.duplicate_of.is_none() && off.duplicate_of_index.is_none());
    let children = if let Some(index) = on.duplicate_of_index {
        let (have, want) = (on.status.reasons(), off.status.reasons());
        assert!(want.iter().all(|r| have.contains(r)), "{path:?}");
        assert!(
            have.iter()
                .filter(|r| !want.contains(r))
                .all(|r| r.starts_with("identical to object #")),
            "{path:?}"
        );
        &root.object_at(index).expect("referenced object").children
    } else {
        assert_eq!(on.status, off.status, "{path:?}");
        &on.children
    };
    assert_eq!(children.len(), off.children.len(), "{path:?}");
    for (a, b) in children.iter().zip(&off.children) {
        path.push(a.name.clone());
        compare(root, a, b, path);
        path.pop();
    }
}

/// Every duplicate references an object visited before it with the same content
/// (`duplicate_of_index`, pre-order), its `duplicate_of` is bounded, and it is incomplete
/// whenever anything below that object is. (The first object's own status may also carry its
/// archive entry's read status, which belongs to that entry, not to the content.)
fn check_duplicates(report: &ObjectReport) {
    let mut seen: Vec<(String, bool)> = Vec::new();
    report.walk(&mut |_, node| {
        if let Some(index) = node.duplicate_of_index {
            let names = node.duplicate_of.as_ref().expect("set together");
            assert!(names.len() <= DUPLICATE_PATH_NAMES, "{names:?}");
            assert!(
                names
                    .iter()
                    .all(|n| n.len() <= DUPLICATE_NAME_BYTES + '…'.len_utf8())
            );
            let i = usize::try_from(index).unwrap();
            let (sha, incomplete) = seen.get(i).expect("references an earlier object");
            assert_eq!(
                *sha, node.sha256,
                "references an object with the same content"
            );
            assert_eq!(report.object_at(index).map(|o| &o.sha256), Some(sha));
            if *incomplete {
                assert!(
                    node.incomplete(),
                    "duplicate of an incomplete subtree looks complete"
                );
            }
        } else {
            assert!(node.duplicate_of.is_none());
        }
        let below = node.children.iter().any(ObjectReport::incomplete);
        seen.push((node.sha256.clone(), below));
    });
}
