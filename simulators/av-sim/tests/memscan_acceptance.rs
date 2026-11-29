// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Phase 6 acceptance (`docs/PROJECT_BRIEF.md` §8): "a test payload decrypted in memory is caught
//! by YARA".
//!
//! Starts `av-sim mem-decrypt`, scans its memory before decryption (negative: no YARA hit), lets
//! it decrypt the XOR-encrypted EICAR string into a private RW page and a private RX page, scans
//! again and requires the exact `EICAR_EMBEDDED` rule in the private regions holding both pages,
//! plus `MEM-PRIVATE-EXEC` on the RX page; then the simulator wipes and frees the pages and exits.
//!
//! - Linux: a normal test over the development backend (`/proc/<pid>/maps` + `/proc/<pid>/mem`;
//!   the simulator is a direct child).
//! - Windows: `#[ignore]`d; run by the blocking "Memory scanner acceptance" step of the Windows CI
//!   job with `-- --ignored` (real `VirtualQueryEx`/`ReadProcessMemory`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use av_core::{Policy, SignalSource, Verdict};
use av_memscan::region::{ID_PRIVATE_EXEC, RegionKind};
use av_memscan::{MemScanLimits, ProcessReport, RegionReport, scan_process};
use av_scan::yara::RuleSet;

const RULE: &str = "EICAR_EMBEDDED";

struct Sim {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Sim {
    fn start(dir: &std::path::Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_av-sim"))
            .args(["mem-decrypt", "--i-am-in-a-vm", "--dir"])
            .arg(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start av-sim mem-decrypt");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn line(&mut self) -> String {
        let mut l = String::new();
        let n = self.stdout.read_line(&mut l).unwrap();
        assert!(n > 0, "av-sim ended early");
        println!("{}", l.trim_end());
        l
    }

    fn next_stage(&mut self) {
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }
}

/// Parses `key=0x<addr>+<len>` from a stage line.
fn range(line: &str, key: &str) -> (u64, u64) {
    let v = line
        .split_whitespace()
        .find_map(|f| f.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("no {key}= in {line}"));
    let (addr, len) = v.split_once('+').unwrap();
    (
        u64::from_str_radix(addr.trim_start_matches("0x"), 16).unwrap(),
        len.parse().unwrap(),
    )
}

fn scan(pid: u32, rules: &RuleSet) -> ProcessReport {
    let mut scanner = rules.scanner();
    let mut matcher = |d: &[u8], t| scanner.scan(d, t);
    let mut source = av_memscan::platform::open(pid).expect("open the simulator process");
    let r = scan_process(
        pid,
        source.as_mut(),
        &mut matcher,
        &MemScanLimits::default(),
        &Policy::default(),
    );
    println!(
        "pid {pid}: {:?} score {} regions {}/{} bytes {} status {:?}",
        r.verdict, r.score, r.regions_scanned, r.regions_total, r.bytes_scanned, r.status
    );
    assert_eq!(r.outcome, av_memscan::ProcessOutcome::Scanned);
    r
}

fn yara_ids(r: &RegionReport) -> Vec<&str> {
    r.signals
        .iter()
        .filter(|s| s.source == SignalSource::Yara)
        .map(|s| s.id.as_str())
        .collect()
}

fn region_holding(report: &ProcessReport, (addr, len): (u64, u64)) -> &RegionReport {
    report
        .regions
        .iter()
        .find(|r| addr >= r.base && addr + len <= r.base + r.size)
        .unwrap_or_else(|| panic!("no reported region holds {addr:#x}+{len}: {report:#?}"))
}

fn run_acceptance() {
    let dir = tempfile::tempdir().unwrap();
    let rules = RuleSet::builtin().unwrap();
    let mut sim = Sim::start(dir.path());
    let pid = sim.child.id();

    let first = sim.line();
    assert!(
        first.contains(&format!("pid={pid} stage=encrypted")),
        "{first}"
    );
    // Negative: before decryption the process holds no EICAR string.
    let before = scan(pid, &rules);
    for r in &before.regions {
        assert!(yara_ids(r).is_empty(), "YARA hit before decryption: {r:#?}");
    }
    assert!(before.reasons.iter().all(|id| !id.starts_with("EICAR")));
    // A clean result only counts if memory was actually read, completely.
    assert!(before.bytes_scanned > 0, "{before:#?}");
    assert!(
        before.status.is_complete(),
        "{:?}; incomplete regions: {:#?}",
        before.status,
        before
            .regions
            .iter()
            .filter(|r| !r.status.is_complete())
            .collect::<Vec<_>>()
    );

    sim.next_stage();
    let second = sim.line();
    assert!(second.contains("stage=decrypted"), "{second}");
    let rw = range(&second, "rw");
    let rx = range(&second, "rx");
    assert_eq!((rw.1, rx.1), (68, 68));

    let after = scan(pid, &rules);
    let rw_region = region_holding(&after, rw);
    assert_eq!(yara_ids(rw_region), [RULE], "{rw_region:#?}");
    assert_eq!(rw_region.kind, RegionKind::Private);
    assert!(rw_region.protection.starts_with("rw"));
    let rx_region = region_holding(&after, rx);
    assert_eq!(yara_ids(rx_region), [RULE], "{rx_region:#?}");
    assert_eq!(rx_region.kind, RegionKind::Private);
    assert_eq!(rx_region.protection, "r-x");
    assert!(
        rx_region.signals.iter().any(|s| s.id == ID_PRIVATE_EXEC),
        "{rx_region:#?}"
    );
    // The hit is located at the region (address range in the signal path).
    let path = format!(
        "mem:{:#x}-{:#x}",
        rx_region.base,
        rx_region.base + rx_region.size
    );
    assert!(
        rx_region
            .signals
            .iter()
            .filter(|s| s.id == RULE)
            .all(|s| s.path == [path.clone()])
    );
    assert!(after.verdict >= Verdict::Suspicious, "{after:#?}");
    assert!(after.bytes_scanned > 0);
    assert!(after.status.is_complete(), "{:?}", after.status);
    assert!(after.reasons.iter().any(|id| id == RULE));
    // The report never carries the payload bytes.
    let json = serde_json::to_string(&after).unwrap();
    assert!(!json.contains("EICAR-STANDARD"));

    sim.next_stage();
    let last = sim.line();
    assert!(last.contains("wiped and freed"), "{last}");
    assert!(sim.child.wait().unwrap().success());
}

#[cfg(target_os = "linux")]
#[test]
fn memscan_acceptance_dev_backend() {
    run_acceptance();
}

#[cfg(windows)]
#[test]
#[ignore = "Phase 6 acceptance: reads another process's memory via ReadProcessMemory; run by the \
            blocking memory-scanner step of the Windows CI job with -- --ignored"]
fn memscan_acceptance_windows() {
    run_acceptance();
}
