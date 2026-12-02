// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! `av-cli net`: network telemetry (network sub-phase, `docs/NETWORK_PLAN.md`).
//!
//! - `net pcap <FILE>`: offline analysis of a pcap / pcapng capture — TLS ClientHellos (SNI,
//!   ALPN, JA3, JA4), DNS queries and answers, and indicator-list findings (WP C).
//! - `net lists check <DIR>`: validates indicator lists and prints their entry counts (WP B).
//! - `net watch`: live connections, DNS queries and (with `--tls`) captured ClientHellos per
//!   process; `--contain` is the opt-in WFP response (WP D, WP E).
//! - `net contain --pid`: opt-in WFP block of one process's image (WP E).
//! - `net exposure`: passive exposure checks (WP F).
//!
//! Detect and report only. Records carry derived facts, never payload bytes.
//!
//! Exit codes ([`NetSummary::exit_code`]): 2 a Malicious decision (network evidence alone never
//! reaches it, D-403), 1 a finding, 3 an incomplete analysis (read error, evicted state,
//! suppressed findings), else 0.

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, TrySendError, sync_channel};
use std::time::{Duration, Instant};

use av_behavior::{EtwConfig, EtwError, EtwStats, Event, EventKind};
use av_core::Verdict;
use av_net::analyze::{AnalysisStats, Analyzer, Record};
use av_net::capture::{CaptureStats, CapturedFrame};
use av_net::flow::{FlowEvent, FlowLimits, FlowTracker};
use av_net::intel::IndicatorSet;
use av_net::monitor::{MonitorLimits, NetMonitor, Observation, ProcessRef};
use av_net::pcap::PcapReader;
use clap::{Subcommand, ValueEnum};
use serde::Serialize;

use crate::display_safe;

/// Output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NetFormat {
    /// One line per record and a summary.
    Human,
    /// One JSON object per record and a final summary object.
    Jsonl,
}

/// `av-cli net` subcommands.
#[derive(Debug, Subcommand)]
pub enum NetCommand {
    /// Analyse a pcap / pcapng capture: TLS ClientHellos (SNI, ALPN, JA3, JA4), DNS, findings.
    Pcap {
        /// Capture file.
        file: PathBuf,
        /// Indicator list directory (`*.txt`; default: no lists, facts only).
        #[arg(long)]
        lists: Option<PathBuf>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = NetFormat::Human)]
        format: NetFormat,
    },
    /// Watch live network activity (Windows, elevated administrator): connections and DNS
    /// queries per process from ETW; with `--tls`, TLS ClientHellos (JA3/JA4, SNI) and DNS
    /// answers from the in-box NDIS packet capture. Passive: findings only.
    Watch {
        /// Indicator list directory (`*.txt`).
        #[arg(long)]
        lists: Option<PathBuf>,
        /// Also capture packets for TLS fingerprints and DNS answers.
        #[arg(long)]
        tls: bool,
        /// Also print every TLS and DNS fact (not only findings).
        #[arg(long)]
        events: bool,
        /// Stop after N seconds and print a summary (default: until Ctrl+C).
        #[arg(long)]
        for_secs: Option<u64>,
        /// Opt-in response: block the network access of a process whose network decision
        /// reaches a score of 50 (WFP dynamic session; filters vanish when the run ends). The
        /// block applies to the process's image, so shared service hosts are never contained.
        #[arg(long)]
        contain: bool,
        /// Output format.
        #[arg(long, value_enum, default_value_t = NetFormat::Human)]
        format: NetFormat,
    },
    /// Opt-in response: block the network access of one process's image through a WFP
    /// dynamic session until the time is up or Ctrl+C (Windows, elevated administrator).
    Contain {
        /// Process id (checked again by creation time before the block).
        #[arg(long)]
        pid: u32,
        /// Release after N seconds (default: until Ctrl+C).
        #[arg(long)]
        for_secs: Option<u64>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = NetFormat::Human)]
        format: NetFormat,
    },
    /// Report network exposure (SMBv1, Remote Desktop without NLA, SMB signing); read-only,
    /// never changes a setting.
    Exposure {
        /// Output format.
        #[arg(long, value_enum, default_value_t = NetFormat::Human)]
        format: NetFormat,
    },
    /// Indicator list operations.
    Lists {
        #[command(subcommand)]
        command: ListsCommand,
    },
}

/// `av-cli net lists` subcommands.
#[derive(Debug, Subcommand)]
pub enum ListsCommand {
    /// Validate every list of a directory and print the entry counts.
    Check {
        /// List directory.
        dir: PathBuf,
    },
}

/// Runs a `net` subcommand; returns the exit code.
pub fn run(out: &mut dyn Write, cmd: NetCommand) -> u8 {
    match exec(out, cmd) {
        Ok(code) => code,
        Err(e) => {
            let _ = out.flush();
            eprintln!("error: {}", display_safe(&e));
            3
        }
    }
}

fn exec(out: &mut dyn Write, cmd: NetCommand) -> Result<u8, String> {
    match cmd {
        NetCommand::Pcap {
            file,
            lists,
            format,
        } => {
            let set = load_lists(lists.as_deref())?;
            let mut failures = 0u64;
            let summary = run_pcap(&file, set, &mut |r| {
                if write_record(out, format, r).is_err() {
                    failures = failures.saturating_add(1);
                }
            })?;
            write_summary(out, format, &summary)?;
            if failures > 0 {
                return Err("report records could not be written".to_owned());
            }
            Ok(summary.exit_code())
        }
        NetCommand::Watch {
            lists,
            tls,
            events,
            for_secs,
            contain,
            format,
        } => {
            let set = load_lists(lists.as_deref())?;
            let opts = WatchOptions {
                lists: set,
                for_secs,
                events,
                attribution_wait: Duration::from_secs(5),
            };
            let fallback = AtomicBool::new(false);
            let stop = crate::behave::platform_stop_flag(&fallback);
            let progress = WatchProgress::default();
            let mut failures = 0u64;
            let capture = tls.then_some(av_net::capture::run_capture);
            let mut wfp = WfpContainer::default();
            let containment: Option<&mut dyn Contain> = if contain { Some(&mut wfp) } else { None };
            let summary = run_watch(
                opts,
                crate::behave::platform_sensor,
                capture,
                containment,
                stop,
                &progress,
                &mut |r| {
                    let written = match r {
                        WatchRecord::Net(r) => write_record(out, format, r),
                        WatchRecord::Contain(c) => write_contain(out, format, c),
                    };
                    if written.is_err() {
                        failures = failures.saturating_add(1);
                    }
                },
            )?;
            write_watch_summary(out, format, &summary)?;
            if failures > 0 {
                return Err("report records could not be written".to_owned());
            }
            Ok(summary.exit_code())
        }
        NetCommand::Contain {
            pid,
            for_secs,
            format,
        } => contain_command(out, pid, for_secs, format),
        NetCommand::Exposure { format } => {
            let checks = av_net::exposure::evaluate(&av_net::exposure::read_registry());
            for c in &checks {
                let line = match format {
                    NetFormat::Jsonl => serde_json::to_string(&serde_json::json!({
                        "record": "exposure",
                        "check": c,
                    }))
                    .map_err(|e| e.to_string())?,
                    NetFormat::Human => display_safe(&format!(
                        "{:<34} {:<11} {}",
                        c.id,
                        format!("{:?}", c.state),
                        c.detail
                    )),
                };
                writeln!(out, "{line}").map_err(|e| e.to_string())?;
            }
            out.flush().map_err(|e| e.to_string())?;
            Ok(exposure_exit_code(&checks))
        }
        NetCommand::Lists {
            command: ListsCommand::Check { dir },
        } => {
            let set = IndicatorSet::load_dir(&dir).map_err(|e| e.to_string())?;
            let counts: Vec<String> = set
                .counts()
                .iter()
                .map(|(k, n)| format!("{} {n}", k.as_str()))
                .collect();
            writeln!(
                out,
                "{} entries ({})",
                set.len(),
                if counts.is_empty() {
                    "none".to_owned()
                } else {
                    counts.join(", ")
                }
            )
            .map_err(|e| e.to_string())?;
            Ok(0)
        }
    }
}

/// Writes one record in `format`.
///
/// # Errors
/// Write or serialisation failures.
pub fn write_record(out: &mut dyn Write, format: NetFormat, r: &Record) -> Result<(), String> {
    let line = match format {
        NetFormat::Human => display_safe(&human_line(r)),
        NetFormat::Jsonl => serde_json::to_string(r).map_err(|e| e.to_string())?,
    };
    writeln!(out, "{line}").map_err(|e| e.to_string())
}

fn write_summary(out: &mut dyn Write, format: NetFormat, s: &NetSummary) -> Result<(), String> {
    let text = match format {
        NetFormat::Jsonl => serde_json::to_string(&serde_json::json!({
            "record": "summary",
            "summary": s,
        }))
        .map_err(|e| e.to_string())?,
        NetFormat::Human => {
            let f = &s.stats.flows;
            let m = &s.stats.monitor;
            let mut t = format!(
                "\nindicators {} | findings {} | suspicious {} | malicious {}\n\
                 frames {} | unsupported {} | malformed {} | fragments skipped {} | tcp flows {} | \
                 tls hellos {} | not tls {} | tls malformed {} | tls gave up {} | flows evicted {} | \
                 open flows {} | dns {} | dns malformed {}\n\
                 monitor observations {} | suppressed {} | processes evicted {}",
                s.indicators,
                s.findings,
                s.suspicious,
                s.malicious,
                f.frames,
                f.unsupported,
                f.malformed,
                f.fragments_skipped,
                f.tcp_flows,
                f.tls_hellos,
                f.not_tls,
                f.tls_malformed,
                f.tls_gave_up,
                f.flows_evicted,
                s.open_flows,
                f.dns_messages,
                f.dns_malformed,
                m.observations,
                m.suppressed,
                m.evicted_processes
            );
            if let Some(e) = &s.read_error {
                t.push_str(&format!("\nread stopped early: {e}"));
            }
            display_safe(&t)
        }
    };
    writeln!(out, "{text}")
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

/// Summary of one analysis.
#[derive(Debug, Clone, Serialize)]
pub struct NetSummary {
    /// Indicator entries loaded.
    pub indicators: usize,
    /// Findings.
    pub findings: u64,
    /// Findings whose process decision was Suspicious.
    pub suspicious: u64,
    /// Findings whose process decision was Malicious.
    pub malicious: u64,
    /// Flows that still waited for bytes when the input ended.
    pub open_flows: usize,
    /// Pipeline counters.
    pub stats: AnalysisStats,
    /// Why reading stopped early, if it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_error: Option<String>,
}

impl NetSummary {
    /// Whether the analysis saw less than everything.
    #[must_use]
    pub fn incomplete(&self) -> bool {
        let f = &self.stats.flows;
        let m = &self.stats.monitor;
        self.read_error.is_some()
            || f.flows_evicted > 0
            || m.evicted_processes > 0
            || m.suppressed > 0
    }

    /// 2 malicious, 1 finding, 3 incomplete, else 0.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.malicious > 0 {
            2
        } else if self.findings > 0 {
            1
        } else if self.incomplete() {
            3
        } else {
            0
        }
    }
}

/// Loads the lists of `dir`, or an empty set.
///
/// # Errors
/// The first list error, as a message.
pub fn load_lists(dir: Option<&Path>) -> Result<IndicatorSet, String> {
    match dir {
        Some(d) => IndicatorSet::load_dir(d).map_err(|e| e.to_string()),
        None => Ok(IndicatorSet::new()),
    }
}

/// Counts one record into the summary.
fn count(summary: &mut NetSummary, r: &Record) {
    if let Record::Finding(f) = r {
        summary.findings = summary.findings.saturating_add(1);
        match f.decision.verdict {
            Verdict::Malicious => summary.malicious = summary.malicious.saturating_add(1),
            Verdict::Suspicious => summary.suspicious = summary.suspicious.saturating_add(1),
            Verdict::Clean => {}
        }
    }
}

/// Analyses a capture file. A read error after the header ends the analysis early and is
/// reported in the summary (the analysis is then incomplete), not as an error.
///
/// # Errors
/// The file cannot be opened or is not a capture file.
pub fn run_pcap(
    path: &Path,
    lists: IndicatorSet,
    on_record: &mut dyn FnMut(&Record),
) -> Result<NetSummary, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut reader = PcapReader::new(std::io::BufReader::new(file))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut summary = NetSummary {
        indicators: lists.len(),
        findings: 0,
        suspicious: 0,
        malicious: 0,
        open_flows: 0,
        stats: AnalysisStats::default(),
        read_error: None,
    };
    let mut analyzer = Analyzer::new(
        FlowTracker::new(FlowLimits::default()),
        NetMonitor::new(lists, MonitorLimits::default()),
    );
    let mut records = Vec::new();
    // Offline: no process attribution.
    let mut attribute = |_, _| None;
    loop {
        match reader.next_frame() {
            Ok(Some(frame)) => {
                analyzer.frame(frame.link, &frame.data, &mut attribute, &mut records);
                for r in records.drain(..) {
                    count(&mut summary, &r);
                    on_record(&r);
                }
            }
            Ok(None) => break,
            Err(e) => {
                summary.read_error = Some(e.to_string());
                break;
            }
        }
    }
    summary.stats = analyzer.stats();
    summary.open_flows = analyzer.open_flows();
    Ok(summary)
}

/// Exit code of `net exposure`: 1 a warning-level exposure, 3 a check that could not be
/// determined (and no warning-level exposure), else 0 (info-level advice does not change it).
#[must_use]
pub fn exposure_exit_code(checks: &[av_net::exposure::ExposureCheck]) -> u8 {
    use av_net::exposure::{ExposureSeverity, ExposureState};
    if checks
        .iter()
        .any(|c| c.state == ExposureState::Exposed && c.severity == ExposureSeverity::Warning)
    {
        1
    } else if checks.iter().any(|c| c.state == ExposureState::Unknown) {
        3
    } else {
        0
    }
}

/// Smallest process `Network` decision score that `net watch --contain` acts on.
pub const CONTAIN_MIN_SCORE: i32 = 50;

/// Shared service hosts: one image runs many unrelated services, so an image-wide block would
/// cut them all (D-406). Critical system processes are refused by `av_ransom::process::inspect`.
pub const SHARED_HOSTS: &[&str] = &[
    "svchost.exe",
    "dllhost.exe",
    "taskhostw.exe",
    "wudfhost.exe",
    "conhost.exe",
    "sihost.exe",
    "runtimebroker.exe",
    "backgroundtaskhost.exe",
    "wmiprvse.exe",
    "spoolsv.exe",
];

/// Why `image` must not be contained by an image-wide block, if so: a shared service host or an
/// OpenAV program (`av-*` next to this program, or this program).
#[must_use]
pub fn image_refusal(image: &Path, own_exe: Option<&Path>) -> Option<String> {
    let name = image.file_name()?.to_string_lossy().to_ascii_lowercase();
    if SHARED_HOSTS.contains(&name.as_str()) {
        return Some(format!(
            "{name} is a shared service host: an image-wide block would cut unrelated services"
        ));
    }
    if let Some(own) = own_exe {
        let same_dir = image.parent().is_some_and(|d| Some(d) == own.parent());
        if image == own || (same_dir && name.starts_with("av-")) {
            return Some("OpenAV's own program".to_owned());
        }
    }
    None
}

/// The image of a live process that may be contained, or why not (gone, protected, critical,
/// shared host, OpenAV itself). The process is identified by PID **and** creation time.
///
/// # Errors
/// The refusal or the reason the process cannot be checked.
pub fn contain_target(key: av_behavior::ProcessKey) -> Result<PathBuf, String> {
    let facts = av_ransom::process::inspect(key, &av_ransom::process::ancestors_of_self())
        .map_err(|e| format!("process {} is not running: {e}", key.pid))?;
    if let Some(why) = facts.protection(true) {
        return Err(format!("process {} is protected: {why}", key.pid));
    }
    let image = facts
        .image
        .ok_or_else(|| format!("process {}: image path unknown", key.pid))?;
    if let Some(why) = image_refusal(&image, std::env::current_exe().ok().as_deref()) {
        return Err(format!("process {} not contained: {why}", key.pid));
    }
    Ok(image)
}

/// Result of a containment attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainOutcome {
    /// The image is blocked.
    Contained,
    /// The image was already blocked by this run.
    AlreadyContained,
    /// Containment is not allowed for this process (the reason says why).
    Refused,
    /// The block could not be set (WFP error, not Windows, not elevated).
    Failed,
    /// The block ended (`net contain`: time up or Ctrl+C; the WFP session closed).
    Released,
}

/// One containment record.
#[derive(Debug, Clone, Serialize)]
pub struct ContainRecord {
    /// The process.
    pub process: ProcessRef,
    /// Its image, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<PathBuf>,
    /// What happened.
    pub outcome: ContainOutcome,
    /// Details (refusal or error), empty when contained.
    pub reason: String,
    /// The indicator whose finding triggered it.
    pub trigger: String,
}

/// The response hook of `net watch --contain` (a trait so tests can script it).
pub trait Contain {
    /// Contains `process`; called at most once per process.
    fn contain(&mut self, process: ProcessRef) -> (ContainOutcome, Option<PathBuf>, String);
}

/// The real hook: one WFP dynamic session (opened on first use) blocking each image once.
#[derive(Debug, Default)]
pub struct WfpContainer {
    block: Option<av_ransom::netblock::NetworkBlock>,
}

impl Contain for WfpContainer {
    fn contain(&mut self, p: ProcessRef) -> (ContainOutcome, Option<PathBuf>, String) {
        let key = av_behavior::ProcessKey {
            pid: p.pid,
            start_time: p.start_time,
        };
        let image = match contain_target(key) {
            Ok(i) => i,
            Err(e) => return (ContainOutcome::Refused, None, e),
        };
        if self
            .block
            .as_ref()
            .is_some_and(|b| b.blocked().contains(&image))
        {
            return (ContainOutcome::AlreadyContained, Some(image), String::new());
        }
        if self.block.is_none() {
            match av_ransom::netblock::NetworkBlock::open() {
                Ok(b) => self.block = Some(b),
                Err(e) => return (ContainOutcome::Failed, Some(image), e),
            }
        }
        let Some(b) = self.block.as_mut() else {
            return (
                ContainOutcome::Failed,
                Some(image),
                "no WFP session".to_owned(),
            );
        };
        match b.block_image(&image) {
            Ok(()) => (ContainOutcome::Contained, Some(image), String::new()),
            Err(e) => (ContainOutcome::Failed, Some(image), e),
        }
    }
}

/// A record of `net watch`.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(untagged)]
pub enum WatchRecord<'a> {
    /// A finding or a TLS / DNS fact.
    Net(&'a Record),
    /// A containment (`--contain`).
    Contain(&'a ContainRecordLine),
}

/// [`ContainRecord`] with its record tag.
#[derive(Debug, Clone, Serialize)]
pub struct ContainRecordLine {
    /// Always `containment`.
    pub record: &'static str,
    /// The containment.
    #[serde(flatten)]
    pub containment: ContainRecord,
}

/// Options of one `net watch` run.
#[derive(Debug, Clone)]
pub struct WatchOptions {
    /// Indicator lists.
    pub lists: IndicatorSet,
    /// Stop after this many seconds.
    pub for_secs: Option<u64>,
    /// Emit TLS / DNS fact records too.
    pub events: bool,
    /// How long a captured flow event waits for the ETW connect event that names its process.
    pub attribution_wait: Duration,
}

/// Progress counters shared with the caller (readiness checks in tests and tools).
#[derive(Debug, Default)]
pub struct WatchProgress {
    /// ETW events received.
    pub events: AtomicU64,
    /// Captured frames received.
    pub frames: AtomicU64,
}

/// Attribution counters.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct AttributionStats {
    /// Captured flow events attributed at once.
    pub immediate: u64,
    /// Captured flow events attributed after waiting for the connect event.
    pub late: u64,
    /// Captured flow events never attributed (inbound flows, DNS through the resolver service,
    /// or a connect event that did not come in time).
    pub unattributed: u64,
    /// Endpoint table entries evicted (oldest first).
    pub table_evictions: u64,
    /// Waiting flow events processed early because the wait queue was full.
    pub queue_overflow: u64,
}

/// Summary of a `net watch` run.
#[derive(Debug, Clone, Serialize)]
pub struct WatchSummary {
    /// Indicator entries loaded.
    pub indicators: usize,
    /// Findings.
    pub findings: u64,
    /// Findings whose process decision was Suspicious.
    pub suspicious: u64,
    /// Findings whose process decision was Malicious.
    pub malicious: u64,
    /// ETW sensor statistics.
    pub sensor: EtwStats,
    /// ETW events the consumer could not take (queue full).
    pub events_dropped: u64,
    /// Packet capture statistics (with `--tls`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureStats>,
    /// Captured frames the consumer could not take (queue full).
    pub frames_dropped: u64,
    /// Attribution of captured flows.
    pub attribution: AttributionStats,
    /// Processes contained (`--contain`).
    pub contained: u64,
    /// Containments refused or failed.
    pub contain_refused_or_failed: u64,
    /// Pipeline counters.
    pub stats: AnalysisStats,
}

impl WatchSummary {
    /// Whether the view is incomplete (losses anywhere).
    #[must_use]
    pub fn incomplete(&self) -> bool {
        let m = &self.stats.monitor;
        self.sensor.lost_any()
            || self.events_dropped > 0
            || self.frames_dropped > 0
            || self.capture.is_some_and(|c| c.lost_any())
            || self.stats.flows.flows_evicted > 0
            || m.evicted_processes > 0
            || m.suppressed > 0
    }

    /// 2 malicious, 1 finding, 3 incomplete, else 0.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.malicious > 0 {
            2
        } else if self.findings > 0 {
            1
        } else if self.incomplete() {
            3
        } else {
            0
        }
    }
}

/// Sets the stop flag when dropped (also on unwinding).
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

enum WatchMsg {
    Event(Event),
    Frame(CapturedFrame),
}

/// Most endpoint → process entries kept.
const MAX_ENDPOINTS: usize = 65_536;
/// Most captured flow events waiting for attribution.
const MAX_WAITING: usize = 4096;

fn canon(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or(a, |v4| SocketAddr::new(IpAddr::V4(v4), a.port())),
        IpAddr::V4(_) => a,
    }
}

#[derive(Default)]
struct Endpoints {
    map: HashMap<(SocketAddr, SocketAddr), ProcessRef>,
    order: VecDeque<(SocketAddr, SocketAddr)>,
}

impl Endpoints {
    fn insert(
        &mut self,
        key: (SocketAddr, SocketAddr),
        p: ProcessRef,
        stats: &mut AttributionStats,
    ) {
        let key = (canon(key.0), canon(key.1));
        if self.map.insert(key, p).is_none() {
            self.order.push_back(key);
        }
        while self.map.len() > MAX_ENDPOINTS {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if self.map.remove(&old).is_some() {
                stats.table_evictions = stats.table_evictions.saturating_add(1);
            }
        }
    }

    fn get(&self, client: SocketAddr, server: SocketAddr) -> Option<ProcessRef> {
        self.map.get(&(canon(client), canon(server))).copied()
    }
}

fn count_watch(summary: &mut WatchSummary, r: &Record) {
    if let Record::Finding(f) = r {
        summary.findings = summary.findings.saturating_add(1);
        match f.decision.verdict {
            Verdict::Malicious => summary.malicious = summary.malicious.saturating_add(1),
            Verdict::Suspicious => summary.suspicious = summary.suspicious.saturating_add(1),
            Verdict::Clean => {}
        }
    }
}

/// Runs the ETW `sensor` (and the packet `capture`, if given) until they stop, `stop` is set
/// or `for_secs` ran out. Records go to `on_record` (TLS / DNS facts only with `events`).
///
/// # Errors
/// A sensor or capture that failed (not Windows, not elevated, ETW errors), as a message.
#[allow(clippy::too_many_lines)]
pub fn run_watch<S, C>(
    opts: WatchOptions,
    sensor: S,
    capture: Option<C>,
    mut containment: Option<&mut dyn Contain>,
    stop: &AtomicBool,
    progress: &WatchProgress,
    on_record: &mut dyn FnMut(WatchRecord<'_>),
) -> Result<WatchSummary, String>
where
    S: FnOnce(&EtwConfig, &mut dyn FnMut(Event) -> bool, &AtomicBool) -> Result<EtwStats, EtwError>
        + Send,
    C: FnOnce(&mut dyn FnMut(CapturedFrame) -> bool, &AtomicBool) -> Result<CaptureStats, String>
        + Send,
{
    let cfg = EtwConfig {
        session_name: "OpenAV-Net-Watch".to_owned(),
        max_duration: opts.for_secs.map(Duration::from_secs),
        ..EtwConfig::default()
    };
    let lists = opts.lists;
    let mut summary = WatchSummary {
        indicators: lists.len(),
        findings: 0,
        suspicious: 0,
        malicious: 0,
        sensor: EtwStats::default(),
        events_dropped: 0,
        capture: None,
        frames_dropped: 0,
        attribution: AttributionStats::default(),
        contained: 0,
        contain_refused_or_failed: 0,
        stats: AnalysisStats::default(),
    };
    let mut analyzer = Analyzer::new(
        FlowTracker::new(FlowLimits::default()),
        NetMonitor::new(lists, MonitorLimits::default()),
    );
    let events_dropped = AtomicU64::new(0);
    let frames_dropped = AtomicU64::new(0);
    let deadline = opts
        .for_secs
        .map(|s| Instant::now().checked_add(Duration::from_secs(s)));
    let (tx, rx) = sync_channel::<WatchMsg>(65_536);
    let mut endpoints = Endpoints::default();
    let mut waiting: VecDeque<(Instant, FlowEvent)> = VecDeque::new();
    let mut records: Vec<Record> = Vec::new();
    let mut attr = AttributionStats::default();

    let (sensor_result, capture_result) = std::thread::scope(|s| {
        let tx_events = tx.clone();
        let sensor_thread = s.spawn(|| {
            let tx = tx_events;
            // Whichever source ends (time up, error), the other one stops too.
            let _stop_all = StopOnDrop(stop);
            sensor(
                &cfg,
                &mut |e| {
                    progress.events.fetch_add(1, Ordering::Relaxed);
                    if let Err(TrySendError::Full(_)) = tx.try_send(WatchMsg::Event(e)) {
                        events_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    true
                },
                stop,
            )
        });
        let capture_thread = capture.map(|c| {
            let tx = tx.clone();
            s.spawn(|| {
                let tx = tx;
                let _stop_all = StopOnDrop(stop);
                c(
                    &mut |f| {
                        progress.frames.fetch_add(1, Ordering::Relaxed);
                        if let Err(TrySendError::Full(_)) = tx.try_send(WatchMsg::Frame(f)) {
                            frames_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        true
                    },
                    stop,
                )
            })
        });
        drop(tx);
        let mut handled: std::collections::HashSet<ProcessRef> = std::collections::HashSet::new();
        let mut emit = |records: &mut Vec<Record>, summary: &mut WatchSummary| {
            for r in records.drain(..) {
                count_watch(summary, &r);
                if opts.events || matches!(r, Record::Finding(_)) {
                    on_record(WatchRecord::Net(&r));
                }
                let Record::Finding(f) = &r else {
                    continue;
                };
                let (Some(hook), Some(p)) = (containment.as_deref_mut(), f.process) else {
                    continue;
                };
                if f.decision.score < CONTAIN_MIN_SCORE || !handled.insert(p) {
                    continue;
                }
                let (outcome, image, reason) = hook.contain(p);
                match outcome {
                    ContainOutcome::Contained | ContainOutcome::AlreadyContained => {
                        summary.contained = summary.contained.saturating_add(1);
                    }
                    ContainOutcome::Refused | ContainOutcome::Failed | ContainOutcome::Released => {
                        summary.contain_refused_or_failed =
                            summary.contain_refused_or_failed.saturating_add(1);
                    }
                }
                let line = ContainRecordLine {
                    record: "containment",
                    containment: ContainRecord {
                        process: p,
                        image,
                        outcome,
                        reason,
                        trigger: f.indicator.id.clone(),
                    },
                };
                on_record(WatchRecord::Contain(&line));
            }
        };
        loop {
            if deadline.is_some_and(|d| d.is_none_or(|d| Instant::now() >= d)) {
                stop.store(true, Ordering::SeqCst);
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(WatchMsg::Event(e)) => {
                    let p = ProcessRef {
                        pid: e.process.pid,
                        start_time: e.process.start_time,
                    };
                    match &e.kind {
                        EventKind::NetworkConnect { local, remote, .. } => {
                            endpoints.insert((*local, *remote), p, &mut attr);
                            analyzer.observe_external(
                                Some(p),
                                &Observation::Connect { remote: *remote },
                                &mut records,
                            );
                            // Captured flow events of this connection that were waiting.
                            let mut keep = VecDeque::with_capacity(waiting.len());
                            for (t, ev) in waiting.drain(..) {
                                let (c, sv) = ev.endpoints();
                                if endpoints.get(c, sv) == Some(p) {
                                    attr.late = attr.late.saturating_add(1);
                                    analyzer.event(ev, Some(p), &mut records);
                                } else {
                                    keep.push_back((t, ev));
                                }
                            }
                            waiting = keep;
                        }
                        EventKind::DnsQuery { name } => analyzer.observe_external(
                            Some(p),
                            &Observation::DnsQuery { name: name.clone() },
                            &mut records,
                        ),
                        EventKind::ProcessStop { .. } => analyzer.forget(p),
                        _ => {}
                    }
                }
                Ok(WatchMsg::Frame(f)) => {
                    let mut evs = Vec::new();
                    analyzer.flow_events(f.link, &f.data, &mut evs);
                    for ev in evs {
                        let (c, sv) = ev.endpoints();
                        if let Some(p) = endpoints.get(c, sv) {
                            attr.immediate = attr.immediate.saturating_add(1);
                            analyzer.event(ev, Some(p), &mut records);
                        } else {
                            if waiting.len() >= MAX_WAITING
                                && let Some((_, old)) = waiting.pop_front()
                            {
                                attr.queue_overflow = attr.queue_overflow.saturating_add(1);
                                attr.unattributed = attr.unattributed.saturating_add(1);
                                analyzer.event(old, None, &mut records);
                            }
                            let due = Instant::now()
                                .checked_add(opts.attribution_wait)
                                .unwrap_or_else(Instant::now);
                            waiting.push_back((due, ev));
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            let now = Instant::now();
            while waiting.front().is_some_and(|(due, _)| *due <= now) {
                if let Some((_, ev)) = waiting.pop_front() {
                    attr.unattributed = attr.unattributed.saturating_add(1);
                    analyzer.event(ev, None, &mut records);
                }
            }
            emit(&mut records, &mut summary);
        }
        for (_, ev) in waiting.drain(..) {
            attr.unattributed = attr.unattributed.saturating_add(1);
            analyzer.event(ev, None, &mut records);
        }
        emit(&mut records, &mut summary);
        let sensor_result = sensor_thread
            .join()
            .map_err(|_| "the ETW sensor thread panicked".to_owned());
        let capture_result = capture_thread.map(|t| {
            t.join()
                .map_err(|_| "the capture thread panicked".to_owned())
        });
        (sensor_result, capture_result)
    });
    summary.sensor = sensor_result?.map_err(|e| format!("ETW sensor: {e}"))?;
    if let Some(c) = capture_result {
        summary.capture = Some(c?.map_err(|e| format!("packet capture: {e}"))?);
    }
    summary.events_dropped = events_dropped.load(Ordering::Relaxed);
    summary.frames_dropped = frames_dropped.load(Ordering::Relaxed);
    summary.attribution = attr;
    summary.stats = analyzer.stats();
    Ok(summary)
}

fn write_contain(
    out: &mut dyn Write,
    format: NetFormat,
    c: &ContainRecordLine,
) -> Result<(), String> {
    let line = match format {
        NetFormat::Jsonl => serde_json::to_string(c).map_err(|e| e.to_string())?,
        NetFormat::Human => {
            let k = &c.containment;
            display_safe(&format!(
                "CONTAIN pid {} {:?}{}{}",
                k.process.pid,
                k.outcome,
                k.image
                    .as_ref()
                    .map_or_else(String::new, |i| format!(" {}", i.display())),
                if k.reason.is_empty() {
                    String::new()
                } else {
                    format!(": {}", k.reason)
                }
            ))
        }
    };
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

/// `net contain --pid`: resolve, check, block, hold, release.
fn contain_command(
    out: &mut dyn Write,
    pid: u32,
    for_secs: Option<u64>,
    format: NetFormat,
) -> Result<u8, String> {
    let key = av_ransom::process::key_of(pid)?;
    let image = contain_target(key)?;
    let mut block = av_ransom::netblock::NetworkBlock::open()?;
    // Re-check the identity right before the block (the PID may have been reused meanwhile).
    let again = contain_target(key)?;
    if again != image {
        return Err(format!(
            "process {pid} changed while it was being contained"
        ));
    }
    block.block_image(&image)?;
    let process = ProcessRef {
        pid,
        start_time: key.start_time,
    };
    let line = |outcome: ContainOutcome, reason: &str| ContainRecordLine {
        record: "containment",
        containment: ContainRecord {
            process,
            image: Some(image.clone()),
            outcome,
            reason: reason.to_owned(),
            trigger: "manual".to_owned(),
        },
    };
    write_contain(out, format, &line(ContainOutcome::Contained, ""))?;
    let fallback = AtomicBool::new(false);
    let stop = crate::behave::platform_stop_flag(&fallback);
    let deadline = for_secs.and_then(|s| Instant::now().checked_add(Duration::from_secs(s)));
    while !stop.load(Ordering::SeqCst) && deadline.is_none_or(|d| Instant::now() < d) {
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(block);
    write_contain(
        out,
        format,
        &line(ContainOutcome::Released, "the WFP session ended"),
    )
    .map(|()| 0)
}

fn write_watch_summary(
    out: &mut dyn Write,
    format: NetFormat,
    s: &WatchSummary,
) -> Result<(), String> {
    let text = match format {
        NetFormat::Jsonl => serde_json::to_string(&serde_json::json!({
            "record": "summary",
            "summary": s,
        }))
        .map_err(|e| e.to_string())?,
        NetFormat::Human => {
            let a = &s.attribution;
            let mut t = format!(
                "\nindicators {} | findings {} | suspicious {} | malicious {}\n\
                 ETW records {} | ETW events lost {} | events dropped {} | frames dropped {}\n\
                 attribution immediate {} | late {} | none {} | table evictions {} | overflow {}",
                s.indicators,
                s.findings,
                s.suspicious,
                s.malicious,
                s.sensor.records,
                s.sensor.etw_events_lost,
                s.events_dropped,
                s.frames_dropped,
                a.immediate,
                a.late,
                a.unattributed,
                a.table_evictions,
                a.queue_overflow
            );
            if let Some(c) = &s.capture {
                t.push_str(&format!(
                    "\ncapture frames {} | fragments {} | lost {} | queue full {} | oversize {} | \
                     sequence errors {} | stopped externally {}",
                    c.frames,
                    c.fragments,
                    c.events_lost,
                    c.queue_full,
                    c.oversize,
                    c.sequence_errors,
                    c.stopped_externally,
                ));
            }
            display_safe(&t)
        }
    };
    writeln!(out, "{text}")
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

/// One human-readable line for a record (control and bidi characters escaped by the caller).
#[must_use]
pub fn human_line(r: &Record) -> String {
    let who = |p: &Option<av_net::monitor::ProcessRef>| {
        p.map_or_else(String::new, |p| format!(" pid {}", p.pid))
    };
    match r {
        Record::Tls(t) => format!(
            "TLS {} -> {}{} sni={} ja3={} ja4={}",
            t.client,
            t.server,
            who(&t.process),
            t.server_name.as_deref().unwrap_or("-"),
            t.ja3,
            t.ja4
        ),
        Record::Dns(d) => {
            let addrs: Vec<String> = d.answer_addrs.iter().map(ToString::to_string).collect();
            format!(
                "DNS {} {} -> {}{} {} answers=[{}]",
                if d.response { "response" } else { "query" },
                d.client,
                d.server,
                who(&d.process),
                d.questions.join(","),
                addrs.join(",")
            )
        }
        Record::Finding(f) => format!(
            "FINDING {}{}: {} ({:?}, score {})",
            f.indicator.id,
            who(&f.process),
            f.signal.reason,
            f.decision.verdict,
            f.decision.score
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposure_exit_codes() {
        use av_net::exposure::{ExposureInputs, evaluate};
        let hardened = ExposureInputs {
            smb1_server_setting: Ok(Some(0)),
            smb1_server_driver_start: Ok(None),
            smb1_client_driver_start: Ok(None),
            rdp_deny_connections: Ok(Some(1)),
            rdp_user_authentication: Ok(Some(1)),
            rdp_policy_deny_connections: Ok(None),
            rdp_policy_user_authentication: Ok(None),
            smb_require_signing: Ok(Some(0)),
        };
        // Info-level advice alone (signing) keeps 0.
        assert_eq!(exposure_exit_code(&evaluate(&hardened)), 0);
        let unknown = ExposureInputs {
            rdp_deny_connections: Err("x".into()),
            ..hardened.clone()
        };
        assert_eq!(exposure_exit_code(&evaluate(&unknown)), 3);
        let exposed = ExposureInputs {
            smb1_client_driver_start: Ok(Some(3)),
            ..unknown
        };
        assert_eq!(exposure_exit_code(&evaluate(&exposed)), 1);
    }

    #[test]
    fn image_refusals() {
        let own = Path::new("C:/OpenAV/av-cli.exe");
        let r = |p: &str| image_refusal(Path::new(p), Some(own));
        assert!(
            r("C:/Windows/System32/svchost.exe")
                .unwrap()
                .contains("shared service host")
        );
        assert!(r("C:/Windows/System32/SvcHost.EXE").is_some());
        assert!(r("C:/Windows/System32/dllhost.exe").is_some());
        assert_eq!(
            r("C:/OpenAV/av-service.exe").as_deref(),
            Some("OpenAV's own program")
        );
        assert!(r("C:/OpenAV/av-cli.exe").is_some());
        // av-* elsewhere is not ours; ordinary programs and LOLBins may be contained.
        assert!(r("C:/Users/x/av-update.exe").is_none());
        assert!(r("C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe").is_none());
        assert!(r("C:/Users/x/AppData/Local/Temp/c2.exe").is_none());
        assert!(image_refusal(Path::new("C:/x/c2.exe"), None).is_none());
    }

    #[test]
    fn exit_codes() {
        let mut s = NetSummary {
            indicators: 0,
            findings: 0,
            suspicious: 0,
            malicious: 0,
            open_flows: 0,
            stats: AnalysisStats::default(),
            read_error: None,
        };
        assert_eq!(s.exit_code(), 0);
        s.read_error = Some("x".into());
        assert_eq!(s.exit_code(), 3);
        s.findings = 1;
        assert_eq!(s.exit_code(), 1);
        s.malicious = 1;
        assert_eq!(s.exit_code(), 2);
    }
}
