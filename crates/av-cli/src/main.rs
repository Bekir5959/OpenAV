// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Command-line scanner and JSON report generator.
//!
//! ```text
//! av-cli scan [--format human|jsonl] [--rules DIR]... [--no-builtin-rules] [--hashdb FILE]
//!             [--clean-hashdb FILE] [--signers FILE] [--fuzzy-families FILE]
//!             [--icon-references FILE] [--threads N] [--max-depth N] [--max-file-size-mb N] <PATH>...
//! av-cli quarantine [--store DIR] add <FILE> [--allow-clean] [--force-system]
//! av-cli quarantine [--store DIR] list | restore <ID> [--to PATH] | purge <ID> | audit
//! av-cli watch [--format human|jsonl] [--initial-scan] [--for-secs N] [--workers N]
//!             [--clean-hashdb FILE] [--signers FILE] [--fuzzy-families FILE]
//!             [--icon-references FILE] [--devices] <DIR>...
//! av-cli behave [--format human|jsonl] [--rules DIR] [--events] [--for-secs N]   (Windows, admin)
//! av-cli memscan (--pid N | --all) [--format human|jsonl] [--rules DIR]... [--no-builtin-rules]
//! av-cli amsi register [--dll FILE] [--block] [--allow-unsafe-dll-path] | unregister | status  (Windows, admin)
//! av-cli rules check <DIR>      (YARA *.yar and behaviour *.toml; also DIR/yara, DIR/behavior; capa rules in DIR/capa)
//! av-cli hashdb build --kind malicious|clean --out FILE [--db-version N] <IN.txt>...
//! av-cli hashdb verify|info <FILE> [--format human|jsonl]
//! av-cli hashdb bench <FILE> [--lookups N] [--seed S] [--format human|jsonl]
//! av-cli hashdb synth --count N [--seed S] --out FILE.txt   (synthetic test digests)
//! av-cli icon-hash [--format human|jsonl] <FILE>...   (main icon pHash, for reference sets)
//! av-cli guard run --protect DIR... --state DIR [--suspend] [--terminate] [--quarantine-image]
//!             [--rollback] [--block-network] [--canaries] [--no-baseline] [--for-secs N]
//! av-cli guard rollback --state DIR --process PID:START [--member PID:START]... [--execute]
//! av-cli guard persist baseline --out FILE | diff --baseline FILE
//!             | restore --baseline FILE --store DIR (--id ID... | --all) --yes   [test roots]
//! av-cli service [--data-dir DIR] [--endpoint E] [--server FILE] [--format human|jsonl]
//!             status | alarms [--since N] [--max N] | check | authorise-stop --reason TEXT
//!             | update-apply <DIR>          (talks to the running service, Phase 9)
//! av-cli tlog verify [--key FILE] [--format human|jsonl] <LOG_DIR>   (offline log check)
//! av-cli version
//! av-cli recover shadows | shadow-copy | undelete list|extract | identify   (see recover.rs)
//! av-cli boot baseline | check | restore | secureboot                          (see boot.rs)
//! av-cli net pcap <FILE> [--lists DIR] [--format human|jsonl] | lists check <DIR>  (see net.rs)
//! av-cli net watch [--lists DIR] [--tls] [--events] [--contain] [--for-secs N]   (Windows, admin)
//! av-cli net contain --pid N [--for-secs N] | exposure [--format human|jsonl]
//! av-cli consent --config CFG grant <cape-lookup|cape-upload|llm|local-sandbox> [--accept] | revoke <SCOPE> | status
//! av-cli detonate --config CFG <FILE> [--lookup-only] [--consent-once] [--format human|jsonl]
//! av-cli detonate --sandbox windows --config CFG <FILE> [--consent-once] [--run-secs N] [--networking]
//! av-cli analyze --config CFG <FILE> [--detonate] [--lookup-only] [--consent-once] [--dry-run] …
//! av-cli analysis-log verify (--config CFG | --log FILE) [--format human|jsonl]
//! ```
//!
//! `guard` prints JSON Lines (one record per line, a summary last).
//!
//! Exit codes: 0 clean, 1 suspicious found, 2 malicious found, 3 errors, incomplete scans or
//! usage errors (nothing found but not everything could be scanned). `service` and `tlog`: 0
//! fine, 1 the service or the log reports a problem (findings, tampering), 3 the request failed
//! or was refused.
//! Platform-independent.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use av_cli::behave::{
    BehaveOptions, BehaveRecord, alert_line, platform_devices, platform_sensor, platform_stop_flag,
    run_behave,
};
use av_cli::memscan::{Target as MemTarget, human_lines, human_summary, run_memscan};
use av_cli::quarantine;
use av_cli::service;
use av_cli::watch::{WatchOptions, WatchRecord, run_watch};
use av_cli::{
    EngineOptions, build_engine, collect_targets, display_safe, explain, label, reputation_text,
    run_scan, skipped_text,
};
use av_core::ScanLimits;
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "av-cli",
    version,
    about = "Antivirus command-line scanner (passive: detect and report only)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan files and directories (symlinks/junctions are never followed).
    Scan {
        /// Files or directories to scan.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
        /// Extra YARA rule directory (repeatable).
        #[arg(long = "rules")]
        rule_dirs: Vec<PathBuf>,
        /// Do not load the built-in rule pack.
        #[arg(long)]
        no_builtin_rules: bool,
        /// SHA-256 hash database file (text, or AVHASHDB v2 of kind malicious).
        #[arg(long)]
        hashdb: Option<PathBuf>,
        /// Clean-hash list (text, or AVHASHDB v2 of kind clean): listed files are reported as
        /// known (reputation only; never changes a verdict).
        #[arg(long)]
        clean_hashdb: Option<PathBuf>,
        /// Extra signer list (TOML, docs/RULES.md §4) merged into the bundled list.
        #[arg(long)]
        signers: Option<PathBuf>,
        /// Extra TLSH family list (TOML, docs/RULES.md §6) merged into the bundled list.
        #[arg(long)]
        fuzzy_families: Option<PathBuf>,
        /// Extra icon reference set (TOML, docs/RULES.md §7) merged into the bundled set.
        #[arg(long)]
        icon_references: Option<PathBuf>,
        /// Worker threads (default: up to 4).
        #[arg(long)]
        threads: Option<usize>,
        /// Maximum archive nesting depth.
        #[arg(long)]
        max_depth: Option<u32>,
        /// Largest file to scan in MiB (larger files: prefix only, reported as partial).
        #[arg(long)]
        max_file_size_mb: Option<u64>,
        /// Also print clean files (human format).
        #[arg(long)]
        verbose: bool,
    },
    /// Watch directories and scan files as they are written (real-time, passive: report only).
    Watch {
        /// Directories to watch recursively (links are refused).
        #[arg(required = true)]
        dirs: Vec<PathBuf>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
        /// Extra YARA rule directory (repeatable).
        #[arg(long = "rules")]
        rule_dirs: Vec<PathBuf>,
        /// Do not load the built-in rule pack.
        #[arg(long)]
        no_builtin_rules: bool,
        /// SHA-256 hash database file (text, or AVHASHDB v2 of kind malicious).
        #[arg(long)]
        hashdb: Option<PathBuf>,
        /// Clean-hash list (text, or AVHASHDB v2 of kind clean): listed files are reported as
        /// known (reputation only; never changes a verdict).
        #[arg(long)]
        clean_hashdb: Option<PathBuf>,
        /// Extra signer list (TOML, docs/RULES.md §4) merged into the bundled list.
        #[arg(long)]
        signers: Option<PathBuf>,
        /// Extra TLSH family list (TOML, docs/RULES.md §6) merged into the bundled list.
        #[arg(long)]
        fuzzy_families: Option<PathBuf>,
        /// Extra icon reference set (TOML, docs/RULES.md §7) merged into the bundled set.
        #[arg(long)]
        icon_references: Option<PathBuf>,
        /// Also scan the files that already exist, once, at start-up.
        #[arg(long)]
        initial_scan: bool,
        /// Stop after N seconds and print a summary (default: run until terminated).
        #[arg(long)]
        for_secs: Option<u64>,
        /// Concurrent scans (default: 2).
        #[arg(long, default_value_t = 2)]
        workers: usize,
        /// Also scan newly mounted volumes: USB drives, ISO/VHD (Windows).
        #[arg(long)]
        devices: bool,
        /// Also print clean files (human format).
        #[arg(long)]
        verbose: bool,
    },
    /// Quarantine: explicit, user-initiated (the scanner never quarantines on its own).
    Quarantine {
        /// Store directory (default: AV_QUARANTINE_DIR or the per-user data directory).
        #[arg(long, global = true)]
        store: Option<PathBuf>,
        #[command(subcommand)]
        command: QuarantineCommand,
    },
    /// Monitor process behaviour live with the ETW sensor and the behaviour rules (Windows,
    /// elevated administrator; passive: alerts only).
    Behave {
        /// Output format for alerts and the summary.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
        /// Behaviour rule directory (`*.toml`; default: the built-in pack).
        #[arg(long = "rules")]
        rules_dir: Option<PathBuf>,
        /// Also print every normalized event as a JSON line.
        #[arg(long)]
        events: bool,
        /// Stop after N seconds and print a summary (default: run until terminated).
        #[arg(long)]
        for_secs: Option<u64>,
    },
    /// AMSI provider registration (Windows, elevated administrator). Changes system settings:
    /// only ever runs when invoked explicitly.
    Amsi {
        #[command(subcommand)]
        command: AmsiCommand,
    },
    /// Scan process memory with the YARA rules plus memory heuristics (passive: report only;
    /// Windows; the Linux development backend reads only direct child processes).
    Memscan {
        /// Process id to scan.
        #[arg(long, required_unless_present = "all", conflicts_with = "all")]
        pid: Option<u32>,
        /// Scan every process except this one (Windows).
        #[arg(long)]
        all: bool,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
        /// Extra YARA rule directory (repeatable).
        #[arg(long = "rules")]
        rule_dirs: Vec<PathBuf>,
        /// Do not load the built-in rule pack.
        #[arg(long)]
        no_builtin_rules: bool,
    },
    /// Rule pack utilities.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Hash database utilities: build, verify, describe and benchmark AVHASHDB v2 files.
    Hashdb {
        #[command(subcommand)]
        command: HashdbCommand,
    },
    /// Print the pHash of each file's main icon (developer tool for building icon reference
    /// sets offline: hashes only, never icon files).
    IconHash {
        /// PE files.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
    },
    /// Ransomware guard: detection, opt-in response and rollback, persistence remediation
    /// (Windows: ETW sensor, elevated administrator; Linux: polling development sensor without
    /// process attribution). Passive unless a response flag is given.
    Guard {
        #[command(subcommand)]
        command: GuardCommand,
    },
    /// Talk to the running OpenAV service over its ACL'd IPC. The client verifies that the
    /// endpoint is served by the service program before it sends anything; administrative
    /// verbs need an elevated administrator.
    Service {
        /// The service's data directory (locates the IPC socket outside Windows).
        #[arg(long, global = true)]
        data_dir: Option<PathBuf>,
        /// The IPC endpoint (pipe name or socket path) instead of the default.
        #[arg(long, global = true)]
        endpoint: Option<String>,
        /// The program that must be serving the endpoint (default: av-service next to av-cli).
        #[arg(long, global = true)]
        server: Option<PathBuf>,
        /// Output format.
        #[arg(long, global = true, value_enum, default_value_t = Format::Human)]
        format: Format,
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Tamper-evident event log tools.
    Tlog {
        #[command(subcommand)]
        command: TlogCommand,
    },
    /// Phase 10 minifilter client (Windows, test-signing VM only; docs/PHASE10_PLAN.md). The
    /// driver accepts one client at a time and returns to audit mode when it disconnects.
    Driver {
        #[command(subcommand)]
        command: DriverCommand,
    },
    /// Print version, rule and limit information.
    Version,
    /// Inside Windows Sandbox only: record one detonation (started by the sandbox's logon
    /// command that `detonate --sandbox windows` writes; refuses to run anywhere else).
    #[command(hide = true)]
    WsbRecord {
        /// Confirms that this runs inside Windows Sandbox.
        #[arg(long)]
        inside_windows_sandbox: bool,
        /// The job file (`C:\OpenAV\in\job.json`).
        #[arg(long)]
        job: PathBuf,
        /// The output folder (`C:\OpenAV\out`).
        #[arg(long)]
        out: PathBuf,
    },
    /// Phase 11: consent, detonate, analyze, analysis-log (opt-in; `av_cli::remote`).
    #[command(flatten)]
    Remote(av_cli::remote::RemoteCommand),
    /// Recovery assistant after an infection: shadow copies, NTFS undelete, family
    /// identification (reads; writes only new files you name; never promises decryption).
    Recover {
        #[command(subcommand)]
        command: av_cli::recover::RecoverCommand,
    },
    /// Boot-record protection: baseline, check, image-only restore, Secure Boot state
    /// (physical disks are only read).
    Boot {
        #[command(subcommand)]
        command: av_cli::boot::BootCommand,
    },
    /// Network telemetry: capture analysis and live watch (JA3/JA4, DNS, indicator lists),
    /// opt-in WFP containment, passive exposure checks (docs/NETWORK_PLAN.md).
    Net {
        #[command(subcommand)]
        command: av_cli::net::NetCommand,
    },
}

#[derive(Subcommand)]
enum GuardCommand {
    /// Watch protected folders: baseline backup, detection, opt-in response and rollback.
    Run {
        /// Protected folders.
        #[arg(long = "protect", required = true)]
        protect: Vec<PathBuf>,
        /// Private state directory (backup store, journal); created if missing.
        #[arg(long)]
        state: PathBuf,
        /// Allow suspending a convicted process tree.
        #[arg(long)]
        suspend: bool,
        /// Allow terminating a convicted process tree (implies suspending first).
        #[arg(long)]
        terminate: bool,
        /// Allow quarantining the convicted image (never victim files, never interpreters).
        #[arg(long)]
        quarantine_image: bool,
        /// Allow restoring files from the backup cache after the tree is stopped.
        #[arg(long)]
        rollback: bool,
        /// Block the convicted image's network access (WFP dynamic session; Windows, admin).
        #[arg(long)]
        block_network: bool,
        /// Plant canary files in the protected folders (removed at exit).
        #[arg(long)]
        canaries: bool,
        /// Do not copy the protected folders at start (only capture on first sight).
        #[arg(long)]
        no_baseline: bool,
        /// Stop after N seconds (default: until Ctrl+C).
        #[arg(long)]
        for_secs: Option<u64>,
        /// Backup quota in MiB.
        #[arg(long, default_value_t = 1024)]
        quota_mb: u64,
    },
    /// Plan the rollback of a process tree from the journal; `--execute` carries it out (the
    /// tree must be stopped).
    Rollback {
        /// State directory of the guard run.
        #[arg(long)]
        state: PathBuf,
        /// The convicted process as PID:START (from the guard's records).
        #[arg(long)]
        process: String,
        /// Further members of the convicted set (PID:START, repeatable).
        #[arg(long = "member")]
        members: Vec<String>,
        /// Carry out the plan (default: print it only).
        #[arg(long)]
        execute: bool,
    },
    /// Persistence baseline: snapshot, diff, confirmed restore.
    Persist {
        #[command(subcommand)]
        command: PersistCommand,
        /// Hosts file to use instead of the platform default (tests).
        #[arg(long, global = true)]
        hosts: Option<PathBuf>,
        /// Startup folder instead of the platform defaults (tests; repeatable).
        #[arg(long = "startup", global = true)]
        startup: Vec<PathBuf>,
        /// Task folder instead of the platform default (tests; repeatable).
        #[arg(long = "tasks", global = true)]
        tasks: Vec<PathBuf>,
        /// Do not read the registry and WMI points.
        #[arg(long, global = true)]
        no_registry: bool,
    },
}

#[derive(Subcommand)]
enum PersistCommand {
    /// Take a snapshot and write it to a new file.
    Baseline {
        /// Output file (must not exist).
        #[arg(long)]
        out: PathBuf,
    },
    /// Compare the baseline with the current state.
    Diff {
        /// Baseline file.
        #[arg(long)]
        baseline: PathBuf,
    },
    /// Undo selected changes (asks for `--yes`; moved files are kept in the store).
    Restore {
        /// Baseline file.
        #[arg(long)]
        baseline: PathBuf,
        /// Store for files moved away (an `av-quarantine` store directory).
        #[arg(long)]
        store: PathBuf,
        /// Change ids to undo (from `diff`).
        #[arg(long = "id")]
        ids: Vec<String>,
        /// Undo every change.
        #[arg(long)]
        all: bool,
        /// Confirm the changes.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum ServiceCommand {
    /// Service status: definitions, event log, alarms, integrity, real-time.
    Status,
    /// Warning and alarm records of the current log segment.
    Alarms {
        /// Only records with a larger sequence number.
        #[arg(long, default_value_t = 0)]
        since: u64,
        /// At most this many records (1..=256).
        #[arg(long, default_value_t = av_cli::service::MAX_ALARMS)]
        max: u32,
    },
    /// Run the self-protection checks now (administrator).
    Check,
    /// Allow exactly one service stop within the next minute (administrator).
    AuthoriseStop {
        /// Why (written into the service's log).
        #[arg(long)]
        reason: String,
    },
    /// Verify and install a signed update directory (administrator).
    UpdateApply {
        /// The update directory (`manifest.bin` + artefacts).
        dir: PathBuf,
    },
    /// Replace the service configuration (administrator): validated, applied and recorded by
    /// the service, which restarts the affected components.
    SetConfig {
        /// The new configuration file (TOML, at most 64 KiB); `-` reads standard input.
        file: PathBuf,
    },
    /// Restore a vault entry to its original place (administrator).
    VaultRestore {
        /// Entry identifier.
        id: String,
    },
    /// Delete a vault entry for good (administrator).
    VaultDelete {
        /// Entry identifier.
        id: String,
    },
    /// Trust a finding's SHA-256: later detections of the same content get no response
    /// (administrator).
    Trust {
        /// Finding identifier.
        id: u64,
    },
    /// Change one configuration switch (administrator): respond, terminate, rollback,
    /// block-network.
    SetSwitch {
        /// The switch.
        #[arg(value_enum)]
        switch: SwitchArg,
        /// `on` or `off`.
        #[arg(value_enum)]
        state: OnOff,
    },
    /// Take a new baseline of the system disk's boot records in the service (administrator).
    BootBaseline,
}

/// `service set-switch` names.
#[derive(Clone, Copy, clap::ValueEnum)]
enum SwitchArg {
    /// Respond to malicious files (off: passive mode).
    Respond,
    /// Stop malicious processes.
    Terminate,
    /// Roll back ransomware changes (the guard).
    Rollback,
    /// Cut a suspicious process's network access.
    BlockNetwork,
    /// Watch network connections (the service's network monitor).
    Network,
}

/// `on` / `off`.
#[derive(Clone, Copy, clap::ValueEnum)]
enum OnOff {
    /// On.
    On,
    /// Off.
    Off,
}

#[derive(Subcommand)]
enum TlogCommand {
    /// Verify an event log directory with the installation key (offline; segments sealed by
    /// the service after tampering are listed).
    Verify {
        /// The log directory (`<data-dir>/log`).
        dir: PathBuf,
        /// The installation key (default: `keys/install.key` next to the log directory).
        #[arg(long)]
        key: Option<PathBuf>,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum DriverModeArg {
    /// No requests; everything is allowed.
    Off,
    /// Requests are answered and counted, never applied (default).
    Audit,
    /// Block verdicts fail the image mapping.
    Enforce,
}

#[derive(Subcommand)]
enum DriverCommand {
    /// Print the driver's statistics. Requests that arrive meanwhile are answered `allow`.
    Status {
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
    },
    /// Connect, set the mode and answer the driver's execution requests with the engine's
    /// verdict (fail open on timeouts, errors and overload) until the driver disconnects or
    /// `--for-secs` passes; exits 3 if anything was lost.
    Listen {
        /// Driver mode for this session.
        #[arg(long, value_enum, default_value_t = DriverModeArg::Audit)]
        mode: DriverModeArg,
        /// Also block suspicious images (has an effect in enforce mode only).
        #[arg(long)]
        block_suspicious: bool,
        /// Stop after this many seconds.
        #[arg(long)]
        for_secs: Option<u64>,
        /// Scan threads.
        #[arg(long, default_value_t = 4)]
        workers: usize,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
        /// Extra YARA rule directory (repeatable).
        #[arg(long = "rules")]
        rule_dirs: Vec<PathBuf>,
        /// Do not load the built-in rule pack.
        #[arg(long)]
        no_builtin_rules: bool,
        /// SHA-256 hash database file (text, or AVHASHDB v2 of kind malicious).
        #[arg(long)]
        hashdb: Option<PathBuf>,
        /// Clean-hash list (text, or AVHASHDB v2 of kind clean).
        #[arg(long)]
        clean_hashdb: Option<PathBuf>,
        /// Extra signer list (TOML) merged into the bundled list.
        #[arg(long)]
        signers: Option<PathBuf>,
        /// Freeze this process for the session (repeatable): in enforce mode the driver denies
        /// its file changes and process creations (D-441). The driver releases it when the
        /// session ends.
        #[arg(long = "freeze", value_name = "PID")]
        freeze: Vec<u64>,
    },
}

#[derive(Subcommand)]
enum AmsiCommand {
    /// Register the provider DLL (COM InprocServer32, ThreadingModel Both) and the AMSI provider
    /// key, and create the findings log with its restrictive ACL. Prints every change.
    Register {
        /// Absolute path of `av_amsi.dll` (default: next to this executable). It must live in a
        /// directory only administrators can write: every AMSI host process loads it.
        #[arg(long)]
        dll: Option<PathBuf>,
        /// Return "detected" to the host for high/critical findings (default: passive, report only).
        #[arg(long)]
        block: bool,
        /// Register even when a non-administrator can change the DLL or a directory above it.
        /// DANGEROUS (privilege escalation into every elevated AMSI host): for disposable CI
        /// runners only.
        #[arg(long)]
        allow_unsafe_dll_path: bool,
    },
    /// Remove the AMSI provider key, the COM registration, the configuration and the event
    /// source; lists what is kept (log directory and file).
    Unregister,
    /// Show the registration, the configuration and the log path.
    Status,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Validate every rule file in a directory: YARA (`*.yar`, also in `DIR/yara`) and behaviour
    /// rules (`*.toml`, also in `DIR/behavior`), meta fields included; capa rules in `DIR/capa`
    /// are loaded and every rule the capability matcher does not evaluate is listed.
    Check {
        /// Rule directory.
        dir: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum KindArg {
    /// Known-malicious files (`--hashdb`).
    Malicious,
    /// Known-clean files (`--clean-hashdb`).
    Clean,
}

#[derive(Subcommand)]
enum HashdbCommand {
    /// Build an AVHASHDB v2 database from text lists (`<64 hex> [name]` per line). The output
    /// is written to a temporary file next to FILE, validated completely and then renamed.
    Build {
        /// What the database is for.
        #[arg(long, value_enum)]
        kind: KindArg,
        /// Output file (replaced if it exists).
        #[arg(long)]
        out: PathBuf,
        /// Monotonic database version recorded in the header.
        #[arg(long, default_value_t = 1)]
        db_version: u64,
        /// Input text lists.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
    },
    /// Validate a database completely (either format); exits 3 if it is rejected.
    Verify {
        /// Database file.
        file: PathBuf,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
    },
    /// Describe a database (validated first).
    Info {
        /// Database file.
        file: PathBuf,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
    },
    /// Time lookups on a v2 database (99 % unlisted, 1 % listed digests) in this fresh process;
    /// exits 1 if the median exceeds 2 µs, the peak RSS reaches 64 MB or any answer is wrong.
    Bench {
        /// Database file (AVHASHDB v2, kind malicious).
        file: PathBuf,
        /// Number of lookups.
        #[arg(long, default_value_t = av_cli::hashdb::BENCH_LOOKUPS)]
        lookups: u64,
        /// Seed for choosing the listed digests and generating unlisted ones.
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
    },
    /// Write N deterministic synthetic digests (test data, never real file hashes) as a text
    /// list, for example to build the 10 M acceptance database without data files.
    Synth {
        /// Number of digests.
        #[arg(long)]
        count: u64,
        /// Set seed.
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Output text file (replaced if it exists).
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum QuarantineCommand {
    /// Scan a file and move it into the encrypted quarantine.
    Add {
        /// File to quarantine (links are never followed).
        path: PathBuf,
        /// Quarantine even if the engine finds the file clean.
        #[arg(long)]
        allow_clean: bool,
        /// Allow files inside the Windows directory (never-touch list).
        #[arg(long)]
        force_system: bool,
    },
    /// List quarantined items.
    List {
        /// Output format.
        #[arg(long, value_enum, default_value_t = Format::Human)]
        format: Format,
    },
    /// Restore an item (never overwrites; refuses linked destination directories).
    Restore {
        /// Item id (from `list`).
        id: String,
        /// Destination path (default: the original location).
        #[arg(long)]
        to: Option<PathBuf>,
    },
    /// Permanently delete an item from the store.
    Purge {
        /// Item id (from `list`).
        id: String,
    },
    /// Verify the hash chain of the quarantine audit log and print it.
    Audit,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    /// Human-readable lines for non-clean files and a summary.
    Human,
    /// One JSON object per file plus a final summary object.
    Jsonl,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    match cli.command {
        Command::Version => match build_engine(&EngineOptions::default()) {
            Ok(engine) => {
                let _ = writeln!(
                    out,
                    "av-cli {}\nbuilt-in rules: {} (fingerprint {})",
                    env!("CARGO_PKG_VERSION"),
                    engine.rules().len(),
                    engine.rules().fingerprint()
                );
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        Command::Recover { command } => ExitCode::from(av_cli::recover::run(&mut out, command)),
        Command::Boot { command } => ExitCode::from(av_cli::boot::run(&mut out, command)),
        Command::Net { command } => ExitCode::from(av_cli::net::run(&mut out, command)),
        Command::Remote(command) => av_cli::remote::run(&mut out, command),
        Command::WsbRecord {
            inside_windows_sandbox,
            job,
            out: out_dir,
        } => av_cli::wsb::run_record(inside_windows_sandbox, &job, &out_dir),
        Command::Quarantine { store, command } => {
            run_quarantine(&mut out, store.as_deref(), command)
        }
        Command::Service {
            data_dir,
            endpoint,
            server,
            format,
            command,
        } => {
            let action = match command {
                ServiceCommand::Status => service::Action::Status,
                ServiceCommand::Alarms { since, max } => service::Action::Alarms { since, max },
                ServiceCommand::Check => service::Action::Check,
                ServiceCommand::AuthoriseStop { reason } => {
                    service::Action::AuthoriseStop { reason }
                }
                ServiceCommand::UpdateApply { dir } => service::Action::UpdateApply { dir },
                ServiceCommand::SetConfig { file } => service::Action::SetConfig { file },
                ServiceCommand::VaultRestore { id } => service::Action::VaultRestore { id },
                ServiceCommand::VaultDelete { id } => service::Action::VaultDelete { id },
                ServiceCommand::Trust { id } => service::Action::Trust { id },
                ServiceCommand::SetSwitch { switch, state } => service::Action::SetSwitch {
                    switch: match switch {
                        SwitchArg::Respond => av_ipc::app::Switch::Respond,
                        SwitchArg::Terminate => av_ipc::app::Switch::Terminate,
                        SwitchArg::Rollback => av_ipc::app::Switch::Rollback,
                        SwitchArg::BlockNetwork => av_ipc::app::Switch::BlockNetwork,
                        SwitchArg::Network => av_ipc::app::Switch::NetworkMonitor,
                    },
                    on: matches!(state, OnOff::On),
                },
                ServiceCommand::BootBaseline => service::Action::BootBaseline,
            };
            let target = match service::ServiceTarget::resolve(
                data_dir.as_deref(),
                endpoint.as_deref(),
                server.as_deref(),
            ) {
                Ok(t) => t,
                Err(e) => return fail(&e),
            };
            emit(
                &mut out,
                &service::run(&target, &action, matches!(format, Format::Jsonl)),
            )
        }
        Command::Tlog {
            command: TlogCommand::Verify { dir, key, format },
        } => {
            let key = key.unwrap_or_else(|| {
                dir.parent()
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .join("keys")
                    .join("install.key")
            });
            match service::verify_log(&dir, &key) {
                Ok(segments) => emit(
                    &mut out,
                    &service::render_verification(&segments, matches!(format, Format::Jsonl)),
                ),
                Err(e) => fail(&e),
            }
        }
        Command::Watch {
            dirs,
            format,
            rule_dirs,
            no_builtin_rules,
            hashdb,
            clean_hashdb,
            signers,
            fuzzy_families,
            icon_references,
            initial_scan,
            for_secs,
            workers,
            devices,
            verbose,
        } => {
            let opts = EngineOptions {
                builtin_rules: !no_builtin_rules,
                rule_dirs,
                hashdb,
                clean_hashdb,
                signers,
                fuzzy_families,
                icon_references,
                limits: ScanLimits::default(),
                exec_profile: false,
            };
            let engine = match build_engine(&opts) {
                Ok(e) => e,
                Err(e) => return fail(&e),
            };
            let wopts = WatchOptions {
                roots: dirs,
                duration: for_secs.map(std::time::Duration::from_secs),
                initial_scan,
                workers,
                devices,
            };
            let mut output_failures: u64 = 0;
            let result = run_watch(engine, &wopts, &mut |record| {
                let written = match record {
                    WatchRecord::File(record) => write_record(&mut out, format, verbose, record),
                    WatchRecord::Volume(record) => write_volume_record(&mut out, format, record),
                };
                if !written {
                    output_failures = output_failures.saturating_add(1);
                }
            });
            let ws = match result {
                Ok(ws) => ws,
                Err(e) => return fail(&e),
            };
            let written = match format {
                Format::Jsonl => match serde_json::to_string(&ws) {
                    Ok(line) => writeln!(out, "{line}").and_then(|()| out.flush()).is_ok(),
                    Err(e) => {
                        eprintln!("cannot serialize summary: {e}");
                        false
                    }
                },
                Format::Human => {
                    let s = &ws.summary;
                    let m = &ws.metrics;
                    let v = &ws.volumes;
                    writeln!(
                        out,
                        "\nscanned {} | clean {} | suspicious {} | malicious {} | incomplete {} | errors {}\n\
                         events {} | dropped {} | rescans {} | lost rescans {} | abandoned {}\n\
                         volumes inspected {} | volume findings {} | volume list errors {}",
                        s.scanned,
                        s.clean,
                        s.suspicious,
                        s.malicious,
                        s.incomplete,
                        s.errors,
                        m.events,
                        m.dropped,
                        m.rescans,
                        m.rescans_lost,
                        m.abandoned,
                        v.inspected,
                        v.findings,
                        v.list_errors
                    )
                    .and_then(|()| out.flush())
                    .is_ok()
                }
            };
            if output_failures > 0 || !written {
                eprintln!("error: report records could not be written");
                return ExitCode::from(3);
            }
            ExitCode::from(ws.exit_code())
        }
        Command::Behave {
            format,
            rules_dir,
            events,
            for_secs,
        } => run_behave_command(&mut out, format, rules_dir, events, for_secs),
        Command::Amsi { command } => run_amsi_command(&mut out, command),
        Command::Driver { command } => run_driver_command(&mut out, command),
        Command::Memscan {
            pid,
            all,
            format,
            rule_dirs,
            no_builtin_rules,
        } => {
            let target = match (pid, all) {
                (Some(p), false) => MemTarget::Pid(p),
                (None, true) => MemTarget::All,
                _ => return fail("give exactly one of --pid N or --all"),
            };
            run_memscan_command(&mut out, &target, format, rule_dirs, no_builtin_rules)
        }
        Command::Hashdb { command } => run_hashdb_command(&mut out, command),
        Command::Guard { command } => run_guard_command(&mut out, command),
        Command::IconHash { files, format } => run_icon_hash(&mut out, &files, format),
        Command::Rules {
            command: RulesCommand::Check { dir },
        } => match av_cli::check_rules(&dir) {
            Ok(lines) => {
                for line in lines {
                    let _ = writeln!(out, "{line}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        },
        Command::Scan {
            paths,
            format,
            rule_dirs,
            no_builtin_rules,
            hashdb,
            clean_hashdb,
            signers,
            fuzzy_families,
            icon_references,
            threads,
            max_depth,
            max_file_size_mb,
            verbose,
        } => {
            let mut limits = ScanLimits::default();
            if let Some(d) = max_depth {
                limits.max_depth = d;
            }
            if let Some(mb) = max_file_size_mb {
                limits.max_file_size = mb.saturating_mul(1024 * 1024);
            }
            let opts = EngineOptions {
                builtin_rules: !no_builtin_rules,
                rule_dirs,
                hashdb,
                clean_hashdb,
                signers,
                fuzzy_families,
                icon_references,
                limits,
                exec_profile: false,
            };
            let engine = match build_engine(&opts) {
                Ok(e) => e,
                Err(e) => return fail(&e),
            };
            let threads = threads.unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map_or(1, |n| n.get())
                    .min(4)
            });
            let collected = collect_targets(&paths);
            // Output failures (closed pipe, full disk) make the report unusable: counted below.
            let mut output_failures: u64 = 0;
            let mut summary = run_scan(&engine, &collected, threads, &mut |record| {
                if !write_record(&mut out, format, verbose, record) {
                    output_failures = output_failures.saturating_add(1);
                }
            });
            let summary_written = match format {
                Format::Jsonl => match serde_json::to_string(&summary) {
                    Ok(line) => writeln!(out, "{line}").and_then(|()| out.flush()).is_ok(),
                    Err(e) => {
                        eprintln!("cannot serialize summary: {e}");
                        false
                    }
                },
                Format::Human => writeln!(
                    out,
                    "\nscanned {} | clean {} | suspicious {} | malicious {} | incomplete {} | errors {} | skipped links {} | known {} | unknown {}",
                    summary.scanned,
                    summary.clean,
                    summary.suspicious,
                    summary.malicious,
                    summary.incomplete,
                    summary.errors,
                    summary.skipped,
                    summary.known,
                    summary.unknown
                )
                .and_then(|()| out.flush())
                .is_ok(),
            };
            if !summary_written {
                output_failures = output_failures.saturating_add(1);
            }
            if output_failures > 0 {
                for _ in 0..output_failures {
                    summary.add_output_error();
                }
                eprintln!("error: {output_failures} report record(s) could not be written");
                // An unwritable report is unusable regardless of what it would have said.
                return ExitCode::from(3);
            }
            ExitCode::from(summary.exit_code())
        }
    }
}

/// Writes one record in the chosen format; `false` if it could not be written.
fn write_record(
    out: &mut impl Write,
    format: Format,
    verbose: bool,
    record: &av_cli::FileRecord,
) -> bool {
    match format {
        Format::Jsonl => match serde_json::to_string(record) {
            // Flushed per record: watch output is consumed while the process keeps running.
            Ok(line) => writeln!(out, "{line}").and_then(|()| out.flush()).is_ok(),
            Err(e) => {
                eprintln!(
                    "cannot serialize record for {}: {e}",
                    display_safe(&record.path)
                );
                false
            }
        },
        Format::Human => match label(record, verbose) {
            None => true,
            Some(l) => {
                // Clean records show their reputation: `clean (unknown)`,
                // `clean (known: os_signature)` (D-64), and the stages the allow-only early
                // exit skipped: `clean (known: clean_hash; skipped fuzzy, icon, emulation
                // (clean_hash))` (D-84).
                let l = match (reputation_text(record), skipped_text(record)) {
                    (Some(rep), Some(skip)) if l.trim_end() == "clean" => {
                        format!("clean ({rep}; {skip})")
                    }
                    (Some(rep), None) if l.trim_end() == "clean" => format!("clean ({rep})"),
                    _ => l.to_owned(),
                };
                let mut ok = writeln!(out, "{l} {}", display_safe(&record.path)).is_ok();
                for line in explain(record) {
                    ok &= writeln!(out, "           {line}").is_ok();
                }
                ok && out.flush().is_ok()
            }
        },
    }
}

/// Writes one volume finding of `watch --devices` (always shown: it is suspicious).
fn write_volume_record(
    out: &mut impl Write,
    format: Format,
    record: &av_cli::volume::VolumeFindingRecord,
) -> bool {
    let line = match format {
        Format::Jsonl => match serde_json::to_string(record) {
            Ok(line) => line,
            Err(e) => {
                eprintln!("cannot serialize volume finding {}: {e}", record.id);
                return false;
            }
        },
        Format::Human => record.human_line(),
    };
    writeln!(out, "{line}").and_then(|()| out.flush()).is_ok()
}

fn run_quarantine(
    out: &mut impl Write,
    store_dir: Option<&std::path::Path>,
    command: QuarantineCommand,
) -> ExitCode {
    let store = match quarantine::open_store(store_dir) {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    let ok = |r: std::io::Result<()>| {
        if r.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        }
    };
    match command {
        QuarantineCommand::Add {
            path,
            allow_clean,
            force_system,
        } => {
            let engine = match build_engine(&EngineOptions::default()) {
                Ok(e) => e,
                Err(e) => return fail(&e),
            };
            let opts = quarantine::AddOptions {
                allow_clean,
                force_system,
            };
            match quarantine::add(&engine, &store, &path, opts) {
                Err(e) => fail(&e),
                Ok(res) => {
                    let mut text = format!(
                        "quarantined {} as {} (verdict {:?}, sha256 {})",
                        display_safe(&path.display().to_string()),
                        res.outcome.id,
                        res.report.verdict,
                        res.report.sha256
                    );
                    if !res.outcome.original_deleted {
                        text.push_str(&format!(
                            "\nWARNING: the original could not be removed: {}",
                            display_safe(res.outcome.delete_error.as_deref().unwrap_or("unknown"))
                        ));
                    }
                    if let Some(e) = &res.outcome.audit_error {
                        text.push_str(&format!(
                            "\nWARNING: audit log not written: {}",
                            display_safe(e)
                        ));
                    }
                    let complete =
                        res.outcome.original_deleted && res.outcome.audit_error.is_none();
                    if writeln!(out, "{text}").is_err() || !complete {
                        ExitCode::from(3)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
            }
        }
        QuarantineCommand::List { format } => match store.list() {
            Err(e) => fail(&e.to_string()),
            Ok(entries) => {
                let mut res = Ok(());
                for e in &entries {
                    let line = match format {
                        Format::Jsonl => match serde_json::to_string(e) {
                            Ok(l) => l,
                            Err(err) => return fail(&format!("cannot serialize {}: {err}", e.id)),
                        },
                        Format::Human => match (&e.metadata, &e.error) {
                            (Some(m), _) => format!(
                                "{}  {}  {}  {} bytes  {}",
                                e.id,
                                m.quarantined_at,
                                m.verdict.as_deref().unwrap_or("-"),
                                m.size,
                                display_safe(&m.original_path.display)
                            ),
                            (None, err) => format!(
                                "{}  UNREADABLE: {}",
                                e.id,
                                display_safe(err.as_deref().unwrap_or("unknown"))
                            ),
                        },
                    };
                    res = res.and(writeln!(out, "{line}"));
                }
                if matches!(format, Format::Human) {
                    res = res.and(writeln!(out, "{} item(s)", entries.len()));
                }
                ok(res)
            }
        },
        QuarantineCommand::Restore { id, to } => match store.restore(&id, to.as_deref()) {
            Err(e) => fail(&e.to_string()),
            Ok(dest) => ok(writeln!(
                out,
                "restored {id} to {}",
                display_safe(&dest.display().to_string())
            )),
        },
        QuarantineCommand::Purge { id } => match store.purge(&id) {
            Err(e) => fail(&e.to_string()),
            Ok(()) => ok(writeln!(out, "purged {id}")),
        },
        QuarantineCommand::Audit => match store.audit_log() {
            Err(e) => fail(&e.to_string()),
            Ok(records) => {
                let mut res = Ok(());
                for r in &records {
                    match serde_json::to_string(r) {
                        Ok(line) => res = res.and(writeln!(out, "{}", display_safe(&line))),
                        Err(e) => return fail(&format!("cannot serialize audit record: {e}")),
                    }
                }
                res = res.and(writeln!(out, "hash chain OK: {} record(s)", records.len()));
                ok(res)
            }
        },
    }
}

fn run_hashdb_command(out: &mut impl Write, command: HashdbCommand) -> ExitCode {
    use av_cli::hashdb;
    use av_scan::hashdb::DbKind;
    let print = |out: &mut dyn Write, lines: &[String]| {
        let ok = lines
            .iter()
            .all(|l| writeln!(out, "{}", display_safe(l)).is_ok());
        if ok && out.flush().is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        }
    };
    let json = |out: &mut dyn Write, value: &dyn erased::Json| match value.to_json() {
        Ok(line) => {
            if writeln!(out, "{line}").and_then(|()| out.flush()).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            }
        }
        Err(e) => fail(&format!("cannot serialize: {e}")),
    };
    match command {
        HashdbCommand::Build {
            kind,
            out: target,
            db_version,
            inputs,
        } => {
            let kind = match kind {
                KindArg::Malicious => DbKind::Malicious,
                KindArg::Clean => DbKind::Clean,
            };
            let started = std::time::Instant::now();
            match hashdb::build(&inputs, &target, kind, db_version) {
                Ok(s) => print(
                    out,
                    &[format!(
                        "built {} ({kind}, db_version {db_version}): {} records ({} duplicates \
                         merged), {} labels, {} filter fingerprints, {} bytes in {:.1} s",
                        target.display(),
                        s.records,
                        s.duplicates,
                        s.labels,
                        s.fingerprints,
                        s.bytes,
                        started.elapsed().as_secs_f64()
                    )],
                ),
                Err(e) => fail(&e),
            }
        }
        HashdbCommand::Verify { file, format } | HashdbCommand::Info { file, format } => {
            match hashdb::inspect(&file) {
                Ok(info) => match format {
                    Format::Human => print(out, &info.lines()),
                    Format::Jsonl => json(out, &info),
                },
                Err(e) => fail(&e),
            }
        }
        HashdbCommand::Bench {
            file,
            lookups,
            seed,
            format,
        } => match hashdb::bench(&file, lookups, seed) {
            Ok(report) => {
                let failures = report.failures();
                let written = match format {
                    Format::Human => {
                        let mut lines = report.lines();
                        lines.push(if failures.is_empty() {
                            "PASS: median ≤ 2 µs, peak RSS < 64 MB, no wrong answers".to_string()
                        } else {
                            format!("FAIL: {}", failures.join("; "))
                        });
                        print(out, &lines)
                    }
                    Format::Jsonl => json(out, &report),
                };
                if written != ExitCode::SUCCESS {
                    written
                } else if failures.is_empty() {
                    ExitCode::SUCCESS
                } else {
                    eprintln!(
                        "error: hash database benchmark targets missed: {}",
                        failures.join("; ")
                    );
                    ExitCode::from(1)
                }
            }
            Err(e) => fail(&e),
        },
        HashdbCommand::Synth {
            count,
            seed,
            out: target,
        } => match hashdb::synth(count, seed, &target) {
            Ok(()) => print(
                out,
                &[format!(
                    "wrote {count} synthetic digests (seed {seed}) to {}",
                    target.display()
                )],
            ),
            Err(e) => fail(&e),
        },
    }
}

/// Object-safe JSON serialization for the `hashdb` reports.
mod erased {
    pub trait Json {
        fn to_json(&self) -> serde_json::Result<String>;
    }
    impl<T: serde::Serialize> Json for T {
        fn to_json(&self) -> serde_json::Result<String> {
            serde_json::to_string(self)
        }
    }
}

fn run_memscan_command(
    out: &mut impl Write,
    target: &MemTarget,
    format: Format,
    rule_dirs: Vec<PathBuf>,
    no_builtin_rules: bool,
) -> ExitCode {
    let engine = match build_engine(&EngineOptions {
        builtin_rules: !no_builtin_rules,
        rule_dirs,
        ..EngineOptions::default()
    }) {
        Ok(e) => e,
        Err(e) => return fail(&e),
    };
    let mut output_failures: u64 = 0;
    let result = run_memscan(
        target,
        engine.rules(),
        &av_memscan::MemScanLimits::default(),
        &mut |report| {
            let written = match format {
                Format::Human => human_lines(report)
                    .iter()
                    .all(|line| writeln!(out, "{line}").is_ok()),
                Format::Jsonl => match serde_json::to_string(&serde_json::json!({
                    "record": "process",
                    "process": report,
                })) {
                    Ok(line) => writeln!(out, "{line}").is_ok(),
                    Err(_) => false,
                },
            };
            if !written {
                output_failures = output_failures.saturating_add(1);
            }
        },
    );
    let summary = match result {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    let written = match format {
        Format::Human => writeln!(out, "{}", human_summary(&summary)),
        Format::Jsonl => match serde_json::to_string(&serde_json::json!({
            "record": "summary",
            "summary": summary,
        })) {
            Ok(line) => writeln!(out, "{line}"),
            Err(e) => Err(std::io::Error::other(e)),
        },
    }
    .and_then(|()| out.flush())
    .is_ok();
    if output_failures > 0 || !written {
        eprintln!("error: report records could not be written");
        return ExitCode::from(3);
    }
    ExitCode::from(summary.exit_code())
}

fn run_behave_command(
    out: &mut impl Write,
    format: Format,
    rules_dir: Option<PathBuf>,
    events: bool,
    for_secs: Option<u64>,
) -> ExitCode {
    let opts = BehaveOptions {
        rules_dir,
        for_secs,
    };
    let fallback = std::sync::atomic::AtomicBool::new(false);
    // Ctrl+C sets the flag (Windows): sessions stop and the summary is still printed.
    let stop = platform_stop_flag(&fallback);
    let mut output_failures: u64 = 0;
    let result = run_behave(
        &opts,
        platform_devices(),
        platform_sensor,
        stop,
        events,
        &mut |record| {
            let written = match (format, record) {
                (Format::Human, BehaveRecord::Alert(a)) => {
                    writeln!(out, "{}", display_safe(&alert_line(a))).is_ok()
                }
                _ => match serde_json::to_string(&record) {
                    Ok(line) => writeln!(out, "{line}").is_ok(),
                    Err(_) => false,
                },
            };
            if !written {
                output_failures = output_failures.saturating_add(1);
            }
        },
    );
    let summary = match result {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    let written = match format {
        Format::Jsonl => match serde_json::to_string(&serde_json::json!({
            "record": "summary",
            "summary": summary,
        })) {
            Ok(line) => writeln!(out, "{line}").and_then(|()| out.flush()).is_ok(),
            Err(_) => false,
        },
        Format::Human => {
            let (s, e) = (&summary.sensor, &summary.engine);
            writeln!(
                out,
                "\nalerts {} | suspicious {} | malicious {}\n\
                 ETW records {} | ignored {} | decode failures {} | queue full {} | events lost {} | \
                 RT buffers lost {} | RT lost notices {} | session stopped externally {}\n\
                 engine events {} | lost notices {} | out of order {} | processes {} | incomplete {} | \
                 tree evictions {} | partial evictions {} | score evictions {}",
                summary.alerts,
                summary.suspicious,
                summary.malicious,
                s.records,
                s.ignored,
                s.decode_failures,
                s.queue_full,
                s.etw_events_lost,
                s.realtime_buffers_lost,
                s.realtime_lost_notices,
                s.session_stopped_externally,
                e.events,
                e.lost_notices,
                e.out_of_order,
                e.processes,
                e.incomplete_processes,
                e.tree_evictions,
                e.partial_evictions,
                e.score_evictions
            )
            .and_then(|()| out.flush())
            .is_ok()
        }
    };
    if output_failures > 0 || !written {
        eprintln!("error: report records could not be written");
        return ExitCode::from(3);
    }
    ExitCode::from(summary.exit_code())
}

#[cfg(windows)]
fn run_amsi_command(out: &mut impl Write, command: AmsiCommand) -> ExitCode {
    let result = match command {
        AmsiCommand::Register {
            dll,
            block,
            allow_unsafe_dll_path,
        } => {
            let dll = match dll {
                Some(d) => d,
                None => match std::env::current_exe() {
                    Ok(exe) => exe.with_file_name("av_amsi.dll"),
                    Err(e) => return fail(&format!("cannot locate av-cli.exe: {e}")),
                },
            };
            if allow_unsafe_dll_path {
                eprintln!(
                    "WARNING: --allow-unsafe-dll-path: the DLL location is not checked for \
                     user write access. Every AMSI host, including elevated and SYSTEM \
                     processes, will load this DLL. Use this on disposable CI runners only."
                );
            }
            av_amsi::win::register(&dll, block, allow_unsafe_dll_path)
        }
        AmsiCommand::Unregister => av_amsi::win::unregister(),
        AmsiCommand::Status => {
            let st = av_amsi::win::status();
            let log = st
                .config
                .log_path
                .as_ref()
                .map_or_else(|| "(none)".to_owned(), |p| p.display().to_string());
            Ok(vec![
                format!("clsid: {}", av_amsi::CLSID_STR),
                format!("dll: {}", st.dll.as_deref().unwrap_or("(not registered)")),
                format!(
                    "threading_model: {}",
                    st.threading_model.as_deref().unwrap_or("(none)")
                ),
                format!("provider_registered: {}", st.provider_registered),
                format!(
                    "mode: {}",
                    if st.config.block { "block" } else { "passive" }
                ),
                format!("log_path: {log}"),
            ])
        }
    };
    match result {
        Ok(lines) => {
            for line in lines {
                let _ = writeln!(out, "{}", display_safe(&line));
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

#[cfg(not(windows))]
fn run_amsi_command(_out: &mut impl Write, _command: AmsiCommand) -> ExitCode {
    fail("the AMSI provider is Windows-only")
}

#[cfg(windows)]
fn run_driver_command(out: &mut impl Write, command: DriverCommand) -> ExitCode {
    use av_cli::driver::{DriverEvent, ListenOptions, run_listen};
    use av_driver_client::client::read_stats;
    use av_driver_client::windows::CommPort;
    use av_driver_proto::{Mode, PORT_NAME};
    use std::sync::Arc;

    fn write_driver_line(out: &mut impl Write, format: Format, event: &DriverEvent) -> bool {
        match format {
            Format::Jsonl => writeln!(out, "{}", event.to_json()).is_ok(),
            Format::Human => writeln!(out, "{}", event.to_human()).is_ok(),
        }
    }

    // `listen` builds its engine before it connects: from the connection on, the driver sends
    // its requests to this client, and compiling the built-in rules takes seconds since D-284.
    // A request waiting for that would miss the driver's reply timeout (allowed, counted as
    // `too late`; D-438).
    let engine = if let DriverCommand::Listen {
        rule_dirs,
        no_builtin_rules,
        hashdb,
        clean_hashdb,
        signers,
        ..
    } = &command
    {
        let opts = EngineOptions {
            builtin_rules: !*no_builtin_rules,
            rule_dirs: rule_dirs.clone(),
            hashdb: hashdb.clone(),
            clean_hashdb: clean_hashdb.clone(),
            signers: signers.clone(),
            fuzzy_families: None,
            icon_references: None,
            limits: ScanLimits::default(),
            exec_profile: false,
        };
        match build_engine(&opts) {
            Ok(e) => {
                // Warm-up: the first rule scanner of a process (and the first scan) set up state
                // that later ones reuse. Each request creates its scanner before its measured
                // scan, so on a cold engine the first request after the connection missed the
                // driver's reply timeout although its scan took 0.2 s (CI, after the reload).
                let mut scanner = e.scanner();
                let _ = e.scan_bytes(
                    &mut scanner,
                    "warm-up",
                    b"OpenAV warm-up",
                    av_scan::engine::Origin::default(),
                );
                drop(scanner);
                Some(Arc::new(e))
            }
            Err(e) => return fail(&e),
        }
    } else {
        None
    };
    let port = match CommPort::connect(PORT_NAME) {
        Ok(p) => p,
        Err(e) => {
            return fail(&format!(
                "cannot connect to the driver port {PORT_NAME}: {e}"
            ));
        }
    };
    match command {
        DriverCommand::Status { format } => {
            match read_stats(&port, std::time::Duration::from_secs(5)) {
                Ok(reading) => {
                    let ok = write_driver_line(out, format, &DriverEvent::Stats(reading.stats));
                    if reading.answered > 0 || reading.undecodable > 0 {
                        eprintln!(
                            "answered {} request(s) with allow while waiting ({} reply                              failure(s)); {} undecodable message(s)",
                            reading.answered, reading.reply_failures, reading.undecodable
                        );
                    }
                    if ok && reading.reply_failures == 0 && reading.undecodable == 0 {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(3)
                    }
                }
                Err(e) => fail(&e.to_string()),
            }
        }
        DriverCommand::Listen {
            mode,
            block_suspicious,
            for_secs,
            workers,
            format,
            freeze,
            ..
        } => {
            let Some(engine) = engine else {
                return fail("the scan engine was not built");
            };
            let listen = ListenOptions {
                mode: match mode {
                    DriverModeArg::Off => Mode::Off,
                    DriverModeArg::Audit => Mode::Audit,
                    DriverModeArg::Enforce => Mode::Enforce,
                },
                block_suspicious,
                duration: for_secs.map(std::time::Duration::from_secs),
                workers,
                freeze,
            };
            let mut output_failures = 0u64;
            let result = run_listen(Arc::new(port), engine, &listen, &mut |event| {
                if !write_driver_line(out, format, event) {
                    output_failures = output_failures.saturating_add(1);
                }
            });
            match result {
                Ok(summary) => {
                    let m = &summary.metrics;
                    eprintln!(
                        "received {} | scanned replies {} | blocks sent {} | fallbacks: timeout {} \
                         overloaded {} error {} | late results {} | reply failures {} | too late {} \
                         | decode errors {} | dropped output {}{}",
                        m.received,
                        m.scan_replies,
                        m.blocks_sent,
                        m.fallback_timeout,
                        m.fallback_overloaded,
                        m.fallback_error,
                        m.late_results,
                        m.reply_failures,
                        m.replies_too_late,
                        m.decode_errors,
                        summary.dropped_events,
                        if summary.disconnected {
                            " | driver disconnected"
                        } else {
                            ""
                        }
                    );
                    if output_failures > 0 {
                        ExitCode::from(3)
                    } else {
                        ExitCode::from(summary.exit_code())
                    }
                }
                Err(e) => fail(&e),
            }
        }
    }
}

#[cfg(not(windows))]
fn run_driver_command(_out: &mut impl Write, _command: DriverCommand) -> ExitCode {
    fail("the driver client is Windows-only (test-signing VM, docs/PHASE10_PLAN.md)")
}

/// `av-cli icon-hash`: one line (or JSON object) per file; exit code 3 when any file has no
/// hash.
fn run_icon_hash(out: &mut impl Write, files: &[PathBuf], format: Format) -> ExitCode {
    let max = ScanLimits::default().max_file_size;
    let mut missing = false;
    for path in files {
        let record = match av_cli::fuzzy::icon_hash(path, max) {
            Ok(record) => record,
            Err(e) => {
                missing = true;
                eprintln!("error: {}", display_safe(&e));
                continue;
            }
        };
        missing |= record.phash.is_none();
        let line = match format {
            Format::Jsonl => serde_json::to_string(&record).map_err(|e| e.to_string()),
            Format::Human => Ok(match (&record.phash, &record.error) {
                (Some(hash), _) => format!(
                    "{hash}  {}{}",
                    display_safe(&record.path),
                    if record.is_dll { "  (DLL)" } else { "" }
                ),
                (None, error) => format!(
                    "no hash           {}: {}",
                    display_safe(&record.path),
                    error.as_deref().unwrap_or("unknown")
                ),
            }),
        };
        match line {
            Ok(line) => {
                if writeln!(out, "{line}").is_err() {
                    return ExitCode::from(3);
                }
            }
            Err(e) => return fail(&e),
        }
    }
    if out.flush().is_err() || missing {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    }
}

/// Writes one JSON line; `false` when it could not be written.
fn json_line(out: &mut impl Write, value: &impl serde::Serialize) -> bool {
    match serde_json::to_string(value) {
        Ok(line) => writeln!(out, "{line}").and_then(|()| out.flush()).is_ok(),
        Err(_) => false,
    }
}

fn run_guard_command(out: &mut impl Write, command: GuardCommand) -> ExitCode {
    use av_ransom::guard::GuardOptions;
    match command {
        GuardCommand::Run {
            protect,
            state,
            suspend,
            terminate,
            quarantine_image,
            rollback,
            block_network,
            canaries,
            no_baseline,
            for_secs,
            quota_mb,
        } => {
            // One guard per machine: the service's answers the processes when it runs.
            if let Ok(target) = av_cli::service::ServiceTarget::resolve(None, None, None)
                && av_cli::service::service_runs_guard(&target)
            {
                return fail(
                    "the OpenAV service runs the ransomware guard; `guard run` would answer \
                     the same processes a second time. Disable [guard] in the service \
                     configuration (or stop the service) first",
                );
            }
            let engine = match build_engine(&EngineOptions::default()) {
                Ok(e) => e,
                Err(e) => return fail(&e),
            };
            let opts = av_cli::ransom::GuardRunOptions {
                guard: GuardOptions {
                    protect,
                    state_dir: state,
                    mode: av_core::ResponseMode {
                        allow_suspend: suspend,
                        allow_terminate: terminate,
                        allow_quarantine: quarantine_image,
                        allow_rollback: rollback,
                    },
                    block_network,
                    canaries,
                    baseline: !no_baseline,
                    backup: av_ransom::backup::BackupConfig {
                        max_total_bytes: quota_mb.saturating_mul(1024 * 1024),
                        ..av_ransom::backup::BackupConfig::default()
                    },
                    ..GuardOptions::default()
                },
                duration: for_secs.map(std::time::Duration::from_secs),
                poll: std::time::Duration::from_millis(250),
            };
            let fallback = std::sync::atomic::AtomicBool::new(false);
            let stop = platform_stop_flag(&fallback);
            let mut failures = 0u64;
            let result = av_cli::ransom::run_guard(
                &opts,
                Box::new(av_cli::ransom::ScanJudge::new(engine)),
                stop,
                &mut |r| {
                    if !json_line(out, r) {
                        failures = failures.saturating_add(1);
                    }
                },
            );
            match result {
                Ok(summary) => {
                    let ok = json_line(
                        out,
                        &serde_json::json!({"record": "summary", "summary": summary}),
                    );
                    if failures > 0 || !ok {
                        return ExitCode::from(3);
                    }
                    ExitCode::from(summary.exit_code())
                }
                Err(e) => fail(&e),
            }
        }
        GuardCommand::Rollback {
            state,
            process,
            members,
            execute,
        } => {
            let subject = match av_cli::ransom::parse_process(&process) {
                Ok(k) => k,
                Err(e) => return fail(&e),
            };
            let members: Result<Vec<_>, _> = members
                .iter()
                .map(|m| av_cli::ransom::parse_process(m))
                .collect();
            let members = match members {
                Ok(m) => m,
                Err(e) => return fail(&e),
            };
            match av_ransom::guard::Guard::offline_rollback(
                &state,
                av_ransom::backup::BackupConfig::default(),
                subject,
                &members,
                execute,
            ) {
                Ok((steps, results, bad, dropped)) => {
                    let failed = results.iter().filter(|r| !r.ok).count();
                    let ok = json_line(
                        out,
                        &serde_json::json!({
                            "record": "rollback",
                            "executed": execute,
                            "plan": steps,
                            "results": results,
                            "journal_bad_lines": bad,
                            "journal_dropped_activities": dropped,
                        }),
                    );
                    if !ok || failed > 0 || bad > 0 || dropped > 0 {
                        ExitCode::from(3)
                    } else {
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => fail(&e),
            }
        }
        GuardCommand::Persist {
            command,
            hosts,
            startup,
            tasks,
            no_registry,
        } => {
            let roots = av_cli::ransom::persist_roots(hosts, startup, tasks, no_registry);
            run_persist(out, command, &roots)
        }
    }
}

fn run_persist(
    out: &mut impl Write,
    command: PersistCommand,
    roots: &av_ransom::persist::Roots,
) -> ExitCode {
    use av_ransom::persist;
    let load = |p: &std::path::Path| -> Result<persist::Snapshot, String> {
        av_cli::ransom::read_bounded(p, persist::MAX_SNAPSHOT_BYTES)
            .and_then(|b| persist::parse_snapshot(&b))
    };
    match command {
        PersistCommand::Baseline { out: file } => {
            let snap = persist::collect(roots);
            let bytes = match serde_json::to_vec(&snap) {
                Ok(b) => b,
                Err(e) => return fail(&e.to_string()),
            };
            if let Err(e) = av_cli::ransom::write_new(&file, &bytes) {
                return fail(&e);
            }
            let ok = json_line(
                out,
                &serde_json::json!({
                    "record": "persist_baseline",
                    "items": snap.items.len(),
                    "errors": snap.errors,
                    "file": file.display().to_string(),
                }),
            );
            if ok && snap.errors.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(3)
            }
        }
        PersistCommand::Diff { baseline } => {
            let base = match load(&baseline) {
                Ok(b) => b,
                Err(e) => return fail(&e),
            };
            let now = persist::collect(roots);
            let changes = persist::diff(&base, &now);
            let ok = json_line(
                out,
                &serde_json::json!({
                    "record": "persist_diff",
                    "changes": changes,
                    "errors": now.errors,
                    "limits": "changes made before the baseline and by kernel-mode code are not visible",
                }),
            );
            if !ok {
                ExitCode::from(3)
            } else if changes.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        PersistCommand::Restore {
            baseline,
            store,
            ids,
            all,
            yes,
        } => {
            if !yes {
                return fail(
                    "restoring persistence points changes the system: add --yes to confirm",
                );
            }
            if ids.is_empty() && !all {
                return fail("give --id ID (repeatable) or --all");
            }
            let base = match load(&baseline) {
                Ok(b) => b,
                Err(e) => return fail(&e),
            };
            let store = match av_cli::quarantine::open_store(Some(&store)) {
                Ok(s) => s,
                Err(e) => return fail(&e),
            };
            let changes = persist::diff(&base, &persist::collect(roots));
            let mut failed = 0usize;
            for id in &ids {
                if !changes.iter().any(|c| &c.id == id) {
                    failed = failed.saturating_add(1);
                    let _ = json_line(
                        out,
                        &serde_json::json!({"record": "persist_restore", "id": id, "ok": false, "detail": "no such change"}),
                    );
                }
            }
            for c in changes.iter().filter(|c| all || ids.contains(&c.id)) {
                let r = persist::restore(c, &store);
                if r.is_err() {
                    failed = failed.saturating_add(1);
                }
                let (ok, detail) = match r {
                    Ok(d) => (true, d),
                    Err(e) => (false, e),
                };
                let _ = json_line(
                    out,
                    &serde_json::json!({"record": "persist_restore", "id": c.id, "ok": ok, "detail": detail}),
                );
            }
            if failed > 0 {
                ExitCode::from(3)
            } else {
                ExitCode::SUCCESS
            }
        }
    }
}
/// Writes a client command's output (already escaped) and returns its exit code.
fn emit(out: &mut impl Write, r: &service::Rendered) -> ExitCode {
    let mut ok = true;
    for line in &r.out {
        ok &= writeln!(out, "{line}").is_ok();
    }
    ok &= out.flush().is_ok();
    for line in &r.err {
        eprintln!("{line}");
    }
    if ok {
        ExitCode::from(r.exit)
    } else {
        eprintln!("error: cannot write the output");
        ExitCode::from(service::EXIT_ERROR)
    }
}

fn fail(message: &str) -> ExitCode {
    // Messages can carry attacker-chosen file names (D-34): escape control and bidi characters.
    eprintln!("error: {}", display_safe(message));
    ExitCode::from(3)
}
