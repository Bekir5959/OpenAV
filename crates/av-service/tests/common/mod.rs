// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! Shared helpers of the service integration tests: a private installation in a temporary
//! directory, the worker program, signed update directories, log inspection.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use av_ipc::policy::{AllowedImage, ClientRole, file_sha256};
use av_ipc::{Endpoint, Request, Response};
use av_service::{CoreOptions, ServiceCore};
use av_tlog::{Record, Severity};
use av_update::release::{describe_artefact, generate_signing_key, sign_manifest};
use av_update::{ArtefactKind, Keyset, Manifest};
use ed25519_dalek::SigningKey;

/// The `av-worker` program Cargo built for this profile (`cargo test --workspace` builds it;
/// with `-p av-service` build it first: `cargo build -p av-worker`). A missing program fails
/// the test.
pub fn worker_built() -> PathBuf {
    av_testkit::built_program("av-worker")
}

/// A unique IPC endpoint for one test (the production pipe name is fixed on Windows). Unique
/// per process *and* per call: tests of one binary run in parallel, and two of them sharing a
/// pipe name would make the second service see the first one's pipe as squatted while its
/// clients talk to the first service.
pub fn endpoint(data: &Path) -> Endpoint {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if cfg!(windows) {
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Endpoint(format!(r"\\.\pipe\OpenAV.Test.{}.{n}", std::process::id()))
    } else {
        Endpoint::default_for(data)
    }
}

/// A test installation: `install/` with a copy of the worker (and any programs a test adds),
/// `data/` as the service's private data directory.
pub struct Install {
    pub tmp: tempfile::TempDir,
    pub install: PathBuf,
    pub data: PathBuf,
    pub worker: PathBuf,
    pub endpoint: Endpoint,
    pub signer: SigningKey,
    pub keyset: Keyset,
    /// The guard's event source (Phase 9.5 WP A tests); `None`: the platform sensor.
    pub guard_sensor: Option<av_service::guard::SensorFactory>,
    /// The driver's port (Phase 9.5 WP C tests); `None`: the platform port.
    pub driver_port: Option<av_service::driver::PortFactory>,
    /// The processes the driver protects (audit A-6 test); `None`: the platform's list.
    pub protected_pids: Option<av_service::driver::PidSource>,
    /// The pause limit of on-demand scans (audit A-3 test); `None`: the service's own.
    pub scan_pause_limit: Option<std::time::Duration>,
}

impl Install {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let install = tmp.path().join("install");
        std::fs::create_dir(&install).unwrap();
        let worker = install.join(format!("av-worker{}", std::env::consts::EXE_SUFFIX));
        std::fs::copy(worker_built(), &worker).unwrap();
        let data = tmp.path().join("data");
        let signer = generate_signing_key().unwrap();
        let keyset = Keyset::new(1, 1, &[signer.verifying_key().to_bytes()]).unwrap();
        let endpoint = endpoint(&data);
        Self {
            tmp,
            install,
            data,
            worker,
            endpoint,
            signer,
            keyset,
            guard_sensor: None,
            driver_port: None,
            protected_pids: None,
            scan_pause_limit: None,
        }
    }

    /// Options: the test binary is the allowed CLI client.
    pub fn options(&self) -> CoreOptions {
        self.options_with_role(ClientRole::Cli)
    }

    /// Options with the test binary allowed in `role`.
    pub fn options_with_role(&self, role: ClientRole) -> CoreOptions {
        let me = std::env::current_exe().unwrap();
        CoreOptions {
            data_dir: self.data.clone(),
            install_dir: self.install.clone(),
            endpoint: self.endpoint.clone(),
            clients: Some(vec![AllowedImage {
                role,
                sha256: file_sha256(&me).unwrap(),
                path: me,
            }]),
            root_keyset: Some(self.keyset.clone()),
            worker_program: Some(self.worker.clone()),
            scm_names: None,
            guard_sensor: self.guard_sensor.clone(),
            driver_port: self.driver_port.clone(),
            protected_pids: self.protected_pids.clone(),
            scan_pause_limit: self.scan_pause_limit,
            launch_protector: None,
            stop_authorisation: None,
        }
    }

    pub fn start(&self) -> ServiceCore {
        ServiceCore::start(self.options()).unwrap()
    }

    /// Writes an update directory with `files` (kind, name, content), signed by the test key.
    pub fn update(
        &self,
        name: &str,
        counter: u64,
        files: &[(ArtefactKind, &str, &[u8])],
    ) -> PathBuf {
        let now = av_service::core::now_unix();
        self.update_with(
            name,
            counter,
            now - 60,
            now + 30 * 86_400,
            files,
            &[&self.signer],
        )
    }

    /// As [`Install::update`] with an explicit window and signers.
    pub fn update_with(
        &self,
        name: &str,
        counter: u64,
        issued_at: i64,
        expires_at: i64,
        files: &[(ArtefactKind, &str, &[u8])],
        keys: &[&SigningKey],
    ) -> PathBuf {
        let dir = self.tmp.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let mut artefacts = Vec::new();
        for (kind, file, content) in files {
            let p = dir.join(file);
            std::fs::write(&p, content).unwrap();
            artefacts.push(describe_artefact(*kind, file, &p).unwrap());
        }
        let m = Manifest {
            channel: "stable".into(),
            counter,
            issued_at,
            expires_at,
            next_keyset: None,
            artefacts,
        };
        std::fs::write(dir.join("manifest.bin"), sign_manifest(&m, keys).unwrap()).unwrap();
        dir
    }
}

/// A valid YARA rule delivered by a test update.
pub fn test_rule(marker: &str) -> Vec<u8> {
    format!(
        r#"rule openav_update_test_rule {{
  meta:
    id = "OPENAV_UPDATE_TEST_RULE"
    verdict = "suspicious"
    confidence = 90
    score = 50
    attack = ""
    description = "test rule delivered by a signed update"
  strings:
    $a = "{marker}"
  condition:
    $a
}}
"#
    )
    .into_bytes()
}

/// Every verified record of the current log segment.
pub fn records(core: &ServiceCore) -> Vec<Record> {
    let bytes = std::fs::read(core.layout().log_dir().join(av_tlog::LOG_FILE)).unwrap();
    av_tlog::verify(&bytes, core.key()).unwrap().records
}

/// The alarm records of kind `kind`.
pub fn alarms_of(core: &ServiceCore, kind: &str) -> Vec<Record> {
    records(core)
        .into_iter()
        .filter(|r| r.kind == kind && r.severity == Severity::Alarm)
        .collect()
}

/// Calls the service over IPC.
pub fn call(endpoint: &Endpoint, request: &Request) -> Response {
    av_ipc::call(endpoint, None, request).unwrap()
}

/// Waits until `f` is true (or panics after `timeout`).
pub fn wait_until(timeout: Duration, what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}
