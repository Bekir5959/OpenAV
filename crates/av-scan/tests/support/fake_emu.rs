// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
//! An in-process stand-in for the emulator worker program (Phase 6.5 WP C, D-110): a thread that
//! speaks the real `av-emu-proto` session over `std::io::pipe`s and answers every sample with
//! the facts a test function computes from it. It lets the engine's emulation stage (gating,
//! dumps as child objects, the per-scan cap, dedup) be tested on every host; the real worker
//! program is used where PE emulation exists (Windows).

#![allow(dead_code)]

use std::io::{self, BufReader, PipeReader, PipeWriter};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;

use av_emu_proto::{
    ApiCall, Done, DumpStart, Event, FromWorker, MAX_DATA, Request, ToWorker, VERSION,
    read_message, write_message,
};
use av_scan::archive::{WorkerConnection, WorkerControl};
use av_scan::emu::{EmuStatus, EmuWorker, EmuWorkerLauncher};

/// What the fake worker answers for one sample.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// Events, in order (write → execute, budgets, …).
    pub events: Vec<Event>,
    /// Dumps: (emulated address, bytes).
    pub dumps: Vec<(u64, Vec<u8>)>,
    /// API trace: (caller address, `module!name`), sent after the events (Phase 6.5 WP D).
    pub trace: Vec<(u64, String)>,
    /// Final status (`None`: exited).
    pub status: Option<EmuStatus>,
}

impl Facts {
    /// One write → execute region at `address` whose dump is `data`; the sample then exits.
    pub fn unpacked(address: u64, data: &[u8]) -> Self {
        Self {
            events: vec![Event::WriteExecute {
                address,
                size: data.len() as u64,
            }],
            dumps: vec![(address, data.to_vec())],
            trace: Vec::new(),
            status: None,
        }
    }
}

/// Computes the facts for one sample.
pub type Respond = fn(&[u8]) -> Facts;

/// Computes the facts for one request (start address, limits) and sample (Phase 6.5 WP E).
pub type RespondTo = fn(&Request, &[u8]) -> Facts;

#[derive(Debug, Clone, Copy)]
enum Responder {
    Sample(Respond),
    Request(RespondTo),
}

impl Responder {
    fn facts(self, request: &Request, sample: &[u8]) -> Facts {
        match self {
            Self::Sample(f) => f(sample),
            Self::Request(f) => f(request, sample),
        }
    }
}

/// The launcher: counts its launches.
#[derive(Debug)]
pub struct Fake {
    respond: Responder,
    launches: Arc<AtomicUsize>,
}

/// A fake worker answering with `respond`, and its launch counter.
pub fn fake_worker(respond: Respond) -> (EmuWorker, Arc<AtomicUsize>) {
    fake(Responder::Sample(respond))
}

/// A fake worker answering with `respond`, which also sees the request, and its launch counter.
pub fn fake_worker_to(respond: RespondTo) -> (EmuWorker, Arc<AtomicUsize>) {
    fake(Responder::Request(respond))
}

fn fake(respond: Responder) -> (EmuWorker, Arc<AtomicUsize>) {
    let launches = Arc::new(AtomicUsize::new(0));
    let fake = Fake {
        respond,
        launches: Arc::clone(&launches),
    };
    (EmuWorker::Launcher(Arc::new(fake)), launches)
}

/// Number of launches so far.
pub fn launched(counter: &AtomicUsize) -> usize {
    counter.load(Ordering::SeqCst)
}

impl EmuWorkerLauncher for Fake {
    fn launch(&self) -> io::Result<WorkerConnection> {
        self.launches.fetch_add(1, Ordering::SeqCst);
        let (worker_in, client_out) = io::pipe()?;
        let (client_in, worker_out) = io::pipe()?;
        let respond = self.respond;
        let handle = std::thread::spawn(move || serve(worker_in, worker_out, respond));
        Ok(WorkerConnection {
            to_worker: Box::new(client_out),
            from_worker: Box::new(client_in),
            control: Box::new(Control(Some(handle))),
        })
    }
}

/// The fake ends by itself once its session is over or its pipes close.
struct Control(Option<JoinHandle<()>>);

impl WorkerControl for Control {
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
        "fake worker exited".to_owned()
    }
}

fn serve(input: PipeReader, mut output: PipeWriter, respond: Responder) {
    let mut input = BufReader::new(input);
    let mut recv = || read_message::<ToWorker, _>(&mut input).ok();
    let Some(ToWorker::Hello { .. }) = recv() else {
        return;
    };
    let mut send = |msg: FromWorker| write_message(&mut output, &msg).is_ok();
    if !send(FromWorker::HelloAck {
        version: VERSION,
        worker_version: "fake test worker".to_owned(),
    }) {
        return;
    }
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
    let facts = respond.facts(&request, &sample);
    for event in facts.events {
        send(FromWorker::Event(event));
    }
    for (caller, name) in facts.trace {
        send(FromWorker::ApiCall(ApiCall { caller, name }));
    }
    for (address, data) in facts.dumps {
        send(FromWorker::DumpStart(DumpStart {
            address,
            len: data.len() as u64,
        }));
        for chunk in data.chunks(MAX_DATA) {
            send(FromWorker::DumpData(chunk.to_vec()));
        }
    }
    send(FromWorker::Done(Done {
        status: facts.status.unwrap_or(EmuStatus::Exited),
        instructions: 1000.min(request.limits.max_instructions),
        detail: String::new(),
    }));
}
