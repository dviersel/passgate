// SPDX-License-Identifier: GPL-3.0-or-later
//! In-process daemon on a real socket with the fake backend and FakeVault.
#![allow(dead_code, clippy::unused_async, clippy::unused_async_trait_impl, clippy::doc_markdown)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use passgate_backend_api::{ClientIdentity, IdentifyError, KeyCell, KeyGuard};
use passgate_backend_fake::{FakeBackend, FakePeerIdentifier, FakeSession, UserAction};
use passgate_daemon::clock::ManualClock;
use passgate_daemon::policy_store::PolicyStore;
use passgate_daemon::{Components, Daemon, SoundPlayer};
use passgate_domain::{CodeSignature, Policy, ProcessIdentity, ProcessSummary, Tab};
use passgate_proto::{ClientMsg, DaemonMsg, ErrorCode, Request, Response, read_frame, write_frame};
use passgate_testkit::FakeVault;
use tokio::net::{UnixListener, UnixStream};

pub fn identity(pid: u32) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        pid_version: 1,
        executable: PathBuf::from("/bin/bash"),
        code_signature: CodeSignature::Unsigned,
        ancestors: vec![
            ProcessSummary { pid: 2, name: "claude".into() },
            ProcessSummary { pid: 3, name: "zsh".into() },
            ProcessSummary { pid: 1, name: "launchd".into() },
        ],
    }
}

/// A terminal tab.
pub fn tab(device: u32) -> Tab {
    Tab::Terminal { device, leader_pid: 50 + device, leader_version: 1 }
}

/// Whether the system has `tool`; if not, says that a test part is skipped.
pub fn have_tool(tool: &str) -> bool {
    let found = Path::new(tool).exists();
    if !found {
        eprintln!("skipped in part: no {tool} on this machine");
    }
    found
}

pub struct Harness {
    pub dir: tempfile::TempDir,
    pub socket: PathBuf,
    /// The SSH agent socket.
    pub agent_socket: PathBuf,
    pub backend: FakeBackend,
    pub clock: ManualClock,
    pub vault: Arc<FakeVault>,
    pub daemon: Arc<Daemon>,
    /// The login session: screen lock, sleep and closed tabs.
    pub session: FakeSession,
    /// The key cell the daemon and the vault share.
    pub key_cell: KeyCell,
    /// Prompt sounds the daemon played (shared across restarts).
    #[cfg(feature = "insecure-dev")]
    pub sound: passgate_daemon::RecordingPlayer,
    who: Who,
    tab: Shared<Option<Tab>>,
    player: Arc<dyn SoundPlayer>,
    budgets: Budgets,
}

type Shared<T> = Arc<Mutex<T>>;
type Who = Shared<Result<ProcessIdentity, IdentifyError>>;

/// A started daemon.
struct Running {
    socket: PathBuf,
    agent_socket: PathBuf,
    vault: Arc<FakeVault>,
    clock: ManualClock,
    key_cell: KeyCell,
    daemon: Arc<Daemon>,
}

/// The daemon's time limits.
#[derive(Clone, Copy)]
pub struct Budgets {
    pub approval: Duration,
    pub request: Duration,
    pub write: Duration,
    pub agent_message: Duration,
    pub agent_idle: Duration,
    /// Audit records kept while locked.
    pub audit_buffer: usize,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            approval: passgate_daemon::APPROVAL_TIMEOUT,
            request: passgate_daemon::CONNECTION_TIMEOUT,
            write: passgate_daemon::WRITE_TIMEOUT,
            agent_message: passgate_daemon::ssh::agent::MESSAGE_TIMEOUT,
            agent_idle: passgate_daemon::ssh::agent::IDLE_TIMEOUT,
            audit_buffer: passgate_daemon::access::MAX_PENDING_AUDIT,
        }
    }
}

impl Harness {
    pub async fn start() -> Self {
        Self::start_with(Some(Policy::default())).await
    }

    /// `policy: None` leaves no policy file (simulates deletion).
    pub async fn start_with(policy: Option<Policy>) -> Self {
        Self::start_with_budgets(policy, Budgets::default()).await
    }

    /// Like [`Harness::start_with`], with approvals timing out after `d`.
    pub async fn start_with_timeout(policy: Option<Policy>, d: Duration) -> Self {
        Self::start_with_budgets(policy, Budgets { approval: d, ..Budgets::default() }).await
    }

    pub async fn start_with_budgets(policy: Option<Policy>, budgets: Budgets) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(&dir.path().join("fake")).unwrap();
        let key = backend.enroll().unwrap();
        if let Some(p) = policy {
            PolicyStore::new(dir.path()).commit(&backend, &key, &p).unwrap();
        }
        drop(key);
        let who = Arc::new(Mutex::new(Ok(identity(100))));
        #[cfg(feature = "insecure-dev")]
        let sound = passgate_daemon::RecordingPlayer::default();
        #[cfg(feature = "insecure-dev")]
        let player: Arc<dyn SoundPlayer> = Arc::new(sound.clone());
        #[cfg(not(feature = "insecure-dev"))]
        let player: Arc<dyn SoundPlayer> = Arc::new(passgate_daemon::NoSound);
        let (session, tab) = (FakeSession::default(), Arc::default());
        let running = Self::spawn_daemon(dir.path(), &backend, (&who, &tab), &player, &session, "pgated.sock", budgets);
        let Running { socket, agent_socket, vault, clock, key_cell, daemon } = running;
        Self {
            dir,
            socket,
            agent_socket,
            backend,
            clock,
            vault,
            daemon,
            session,
            key_cell,
            #[cfg(feature = "insecure-dev")]
            sound,
            who,
            tab,
            player,
            budgets,
        }
    }

    /// Starts a daemon process on `dir` (state survives, memory does not).
    fn spawn_daemon(
        dir: &Path,
        backend: &FakeBackend,
        (who, tab): (&Who, &Shared<Option<Tab>>),
        player: &Arc<dyn SoundPlayer>,
        session: &FakeSession,
        socket_name: &str,
        budgets: Budgets,
    ) -> Running {
        let w = Arc::clone(who);
        let (client, tab) = (Arc::clone(who), Arc::clone(tab));
        let peers = FakePeerIdentifier::scripted(move |_| w.lock().unwrap().clone()).scripted_client(move |_| {
            let process = client.lock().unwrap().clone()?;
            Ok(ClientIdentity { process, tab: tab.lock().unwrap().clone(), program: None })
        });
        let key_cell = KeyCell::new();
        let vault = Arc::new(FakeVault::seeded(key_cell.clone()));
        let clock = ManualClock::default();
        let c = Components {
            approval: Arc::new(backend.clone()),
            keys: Arc::new(backend.clone()),
            peers: Arc::new(peers),
            vault: vault.clone(),
            key_cell: key_cell.clone(),
            clock: Arc::new(clock.clone()),
            sound: Arc::clone(player),
            session: Arc::new(session.clone()),
        };
        let daemon = Daemon::new(c, dir, true).unwrap();
        let daemon = daemon.with_approval_timeout(budgets.approval).with_request_timeout(budgets.request);
        let daemon = daemon.with_write_timeout(budgets.write).with_audit_buffer(budgets.audit_buffer);
        let daemon = daemon.with_agent_message_timeout(budgets.agent_message);
        let daemon = Arc::new(daemon.with_agent_idle_timeout(budgets.agent_idle));
        let socket = dir.join(socket_name);
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(Arc::clone(&daemon).serve(listener));
        let agent_socket = dir.join(socket_name.replace("pgated", "agent"));
        let listener = UnixListener::bind(&agent_socket).unwrap();
        tokio::spawn(Arc::clone(&daemon).serve_agent(listener));
        Running { socket, agent_socket, vault, clock, key_cell, daemon }
    }

    /// Simulates the daemon being killed and restarted by launchd: a new
    /// daemon on the same state directory and backend, nothing in memory.
    pub fn restart(&mut self) {
        let name = format!("pgated-{}.sock", self.dir.path().read_dir().unwrap().count());
        let who = (&self.who, &self.tab);
        let running =
            Self::spawn_daemon(self.dir.path(), &self.backend, who, &self.player, &self.session, &name, self.budgets);
        (self.socket, self.agent_socket) = (running.socket, running.agent_socket);
        (self.vault, self.clock, self.daemon) = (running.vault, running.clock, running.daemon);
        self.key_cell = running.key_cell;
    }

    pub fn state_dir(&self) -> &Path {
        self.dir.path()
    }

    /// Next requests come from process `pid`.
    pub fn as_pid(&self, pid: u32) {
        *self.who.lock().unwrap() = Ok(identity(pid));
    }

    /// Next connections come from `tab`.
    pub fn in_tab(&self, tab: Option<Tab>) {
        *self.tab.lock().unwrap() = tab;
    }

    pub fn identify_fails(&self) {
        *self.who.lock().unwrap() = Err(IdentifyError::ProcessGone);
    }

    pub fn user(&self, a: UserAction) {
        self.backend.script(a);
    }

    pub fn prompts(&self) -> usize {
        self.backend.prompts().len()
    }

    pub async fn advance(&self, d: Duration) {
        self.clock.advance(d);
        self.daemon.housekeeping().await;
    }

    /// Sends a request; returns the final response and the other messages.
    pub async fn call_full(&self, req: Request) -> (Response, Vec<DaemonMsg>) {
        let mut s = UnixStream::connect(&self.socket).await.unwrap();
        write_frame(&mut s, &ClientMsg::Request(req)).await.unwrap();
        let mut other = Vec::new();
        loop {
            match read_frame::<_, DaemonMsg>(&mut s).await.unwrap() {
                DaemonMsg::Response(r) => return (r, other),
                m => other.push(m),
            }
        }
    }

    pub async fn call(&self, req: Request) -> Response {
        self.call_full(req).await.0
    }
}

pub fn get(r: &str) -> Request {
    Request::Get { reference: passgate_domain::ItemRef::parse(r).unwrap() }
}

pub fn value(r: &Response) -> &str {
    match r {
        Response::Value(v) => v.expose(),
        other => panic!("expected a value, got {other:?}"),
    }
}

pub fn is_denied(r: &Response) -> bool {
    matches!(r, Response::Error { code: ErrorCode::Denied, .. })
}
