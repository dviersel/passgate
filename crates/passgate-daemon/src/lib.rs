// SPDX-License-Identifier: GPL-3.0-or-later
//! `pgated`: the trusted Passgate daemon (section 6.5).
//!
//! Features: [`conn`] (IPC), peer identification (via the backend),
//! [`access`] (decisions, approvals, grants, key lifetime), [`handlers`]
//! (vault operations), [`policy_store`], [`audit`], and the optional
//! prompt sound ([`SoundPlayer`]).

pub mod access;
pub mod audit;
pub mod clock;
pub mod conn;
pub mod handlers;
pub mod policy_store;
mod sockets;
mod sound;
pub mod ssh;
pub mod store;

#[cfg(target_os = "macos")]
pub use sound::AfplayPlayer;
#[cfg(any(test, feature = "insecure-dev"))]
pub use sound::RecordingPlayer;
pub use sound::{NoSound, SoundGuard, SoundPlayer};

use std::os::fd::AsFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use passgate_backend_api::{ApprovalBackend, KeyCell, KeyGuard, PeerIdentifier, PeerInfo, SessionMonitor, VaultPort};
use passgate_domain::{CancellationLimiter, GrantSet, Policy};
use passgate_proto::{ClientMsg, ErrorCode, Response};
use tokio::net::UnixListener;
use tokio::sync::{Mutex, Semaphore};
use tracing::{info, warn};

use crate::audit::AuditLog;
use crate::clock::Clock;
use crate::conn::{Conn, REQUEST_READ_TIMEOUT};
use crate::policy_store::PolicyStore;
use crate::sockets::Sockets;
use crate::ssh::offered::OfferedKeys;
use crate::ssh::signing::{Approvals, SshState};

/// Total time budget for one connection (login gets [`LOGIN_TIMEOUT`]).
pub const CONNECTION_TIMEOUT: Duration = Duration::from_secs(90);
/// Time an approved SSH key write with its list update, or the read of an SSH
/// key to sign with, may take. They run apart from the connection, which may
/// give up before they are done. Only meant for an operation that hangs:
/// cutting off a slow one could lose a renewed session token.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// Time budget for a login connection (web login polls up to 10 minutes).
pub const LOGIN_TIMEOUT: Duration = Duration::from_mins(11);
/// Time the user has to answer a biometric prompt.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
/// Prompts that may wait behind the one on screen (prompt flood limit).
pub const MAX_QUEUED_APPROVALS: usize = 4;

/// Everything platform- or upstream-specific the daemon needs.
pub struct Components {
    /// Approval backend (used when no key is enrolled yet).
    pub approval: Arc<dyn ApprovalBackend>,
    /// Key guard.
    pub keys: Arc<dyn KeyGuard>,
    /// Requester identification.
    pub peers: Arc<dyn PeerIdentifier>,
    /// Proton Pass.
    pub vault: Arc<dyn VaultPort>,
    /// The key cell shared with the vault adapter.
    pub key_cell: KeyCell,
    /// Time.
    pub clock: Arc<dyn Clock>,
    /// Plays the prompt sound (notification only; never affects a decision).
    pub sound: Arc<dyn SoundPlayer>,
    /// Notices a locked screen, a sleep or a closed tab (INV-4).
    pub session: Arc<dyn SessionMonitor>,
}

/// Mutable daemon state.
pub(crate) struct State {
    pub grants: GrantSet,
    pub limiter: CancellationLimiter,
    /// Verified policy, once the key was available.
    pub policy: Option<Policy>,
    /// Audit events waiting for the key.
    pub pending_audit: Vec<passgate_domain::AuditEvent>,
    /// Events that were not written: the buffer was full, or writing failed.
    pub audit_dropped: u64,
    /// SSH unlocks and the keys they keep in memory.
    pub ssh: SshState,
}

/// The daemon.
pub struct Daemon {
    pub(crate) c: Components,
    pub(crate) state: Arc<Mutex<State>>,
    pub(crate) policy_store: PolicyStore,
    pub(crate) audit: AuditLog,
    /// The one list of offered SSH keys: changes are atomic within it.
    pub(crate) offered: Arc<OfferedKeys>,
    /// Approvals of SSH signatures that later requests can wait for. Locked
    /// only while [`State`] is, or alone; never across an await.
    pub(crate) ssh_approvals: Approvals,
    /// Held while looking at the login session, so that an older look never
    /// replaces a newer one. `true` while a look hangs.
    pub(crate) session_look: Mutex<bool>,
    /// Goes with the thread that looks, so that only one can hang.
    pub(crate) look_slot: Arc<Semaphore>,
    /// Counts SSH signing prompts of all tabs that were shown and not
    /// approved. Never locked across an await.
    pub(crate) ssh_prompts: std::sync::Mutex<CancellationLimiter>,
    /// The sockets as they were bound, to notice a relay in their place.
    pub(crate) sockets: Arc<Sockets>,
    pub(crate) prompt_gate: Semaphore,
    pub(crate) waiting: AtomicUsize,
    /// Requests currently being served; the key is kept while > 0.
    pub(crate) active: AtomicUsize,
    next_request: AtomicU64,
    insecure: bool,
    /// Time the user has to answer a prompt; [`APPROVAL_TIMEOUT`] by default.
    pub(crate) approval_timeout: Duration,
    /// Time budget of a connection; [`CONNECTION_TIMEOUT`] by default.
    request_timeout: Duration,
    /// Time budget of an approved SSH key write or read; [`WRITE_TIMEOUT`] by
    /// default.
    pub(crate) write_timeout: Duration,
    /// Time a client of the agent socket has to finish a started message;
    /// [`ssh::agent::MESSAGE_TIMEOUT`] by default.
    pub(crate) agent_message_timeout: Duration,
    /// Time a connection to the agent socket may stay open between messages;
    /// [`ssh::agent::IDLE_TIMEOUT`] by default.
    pub(crate) agent_idle_timeout: Duration,
    /// Audit events kept while locked; [`access::MAX_PENDING_AUDIT`] by default.
    pub(crate) audit_buffer: usize,
    /// One key is opened at a time: the derivation is slow and cannot be
    /// cancelled, and prompts need the same blocking threads.
    pub(crate) derivation: Arc<Semaphore>,
}

impl Daemon {
    /// Creates a daemon keeping its files in `state_dir` (must exist, 0700).
    ///
    /// Refuses a non-production backend unless `allow_insecure` (D7).
    pub fn new(c: Components, state_dir: &Path, allow_insecure: bool) -> anyhow::Result<Self> {
        if !c.approval.is_production() && !allow_insecure {
            anyhow::bail!("refusing to start with non-production backend {:?}", c.approval.name());
        }
        Ok(Self {
            insecure: !c.approval.is_production(),
            offered: Arc::new(OfferedKeys::new(Arc::clone(&c.keys))),
            c,
            state: Arc::new(Mutex::new(State {
                grants: GrantSet::new(),
                limiter: CancellationLimiter::default(),
                policy: None,
                pending_audit: Vec::new(),
                audit_dropped: 0,
                ssh: SshState::default(),
            })),
            ssh_approvals: Approvals::default(),
            session_look: Mutex::new(false),
            look_slot: Arc::new(Semaphore::new(1)),
            ssh_prompts: std::sync::Mutex::new(CancellationLimiter::for_all_ssh_prompts()),
            policy_store: PolicyStore::new(state_dir),
            audit: AuditLog::new(state_dir),
            sockets: Arc::default(),
            prompt_gate: Semaphore::new(1),
            waiting: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            next_request: AtomicU64::new(1),
            approval_timeout: APPROVAL_TIMEOUT,
            request_timeout: CONNECTION_TIMEOUT,
            write_timeout: WRITE_TIMEOUT,
            agent_message_timeout: ssh::agent::MESSAGE_TIMEOUT,
            agent_idle_timeout: ssh::agent::IDLE_TIMEOUT,
            audit_buffer: access::MAX_PENDING_AUDIT,
            derivation: Arc::new(Semaphore::new(1)),
        })
    }

    /// Sets the time the user has to answer a prompt (default
    /// [`APPROVAL_TIMEOUT`]). When it runs out the prompt is dismissed and
    /// the request denied (INV-11).
    #[must_use]
    pub fn with_approval_timeout(mut self, d: Duration) -> Self {
        self.approval_timeout = d;
        self
    }

    /// Sets the time budget of a connection other than a login (default
    /// [`CONNECTION_TIMEOUT`]).
    #[must_use]
    pub fn with_request_timeout(mut self, d: Duration) -> Self {
        self.request_timeout = d;
        self
    }

    /// Sets the time an approved SSH key write or read may take (default
    /// [`WRITE_TIMEOUT`]).
    #[must_use]
    pub fn with_write_timeout(mut self, d: Duration) -> Self {
        self.write_timeout = d;
        self
    }

    /// Sets how many audit events are kept while locked (default
    /// [`access::MAX_PENDING_AUDIT`]).
    #[must_use]
    pub fn with_audit_buffer(mut self, events: usize) -> Self {
        self.audit_buffer = events;
        self
    }

    /// Sets the time a client of the agent socket has to finish a started
    /// message (default [`ssh::agent::MESSAGE_TIMEOUT`]).
    #[must_use]
    pub fn with_agent_message_timeout(mut self, d: Duration) -> Self {
        self.agent_message_timeout = d;
        self
    }

    /// Sets the time a connection to the agent socket may stay open between
    /// messages (default [`ssh::agent::IDLE_TIMEOUT`]).
    #[must_use]
    pub fn with_agent_idle_timeout(mut self, d: Duration) -> Self {
        self.agent_idle_timeout = d;
        self
    }

    pub(crate) fn next_request_id(&self) -> passgate_domain::RequestId {
        passgate_domain::RequestId(self.next_request.fetch_add(1, Ordering::SeqCst))
    }

    /// Serves connections forever.
    pub async fn serve(self: Arc<Self>, listener: UnixListener) -> anyhow::Result<()> {
        let mut early = self.sockets.main.watch(&listener).await.into_iter();
        let housekeeping = Arc::clone(&self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                housekeeping.housekeeping().await;
            }
        });
        loop {
            let stream = match early.next() {
                Some(stream) => stream,
                None => conn::accept(&listener).await?,
            };
            let me = Arc::clone(&self);
            tokio::spawn(async move { me.handle_connection(Conn::new(stream)).await });
        }
    }

    /// Handles one connection: identify, read one request, answer, close.
    pub async fn handle_connection(self: &Arc<Self>, mut conn: Conn) {
        if self.insecure {
            warn!("INSECURE fake backend in use: this daemon protects nothing (insecure-dev build)");
        }
        let identity = {
            let Ok(cred) = conn.stream().peer_cred() else {
                conn.respond(Response::Error { code: ErrorCode::Denied, message: "cannot identify requester".into() })
                    .await;
                return;
            };
            let peer = PeerInfo { fd: conn.stream().as_fd(), pid: cred.pid(), uid: cred.uid() };
            tokio::task::block_in_place(|| self.c.peers.identify(&peer))
        };
        let msg = match conn.recv(REQUEST_READ_TIMEOUT).await {
            Ok(m) => m,
            Err(e) => {
                // INV-13: malformed, oversize or slow input closes the connection.
                info!("closing connection: {e}");
                return;
            }
        };
        let ClientMsg::Request(request) = msg else {
            conn.respond(Response::Error { code: ErrorCode::BadRequest, message: "expected a request".into() }).await;
            return;
        };
        let budget =
            if matches!(request, passgate_proto::Request::Login) { LOGIN_TIMEOUT } else { self.request_timeout };
        self.active.fetch_add(1, Ordering::SeqCst);
        let work = self.dispatch(request, identity, &mut conn);
        let done = tokio::time::timeout(budget, work).await;
        let response = done.unwrap_or_else(|_| conn.timed_out());
        self.active.fetch_sub(1, Ordering::SeqCst);
        // Drop the key (if no grant is alive) before the secret leaves.
        self.after_request().await;
        conn.respond(response).await;
    }
}

pub use passgate_proto::paths::default_state_dir;
