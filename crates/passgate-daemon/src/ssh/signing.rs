// SPDX-License-Identifier: GPL-3.0-or-later
//! Signing with the offered keys, and the unlocks that save a Touch ID for
//! every push (INV-4).
//!
//! There are two ways to a signature. Either a live unlock covers the key,
//! the tab and the use: this is checked, and the signature made, under one
//! lock of the daemon state. Or the user approves this very request
//! ([`Daemon::run_approval`]), which may store an unlock for the tab.
//!
//! An approval runs in a task of its own, because several clients can wait
//! for it and any of them may leave, also the one that started it. The prompt
//! goes away when nobody waits any more. Once approved, the item is read to
//! the end whoever waits, because Proton may renew the session meanwhile; the
//! key is then dropped unused if nobody does.

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::AsFd as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use passgate_backend_api::{ClientIdentity, PeerInfo, SessionState, VaultError};
use passgate_domain::refs::ItemRef;
use passgate_domain::{
    AccessRequest, AllowVia, AuditEvent, AuditOutcome, DenyReason, KeyFingerprint, Operation, RequestId, SshUnlockSet,
    SshUse, Tab, Timestamp,
};
use passgate_ssh::{AgentReply, KeyError, SignData, SigningKey, blob_fingerprint};
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;
use tracing::warn;

use super::keys::Active;
use super::offered::{OfferedKey, OfferedKeys};
use crate::Daemon;
use crate::conn::Conn;

/// The growth of the total sleep that counts as a sleep. The reading has a
/// small error, see [`SessionState::slept`].
const SLEEP_MARGIN: Duration = Duration::from_secs(1);
/// How long looking at the login session may take before its state counts as
/// unknown.
const LOOK_TIMEOUT: Duration = Duration::from_secs(5);

/// The unlocks and what they keep in memory.
#[derive(Default)]
pub(crate) struct SshState {
    pub unlocks: SshUnlockSet,
    /// The private keys of `unlocks`, and no others.
    pub keys: BTreeMap<KeyFingerprint, Arc<SigningKey>>,
    /// The login session as last seen; `None` when its state is unknown.
    pub session: Option<SessionState>,
    /// How often all unlocks were ended. An approval stores no unlock if this
    /// changed since it was asked for.
    ends: u64,
    /// How often a key stopped being offered.
    withdrawals: u64,
}

impl SshState {
    /// Ends all unlocks, also those that a pending approval would store.
    pub fn end_all(&mut self) {
        self.unlocks.clear();
        self.keys.clear();
        self.ends += 1;
    }

    /// Ends the unlocks of a key that is not offered any more.
    fn withdraw(&mut self, key: &KeyFingerprint) {
        self.unlocks.remove_key(key);
        self.keys.remove(key);
        self.withdrawals += 1;
    }

    /// Takes in a look at the session and ends the unlocks that are due.
    fn observe(&mut self, seen: Option<SessionState>, gone: &[Tab], now: Timestamp) {
        let slept = match (seen, self.session) {
            (Some(new), Some(old)) => new.slept > old.slept + SLEEP_MARGIN,
            _ => false,
        };
        self.session = seen;
        if slept || seen.is_none_or(|s| s.locked) {
            self.end_all();
            return;
        }
        self.unlocks.retain(now, |tab| !gone.contains(tab));
        let unlocks = &self.unlocks;
        self.keys.retain(|key, _| unlocks.holds(key));
    }
}

/// How an approval ended: `Err` denies everyone who waited for it.
type Outcome = Result<(), DenyReason>;
type Waiting = watch::Sender<Option<Outcome>>;
/// The approvals that others may wait for.
pub(crate) type Approvals = Mutex<BTreeMap<(KeyFingerprint, Tab), Waiting>>;

fn lock_approvals(approvals: &Approvals) -> MutexGuard<'_, BTreeMap<(KeyFingerprint, Tab), Waiting>> {
    approvals.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running approval and those who wait for it. Its place in [`Approvals`] is
/// given up on drop, also when its task panics.
struct Approval {
    daemon: Arc<Daemon>,
    key: Option<(KeyFingerprint, Tab)>,
    waiting: Waiting,
}

impl Approval {
    /// Whether nobody waits any more. If so, it is taken off the list, so
    /// that nobody can join it either.
    fn nobody_waits(&mut self) -> bool {
        // Clients join under the same lock.
        let mut approvals = lock_approvals(&self.daemon.ssh_approvals);
        if self.waiting.receiver_count() > 0 {
            return false;
        }
        if let Some(key) = self.key.take() {
            approvals.remove(&key);
        }
        true
    }

    /// Returns once nobody waits any more.
    async fn abandoned(&mut self) {
        loop {
            self.waiting.closed().await;
            if self.nobody_waits() {
                return;
            }
        }
    }

    fn unlist(&mut self) {
        if let Some(key) = self.key.take() {
            lock_approvals(&self.daemon.ssh_approvals).remove(&key);
        }
    }

    /// Ends the approval and tells everyone who waits.
    fn finish(mut self, outcome: Outcome) {
        self.unlist();
        self.waiting.send_replace(Some(outcome));
    }
}

impl Drop for Approval {
    fn drop(&mut self) {
        self.unlist();
    }
}

/// One signature to ask the user for. Everything the prompt names and
/// everything that is signed is fixed here, before the prompt (INV-5).
struct Job {
    request: AccessRequest,
    entry: OfferedKey,
    fingerprint: KeyFingerprint,
    data: Vec<u8>,
    tab: Option<Tab>,
    /// The unlock time the prompt promises.
    unlock: Duration,
    /// [`SshState::ends`] when the approval was asked for.
    ends: u64,
    /// [`OfferedKeys::clears`] before `entry` was read.
    clears: u64,
}

/// What a request does next.
enum Next {
    /// An unlock covered it.
    Signed(Result<Vec<u8>, KeyError>),
    Refuse(DenyReason),
    /// Wait for an approval that was already asked for.
    Join(watch::Receiver<Option<Outcome>>),
    /// Wait for an approval of its own, which sends the signature, or `None`
    /// after a refusal that it audited. The second part counts this client as
    /// waiting.
    Own(oneshot::Receiver<Option<Vec<u8>>>, watch::Receiver<Option<Outcome>>),
}

fn use_of(what: &SignData) -> SshUse {
    match what {
        SignData::Login { user, .. } => SshUse::Login { user: user.clone() },
        SignData::SshSig { namespace } if namespace == "git" => SshUse::GitSignature,
        SignData::SshSig { namespace } => SshUse::OtherSignature { namespace: namespace.clone() },
    }
}

impl Daemon {
    /// Looks at the login session and ends every unlock that is due: all of
    /// them if the screen is locked, the machine slept or the state is
    /// unknown (INV-11), else those that expired or whose tab is gone.
    /// Forgets the private keys that no unlock needs any more. Also ends all
    /// unlocks when the agent socket was replaced.
    pub(crate) async fn end_stale_unlocks(&self) {
        self.look_at_session(None).await;
    }

    /// [`Self::end_stale_unlocks`]; also tells whether `tab` still exists,
    /// `false` when unsure.
    async fn look_at_session(&self, tab: Option<&Tab>) -> bool {
        self.check_sockets().await;
        let mut hangs = self.session_look.lock().await;
        let mut tabs: BTreeSet<Tab> = self.state.lock().await.ssh.unlocks.tabs().cloned().collect();
        tabs.extend(tab.cloned());
        // A look that hangs keeps the slot: no other is started, and only the
        // first one is waited for.
        let session = Arc::clone(&self.c.session);
        let look = async {
            let slot = Arc::clone(&self.look_slot).acquire_owned().await.ok()?;
            let look = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                let seen = session.state();
                let gone: Vec<Tab> = tabs.into_iter().filter(|tab| !session.tab_alive(tab)).collect();
                (seen, gone)
            });
            look.await.ok()
        };
        let looked = if *hangs && self.look_slot.available_permits() == 0 {
            None
        } else {
            let looked = timeout(LOOK_TIMEOUT, look).await;
            *hangs = looked.is_err();
            looked.ok().flatten()
        };
        // Hanging or panicking tells nothing: all unlocks end.
        let alive = looked.as_ref().is_some_and(|(_, gone)| tab.is_some_and(|tab| !gone.contains(tab)));
        let (seen, gone) = looked.unwrap_or_default();
        self.state.lock().await.ssh.observe(seen, &gone, self.c.clock.mono());
        alive
    }

    /// Looks whether the sockets are still the ones that were bound. If the
    /// agent socket is not, all unlocks end and nothing is signed until a
    /// restart: honest clients cannot reach the daemon any more, and whoever
    /// still does may be relaying for the owner (INV-8).
    ///
    /// This runs apart from the caller, because the client whose request
    /// notices it may leave at any moment. Every look ends what is left.
    async fn check_sockets(&self) {
        let (sockets, state) = (Arc::clone(&self.sockets), Arc::clone(&self.state));
        let check = async move {
            let looked = Arc::clone(&sockets);
            let look = move || (looked.agent.newly_replaced(), looked.main.newly_replaced());
            let (agent, main) = tokio::task::spawn_blocking(look)
                .await
                // Unknown counts as replaced (INV-11).
                .unwrap_or_else(|_| (sockets.agent.mark_replaced(), false));
            if agent {
                warn!(
                    "the SSH agent socket was removed or replaced, maybe by a program that relays requests; \
                     no SSH signatures until Passgate restarts"
                );
            }
            if main {
                warn!("the main socket was removed or replaced; pgate cannot connect until Passgate restarts");
            }
            if sockets.agent.is_replaced() {
                state.lock().await.ssh.end_all();
            }
        };
        if tokio::spawn(check).await.is_err() {
            self.sockets.agent.mark_replaced();
        }
    }

    /// Ends all unlocks and forgets their private keys.
    pub(crate) async fn end_all_unlocks(&self) {
        self.state.lock().await.ssh.end_all();
    }

    /// Ends the unlocks of a key that was taken off the list. Call this after
    /// the list was changed: a pending approval looks at the list first and
    /// then here.
    pub(super) async fn end_unlocks_of(&self, key: &OfferedKey) {
        let mut st = self.state.lock().await;
        match key.fingerprint() {
            Some(fingerprint) => st.ssh.withdraw(&fingerprint),
            None => st.ssh.end_all(),
        }
    }

    /// The tab that `pgate` runs in, to show what is unlocked there. Nothing
    /// is decided by it, so a failure only means "no tab".
    pub(super) fn tab_of(&self, conn: &Conn) -> Option<Tab> {
        let cred = conn.stream().peer_cred().ok()?;
        let peer = PeerInfo { fd: conn.stream().as_fd(), pid: cred.pid(), uid: cred.uid() };
        tokio::task::block_in_place(|| self.c.peers.identify_client(&peer)).ok()?.tab
    }

    /// For each of `keys`, whether `tab` may use it now without a prompt.
    pub(super) async fn unlocked_in(&self, tab: Option<&Tab>, keys: &[OfferedKey]) -> Vec<bool> {
        self.end_stale_unlocks().await;
        let now = self.c.clock.mono();
        let st = self.state.lock().await;
        let covered = |f: &KeyFingerprint| st.ssh.unlocks.covers(f, tab, &SshUse::GitSignature, now);
        keys.iter().map(|k| k.fingerprint().is_some_and(|f| covered(&f))).collect()
    }

    /// Clients waiting for an approval that can be shared.
    #[cfg(any(test, feature = "insecure-dev"))]
    pub fn ssh_waiting(&self) -> usize {
        lock_approvals(&self.ssh_approvals).values().map(watch::Sender::receiver_count).sum()
    }

    /// Tabs that have an unlock, without looking after them first.
    #[cfg(any(test, feature = "insecure-dev"))]
    pub async fn ssh_unlocked_tabs(&self) -> usize {
        self.state.lock().await.ssh.unlocks.tabs().count()
    }

    /// Records a refusal of a request whose key has no entry in the list, or
    /// whose entry does not matter.
    pub(super) async fn refuse_signature(
        &self,
        client: &ClientIdentity,
        key_blob: &[u8],
        what: &SignData,
        reason: DenyReason,
    ) {
        let Some(fingerprint) = blob_fingerprint(key_blob).map(KeyFingerprint) else { return };
        let request = self.signing_request(self.next_request_id(), client, None, fingerprint, use_of(what), 0);
        self.deny(&request, reason).await;
    }

    fn signing_request(
        &self,
        id: RequestId,
        client: &ClientIdentity,
        entry: Option<&OfferedKey>,
        fingerprint: KeyFingerprint,
        usage: SshUse,
        unlock_secs: u64,
    ) -> AccessRequest {
        let operation = Operation::SshSign {
            title: entry.map(|e| e.title.clone()).unwrap_or_default(),
            vault: entry.map(|e| e.vault.clone()).unwrap_or_default(),
            fingerprint,
            usage,
            tab: client.tab.clone(),
            unlock_secs,
            program: client.program.clone(),
        };
        AccessRequest { id, requester: client.process.clone(), operation, received_at: self.c.clock.mono() }
    }

    /// Signs `data`, which was classified as `what`, with the offered key
    /// `key_blob`, if an unlock covers it or the user approves. Dropping this
    /// future means that the client left.
    pub(crate) async fn sign_request(
        self: &Arc<Self>,
        client: &ClientIdentity,
        key_blob: &[u8],
        data: &[u8],
        what: &SignData,
    ) -> AgentReply {
        self.signature(client, key_blob, data, use_of(what)).await.map_or(AgentReply::Failure, AgentReply::Signature)
    }

    async fn signature(
        self: &Arc<Self>,
        client: &ClientIdentity,
        key_blob: &[u8],
        data: &[u8],
        usage: SshUse,
    ) -> Option<Vec<u8>> {
        // Not a key at all: malformed, like data that is no login or signature.
        let fingerprint = KeyFingerprint(blob_fingerprint(key_blob)?);
        let id = self.next_request_id();
        // Repeated only after an approval by someone else, and then from the
        // start, because anything may have ended while waiting.
        loop {
            self.end_stale_unlocks().await;
            let clears = self.offered.clears();
            let blob = key_blob.to_vec();
            let entry = self.with_offered(move |o| o.find(&blob)).await;
            // While locked this is the unverified file. It only decides what
            // the prompt promises; the verified policy limits the unlock.
            let policy_secs = self.precheck_policy().await.ssh_unlock().as_secs();
            let request = |entry, unlock_secs| {
                self.signing_request(id, client, entry, fingerprint.clone(), usage.clone(), unlock_secs)
            };
            let entry = match entry {
                Ok(Some(entry)) => entry,
                Ok(None) => {
                    self.deny(&request(None, 0), DenyReason::SshKeyUnavailable).await;
                    return None;
                }
                Err(e) => {
                    warn!("cannot read the offered SSH keys: {e}");
                    self.deny(&request(None, 0), DenyReason::InternalError).await;
                    return None;
                }
            };
            // Without a Proton session the touch would be for nothing.
            let logged_in = self.c.vault.status().await.is_ok_and(|s| s.logged_in);
            let next = {
                let mut st = self.state.lock().await;
                // With a full audit buffer an unlock would push out records.
                // A fresh approval writes them out instead (INV-12).
                let recorded = st.pending_audit.len() < self.audit_buffer;
                let covered =
                    recorded && st.ssh.unlocks.covers(&fingerprint, client.tab.as_ref(), &usage, self.c.clock.mono());
                if self.sockets.agent.is_replaced() {
                    Next::Refuse(DenyReason::AgentSocketReplaced)
                } else if st.ssh.session.is_some_and(|s| s.locked) {
                    Next::Refuse(DenyReason::ScreenLocked)
                } else if let Some(key) = st.ssh.keys.get(&fingerprint).filter(|_| covered) {
                    // Under the lock: once an unlock was ended, nothing is
                    // signed with it any more.
                    let signed = key.sign(data);
                    if signed.is_ok() {
                        let via = AuditOutcome::Allowed { via: AllowVia::SshUnlock };
                        let event = AuditEvent::for_request(&request(Some(&entry), 0), via, self.c.clock.wall());
                        st.pending_audit.push(event);
                    }
                    Next::Signed(signed)
                } else if !logged_in {
                    Next::Refuse(DenyReason::NotLoggedIn)
                } else {
                    let may_unlock = client.tab.is_some() && usage.may_unlock() && st.ssh.session.is_some();
                    let unlock_secs = if may_unlock { policy_secs } else { 0 };
                    self.join_or_ask(Job {
                        request: request(Some(&entry), unlock_secs),
                        entry: entry.clone(),
                        fingerprint: fingerprint.clone(),
                        data: data.to_vec(),
                        tab: client.tab.clone(),
                        unlock: Duration::from_secs(unlock_secs),
                        ends: st.ssh.ends,
                        clears,
                    })
                }
            };
            let refused = match next {
                Next::Signed(Ok(signature)) => {
                    self.flush_audit().await;
                    return Some(signature);
                }
                Next::Signed(Err(_)) => DenyReason::InternalError,
                Next::Refuse(reason) => reason,
                Next::Own(signature, _waiting) => match signature.await {
                    Ok(signature) => return signature,
                    Err(_) => DenyReason::InternalError,
                },
                Next::Join(mut approval) => {
                    let outcome = approval.wait_for(Option::is_some).await.map_or(None, |o| *o);
                    match outcome.unwrap_or(Err(DenyReason::InternalError)) {
                        Ok(()) => continue,
                        Err(reason) => reason,
                    }
                }
            };
            self.deny(&request(Some(&entry), 0), refused).await;
            return None;
        }
    }

    /// Joins the approval that is already asked for this key and tab, or asks
    /// for one. Only an approval that promises an unlock is shared: the others
    /// allow one signature. Call this while holding the state lock, under
    /// which an unlock is stored before its approval is taken off the list; so
    /// a request finds one or the other.
    fn join_or_ask(self: &Arc<Self>, job: Job) -> Next {
        let (waiting, counted) = watch::channel(None);
        let mut approval = Approval { daemon: Arc::clone(self), key: None, waiting };
        if let Some(tab) = job.tab.clone().filter(|_| !job.unlock.is_zero()) {
            let key = (job.fingerprint.clone(), tab);
            let mut approvals = lock_approvals(&self.ssh_approvals);
            if let Some(pending) = approvals.get(&key) {
                return Next::Join(pending.subscribe());
            }
            approvals.insert(key.clone(), approval.waiting.clone());
            approval.key = Some(key);
        }
        let (reply, signature) = oneshot::channel();
        tokio::spawn(Arc::clone(self).run_approval(job, approval, reply));
        Next::Own(signature, counted)
    }

    /// Runs one approval to its end and tells everyone who waits. If nobody
    /// does, the prompt is dismissed; an approved read still goes on. The
    /// local key is dropped before anyone is told.
    async fn run_approval(self: Arc<Self>, job: Job, mut approval: Approval, reply: oneshot::Sender<Option<Vec<u8>>>) {
        // Keeps the local key for reading the item.
        let active = Active::new(Arc::clone(&self));
        let limit_as = Tab::limiter_key(job.tab.as_ref());
        // Nothing but the prompt, and waiting for it, may be cut off here.
        let asked = tokio::select! {
            biased;
            asked = self.authorize(&job.request, None, &limit_as) => Some(asked),
            () = approval.abandoned() => None,
        };
        let done = match asked {
            Some(Ok(_)) => self.read_and_sign(&job, &mut approval).await,
            Some(Err(reason)) => Err(reason),
            None => Err(self.deny(&job.request, DenyReason::ClientGone).await),
        };
        drop(active);
        self.after_request().await;
        approval.finish(done.as_ref().map(drop).map_err(|reason| *reason));
        let _ = reply.send(done.ok());
    }

    /// Reads the approved private key and signs, unless nobody waits any more.
    /// Every refusal is audited.
    async fn read_and_sign(self: &Arc<Self>, job: &Job, approval: &mut Approval) -> Result<Vec<u8>, DenyReason> {
        // The limit is for a read that hangs. Ending it any earlier could lose
        // a session token that Proton just renewed.
        let read = timeout(self.write_timeout, self.read_approved_key(job)).await.unwrap_or_else(|_| {
            warn!("reading an SSH key item took too long");
            Err(AuditOutcome::Denied { reason: DenyReason::InternalError })
        });
        let signed = match read {
            Ok(key) if approval.nobody_waits() => {
                drop(key);
                Err(AuditOutcome::Denied { reason: DenyReason::ClientGone })
            }
            Ok(key) => self.unlock_and_sign(job, key, approval).await,
            Err(refused) => Err(refused),
        };
        match signed {
            Ok(signature) => Ok(signature),
            Err(outcome) => {
                let reason = match &outcome {
                    AuditOutcome::Denied { reason } => *reason,
                    _ => DenyReason::SshKeyUnavailable,
                };
                self.audit_event(AuditEvent::for_request(&job.request, outcome, self.c.clock.wall())).await;
                Err(reason)
            }
        }
    }

    /// Reads the private key and checks that it is the one that the prompt
    /// named: same item, same key, same names (INV-6). The error is what to
    /// put in the audit log. An item in the trash is not offered any more.
    async fn read_approved_key(self: &Arc<Self>, job: &Job) -> Result<SigningKey, AuditOutcome> {
        const UNAVAILABLE: AuditOutcome = AuditOutcome::Denied { reason: DenyReason::SshKeyUnavailable };
        const INTERNAL: AuditOutcome = AuditOutcome::Denied { reason: DenyReason::InternalError };
        let entry = &job.entry;
        let reference = ItemRef::new(&entry.vault_id, &entry.item_id, None).map_err(|_| INTERNAL)?;
        let item = match self.c.vault.read_item(&reference).await {
            Ok(item) => item,
            Err(VaultError::Trashed(_)) => {
                let (id, key) = (entry.item_id.clone(), &job.fingerprint.0);
                match self.withdraw_with(move |o| o.remove(&id)).await {
                    Ok(_) => warn!("the item of SSH key {key} is in the trash; the key is no longer offered"),
                    Err(e) => warn!("the item of SSH key {key} is in the trash, but the key is still offered: {e}"),
                }
                return Err(UNAVAILABLE);
            }
            // Only a trashed item is certainly gone, so the key stays offered.
            Err(VaultError::NotFound(_) | VaultError::Ambiguous(_)) => {
                let key = &job.fingerprint.0;
                warn!("the item of SSH key {key} was not found; if it is gone, run `pgate ssh remove`");
                return Err(UNAVAILABLE);
            }
            Err(e) => {
                warn!("cannot read an SSH key item: {e}");
                return Err(INTERNAL);
            }
        };
        // The id may have matched the title of another item.
        if item.id != entry.item_id {
            return Err(UNAVAILABLE);
        }
        // The public key stored in the item is not trusted: it need not match.
        let key = item
            .field("private_key")
            .filter(|_| item.kind == "ssh_key")
            .and_then(|f| SigningKey::from_openssh(f.value.expose(), None).ok())
            .filter(|key| key.public().fingerprint == job.fingerprint.0)
            .ok_or_else(|| {
                warn!("an SSH key item no longer holds the key that is offered");
                AuditOutcome::Tampered { what: "ssh key item".into() }
            })?;
        if item.title != entry.title || item.vault != entry.vault {
            let (known, title, vault) = (entry.clone(), item.title.clone(), item.vault.clone());
            if let Err(e) = self.with_offered(move |o| o.rename(&known, title, vault)).await {
                warn!("cannot update the names of an offered SSH key: {e}");
            }
            return Err(UNAVAILABLE);
        }
        Ok(key)
    }

    /// Signs with the approved `key` and stores the unlock, unless something
    /// that ends it happened since the request. Refuses if the key stopped
    /// being offered, a logout was approved, the agent socket was replaced or
    /// everyone left meanwhile.
    async fn unlock_and_sign(
        &self,
        job: &Job,
        key: SigningKey,
        approval: &mut Approval,
    ) -> Result<Vec<u8>, AuditOutcome> {
        let refused = |reason| Err(AuditOutcome::Denied { reason });
        let verified = self.with_key_policy().await.map_or(Duration::ZERO, |p| p.ssh_unlock());
        let ttl = job.unlock.min(verified);
        loop {
            let withdrawals = self.state.lock().await.ssh.withdrawals;
            match self.with_offered(OfferedKeys::load).await {
                Ok(keys) if keys.contains(&job.entry) => {}
                Ok(_) => return refused(DenyReason::SshKeyUnavailable),
                Err(_) => return refused(DenyReason::InternalError),
            }
            // Notices a lock, sleep or replaced socket that nobody looked at yet.
            let alive = self.look_at_session(job.tab.as_ref()).await;
            let tab = job.tab.clone().filter(|_| alive);
            let mut st = self.state.lock().await;
            // A key is taken off the list first and counted then: if one was
            // counted since, look at the list again.
            if st.ssh.withdrawals != withdrawals {
                continue;
            }
            if self.sockets.agent.is_replaced() {
                return refused(DenyReason::AgentSocketReplaced);
            }
            if self.offered.clears() != job.clears {
                return refused(DenyReason::SshKeyUnavailable);
            }
            if approval.nobody_waits() {
                return refused(DenyReason::ClientGone);
            }
            let Ok(signature) = key.sign(&job.data) else { return refused(DenyReason::InternalError) };
            if let Some(tab) = tab.filter(|_| st.ssh.ends == job.ends && !ttl.is_zero()) {
                st.ssh.unlocks.insert(job.fingerprint.clone(), tab, self.c.clock.mono(), ttl);
                st.ssh.keys.insert(job.fingerprint.clone(), Arc::new(key));
            }
            return Ok(signature);
        }
    }
}
