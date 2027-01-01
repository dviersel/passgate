// SPDX-License-Identifier: GPL-3.0-or-later
//! The SSH agent socket: `ssh`, `git` and other programs connect to it
//! directly.
//!
//! Listing needs no approval, because `ssh` lists the keys on every
//! connection; it only reveals public keys and their comments. Anything other
//! than listing, signing and `session-bind@openssh.com` gets the failure
//! reply. Unlike on the main socket, one connection may carry several
//! requests.

use std::io;
use std::os::fd::AsFd;
use std::sync::Arc;
use std::time::Duration;

use passgate_backend_api::{IdentifyError, PeerInfo};
use passgate_domain::DenyReason;
use passgate_ssh::{
    AgentReply, AgentRequest, BindCheck, MAX_MESSAGE, Malformed, SessionBind, SignData, check_bind, classify,
    encode_reply, parse_public, parse_request,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::{Daemon, conn};

/// How long a client may take to finish a message it started, and to read an
/// answer.
pub const MESSAGE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a connection may stay open between messages.
pub const IDLE_TIMEOUT: Duration = Duration::from_mins(2);
/// Connections served at the same time. The main socket is not counted, so
/// neither socket can starve the other.
const MAX_CONNECTIONS: usize = 32;
/// Session bindings remembered per connection, as many as OpenSSH's agent.
const MAX_BINDS: usize = 16;
/// The longest session identifier, as in OpenSSH's agent. Real ones are
/// hashes of at most 64 bytes.
const MAX_SESSION_ID: usize = 128;

/// Why a connection is closed. Never contains what the client sent.
#[derive(Debug, thiserror::Error)]
enum Closed {
    #[error("cannot identify the client: {0:?}")]
    Unidentified(#[from] IdentifyError),
    #[error("message too long")]
    TooLong,
    #[error("the client was too slow")]
    TooSlow,
    #[error("refused session binding")]
    Bind,
    #[error(transparent)]
    Malformed(#[from] Malformed),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// The SSH sessions a connection was bound to.
#[derive(Default)]
struct Binds {
    session_ids: Vec<Vec<u8>>,
    /// Whether the agent is forwarded to another host. Never reset.
    forwarded: bool,
    /// Whether a session logs in itself. It is the last one of a connection,
    /// as in OpenSSH's agent.
    complete: bool,
}

impl Binds {
    /// Records a binding. An error closes the connection (INV-11).
    fn add(&mut self, bind: SessionBind) -> Result<(), Closed> {
        // `ssh` may use host key types that cannot be verified here.
        let accepted = match check_bind(&bind) {
            BindCheck::Valid | BindCheck::UnknownAlgorithm => true,
            BindCheck::Invalid => false,
        };
        if !accepted
            || self.complete
            || bind.session_id.len() > MAX_SESSION_ID
            || self.session_ids.len() == MAX_BINDS
            || self.session_ids.contains(&bind.session_id)
        {
            return Err(Closed::Bind);
        }
        self.session_ids.push(bind.session_id);
        self.forwarded |= bind.forwarding;
        self.complete = !bind.forwarding;
        Ok(())
    }

    /// What `data` is, if this connection may ask for a signature over it.
    fn permitted(&self, key_blob: &[u8], data: &[u8]) -> Option<SignData> {
        if self.forwarded {
            return None;
        }
        let what = classify(data, key_blob).ok()?;
        match &what {
            SignData::Login { session_id, .. }
                if !self.session_ids.is_empty() && !self.session_ids.contains(session_id) =>
            {
                None
            }
            _ => Some(what),
        }
    }
}

impl Daemon {
    /// Serves the SSH agent socket forever.
    pub async fn serve_agent(self: Arc<Self>, listener: UnixListener) -> anyhow::Result<()> {
        let mut early = self.sockets.agent.watch(&listener).await.into_iter();
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let stream = match early.next() {
                Some(stream) => stream,
                None => conn::accept(&listener).await?,
            };
            let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
                warn!("closing SSH agent connection: {MAX_CONNECTIONS} are open already");
                continue;
            };
            let me = Arc::clone(&self);
            tokio::spawn(async move {
                let _slot = slot;
                if let Err(e) = me.serve_client(stream).await {
                    info!("closing SSH agent connection: {e}");
                }
            });
        }
    }

    /// Serves one connection until the client leaves or breaks the rules.
    async fn serve_client(self: &Arc<Self>, stream: UnixStream) -> Result<(), Closed> {
        let client = {
            let cred = stream.peer_cred()?;
            let peer = PeerInfo { fd: stream.as_fd(), pid: cred.pid(), uid: cred.uid() };
            tokio::task::block_in_place(|| self.c.peers.identify_client(&peer))?
        };
        // One byte is enough to notice a new message or a client that left.
        // Longer reads bypass the buffer, so no copy of a message stays in it.
        let mut stream = BufReader::with_capacity(1, stream);
        let mut binds = Binds::default();
        while let Some(message) = self.next_message(&mut stream).await? {
            let reply = match parse_request(&message)? {
                AgentRequest::List => self.list_identities().await,
                AgentRequest::Sign { key_blob, data } => {
                    if let Some(what) = binds.permitted(&key_blob, &data) {
                        let work = self.sign_request(&client, &key_blob, &data, &what);
                        match while_connected(&mut stream, work).await {
                            Some(reply) => reply,
                            None => return Ok(()),
                        }
                    } else {
                        // Well-formed, so refused because of the binding.
                        if let Ok(what) = classify(&data, &key_blob) {
                            self.refuse_signature(&client, &key_blob, &what, DenyReason::SshSession).await;
                        }
                        AgentReply::Failure
                    }
                }
                AgentRequest::SessionBind(bind) => {
                    binds.add(bind)?;
                    AgentReply::Success
                }
                AgentRequest::Unsupported => AgentReply::Failure,
            };
            let reply = encode_reply(&reply);
            timeout(self.agent_message_timeout, stream.write_all(&reply)).await.map_err(|_| Closed::TooSlow)??;
        }
        Ok(())
    }

    /// The next message body, or `None` when the client left or was idle for
    /// too long. Zeroized, because `ssh-add` sends private keys unasked
    /// (INV-9).
    async fn next_message(&self, stream: &mut BufReader<UnixStream>) -> Result<Option<Zeroizing<Vec<u8>>>, Closed> {
        let Ok(started) = timeout(self.agent_idle_timeout, stream.fill_buf()).await else {
            return Ok(None);
        };
        if started?.is_empty() {
            return Ok(None);
        }
        let rest = async {
            let len = stream.read_u32().await? as usize;
            if len > MAX_MESSAGE {
                return Err(Closed::TooLong);
            }
            let mut body = Zeroizing::new(vec![0; len]);
            stream.read_exact(&mut body).await?;
            Ok(Some(body))
        };
        timeout(self.agent_message_timeout, rest).await.map_err(|_| Closed::TooSlow)?
    }

    /// The offered keys with their comments. A list that cannot be read is a
    /// failure, never an empty list (INV-11).
    async fn list_identities(&self) -> AgentReply {
        let offered = Arc::clone(&self.offered);
        let keys = match tokio::task::spawn_blocking(move || offered.load()).await {
            Ok(Ok(keys)) => keys,
            Ok(Err(e)) => {
                warn!("cannot list the offered SSH keys: {e}");
                return AgentReply::Failure;
            }
            Err(_) => {
                warn!("cannot list the offered SSH keys: the task failed");
                return AgentReply::Failure;
            }
        };
        let identities = keys.iter().map(|k| parse_public(&k.public_key).map(|p| (p.blob, p.comment)));
        identities.collect::<Result<_, _>>().map_or(AgentReply::Failure, AgentReply::Identities)
    }
}

/// Runs `work`, but drops it and returns `None` once the client leaves, so
/// that no prompt stays on screen for nobody. A client that sent its next
/// request already is not watched.
async fn while_connected<T>(stream: &mut (impl AsyncBufRead + Unpin), work: impl Future<Output = T>) -> Option<T> {
    let gone = async {
        if matches!(stream.fill_buf().await, Ok(data) if !data.is_empty()) {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        biased;
        done = work => Some(done),
        () = gone => None,
    }
}

#[cfg(test)]
mod tests {
    use passgate_ssh::SigningKey;

    use super::*;

    fn string(value: &[u8]) -> Vec<u8> {
        let len = u32::try_from(value.len()).unwrap();
        [&len.to_be_bytes(), value].concat()
    }

    fn key(comment: &str) -> SigningKey {
        SigningKey::generate_ed25519(comment).unwrap()
    }

    fn bind(host: &SigningKey, session_id: &[u8], forwarding: bool) -> SessionBind {
        SessionBind {
            host_key: host.public().blob,
            session_id: session_id.to_vec(),
            signature: host.sign(session_id).unwrap(),
            forwarding,
        }
    }

    fn login(session_id: &[u8], key_blob: &[u8]) -> Vec<u8> {
        let parts = [
            string(session_id),
            vec![50],
            string(b"git"),
            string(b"ssh-connection"),
            string(b"publickey"),
            vec![1],
            string(b"ssh-ed25519"),
            string(key_blob),
        ];
        parts.concat()
    }

    fn git_signature() -> Vec<u8> {
        [b"SSHSIG".to_vec(), string(b"git"), string(b""), string(b"sha512"), string(&[3; 64])].concat()
    }

    #[test]
    fn inv11_login_must_belong_to_a_bound_session() {
        let (host, blob) = (key("host"), key("user").public().blob);
        let mut binds = Binds::default();
        assert!(binds.permitted(&blob, &login(&[1; 32], &blob)).is_some(), "older clients do not bind");
        binds.add(bind(&host, &[1; 32], false)).unwrap();
        let expected = SignData::Login { user: "git".into(), session_id: vec![1; 32] };
        assert_eq!(binds.permitted(&blob, &login(&[1; 32], &blob)), Some(expected));
        assert_eq!(binds.permitted(&blob, &login(&[3; 32], &blob)), None);
        assert!(binds.permitted(&blob, &git_signature()).is_some(), "names no session");
        assert_eq!(binds.permitted(&blob, b"something else"), None);
    }

    #[test]
    fn inv11_forwarded_connection_may_not_sign() {
        let (host, blob) = (key("host"), key("user").public().blob);
        let mut binds = Binds::default();
        binds.add(bind(&host, &[1; 32], true)).unwrap();
        binds.add(bind(&host, &[2; 32], false)).unwrap();
        for data in [login(&[1; 32], &blob), login(&[2; 32], &blob), git_signature()] {
            assert_eq!(binds.permitted(&blob, &data), None);
        }
    }

    #[test]
    fn inv11_no_bind_after_one_that_does_not_forward() {
        let host = key("host");
        for forwarding in [false, true] {
            let mut binds = Binds::default();
            binds.add(bind(&host, &[1; 32], false)).unwrap();
            assert!(binds.add(bind(&host, &[2; 32], forwarding)).is_err());

            let mut binds = Binds::default();
            binds.add(bind(&host, &[1; 32], true)).unwrap();
            binds.add(bind(&host, &[2; 32], true)).unwrap();
            binds.add(bind(&host, &[3; 32], false)).unwrap();
            assert!(binds.add(bind(&host, &[4; 32], forwarding)).is_err());
        }
    }

    #[test]
    fn unverifiable_host_key_type_is_accepted() {
        let blob = key("user").public().blob;
        let rsa = SessionBind {
            host_key: [string(b"ssh-rsa"), string(&[1, 0, 1]), string(&[1; 256])].concat(),
            session_id: vec![1; 32],
            signature: Vec::new(),
            forwarding: false,
        };
        let mut binds = Binds::default();
        binds.add(rsa).unwrap();
        assert!(binds.permitted(&blob, &login(&[1; 32], &blob)).is_some());
        assert_eq!(binds.permitted(&blob, &login(&[2; 32], &blob)), None);
    }

    #[test]
    fn inv13_binds_are_bounded() {
        let host = key("host");
        let mut binds = Binds::default();
        assert!(binds.add(bind(&host, &[0; MAX_SESSION_ID + 1], true)).is_err());
        for n in 0..MAX_BINDS {
            binds.add(bind(&host, &[u8::try_from(n).unwrap(); MAX_SESSION_ID], true)).unwrap();
        }
        assert!(binds.add(bind(&host, &[99; 32], true)).is_err());
    }

    #[tokio::test]
    async fn work_stops_when_the_client_leaves() {
        let (client, daemon) = UnixStream::pair().unwrap();
        let mut daemon = BufReader::with_capacity(1, daemon);
        assert_eq!(while_connected(&mut daemon, async { 7 }).await, Some(7));
        drop(client);
        assert_eq!(while_connected(&mut daemon, std::future::pending::<()>()).await, None);
    }

    #[tokio::test]
    async fn an_early_next_request_does_not_stop_work() {
        let (mut client, daemon) = UnixStream::pair().unwrap();
        let mut daemon = BufReader::with_capacity(1, daemon);
        client.write_all(b"next").await.unwrap();
        daemon.get_ref().readable().await.unwrap();
        let work = async {
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
        };
        assert_eq!(while_connected(&mut daemon, work).await, Some(()));
        let mut next = [0; 4];
        daemon.read_exact(&mut next).await.unwrap();
        assert_eq!(&next, b"next");
    }
}
