// SPDX-License-Identifier: GPL-3.0-or-later
//! Peer identification (D10, INV-11) and daemon verification (INV-8).

use std::os::fd::BorrowedFd;

use passgate_domain::{ProcessIdentity, Tab};
use thiserror::Error;

/// What the daemon knows about a connected socket peer before identifying
/// it. `pid` and `uid` come from the kernel (`getpeereid`/`SO_PEERCRED`).
#[derive(Debug, Clone, Copy)]
pub struct PeerInfo<'a> {
    /// The connected socket.
    pub fd: BorrowedFd<'a>,
    /// Peer process id, if the kernel reported one.
    pub pid: Option<i32>,
    /// Peer user id.
    pub uid: u32,
}

/// Why a requester could not be identified. The daemon denies (INV-11).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdentifyError {
    /// The client or its parent exited, or pid was reused.
    #[error("requesting process is gone or changed")]
    ProcessGone,
    /// Peer runs as another user.
    #[error("peer belongs to another user")]
    WrongUser,
    /// Anything else.
    #[error("cannot identify requester: {0}")]
    Other(String),
}

/// Who connected to the SSH agent socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// The connected process itself.
    pub process: ProcessIdentity,
    /// The tab it belongs to, which an unlock is bound to (INV-4). `None`
    /// means that every signature needs a fresh Touch ID.
    pub tab: Option<Tab>,
    /// The program behind the request, for the prompt (INV-6): the result of
    /// [`passgate_domain::program_behind`] over the client and its full
    /// ancestor chain, without pid 1. It is computed before
    /// `process.ancestors` is shortened, so it may name a program that was
    /// left out there. `None` if there are only shells and ssh or git tools.
    pub program: Option<String>,
}

/// Establishes the identity of the process that called `pgate` or that
/// connected to the SSH agent socket.
///
/// Implementations must use kernel-provided information only (audit token,
/// `SO_PEERCRED`, pidfd, proc info), never data sent by the client, and must
/// detect pid reuse via pid version or start time.
pub trait PeerIdentifier: Send + Sync {
    /// Identifies the requester (the parent of the connected client).
    fn identify(&self, peer: &PeerInfo<'_>) -> Result<ProcessIdentity, IdentifyError>;

    /// Identifies the connected client itself, not its parent, and its tab:
    /// an ssh program talks to the agent socket directly. Any part of the
    /// answer that changes while it is collected is an error (INV-11).
    fn identify_client(&self, peer: &PeerInfo<'_>) -> Result<ClientIdentity, IdentifyError>;
}

/// Why `pgate` refuses to talk to the socket peer (INV-8).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The peer is not signed by the expected team with the expected id.
    #[error("the process behind the socket is not the genuine Passgate daemon: {0}")]
    NotGenuine(String),
    /// The peer runs as another user.
    #[error("the daemon socket is owned by another user")]
    WrongUser,
    /// Verification itself failed.
    #[error("cannot verify the daemon: {0}")]
    Other(String),
}

/// Verifies, in `pgate`, that the socket peer is the genuine daemon.
pub trait DaemonVerifier: Send + Sync {
    /// Ok only if the peer is the genuine daemon.
    fn verify(&self, peer: &PeerInfo<'_>) -> Result<(), VerifyError>;
}
