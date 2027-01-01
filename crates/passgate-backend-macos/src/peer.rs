// SPDX-License-Identifier: GPL-3.0-or-later
//! Requester identification from the kernel (D10, section 6.3, INV-11).

use std::io;
use std::path::PathBuf;

use passgate_backend_api::{ClientIdentity, IdentifyError, PeerIdentifier, PeerInfo};
use passgate_domain::identity::{MAX_ANCESTOR_WALK, keep_chain_ends};
use passgate_domain::{ProcessIdentity, ProcessSummary, program_behind};

use crate::codesign::code_signature_for_pid;
use crate::ffi::{self, UniqIdentifierInfo};
use crate::tab;

/// Identifies the process that called `pgate` (the requester), or a client
/// of the SSH agent socket with its tab, using only
/// kernel-provided data: the client's audit token (`LOCAL_PEERTOKEN`),
/// `proc_pidinfo` and the code-signing subsystem. Nothing the client sends
/// is used. pid reuse is detected through pidversion and the 64-bit unique
/// process id; any doubt yields an error, so the daemon denies (INV-11).
#[derive(Debug, Clone, Copy, Default)]
pub struct MacPeerIdentifier;

impl MacPeerIdentifier {
    /// A new identifier (stateless).
    pub fn new() -> Self {
        Self
    }
}

pub(crate) fn gone(_: io::Error) -> IdentifyError {
    IdentifyError::ProcessGone
}

pub(crate) fn pid_u32(pid: i32) -> Result<u32, IdentifyError> {
    u32::try_from(pid).map_err(|_| IdentifyError::Other("negative pid".into()))
}

/// Display name of `pid`: executable file name, or the kernel's short name.
pub(crate) fn display_name(pid: i32, comm: String) -> String {
    ffi::pid_path(pid)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .filter(|n| !n.is_empty())
        .unwrap_or(comm)
}

/// Ancestors of `requester`, nearest first, up to launchd (pid 1, included),
/// shortened by [`keep_chain_ends`] so the origin stays visible. For display
/// only (INV-6), but still fails closed if the chain cannot be read.
fn ancestors_of(requester: i32) -> Result<Vec<ProcessSummary>, IdentifyError> {
    let (mut pid, _) = ffi::short_info(requester).map_err(gone)?;
    let mut out = Vec::new();
    while out.len() < MAX_ANCESTOR_WALK && pid > 0 {
        let (parent, comm) = ffi::short_info(pid).map_err(gone)?;
        out.push(ProcessSummary { pid: pid_u32(pid)?, name: display_name(pid, comm) });
        if pid == 1 {
            break;
        }
        pid = parent;
    }
    Ok(keep_chain_ends(out))
}

/// The client's parent, proven to be the process that created the client:
/// its unique id must equal the client's recorded parent unique id and its
/// pidversion the client's original-parent pidversion. If the real parent
/// exited (client reparented to launchd) or the pid was reused, this fails.
fn verified_parent(client_pid: i32, client: &UniqIdentifierInfo) -> Result<(i32, UniqIdentifierInfo), IdentifyError> {
    let (parent_pid, _) = ffi::short_info(client_pid).map_err(gone)?;
    if parent_pid <= 0 {
        return Err(IdentifyError::ProcessGone);
    }
    let parent = ffi::uniq_info(parent_pid).map_err(gone)?;
    if parent.unique_id != client.parent_unique_id || parent.id_version != client.orig_parent_id_version {
        return Err(IdentifyError::ProcessGone);
    }
    Ok((parent_pid, parent))
}

/// The connected process, from the audit token the kernel recorded for the
/// socket: its pid and identifiers, once it is known to be alive, to be the
/// process the token names, and to belong to this user.
fn connected_process(peer: &PeerInfo<'_>) -> Result<(i32, UniqIdentifierInfo), IdentifyError> {
    let me = ffi::current_uid();
    if peer.uid != me {
        return Err(IdentifyError::WrongUser);
    }
    let token = ffi::peer_audit_token(peer.fd)
        .map_err(|e| IdentifyError::Other(format!("cannot read the peer audit token: {e}")))?;
    if token.euid() != me {
        return Err(IdentifyError::WrongUser);
    }
    let client_pid = token.pid();
    if peer.pid.is_some_and(|p| p != client_pid) {
        return Err(IdentifyError::Other("peer pid does not match its audit token".into()));
    }

    // The client is alive and is the process the token names.
    let client = ffi::uniq_info(client_pid).map_err(gone)?;
    if client.id_version != token.pid_version() {
        return Err(IdentifyError::ProcessGone);
    }
    Ok((client_pid, client))
}

impl PeerIdentifier for MacPeerIdentifier {
    fn identify(&self, peer: &PeerInfo<'_>) -> Result<ProcessIdentity, IdentifyError> {
        let (client_pid, client) = connected_process(peer)?;
        let (parent_pid, parent) = verified_parent(client_pid, &client)?;
        let pid_version =
            parent.pid_version().ok_or_else(|| IdentifyError::Other("no pidversion for requester".into()))?;
        let executable: PathBuf = ffi::pid_path(parent_pid).map_err(gone)?;
        if !executable.is_absolute() {
            return Err(IdentifyError::Other("requester executable path is not absolute".into()));
        }
        let code_signature = code_signature_for_pid(parent_pid).map_err(|_| IdentifyError::ProcessGone)?;
        let ancestors = ancestors_of(parent_pid)?;

        // Re-check after collection: client and parent are the same
        // processes as before, so the pid-based lookups above (path,
        // signature) described them and not a successor with a reused pid.
        let client_again = ffi::uniq_info(client_pid).map_err(gone)?;
        let (parent_pid_again, parent_again) = verified_parent(client_pid, &client_again)?;
        if client_again.unique_id != client.unique_id
            || client_again.id_version != client.id_version
            || parent_pid_again != parent_pid
            || parent_again.unique_id != parent.unique_id
        {
            return Err(IdentifyError::ProcessGone);
        }

        Ok(ProcessIdentity { pid: pid_u32(parent_pid)?, pid_version, executable, code_signature, ancestors })
    }

    fn identify_client(&self, peer: &PeerInfo<'_>) -> Result<ClientIdentity, IdentifyError> {
        let (client_pid, ids) = connected_process(peer)?;
        let chain = tab::chain_from(client_pid)?;
        let Some((client, parents)) = chain.split_first() else {
            return Err(IdentifyError::Other("launchd cannot be a client".into()));
        };
        if client.ids.id_version != ids.id_version {
            return Err(IdentifyError::ProcessGone);
        }
        let executable = ffi::pid_path(client_pid).map_err(gone)?;
        if !executable.is_absolute() {
            return Err(IdentifyError::Other("client executable path is not absolute".into()));
        }
        let code_signature = code_signature_for_pid(client_pid).map_err(|_| IdentifyError::ProcessGone)?;
        let tab = tab::tab_of(&chain)?;
        let program = program_behind(chain.iter().map(|link| link.name.as_str())).map(str::to_owned);
        let mut ancestors = parents
            .iter()
            .map(|link| Ok(ProcessSummary { pid: pid_u32(link.pid)?, name: link.name.clone() }))
            .collect::<Result<Vec<_>, _>>()?;
        let (_, launchd) = ffi::short_info(1).map_err(gone)?;
        ancestors.push(ProcessSummary { pid: 1, name: display_name(1, launchd) });
        // All of the above was looked up by pid.
        tab::recheck(&chain)?;

        Ok(ClientIdentity {
            process: ProcessIdentity {
                pid: pid_u32(client_pid)?,
                pid_version: client.pid_version()?,
                executable,
                code_signature,
                ancestors: keep_chain_ends(ancestors),
            },
            tab,
            program,
        })
    }
}
