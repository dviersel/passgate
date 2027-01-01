// SPDX-License-Identifier: GPL-3.0-or-later
use std::path::PathBuf;
use std::sync::Arc;

use passgate_backend_api::{ClientIdentity, DaemonVerifier, IdentifyError, PeerIdentifier, PeerInfo, VerifyError};
use passgate_domain::identity::{MAX_ANCESTOR_WALK, keep_chain_ends};
use passgate_domain::{CodeSignature, ProcessIdentity, ProcessSummary, program_behind};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

type IdentifyFn = dyn Fn(&PeerInfo<'_>) -> Result<ProcessIdentity, IdentifyError> + Send + Sync;
type IdentifyClientFn = dyn Fn(&PeerInfo<'_>) -> Result<ClientIdentity, IdentifyError> + Send + Sync;

/// Identifies requesters from the process table (pid from the kernel, then
/// parent, start time as pid version). No code-signing checks: every
/// requester is reported as unsigned, and clients never have a tab. Or uses
/// scripted functions in tests.
#[derive(Clone)]
pub struct FakePeerIdentifier {
    scripted: Option<Arc<IdentifyFn>>,
    scripted_client: Option<Arc<IdentifyClientFn>>,
}

impl FakePeerIdentifier {
    /// Uses the real process table.
    pub fn system() -> Self {
        Self { scripted: None, scripted_client: None }
    }

    /// Uses `f` instead (in-process tests). Clients of the agent socket are
    /// refused unless [`Self::scripted_client`] is used too.
    pub fn scripted(
        f: impl Fn(&PeerInfo<'_>) -> Result<ProcessIdentity, IdentifyError> + Send + Sync + 'static,
    ) -> Self {
        Self { scripted: Some(Arc::new(f)), scripted_client: None }
    }

    /// Uses `f` for clients of the agent socket.
    #[must_use]
    pub fn scripted_client(
        self,
        f: impl Fn(&PeerInfo<'_>) -> Result<ClientIdentity, IdentifyError> + Send + Sync + 'static,
    ) -> Self {
        Self { scripted_client: Some(Arc::new(f)), ..self }
    }
}

fn check_user(peer: &PeerInfo<'_>) -> Result<(), IdentifyError> {
    if peer.uid == rustix::process::getuid().as_raw() { Ok(()) } else { Err(IdentifyError::WrongUser) }
}

fn client_pid(peer: &PeerInfo<'_>) -> Result<Pid, IdentifyError> {
    peer.pid.and_then(|p| u32::try_from(p).ok()).map(Pid::from_u32).ok_or(IdentifyError::ProcessGone)
}

fn process_table() -> System {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    sys
}

/// The identity of `pid`, with its full ancestor chain.
fn describe(sys: &System, pid: Pid) -> Result<ProcessIdentity, IdentifyError> {
    let process = sys.process(pid).ok_or(IdentifyError::ProcessGone)?;
    let executable: PathBuf =
        process.exe().map(PathBuf::from).ok_or_else(|| IdentifyError::Other("no executable path".into()))?;
    let mut ancestors = Vec::new();
    let mut cur = process.parent();
    while let Some(p) = cur {
        if ancestors.len() >= MAX_ANCESTOR_WALK {
            break;
        }
        let Some(proc_) = sys.process(p) else { break };
        ancestors.push(ProcessSummary { pid: p.as_u32(), name: proc_.name().to_string_lossy().into_owned() });
        cur = proc_.parent();
    }
    Ok(ProcessIdentity {
        pid: pid.as_u32(),
        pid_version: process.start_time(),
        executable,
        code_signature: CodeSignature::Unsigned,
        ancestors,
    })
}

fn shorten(process: ProcessIdentity) -> ProcessIdentity {
    ProcessIdentity { ancestors: keep_chain_ends(process.ancestors), ..process }
}

impl PeerIdentifier for FakePeerIdentifier {
    fn identify(&self, peer: &PeerInfo<'_>) -> Result<ProcessIdentity, IdentifyError> {
        check_user(peer)?;
        if let Some(f) = &self.scripted {
            return f(peer);
        }
        let sys = process_table();
        let client = sys.process(client_pid(peer)?).ok_or(IdentifyError::ProcessGone)?;
        describe(&sys, client.parent().ok_or(IdentifyError::ProcessGone)?).map(shorten)
    }

    fn identify_client(&self, peer: &PeerInfo<'_>) -> Result<ClientIdentity, IdentifyError> {
        check_user(peer)?;
        if let Some(f) = &self.scripted_client {
            return f(peer);
        }
        if self.scripted.is_some() {
            return Err(IdentifyError::Other("no scripted client".into()));
        }
        let process = describe(&process_table(), client_pid(peer)?)?;
        let own_name = process.name();
        let ancestors = process.ancestors.iter().filter(|a| a.pid != 1).map(|a| a.name.as_str());
        let program = program_behind(std::iter::once(own_name.as_str()).chain(ancestors)).map(str::to_owned);
        Ok(ClientIdentity { process: shorten(process), tab: None, program })
    }
}

/// Environment variable that makes [`FakeDaemonVerifier`] fail, to test the
/// refusal path of `pgate` (it can only make verification stricter).
pub const FAKE_VERIFY_ENV: &str = "PASSGATE_FAKE_DAEMON_VERIFY";

/// Accepts any daemon of the same user, unless [`FAKE_VERIFY_ENV`] is `fail`.
#[derive(Clone, Copy, Default)]
pub struct FakeDaemonVerifier;

impl DaemonVerifier for FakeDaemonVerifier {
    fn verify(&self, peer: &PeerInfo<'_>) -> Result<(), VerifyError> {
        if peer.uid != rustix::process::getuid().as_raw() {
            return Err(VerifyError::WrongUser);
        }
        if std::env::var(FAKE_VERIFY_ENV).as_deref() == Ok("fail") {
            return Err(VerifyError::NotGenuine("fake verifier told to fail".into()));
        }
        Ok(())
    }
}
