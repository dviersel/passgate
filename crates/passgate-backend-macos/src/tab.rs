// SPDX-License-Identifier: GPL-3.0-or-later
//! Which tab a client of the agent socket belongs to, from kernel data only
//! (INV-4, INV-11).
//!
//! The process tree cannot be read in one step, so it is read twice: a pid
//! that was reused in between shows up as a changed process and the client
//! is refused ([`recheck`]).

use std::ffi::OsStr;
use std::path::Path;

use passgate_backend_api::IdentifyError;
use passgate_domain::identity::MAX_ANCESTOR_WALK;
use passgate_domain::{CodeSignature, Tab};

use crate::codesign::code_signature_for_pid;
use crate::ffi::{self, UniqIdentifierInfo};
use crate::peer::{display_name, gone, pid_u32};

/// One process of the chain from a client up to launchd.
pub(crate) struct Link {
    pub pid: i32,
    pub parent: i32,
    pub ids: UniqIdentifierInfo,
    /// Display name.
    pub name: String,
}

impl Link {
    pub(crate) fn read(pid: i32) -> Result<Self, IdentifyError> {
        let ids = ffi::uniq_info(pid).map_err(gone)?;
        let (parent, comm) = ffi::short_info(pid).map_err(gone)?;
        Ok(Self { pid, parent, ids, name: display_name(pid, comm) })
    }

    pub(crate) fn pid_version(&self) -> Result<u64, IdentifyError> {
        version_of(&self.ids)
    }
}

fn version_of(ids: &UniqIdentifierInfo) -> Result<u64, IdentifyError> {
    ids.pid_version().ok_or_else(|| IdentifyError::Other("no pidversion".into()))
}

/// `pid` and its ancestors, nearest first, without launchd (pid 1). Fails if
/// the chain does not end at launchd.
pub(crate) fn chain_from(pid: i32) -> Result<Vec<Link>, IdentifyError> {
    let mut chain = Vec::new();
    let mut next = pid;
    while next != 1 {
        if next <= 0 || chain.len() >= MAX_ANCESTOR_WALK {
            return Err(IdentifyError::Other("the process chain does not end at launchd".into()));
        }
        let link = Link::read(next)?;
        next = link.parent;
        chain.push(link);
    }
    Ok(chain)
}

/// Checks that every process of `chain` is still the same one, with the same
/// parent. Everything looked up by pid since [`chain_from`] then described
/// these processes and not successors with a reused pid.
pub(crate) fn recheck(chain: &[Link]) -> Result<(), IdentifyError> {
    for link in chain {
        let ids = ffi::uniq_info(link.pid).map_err(gone)?;
        let (parent, _) = ffi::short_info(link.pid).map_err(gone)?;
        if ids.unique_id != link.ids.unique_id || ids.id_version != link.ids.id_version || parent != link.parent {
            return Err(IdentifyError::ProcessGone);
        }
    }
    Ok(())
}

/// The tab of the client at the start of `chain`: the terminal of the first
/// process that has one, else the application at the end of the chain.
///
/// `None` (a fresh Touch ID for every signature) if there is neither, or if
/// a process of another user is reached first, whose terminal the kernel
/// does not tell. The caller must [`recheck`] the chain afterwards.
pub(crate) fn tab_of(chain: &[Link]) -> Result<Option<Tab>, IdentifyError> {
    for link in chain {
        match ffi::terminal_of(link.pid) {
            Ok(None) => {}
            Ok(Some(terminal)) => return terminal_tab(link.pid, terminal).map(Some),
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => return Ok(None),
            Err(e) => return Err(gone(e)),
        }
    }
    let Some(outermost) = chain.last() else { return Ok(None) };
    let executable = ffi::pid_path(outermost.pid).map_err(gone)?;
    let signature = code_signature_for_pid(outermost.pid).map_err(|_| IdentifyError::ProcessGone)?;
    app_tab(outermost, &executable, &signature)
}

fn terminal_tab(pid: i32, terminal: ffi::Terminal) -> Result<Tab, IdentifyError> {
    let leader = ffi::uniq_info(terminal.leader).map_err(gone)?;
    // `pid` may have moved to a new session between the lookups. If it has
    // not, its session existed all along, and the kernel does not reuse the
    // pid of a session leader while the session exists.
    if ffi::terminal_of(pid).map_err(gone)? != Some(terminal) {
        return Err(IdentifyError::ProcessGone);
    }
    Ok(Tab::Terminal {
        device: terminal.device,
        leader_pid: pid_u32(terminal.leader)?,
        leader_version: version_of(&leader)?,
    })
}

/// The tab of an application without a terminal: `app` must run from an
/// application bundle and be validly signed, by Apple or by a known team.
pub(crate) fn app_tab(app: &Link, executable: &Path, signature: &CodeSignature) -> Result<Option<Tab>, IdentifyError> {
    let signed = match signature {
        CodeSignature::Apple { .. } => true,
        CodeSignature::Signed { team_id, .. } => !team_id.is_empty(),
        CodeSignature::Unsigned => false,
    };
    let Some(name) = bundle_name(executable).filter(|_| signed) else { return Ok(None) };
    Ok(Some(Tab::App {
        pid: pid_u32(app.pid)?,
        pid_version: app.pid_version()?,
        executable: executable.to_owned(),
        name,
        signature: signature.clone(),
    }))
}

/// Name, without `.app`, of the innermost bundle that has `executable` in
/// its `Contents/MacOS` directory.
fn bundle_name(executable: &Path) -> Option<String> {
    executable
        .ancestors()
        .skip(1)
        .filter(|dir| dir.ends_with("Contents/MacOS"))
        .filter_map(|dir| dir.parent()?.parent())
        .find(|bundle| bundle.extension() == Some(OsStr::new("app")))
        .and_then(Path::file_stem)
        .map(|name| name.to_string_lossy().into_owned())
}
