// SPDX-License-Identifier: GPL-3.0-or-later
//! `pgate-ssh-sign`: `pgate` under a second name, for git commit signing.
//!
//! Git signs through `ssh-keygen`, which finds an agent only through
//! `SSH_AUTH_SOCK`. So this sets that variable to Passgate's agent socket and
//! replaces itself with `ssh-keygen`: it reads and holds nothing (INV-7).

use std::ffi::OsStr;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use passgate_domain::naming;
use passgate_proto::paths::default_state_dir;

use crate::exit;

/// A fixed path: a `ssh-keygen` found through `PATH` could be anyone's.
const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";

/// Whether `pgate` was called under the helper's name.
pub(crate) fn is_helper(argv0: &OsStr) -> bool {
    Path::new(argv0).file_name() == Some(OsStr::new(naming::SSH_SIGN_BINARY))
}

fn agent_socket() -> Option<PathBuf> {
    // For tests against a temporary daemon; not in a normal build.
    #[cfg(feature = "insecure-dev")]
    if let Some(path) = std::env::var_os("PASSGATE_AGENT_SOCKET") {
        return Some(path.into());
    }
    default_state_dir().map(|dir| dir.join(naming::AGENT_SOCKET_FILE_NAME))
}

/// Becomes `ssh-keygen` with the same arguments and streams. Returns only if
/// that fails.
pub(crate) fn run() -> ExitCode {
    let error = match agent_socket() {
        Some(socket) => {
            Command::new(SSH_KEYGEN).args(std::env::args_os().skip(1)).env("SSH_AUTH_SOCK", socket).exec().to_string()
        }
        None => "cannot determine the home directory".to_owned(),
    };
    eprintln!("{}: {error}", naming::SSH_SIGN_BINARY);
    ExitCode::from(exit::ERROR)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use passgate_proto::paths::default_state_dir;

    use super::{agent_socket, is_helper};

    #[test]
    fn only_the_file_name_of_argv0_selects_the_helper() {
        for argv0 in ["pgate-ssh-sign", "/usr/local/bin/pgate-ssh-sign", "./pgate-ssh-sign"] {
            assert!(is_helper(OsStr::new(argv0)), "{argv0}");
        }
        for argv0 in ["pgate", "/opt/pgate-ssh-sign/pgate", "pgate-ssh-sign2", ""] {
            assert!(!is_helper(OsStr::new(argv0)), "{argv0:?}");
        }
    }

    #[test]
    fn the_agent_socket_is_in_the_state_directory() {
        assert_eq!(agent_socket(), Some(default_state_dir().unwrap().join("agent.sock")));
    }
}
