// SPDX-License-Identifier: GPL-3.0-or-later
//! SSH keys: tabs, unlocks and what a signature is for (INV-4).
//!
//! An unlock lets one tab use one key again, for SSH logins and git
//! signatures, without a new Touch ID. It stands beside grants and changes
//! nothing about them. It holds no key material: only fingerprints.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::identity::{CodeSignature, RequesterKey};
use crate::time::Timestamp;

/// Where a signing request comes from, as established by the daemon from
/// kernel data only. It is what an unlock is bound to.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Tab {
    /// A terminal tab: the controlling terminal and its session leader.
    Terminal {
        /// Terminal device number.
        device: u32,
        /// Pid of the session leader.
        leader_pid: u32,
        /// pidversion or start time of the session leader.
        leader_version: u64,
    },
    /// A GUI application without a terminal.
    App {
        /// Process id of the application.
        pid: u32,
        /// pidversion or start time.
        pid_version: u64,
        /// Executable path.
        executable: PathBuf,
        /// Application name, shown in prompts. It is the name of the bundle's
        /// folder, which anyone can choose, so prompts show the signature next
        /// to it. Like every other field it takes part in equality, so an
        /// unlock only covers the same name.
        name: String,
        /// Verified signature of the application. Backends give no tab to an
        /// application that is unsigned or has an empty team id.
        signature: CodeSignature,
    },
}

impl Tab {
    /// The key under which cancelled signing prompts are counted: one per
    /// tab, and one shared by all requests without a tab. Its executable
    /// starts with a NUL byte, which no path of a real process can hold, so
    /// cancelled SSH prompts never block `pgate` and the other way round.
    pub fn limiter_key(tab: Option<&Tab>) -> RequesterKey {
        let mut executable = OsString::from("\0ssh-tab");
        let (pid, pid_version) = match tab {
            None => (0, 0),
            Some(Self::Terminal { device, leader_pid, leader_version }) => {
                executable.push(format!("\0terminal\0{device}"));
                (*leader_pid, *leader_version)
            }
            Some(Self::App { pid, pid_version, executable: path, name, signature }) => {
                executable.push("\0app\0");
                executable.push(path);
                executable.push("\0");
                executable.push(name);
                executable.push(match signature {
                    CodeSignature::Apple { signing_id } => format!("\0apple\0{signing_id}"),
                    CodeSignature::Signed { team_id, signing_id } => format!("\0signed\0{team_id}\0{signing_id}"),
                    CodeSignature::Unsigned => "\0unsigned".to_owned(),
                });
                (*pid, *pid_version)
            }
        };
        RequesterKey { pid, pid_version, executable: executable.into() }
    }
}

/// Fingerprint of a public key, `SHA256:…` as `ssh-keygen -l` prints it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct KeyFingerprint(pub String);

/// What a signature is for, read from the data to be signed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SshUse {
    /// SSH login authentication.
    Login {
        /// User name in the signed data (untrusted text).
        user: String,
    },
    /// A signature in the `git` namespace: a commit or tag.
    GitSignature,
    /// A signature in any other namespace.
    OtherSignature {
        /// The namespace (untrusted text).
        namespace: String,
    },
}

impl SshUse {
    /// Whether an unlock may be created by, and serve, this use. Signatures
    /// outside the `git` namespace need a fresh Touch ID every time (INV-4).
    pub fn may_unlock(&self) -> bool {
        !matches!(self, Self::OtherSignature { .. })
    }
}

#[derive(Clone, Debug)]
struct Unlock {
    key: KeyFingerprint,
    tab: Tab,
    expires_at: Timestamp,
}

/// The live unlocks held by the daemon.
#[derive(Clone, Debug, Default)]
pub struct SshUnlockSet {
    unlocks: Vec<Unlock>,
}

impl SshUnlockSet {
    /// Unlocks `key` for `tab` until `now + ttl`, replacing an earlier unlock
    /// of the same key and tab. A zero `ttl` does nothing.
    pub fn insert(&mut self, key: KeyFingerprint, tab: Tab, now: Timestamp, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        self.unlocks.retain(|u| u.key != key || u.tab != tab);
        self.unlocks.push(Unlock { key, tab, expires_at: now.plus(ttl) });
    }

    /// Whether a request to use `key` from `tab` needs no new approval.
    ///
    /// Never true without a tab, for another key or tab, for a use that may
    /// not unlock, or once the unlock expired (INV-4). Asking does not extend
    /// the unlock.
    pub fn covers(&self, key: &KeyFingerprint, tab: Option<&Tab>, usage: &SshUse, now: Timestamp) -> bool {
        let Some(tab) = tab else { return false };
        usage.may_unlock() && self.unlocks.iter().any(|u| &u.key == key && &u.tab == tab && now < u.expires_at)
    }

    /// Drops expired unlocks and those whose tab is gone, so a later process
    /// cannot inherit them; returns how many were removed.
    pub fn retain(&mut self, now: Timestamp, tab_alive: impl Fn(&Tab) -> bool) -> usize {
        let before = self.unlocks.len();
        self.unlocks.retain(|u| now < u.expires_at && tab_alive(&u.tab));
        before - self.unlocks.len()
    }

    /// The tabs that hold an unlock, to find out which of them are gone.
    pub fn tabs(&self) -> impl Iterator<Item = &Tab> {
        self.unlocks.iter().map(|u| &u.tab)
    }

    /// Drops every unlock of `key` (the key was removed or withdrawn).
    pub fn remove_key(&mut self, key: &KeyFingerprint) {
        self.unlocks.retain(|u| &u.key != key);
    }

    /// Drops all unlocks (lock, sleep, logout, policy change).
    pub fn clear(&mut self) {
        self.unlocks.clear();
    }

    /// Whether any tab holds an unlock of `key`, so the daemon knows whether
    /// to keep the private key. Call [`Self::retain`] first: expired unlocks
    /// count until then.
    pub fn holds(&self, key: &KeyFingerprint) -> bool {
        self.unlocks.iter().any(|u| &u.key == key)
    }
}

/// Programs that only carry a request on: the one behind it is further up.
const WRAPPERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "tcsh",
    "csh",
    "ksh",
    "login",
    "git",
    "ssh",
    "ssh-keygen",
    "ssh-add",
    "pgate",
    "pgate-ssh-sign",
];

/// The program behind a signing request: the nearest of `names` (nearest
/// first) that is not a shell, `git`, an ssh tool or Passgate itself. The
/// leading `-` of a login shell is ignored. The prompt always shows it
/// (INV-6).
pub fn program_behind<'a>(names: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    names.map(|n| n.trim_start_matches('-')).find(|n| !n.starts_with("git-") && !WRAPPERS.contains(n))
}

#[cfg(test)]
mod tests;
