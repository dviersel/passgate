// SPDX-License-Identifier: GPL-3.0-or-later
//! Notices that another program put a socket of its own in the place of one
//! of the daemon's.
//!
//! The state directory belongs to the user, so any of their programs can
//! rename `agent.sock`, listen there itself and pass everything on to the
//! daemon. `ssh` cannot tell (INV-8), and the owner would approve a prompt
//! they expect while the unlock goes to the relay. `pgate` does verify the
//! daemon, so for the main socket this is only worth a warning.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::net::UnixListener;

/// The sockets the daemon serves.
#[derive(Default)]
pub(crate) struct Sockets {
    pub main: WatchedSocket,
    pub agent: WatchedSocket,
}

/// Device and inode of a file, without following a link.
fn file_id(path: &Path) -> Option<(u64, u64)> {
    std::fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Where a socket was bound and what was there then. Once something else was
/// seen in its place, it counts as replaced until the daemon restarts: a relay
/// could put the old socket back at any moment.
#[derive(Default)]
pub(crate) struct WatchedSocket {
    bound: OnceLock<(PathBuf, Option<(u64, u64)>)>,
    replaced: AtomicBool,
}

impl WatchedSocket {
    /// Remembers the socket of `listener`. Call this right after binding.
    pub fn watch(&self, listener: &UnixListener) {
        let address = listener.local_addr().ok();
        let path = address.as_ref().and_then(|a| a.as_pathname()).map(Path::to_owned).unwrap_or_default();
        let id = file_id(&path);
        let _ = self.bound.set((path, id));
    }

    /// Looks at the path, which may block. `true` only the first time that
    /// the socket is not there any more.
    pub fn newly_replaced(&self) -> bool {
        let Some((path, id)) = self.bound.get() else { return false };
        if self.is_replaced() || (id.is_some() && file_id(path) == *id) {
            return false;
        }
        self.mark_replaced()
    }

    /// Counts the socket as replaced; `true` if it did not yet.
    pub fn mark_replaced(&self) -> bool {
        !self.replaced.swap(true, Ordering::SeqCst)
    }

    /// What the last look found.
    pub fn is_replaced(&self) -> bool {
        self.replaced.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_socket_that_is_gone_or_another_is_reported_once() {
        type Change = fn(&Path, &Path);
        let changes: [(&str, Change); 4] = [
            ("removed", |path, _| std::fs::remove_file(path).unwrap()),
            ("moved", |path, aside| std::fs::rename(path, aside).unwrap()),
            ("another socket", |path, aside| {
                std::fs::rename(path, aside).unwrap();
                std::os::unix::net::UnixListener::bind(path).unwrap();
            }),
            ("a link to it", |path, aside| {
                std::fs::rename(path, aside).unwrap();
                std::os::unix::fs::symlink(aside, path).unwrap();
            }),
        ];
        for (what, change) in changes {
            let dir = tempfile::tempdir().unwrap();
            let (path, aside) = (dir.path().join("s"), dir.path().join("aside"));
            let listener = UnixListener::bind(&path).unwrap();
            let socket = WatchedSocket::default();
            assert!(!socket.newly_replaced(), "not bound yet");
            socket.watch(&listener);
            assert!(!socket.newly_replaced() && !socket.is_replaced());

            change(&path, &aside);
            assert!(socket.newly_replaced(), "{what}");
            assert!(!socket.newly_replaced(), "{what}: reported once");
            if aside.exists() {
                std::fs::rename(&aside, &path).unwrap();
            }
            assert!(!socket.newly_replaced() && socket.is_replaced(), "{what}: also after it was put back");
        }
    }

    #[tokio::test]
    async fn a_socket_that_was_gone_when_first_seen_counts_as_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("s")).unwrap();
        std::fs::remove_file(dir.path().join("s")).unwrap();
        let socket = WatchedSocket::default();
        socket.watch(&listener);
        assert!(socket.newly_replaced());
    }
}
