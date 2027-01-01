// SPDX-License-Identifier: GPL-3.0-or-later
//! Notices that another program put a socket of its own in the place of one
//! of the daemon's.
//!
//! The state directory belongs to the user, so any of their programs can
//! rename `agent.sock`, listen there itself and pass everything on to the
//! daemon. `ssh` cannot tell (INV-8), and the owner would approve a prompt
//! they expect while the unlock goes to the relay. `pgate` does verify the
//! daemon, so for the main socket this is only worth a warning.
//!
//! This is defence in depth, with limits:
//! - It only looks now and then. Moving the socket and putting it back changes
//!   its ctime and is noticed later, but renaming the whole state directory
//!   and putting that back leaves no trace on the socket.
//! - A relay that `ssh` is pointed at in another way, such as through
//!   `~/.ssh/config`, never touches the socket.
//! - Anything else that changes the file's ctime (its mode, owner, extended
//!   attributes or number of links) counts as a replacement too.

use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustix::net::{RecvFlags, recv};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{UnixListener, UnixStream};
use tokio::time::timeout;

use crate::conn;

/// How long the daemon tries to reach itself at the start.
const SELF_CHECK_TIMEOUT: Duration = Duration::from_secs(1);
/// What the daemon sends to itself, to know its own connection again.
const SELF_CHECK: &[u8] = b"passgate self-check";

/// The sockets the daemon serves.
#[derive(Default)]
pub(crate) struct Sockets {
    pub main: WatchedSocket,
    pub agent: WatchedSocket,
}

/// Which file it is, and when it was last changed or moved.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileId {
    device: u64,
    inode: u64,
    /// Seconds and nanoseconds. A rename updates it on APFS.
    ctime: (i64, i64),
}

/// The socket at `path` itself. `None` for anything else, also for a link to
/// it: the target of a link can change without a trace on the link.
fn file_id(path: &Path) -> Option<FileId> {
    let m = std::fs::symlink_metadata(path).ok()?;
    m.file_type().is_socket().then(|| FileId { device: m.dev(), inode: m.ino(), ctime: (m.ctime(), m.ctime_nsec()) })
}

/// Connects to `path` and returns `Some` if that reaches `listener` of this
/// very process. The connection made for it is taken out of the queue; other
/// clients that were waiting go to `early`.
async fn reaches(path: &Path, listener: &UnixListener, early: &mut Vec<UnixStream>) -> Option<()> {
    let mut probe = UnixStream::connect(path).await.ok()?;
    let own = i32::try_from(std::process::id()).ok()?;
    if probe.peer_cred().ok()?.pid() != Some(own) {
        return None;
    }
    probe.write_all(SELF_CHECK).await.ok()?;
    loop {
        let client = conn::accept(listener).await.ok()?;
        // Only peeks, so a real client loses nothing.
        let mut start = [0; SELF_CHECK.len()];
        let seen = recv(&client, &mut start, RecvFlags::PEEK | RecvFlags::DONTWAIT);
        if seen.is_ok() && start == SELF_CHECK {
            return Some(());
        }
        early.push(client);
    }
}

/// Where a socket was bound and what was there then. Once something else was
/// seen in its place, it counts as replaced until the daemon restarts: a relay
/// could put the old socket back at any moment.
#[derive(Default)]
pub(crate) struct WatchedSocket {
    bound: OnceLock<(PathBuf, Option<FileId>)>,
    replaced: AtomicBool,
}

impl WatchedSocket {
    /// Remembers the socket of `listener`, if its path leads to it. Call this
    /// after binding and setting the mode, and before serving. Returns the
    /// clients that connected meanwhile.
    pub async fn watch(&self, listener: &UnixListener) -> Vec<UnixStream> {
        let address = listener.local_addr().ok();
        let path = address.as_ref().and_then(|a| a.as_pathname()).map(Path::to_owned).unwrap_or_default();
        let mut early = Vec::new();
        let before = file_id(&path);
        let reached = timeout(SELF_CHECK_TIMEOUT, reaches(&path, listener, &mut early)).await;
        // The same file before and after, so it is the one that was reached.
        let id = before.filter(|id| matches!(reached, Ok(Some(()))) && file_id(&path) == Some(*id));
        let _ = self.bound.set((path, id));
        early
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
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    async fn watched(path: &Path) -> (WatchedSocket, UnixListener) {
        let listener = UnixListener::bind(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let socket = WatchedSocket::default();
        assert!(!socket.newly_replaced(), "not bound yet");
        assert!(socket.watch(&listener).await.is_empty(), "its own connection is no client");
        assert!(!socket.newly_replaced() && !socket.is_replaced());
        (socket, listener)
    }

    #[tokio::test]
    async fn inv8_socket_that_is_gone_or_another_is_reported_once() {
        type Change = fn(&Path, &Path);
        let changes: [(&str, Change); 5] = [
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
            ("moved and put back", |path, aside| {
                std::fs::rename(path, aside).unwrap();
                std::fs::rename(aside, path).unwrap();
            }),
        ];
        for (what, change) in changes {
            let dir = tempfile::tempdir().unwrap();
            let (path, aside) = (dir.path().join("s"), dir.path().join("aside"));
            let (socket, _listener) = watched(&path).await;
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
    async fn normal_use_is_not_a_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let (socket, listener) = watched(&path).await;
        for _ in 0..3 {
            let mut client = UnixStream::connect(&path).await.unwrap();
            let (mut served, _) = listener.accept().await.unwrap();
            client.write_all(b"question").await.unwrap();
            served.write_all(b"answer").await.unwrap();
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
            std::fs::metadata(&path).unwrap();
            // What the daemon does next to it all the time.
            std::fs::write(dir.path().join("other"), "x").unwrap();
            std::fs::remove_file(dir.path().join("other")).unwrap();
            assert!(!socket.newly_replaced());
        }
        let listed = std::process::Command::new("/bin/ls").arg("-la").arg(dir.path()).output().unwrap();
        assert!(listed.status.success() && !socket.newly_replaced());
    }

    #[tokio::test]
    async fn inv8_first_look_does_not_trust_what_is_at_the_path() {
        type Change = fn(&Path) -> Option<std::os::unix::net::UnixListener>;
        let changes: [(&str, Change); 3] = [
            ("gone", |_| None),
            ("a file", |path| {
                std::fs::write(path, "").unwrap();
                None
            }),
            // Also of this process, but not the listener that is watched.
            ("another listener", |path| Some(std::os::unix::net::UnixListener::bind(path).unwrap())),
        ];
        for (what, change) in changes {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("s");
            let listener = UnixListener::bind(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            let _other = change(&path);
            let socket = WatchedSocket::default();
            let watch = tokio::time::timeout(4 * SELF_CHECK_TIMEOUT, socket.watch(&listener));
            watch.await.expect("does not hang");
            assert!(socket.newly_replaced(), "{what}");
        }
    }

    #[tokio::test]
    async fn inv8_first_look_refuses_a_link_to_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let (path, aside) = (dir.path().join("s"), dir.path().join("aside"));
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::rename(&path, &aside).unwrap();
        std::os::unix::fs::symlink(&aside, &path).unwrap();
        let socket = WatchedSocket::default();
        socket.watch(&listener).await;
        assert!(socket.newly_replaced(), "the link leads to us now, but its target can change");
    }

    #[tokio::test]
    async fn inv8_socket_of_another_process_is_not_ours() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        // Any other program that listens there; `nc` comes with macOS.
        let Ok(mut other) = std::process::Command::new("/usr/bin/nc").arg("-lkU").arg(&path).spawn() else {
            eprintln!("skipped: no /usr/bin/nc on this machine");
            return;
        };
        let appeared = async {
            while UnixStream::connect(&path).await.is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let appeared = tokio::time::timeout(Duration::from_secs(20), appeared).await;
        let mut early = Vec::new();
        let ours = timeout(SELF_CHECK_TIMEOUT, reaches(&path, &listener, &mut early)).await;
        other.kill().unwrap();
        other.wait().unwrap();
        appeared.expect("nc listens");
        assert_eq!(ours, Ok(None), "refused by its pid, not by the limit");
    }

    #[tokio::test]
    async fn clients_that_connect_during_the_first_look_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let _silent = UnixStream::connect(&path).await.unwrap();
        let mut talking = UnixStream::connect(&path).await.unwrap();
        talking.write_all(b"question").await.unwrap();
        let socket = WatchedSocket::default();
        let early = socket.watch(&listener).await;
        assert!(!socket.newly_replaced());
        assert_eq!(early.len(), 2);
        let mut question = [0; 16];
        assert_eq!(early[1].try_read(&mut question).unwrap(), 8, "nothing was taken from it");
    }
}
