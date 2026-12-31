// SPDX-License-Identifier: GPL-3.0-or-later
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use passgate_backend_api::{SessionMonitor, SessionState};
use passgate_domain::Tab;

/// A scripted login session. Clones share their state. It starts unlocked,
/// without any sleep, and every tab is alive until [`Self::kill_tab`].
#[derive(Clone, Default)]
pub struct FakeSession(Arc<Mutex<Script>>);

#[derive(Default)]
struct Script {
    unknown: bool,
    locked: bool,
    slept: Duration,
    dead: Vec<Tab>,
}

impl FakeSession {
    fn script(&self) -> MutexGuard<'_, Script> {
        self.0.lock().expect("session")
    }

    /// Locks or unlocks the screen; the state is known again.
    pub fn set_locked(&self, locked: bool) {
        let mut script = self.script();
        script.locked = locked;
        script.unknown = false;
    }

    /// Adds `d` to the total time slept.
    pub fn sleep(&self, d: Duration) {
        self.script().slept += d;
    }

    /// Makes the state unreadable until the next [`Self::set_locked`].
    pub fn set_unknown(&self) {
        self.script().unknown = true;
    }

    /// Closes `tab`.
    pub fn kill_tab(&self, tab: Tab) {
        self.script().dead.push(tab);
    }
}

impl SessionMonitor for FakeSession {
    fn state(&self) -> Option<SessionState> {
        let script = self.script();
        (!script.unknown).then_some(SessionState { locked: script.locked, slept: script.slept })
    }

    fn tab_alive(&self, tab: &Tab) -> bool {
        !self.script().dead.contains(tab)
    }
}
