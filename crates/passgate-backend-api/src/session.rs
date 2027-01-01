// SPDX-License-Identifier: GPL-3.0-or-later
//! What ends SSH unlocks early: the screen locking, the machine sleeping
//! and a tab closing (INV-4, INV-11).

use std::time::Duration;

use passgate_domain::Tab;

/// State of the owner's login session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionState {
    /// Whether the screen is locked.
    pub locked: bool,
    /// Total time the machine slept since boot. It never shrinks, so a caller
    /// that keeps the last value notices a sleep whenever it looks again.
    ///
    /// The value has an error of up to 1 ms and can rise by that much without
    /// any sleep. Callers must allow a margin (such as 1 s) and not compare
    /// for equality.
    pub slept: Duration,
}

/// Tells the daemon whether the owner may still be at the machine and
/// whether the tab that was unlocked still exists.
///
/// Implementations must ask the operating system on every call and never
/// show a prompt.
pub trait SessionMonitor: Send + Sync {
    /// The current state, or `None` when it cannot be determined. Callers
    /// must then end all unlocks (INV-11).
    fn state(&self) -> Option<SessionState>;

    /// Whether `tab` is still the same tab: same process, same terminal. Must
    /// be `false` when unsure, and for a later process that got the pid or
    /// terminal of a closed tab, so it cannot inherit an unlock (INV-4).
    fn tab_alive(&self, tab: &Tab) -> bool;
}
