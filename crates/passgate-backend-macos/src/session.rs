// SPDX-License-Identifier: GPL-3.0-or-later
//! Screen lock, sleep and closed tabs, which end SSH unlocks (INV-4).

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use passgate_backend_api::{SessionMonitor, SessionState};
use passgate_domain::Tab;

use crate::ffi;

/// Reads the login session from the window server and the kernel on every
/// call. The only state is the highest total sleep seen, kept for the whole
/// process so that the total never shrinks.
#[derive(Debug, Clone, Copy, Default)]
pub struct MacSessionMonitor;

impl SessionMonitor for MacSessionMonitor {
    fn state(&self) -> Option<SessionState> {
        Some(SessionState { locked: ffi::screen_locked()?, slept: slept()? })
    }

    fn tab_alive(&self, tab: &Tab) -> bool {
        match tab {
            Tab::Terminal { device, leader_pid, leader_version } => {
                // The leader may be root's `login`, whose own terminal the
                // kernel does not tell; the terminal's processes are listed
                // instead. The leader is checked last, so it was alive
                // throughout.
                i32::try_from(*leader_pid).is_ok_and(|leader| {
                    session_has_terminal(leader, *device).unwrap_or(false) && is_alive(leader, *leader_version)
                })
            }
            Tab::App { pid, pid_version, .. } => i32::try_from(*pid).is_ok_and(|pid| is_alive(pid, *pid_version)),
        }
    }
}

fn is_alive(pid: i32, version: u64) -> bool {
    ffi::uniq_info(pid).is_ok_and(|ids| ids.pid_version() == Some(version))
}

fn session_has_terminal(leader: i32, device: u32) -> io::Result<bool> {
    Ok(ffi::pids_on_terminal(device)?.into_iter().any(|pid| ffi::session_of(pid).is_ok_and(|s| s == leader)))
}

/// Total sleep since boot: the clock that counts sleep minus the one that
/// does not.
fn slept() -> Option<Duration> {
    /// Longest time between the two readings, and so the largest error.
    const PRECISION: Duration = Duration::from_millis(1);
    /// Highest value so far: a less exact reading must not make the total
    /// shrink.
    static HIGHEST: AtomicU64 = AtomicU64::new(0);
    // The clocks cannot be read at the same instant. If this thread was
    // interrupted in between, the wait would look like sleep: read again.
    for _ in 0..100 {
        let awake = ffi::clock(libc::CLOCK_UPTIME_RAW).ok()?;
        let total = ffi::clock(libc::CLOCK_MONOTONIC_RAW).ok()?;
        let awake_after = ffi::clock(libc::CLOCK_UPTIME_RAW).ok()?;
        if awake_after.checked_sub(awake)? <= PRECISION {
            let slept = u64::try_from(total.saturating_sub(awake).as_nanos()).ok()?;
            return Some(Duration::from_nanos(HIGHEST.fetch_max(slept, Ordering::Relaxed).max(slept)));
        }
    }
    None
}
