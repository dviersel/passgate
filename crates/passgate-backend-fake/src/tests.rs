// SPDX-License-Identifier: GPL-3.0-or-later
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::Mutex;

use passgate_backend_api::conformance::{self, Harness, UserAction};
use passgate_backend_api::{ClientIdentity, IdentifyError, PeerIdentifier, PeerInfo, SessionMonitor, SessionState};
use passgate_domain::Tab;

use super::*;

struct FakeHarness {
    dirs: Mutex<Vec<tempfile::TempDir>>,
}

impl Harness for FakeHarness {
    type Backend = FakeBackend;

    fn fresh(&self) -> FakeBackend {
        let d = tempfile::tempdir().unwrap();
        let b = FakeBackend::new(d.path()).unwrap();
        self.dirs.lock().unwrap().push(d);
        b
    }

    fn script(&self, b: &FakeBackend, a: UserAction) {
        b.script(a);
    }

    fn delay_user(&self, b: &FakeBackend, d: std::time::Duration) {
        b.set_delay(d);
    }

    fn transplant_wrapped_key(&self, from: &FakeBackend, to: &FakeBackend) {
        std::fs::copy(from.wrapped_path(), to.wrapped_path()).unwrap();
    }

    fn shown_prompts(&self, b: &FakeBackend) -> Vec<String> {
        b.prompts()
    }
}

#[test]
fn fake_backend_passes_conformance_suite() {
    conformance::run_all(&FakeHarness { dirs: Mutex::default() });
}

#[test]
fn control_file_and_default_deny() {
    let d = tempfile::tempdir().unwrap();
    let b = FakeBackend::new(d.path()).unwrap();
    let p = passgate_domain::ApprovalPrompt { title: "t".into(), body_lines: vec![] };
    assert!(b.confirm(&p, &PromptCancel::default()).is_err(), "no script, no control file: deny");
    std::fs::write(d.path().join(APPROVAL_CONTROL_FILE), "approve\n").unwrap();
    assert!(b.confirm(&p, &PromptCancel::default()).is_ok());
    std::fs::write(d.path().join(APPROVAL_CONTROL_FILE), "ignore").unwrap();
    assert_eq!(b.confirm(&p, &PromptCancel::default()), Err(passgate_backend_api::ApprovalError::Timeout));
    assert!(std::fs::read_to_string(d.path().join(PROMPT_LOG_FILE)).unwrap().contains("t\n---"));
    assert!(!b.is_production());
}

fn own_peer(socket: &UnixStream) -> PeerInfo<'_> {
    PeerInfo {
        fd: socket.as_fd(),
        pid: i32::try_from(std::process::id()).ok(),
        uid: rustix::process::getuid().as_raw(),
    }
}

#[test]
fn system_identifier_reports_the_client_itself_without_a_tab() {
    let (a, _b) = UnixStream::pair().unwrap();
    let id = FakePeerIdentifier::system().identify_client(&own_peer(&a)).unwrap();
    assert_eq!(id.process.pid, std::process::id());
    assert_eq!(id.process.ancestors[0].pid, std::os::unix::process::parent_id());
    assert_eq!(id.tab, None);
}

#[test]
fn inv11_client_needs_its_own_script_and_the_right_user() {
    let (a, _b) = UnixStream::pair().unwrap();
    let peer = own_peer(&a);
    let process = FakePeerIdentifier::system().identify(&peer).unwrap();
    let expected = ClientIdentity { process: process.clone(), tab: None, program: Some("claude".into()) };

    let without = FakePeerIdentifier::scripted(move |_| Ok(process.clone()));
    assert!(matches!(without.identify_client(&peer), Err(IdentifyError::Other(_))));

    let reply = expected.clone();
    let with = without.scripted_client(move |_| Ok(reply.clone()));
    assert_eq!(with.identify_client(&peer), Ok(expected));
    let stranger = PeerInfo { uid: peer.uid.wrapping_add(1), ..peer };
    assert_eq!(with.identify_client(&stranger), Err(IdentifyError::WrongUser));
}

#[test]
fn fake_session_follows_its_script() {
    let session = FakeSession::default();
    let tab = |device| Tab::Terminal { device, leader_pid: 1, leader_version: 1 };
    let state = |locked, secs| Some(SessionState { locked, slept: Duration::from_secs(secs) });
    assert_eq!(session.state(), state(false, 0));

    let script = session.clone();
    script.set_locked(true);
    script.sleep(Duration::from_secs(5));
    script.sleep(Duration::from_secs(2));
    assert_eq!(session.state(), state(true, 7), "clones share their state and sleep adds up");
    script.set_unknown();
    assert_eq!(session.state(), None);
    script.set_locked(false);
    assert_eq!(session.state(), state(false, 7));

    script.kill_tab(tab(1));
    assert!(!session.tab_alive(&tab(1)));
    assert!(session.tab_alive(&tab(2)));
}
