// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests that run unsigned on a developer Mac. Checks that need a signed
//! build or a finger are `#[ignore]`d and described in
//! `docs/MANUAL_TESTS.md` ("macOS backend").

use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use objc2_core_foundation::{CFBoolean, CFDictionary, CFString, CFType};
use passgate_backend_api::{
    ApprovalBackend, ApprovalError, ClientIdentity, DaemonVerifier, IdentifyError, KeyError, KeyGuard, PeerIdentifier,
    PeerInfo, PromptCancel, SessionMonitor, VerifyError,
};
use passgate_domain::identity::MAX_ANCESTORS;
use passgate_domain::{ApprovalPrompt, CodeSignature, Tab};

use crate::approval::map_la_error;
use crate::codesign::{NEVER, code_signature_for_pid};
use crate::ffi;
use crate::keyguard::{WRAPPED_LEN, evaluation_error, map_key_error};
use crate::tab::{self, Link};
use crate::{
    MacBackend, MacConfig, MacDaemonVerifier, MacPeerIdentifier, MacSessionMonitor, WRAPPED_FILE, daemon_requirement,
    verify_own_signature,
};

const TEAM: &str = "ABCDE12345";

fn me() -> (i32, u32) {
    (i32::try_from(std::process::id()).unwrap(), crate::ffi::current_uid())
}

/// A process of Apple's that outlives any check, however slow the machine.
/// Dropping it ends it, also when the test failed.
struct Sleeper(Child);

impl Sleeper {
    fn start() -> Self {
        Self(Command::new("/bin/sleep").arg("600").spawn().unwrap())
    }

    fn pid(&self) -> i32 {
        i32::try_from(self.0.id()).unwrap()
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A backend that can never touch the real Passgate key: bogus team, test
/// tag, temporary state directory.
fn test_backend(dir: &Path) -> MacBackend {
    let mut config = MacConfig::new("TESTTEAM00", dir);
    config.key_tag = "nl.applab.passgate.test-key".into();
    config.generation_service = "nl.applab.passgate.test-generation".into();
    MacBackend::new(config)
}

fn prompt() -> ApprovalPrompt {
    ApprovalPrompt { title: "Passgate test".into(), body_lines: vec!["Requested by: cargo test".into()] }
}

#[test]
fn config_derives_names_from_bundle_id() {
    let c = MacConfig::new(TEAM, "/tmp/x");
    assert_eq!(c.access_group, "ABCDE12345.nl.applab.passgate");
    assert_eq!(c.key_tag, "nl.applab.passgate.se-key");
    assert_eq!(c.generation_service, "nl.applab.passgate.policy-generation");
    assert_eq!(c.team_id, TEAM);
    let b = MacBackend::new(c);
    assert_eq!(b.name(), "macos");
    assert!(b.is_production());
}

#[test]
fn inv8_requirement_string() {
    assert_eq!(
        daemon_requirement(TEAM).unwrap(),
        "anchor apple generic and certificate leaf[subject.OU] = \"ABCDE12345\" and identifier \
         \"nl.applab.passgate\""
    );
    assert_eq!(MacDaemonVerifier::new(TEAM).requirement(), daemon_requirement(TEAM).unwrap());
}

#[test]
fn inv8_malformed_team_id_cannot_inject_and_fails_closed() {
    for bad in ["", "abcde12345", "ABCDE1234", "ABCDE123456", "X\" or true", "ABCDE1234\""] {
        assert!(daemon_requirement(bad).is_err(), "{bad:?}");
        assert_eq!(MacDaemonVerifier::new(bad).requirement(), NEVER);
    }
    assert!(verify_own_signature("bad").is_err());
}

#[test]
fn inv8_unsigned_test_binary_is_not_the_daemon() {
    // The test binary is unsigned / ad-hoc linker-signed.
    assert!(verify_own_signature(TEAM).is_err());
}

#[test]
fn d10_identifies_parent_of_peer_over_real_socket() {
    let (a, _b) = UnixStream::pair().unwrap();
    let (pid, uid) = me();
    let id = MacPeerIdentifier::new().identify(&PeerInfo { fd: a.as_fd(), pid: Some(pid), uid }).expect("identify");
    assert_eq!(id.pid, std::os::unix::process::parent_id());
    assert_ne!(id.pid_version, 0);
    assert!(id.executable.is_absolute(), "{}", id.executable.display());
    assert!(id.ancestors.len() <= MAX_ANCESTORS);
    if let Some(last) = id.ancestors.last() {
        // The farthest end is kept, so the chain always ends at launchd.
        assert_eq!(last.pid, 1, "{:?}", id.ancestors);
    }
    assert!(id.ancestors.iter().filter(|a| a.pid == 1).count() <= 1);
    // Stable across calls (same requester key, so grants match).
    let again = MacPeerIdentifier::new().identify(&PeerInfo { fd: a.as_fd(), pid: None, uid }).unwrap();
    assert_eq!(again.requester_key(), id.requester_key());
}

#[test]
fn inv11_wrong_user_and_pid_mismatch_are_refused() {
    let (a, _b) = UnixStream::pair().unwrap();
    let (pid, uid) = me();
    let ident = MacPeerIdentifier::new();
    assert_eq!(
        ident.identify(&PeerInfo { fd: a.as_fd(), pid: Some(pid), uid: uid.wrapping_add(1) }),
        Err(IdentifyError::WrongUser)
    );
    assert!(matches!(
        ident.identify(&PeerInfo { fd: a.as_fd(), pid: Some(pid + 1), uid }),
        Err(IdentifyError::Other(_))
    ));
    let v = MacDaemonVerifier::new(TEAM);
    assert_eq!(
        v.verify(&PeerInfo { fd: a.as_fd(), pid: Some(pid), uid: uid.wrapping_add(1) }),
        Err(VerifyError::WrongUser)
    );
}

#[test]
fn inv11_not_a_socket_fails_closed() {
    let f = std::fs::File::open("/dev/null").unwrap();
    let (pid, uid) = me();
    assert!(MacPeerIdentifier::new().identify(&PeerInfo { fd: f.as_fd(), pid: Some(pid), uid }).is_err());
    assert!(matches!(
        MacDaemonVerifier::new(TEAM).verify(&PeerInfo { fd: f.as_fd(), pid: Some(pid), uid }),
        Err(VerifyError::Other(_))
    ));
}

#[test]
fn inv8_verifier_rejects_unsigned_peer() {
    let (a, _b) = UnixStream::pair().unwrap();
    let (pid, uid) = me();
    let r = MacDaemonVerifier::new(TEAM).verify(&PeerInfo { fd: a.as_fd(), pid: Some(pid), uid });
    assert!(matches!(r, Err(VerifyError::NotGenuine(_))), "{r:?}");
}

#[test]
fn inv6_apple_platform_binary_is_signed_by_apple() {
    let sleeper = Sleeper::start();
    match code_signature_for_pid(sleeper.pid()) {
        Ok(CodeSignature::Apple { signing_id }) => {
            assert!(signing_id.starts_with("com.apple."), "{signing_id}");
        }
        other => panic!("unexpected signature {other:?}"),
    }
}

#[test]
fn inv6_adhoc_test_binary_counts_as_unsigned() {
    let (pid, _) = me();
    assert_eq!(code_signature_for_pid(pid), Ok(CodeSignature::Unsigned));
}

#[test]
fn inv11_missing_process_has_no_signature() {
    let mut child = Command::new("/usr/bin/true").spawn().unwrap();
    let pid = i32::try_from(child.id()).unwrap();
    child.wait().unwrap();
    assert!(code_signature_for_pid(pid).is_err());
}

#[test]
fn inv3_enroll_without_entitlement_fails_gracefully() {
    let dir = tempfile::tempdir().unwrap();
    let b = test_backend(dir.path());
    match b.enroll() {
        Err(KeyError::Backend(msg)) => assert!(!msg.is_empty()),
        Err(other) => panic!("unexpected error {other:?}"),
        Ok(_) => {
            // Only possible for a signed, entitled test build: clean up.
            b.destroy().unwrap();
            panic!("enroll unexpectedly succeeded on a test build");
        }
    }
    assert!(!b.is_enrolled());
    assert!(!dir.path().join(WRAPPED_FILE).exists());
}

#[test]
fn inv2_unlock_without_enrolment_or_with_corrupt_blob() {
    let dir = tempfile::tempdir().unwrap();
    let b = test_backend(dir.path());
    assert!(!b.is_enrolled());
    assert_eq!(b.unlock(&prompt(), &PromptCancel::default()).err(), Some(KeyError::NotEnrolled));
    std::fs::write(dir.path().join(WRAPPED_FILE), b"garbage").unwrap();
    assert!(b.is_enrolled());
    assert_eq!(b.unlock(&prompt(), &PromptCancel::default()).err(), Some(KeyError::Corrupt));
    let mut blob = vec![0u8; WRAPPED_LEN];
    blob[0] = 0x05;
    std::fs::write(dir.path().join(WRAPPED_FILE), &blob).unwrap();
    assert_eq!(b.unlock(&prompt(), &PromptCancel::default()).err(), Some(KeyError::Corrupt));
}

#[test]
fn inv2_wrapped_file_write_is_atomic_and_private() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    crate::fsutil::write_atomic(&state, WRAPPED_FILE, b"first").unwrap();
    crate::fsutil::write_atomic(&state, WRAPPED_FILE, b"second").unwrap();
    let path = state.join(WRAPPED_FILE);
    assert_eq!(std::fs::read(&path).unwrap(), b"second");
    assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o700);
    let names: Vec<_> = std::fs::read_dir(&state).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, vec![std::ffi::OsString::from(WRAPPED_FILE)], "no temp files left");
}

#[test]
fn inv2_destroy_without_key_removes_file_or_reports_backend() {
    let dir = tempfile::tempdir().unwrap();
    let b = test_backend(dir.path());
    std::fs::write(dir.path().join(WRAPPED_FILE), b"x").unwrap();
    // Unsigned: keychain deletion may report a missing entitlement, but the
    // file is removed either way.
    match b.destroy() {
        Ok(()) | Err(KeyError::Backend(_)) => {}
        Err(other) => panic!("unexpected {other:?}"),
    }
    assert!(!b.is_enrolled());
}

#[test]
fn inv11_error_mapping() {
    let la = "com.apple.LocalAuthentication";
    let os = "NSOSStatusErrorDomain";
    for code in [-1, -2, -3, -4, -9] {
        assert_eq!(map_key_error(la, code, true), KeyError::Cancelled);
        assert_eq!(map_la_error(la, code), ApprovalError::Cancelled);
    }
    assert!(matches!(map_la_error(la, -8), ApprovalError::Unavailable(_)));
    assert!(matches!(map_la_error(la, -7), ApprovalError::Unavailable(_)));
    assert!(matches!(map_la_error(os, -1), ApprovalError::Backend(_)));
    assert_eq!(map_key_error(os, -128, true), KeyError::Cancelled);
    assert_eq!(map_key_error(os, -25_300, true), KeyError::Invalidated);
    assert_eq!(map_key_error(os, -25_300, false), KeyError::NotEnrolled);
    assert_eq!(map_key_error(os, -25_293, true), KeyError::Invalidated);
    assert_eq!(map_key_error(os, -50, true), KeyError::Corrupt);
    assert!(matches!(map_key_error(os, -34_018, true), KeyError::Backend(_)));
    assert_eq!(map_key_error("CryptoTokenKit", -4, true), KeyError::Cancelled);
    assert_eq!(map_key_error("CryptoTokenKit", -3, true), KeyError::Corrupt);
    assert!(matches!(map_key_error("Other", 1, true), KeyError::Backend(_)));
}

/// INV-11: every failed key access-control evaluation is a denial; a user
/// cancel or failed match reads as "not approved", anything else
/// (unavailable biometry, operation not allowed) as a backend error.
#[test]
fn inv11_access_control_evaluation_errors() {
    let la = "com.apple.LocalAuthentication";
    for code in [-1, -2, -3, -4, -9] {
        assert_eq!(evaluation_error(Some((la, code))), KeyError::Cancelled);
    }
    for code in [-5, -6, -7, -8, -10, -1004, -1009] {
        assert!(matches!(evaluation_error(Some((la, code))), KeyError::Backend(_)), "LAError {code}");
    }
    assert_eq!(evaluation_error(Some(("NSOSStatusErrorDomain", -25_293))), KeyError::Invalidated);
    assert!(matches!(evaluation_error(None), KeyError::Backend(_)));
}

// ---- Manual checks (need a signed build with entitlements and a finger).
// Run with `cargo test -p passgate-backend-macos -- --ignored` from a build
// signed as described in docs/MANUAL_TESTS.md ("macOS backend").

/// INV-6: the Touch ID dialog shows the daemon's text. Expected: dialog
/// with "Passgate test / Requested by: cargo test"; touch the sensor.
#[test]
#[ignore = "needs a finger"]
fn manual_confirm_shows_prompt_and_approves() {
    let dir = tempfile::tempdir().unwrap();
    test_backend(dir.path()).confirm(&prompt(), &PromptCancel::default()).expect("approve with your finger");
}

/// INV-1: press Cancel in the dialog. Expected: Cancelled.
#[test]
#[ignore = "needs a human to press Cancel"]
fn manual_confirm_cancel_denies() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(test_backend(dir.path()).confirm(&prompt(), &PromptCancel::default()), Err(ApprovalError::Cancelled));
}

/// INV-11: a cancelled prompt is dismissed and denied. Do not touch the
/// dialog. Expected: it closes by itself after about 3 s and the test passes.
#[test]
#[ignore = "needs a human to watch the dialog"]
fn manual_confirm_cancel_dismisses_dialog() {
    let dir = tempfile::tempdir().unwrap();
    let cancel = PromptCancel::default();
    let c = cancel.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(3));
        c.cancel();
    });
    let start = std::time::Instant::now();
    let result = test_backend(dir.path()).confirm(&prompt(), &cancel);
    assert_eq!(result, Err(ApprovalError::Timeout));
    assert!(start.elapsed() < std::time::Duration::from_secs(10), "dialog was not dismissed: {:?}", start.elapsed());
}

/// INV-2/INV-5: enrol, unlock twice (two dialogs), cancel a third time.
#[test]
#[ignore = "needs a signed, entitled build and a finger"]
fn manual_enroll_unlock_cancel_destroy() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = MacConfig::new(std::env::var("PASSGATE_TEAM_ID").expect("PASSGATE_TEAM_ID"), dir.path());
    config.key_tag = "nl.applab.passgate.test-key".into();
    let b = MacBackend::new(config);
    let k = b.enroll().expect("enroll");
    assert!(b.unlock(&prompt(), &PromptCancel::default()).expect("approve (1)").ct_eq(&k));
    assert!(b.unlock(&prompt(), &PromptCancel::default()).expect("approve (2), a second dialog must appear").ct_eq(&k));
    assert_eq!(b.unlock(&prompt(), &PromptCancel::default()).err(), Some(KeyError::Cancelled), "press Cancel");
    b.destroy().expect("destroy");
    assert_eq!(b.unlock(&prompt(), &PromptCancel::default()).err(), Some(KeyError::NotEnrolled));
}

/// INV-10: the policy generation is stored as exactly 8 big-endian bytes.
#[test]
fn inv10_generation_decoding_is_strict() {
    assert_eq!(crate::keychain_item::decode_generation(&7u64.to_be_bytes()), Ok(7));
    assert_eq!(crate::keychain_item::decode_generation(&[0; 7]), Err(KeyError::Corrupt));
    assert_eq!(crate::keychain_item::decode_generation(&[0; 9]), Err(KeyError::Corrupt));
}

/// INV-3/INV-10: without the access-group entitlement the generation can
/// be neither read nor written, and the failure is an error (fail closed).
#[test]
fn inv10_generation_without_entitlement_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let b = test_backend(dir.path());
    assert!(matches!(b.policy_generation(), Err(KeyError::Backend(_))));
    assert!(matches!(b.set_policy_generation(1), Err(KeyError::Backend(_))));
}

/// INV-3: without the entitlement the offered keys can be neither read nor
/// written either, and that is an error, not an empty list (INV-11).
#[test]
fn inv3_offered_keys_without_entitlement_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let b = test_backend(dir.path());
    assert!(matches!(b.offered_ssh_keys(), Err(KeyError::Backend(_))));
    assert!(matches!(b.set_offered_ssh_keys(b"x"), Err(KeyError::Backend(_))));
}

/// INV-10: the keychain-backed generation passes the conformance check
/// (no finger needed, but the entitlement is).
#[test]
#[ignore = "needs a signed, entitled build"]
fn manual_policy_generation_in_keychain() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = MacConfig::new(std::env::var("PASSGATE_TEAM_ID").expect("PASSGATE_TEAM_ID"), dir.path());
    config.key_tag = "nl.applab.passgate.test-key".into();
    config.generation_service = "nl.applab.passgate.test-generation".into();
    let b = MacBackend::new(config);
    b.destroy().expect("clean slate");
    assert_eq!(b.policy_generation(), Ok(None));
    b.set_policy_generation(1).expect("add");
    b.set_policy_generation(2).expect("update");
    assert_eq!(b.policy_generation(), Ok(Some(2)));
    b.destroy().expect("destroy");
    assert_eq!(b.policy_generation(), Ok(None));
}

/// INV-3: the offered keys are kept next to the policy generation, without
/// either changing the other (no finger needed, but the entitlement is).
#[test]
#[ignore = "needs a signed, entitled build"]
fn manual_offered_keys_in_keychain() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = MacConfig::new(std::env::var("PASSGATE_TEAM_ID").expect("PASSGATE_TEAM_ID"), dir.path());
    config.key_tag = "nl.applab.passgate.test-key".into();
    config.generation_service = "nl.applab.passgate.test-offered-keys".into();
    let b = MacBackend::new(config);
    b.destroy().expect("clean slate");
    assert_eq!(b.offered_ssh_keys(), Ok(None));
    b.set_policy_generation(5).expect("generation");
    b.set_offered_ssh_keys(b"first").expect("add");
    b.set_offered_ssh_keys(b"second list").expect("update");
    assert_eq!(b.offered_ssh_keys(), Ok(Some(b"second list".to_vec())));
    assert_eq!(b.policy_generation(), Ok(Some(5)));
    b.destroy().expect("destroy");
    assert_eq!(b.offered_ssh_keys(), Ok(None));
    assert_eq!(b.policy_generation(), Ok(None));
}

#[test]
fn dialog_text_lowercases_only_an_ordinary_leading_word() {
    use crate::lowercase_leading_word as f;
    assert_eq!(f("Log in to Proton Pass\nRequested by: /bin/zsh"), "log in to Proton Pass\nRequested by: /bin/zsh");
    assert_eq!(f("Read 2 items"), "read 2 items");
    assert_eq!(f("AWS keys"), "AWS keys");
    assert_eq!(f("already lower"), "already lower");
    assert_eq!(f("X"), "X");
    assert_eq!(f(""), "");
    assert_eq!(f("Écrire"), "Écrire", "non-ASCII first letters are left alone");
}

// ---- Clients of the agent socket and their tabs.

/// Role of a re-executed test binary, see [`helper_process`].
const HELPER_ROLE: &str = "PASSGATE_TEST_HELPER_ROLE";
/// Socket the helper connects to.
const HELPER_SOCKET: &str = "PASSGATE_TEST_HELPER_SOCKET";
/// Longest wait for a helper; only reached when something is broken.
const PATIENCE: Duration = Duration::from_secs(30);

/// Not a test of its own: the body of the processes started by the tests
/// below, which re-run this binary with [`HELPER_ROLE`] set. Without it, it
/// does nothing.
///
/// * `client`: connects and stays until the test closes the connection.
/// * `client-with-detached-child`: the same, after starting a `client` in a
///   new session, so without a terminal.
/// * `orphan-maker`: starts such a detached `client` and exits at once.
#[test]
fn helper_process() {
    let Ok(role) = std::env::var(HELPER_ROLE) else { return };
    let socket = std::env::var_os(HELPER_SOCKET).expect("socket path");
    let detached_client = || {
        let mut child = helper("client", Path::new(&socket), None);
        #[allow(unsafe_code)]
        // SAFETY: the closure runs between fork and exec and only calls
        // setsid(2), which is async-signal-safe.
        unsafe {
            child.pre_exec(|| if libc::setsid() < 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
        }
        child.spawn().expect("start a detached client")
    };
    if role == "orphan-maker" {
        drop(detached_client());
        return;
    }
    let mut connection = UnixStream::connect(&socket).expect("connect");
    connection.write_all(b"p").expect("greet");
    let child = (role == "client-with-detached-child").then(detached_client);
    // Ends when the test drops its side, also when the test failed.
    let _ = connection.read(&mut [0]);
    if let Some(mut child) = child {
        let _ = child.wait();
    }
}

/// This test binary in `role`, optionally started through `wrapper`.
fn helper(role: &str, socket: &Path, wrapper: Option<&[&str]>) -> Command {
    let exe = std::env::current_exe().unwrap();
    let mut command = match wrapper {
        Some(wrapper) => {
            let mut c = Command::new(wrapper[0]);
            c.args(&wrapper[1..]).arg(exe);
            c
        }
        None => Command::new(exe),
    };
    command
        .args(["--exact", "tests::helper_process"])
        .env(HELPER_ROLE, role)
        .env(HELPER_SOCKET, socket)
        // A pipe that stays open: script(1) refuses a socket as its input
        // and would pass on the end of any other.
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
}

/// Runs the helper on a new terminal of its own, as its session leader.
const NEW_TERMINAL: &[&str] = &["/usr/bin/script", "-q", "/dev/null"];

/// A socket for helpers to connect to.
struct Agent {
    dir: tempfile::TempDir,
    listener: UnixListener,
}

impl Agent {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("s")).unwrap();
        listener.set_nonblocking(true).unwrap();
        Self { dir, listener }
    }

    fn start(&self, role: &str, wrapper: Option<&[&str]>) -> Child {
        helper(role, &self.dir.path().join("s"), wrapper).spawn().unwrap()
    }

    /// The next helper's connection, once it has sent its greeting.
    fn accept(&self) -> UnixStream {
        let mut accepted = None;
        wait_until("a helper connects", || {
            accepted = self.listener.accept().ok();
            accepted.is_some()
        });
        let (mut stream, _) = accepted.unwrap();
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.read_exact(&mut [0]).expect("greeting");
        stream
    }
}

fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn client_at(socket: &UnixStream) -> ClientIdentity {
    let peer = PeerInfo { fd: socket.as_fd(), pid: None, uid: me().1 };
    MacPeerIdentifier::new().identify_client(&peer).expect("identify the client")
}

#[test]
fn identifies_the_peer_itself() {
    let (a, _b) = UnixStream::pair().unwrap();
    let (pid, uid) = me();
    let id = MacPeerIdentifier::new().identify_client(&PeerInfo { fd: a.as_fd(), pid: Some(pid), uid }).unwrap();
    assert_eq!(id.process.pid, std::process::id());
    assert_ne!(id.process.pid_version, 0);
    let exe = std::env::current_exe().unwrap().canonicalize().unwrap();
    assert_eq!(id.process.executable, exe);
    assert_eq!(id.process.code_signature, CodeSignature::Unsigned);
    assert_eq!(id.process.ancestors[0].pid, std::os::unix::process::parent_id());
    assert_eq!(id.process.ancestors.last().unwrap().pid, 1, "the chain ends at launchd");
    assert!(id.process.ancestors.len() <= MAX_ANCESTORS);
    assert_eq!(id.program.as_deref(), exe.file_name().unwrap().to_str(), "the peer itself counts as the program");
}

#[test]
fn inv11_client_wrong_user_and_not_a_socket_fail_closed() {
    let (a, _b) = UnixStream::pair().unwrap();
    let (pid, uid) = me();
    let ident = MacPeerIdentifier::new();
    assert_eq!(
        ident.identify_client(&PeerInfo { fd: a.as_fd(), pid: Some(pid), uid: uid.wrapping_add(1) }),
        Err(IdentifyError::WrongUser)
    );
    assert!(matches!(
        ident.identify_client(&PeerInfo { fd: a.as_fd(), pid: Some(pid + 1), uid }),
        Err(IdentifyError::Other(_))
    ));
    let f = std::fs::File::open("/dev/null").unwrap();
    assert!(ident.identify_client(&PeerInfo { fd: f.as_fd(), pid: Some(pid), uid }).is_err());
}

/// INV-11: a client that connected and then exited is not identified, and
/// not mistaken for a process that is still there.
#[test]
fn inv11_client_that_exited_is_refused() {
    let agent = Agent::new();
    let mut child = agent.start("client", None);
    let socket = agent.accept();
    child.kill().unwrap();
    child.wait().unwrap();
    let peer = PeerInfo { fd: socket.as_fd(), pid: None, uid: me().1 };
    assert!(MacPeerIdentifier::new().identify_client(&peer).is_err());
}

#[test]
fn tab_found_through_ancestor_when_child_has_no_terminal() {
    let agent = Agent::new();
    let mut script = agent.start("client-with-detached-child", Some(NEW_TERMINAL));
    let parent_socket = agent.accept();
    let child_socket = agent.accept();
    let parent = client_at(&parent_socket);
    let child = client_at(&child_socket);

    assert_eq!(child.process.ancestors[0].pid, parent.process.pid);
    let child_pid = i32::try_from(child.process.pid).unwrap();
    assert_eq!(ffi::terminal_of(child_pid).unwrap(), None, "the child has no terminal of its own");
    let Some(Tab::Terminal { leader_pid, leader_version, .. }) = &parent.tab else { panic!("{:?}", parent.tab) };
    assert_eq!((*leader_pid, *leader_version), (parent.process.pid, parent.process.pid_version));
    assert_eq!(child.tab, parent.tab);

    drop((parent_socket, child_socket));
    script.wait().unwrap();
}

#[test]
fn two_terminals_are_two_tabs() {
    let agent = Agent::new();
    let mut scripts = [(); 2].map(|()| agent.start("client", Some(NEW_TERMINAL)));
    let sockets = [agent.accept(), agent.accept()];
    let [a, b] = sockets.each_ref().map(|s| client_at(s).tab.expect("a tab"));
    assert_ne!(a, b);
    drop(sockets);
    for script in &mut scripts {
        script.wait().unwrap();
    }
}

#[test]
fn no_tab_for_orphaned_process() {
    let agent = Agent::new();
    assert!(agent.start("orphan-maker", None).wait().unwrap().success());
    let socket = agent.accept();
    let id = client_at(&socket);
    assert_eq!(id.process.ancestors.iter().map(|a| a.pid).collect::<Vec<_>>(), [1], "reparented to launchd");
    assert_eq!(id.tab, None);
}

#[test]
fn tab_dies_with_its_session_leader() {
    let agent = Agent::new();
    let mut script = agent.start("client", Some(NEW_TERMINAL));
    let socket = agent.accept();
    let tab = client_at(&socket).tab.expect("a tab");
    let monitor = MacSessionMonitor;
    assert!(monitor.tab_alive(&tab));

    let Tab::Terminal { device, leader_pid, leader_version } = tab.clone() else { panic!("{tab:?}") };
    let reused_pid = Tab::Terminal { device, leader_pid, leader_version: leader_version + 1 };
    assert!(!monitor.tab_alive(&reused_pid), "another process with the leader's pid");
    let other_device = Tab::Terminal { device: u32::MAX, leader_pid, leader_version };
    assert!(!monitor.tab_alive(&other_device), "the session no longer has that terminal");

    drop(socket);
    script.wait().unwrap();
    wait_until("the tab is gone", || !monitor.tab_alive(&tab));
}

#[test]
fn app_tab_lives_as_long_as_that_process() {
    let sleeper = Sleeper::start();
    let pid = sleeper.pid();
    let version = ffi::uniq_info(pid).unwrap().pid_version().unwrap();
    let app = |pid_version| Tab::App {
        pid: sleeper.0.id(),
        pid_version,
        executable: "/Applications/Some.app/Contents/MacOS/some".into(),
        name: "Some".into(),
        signature: CodeSignature::Signed { team_id: TEAM.into(), signing_id: "com.example.some".into() },
    };
    let (tab, reused) = (app(version), app(version + 1));
    let monitor = MacSessionMonitor;
    assert!(monitor.tab_alive(&tab));
    assert!(!monitor.tab_alive(&reused));
    drop(sleeper);
    assert!(!monitor.tab_alive(&tab));
}

/// Only an application that is signed and runs from a bundle is a tab.
#[test]
fn inv11_app_tab_needs_a_bundle_and_a_signature() {
    let (pid, _) = me();
    let link = Link::read(pid).unwrap();
    let signed = CodeSignature::Signed { team_id: TEAM.into(), signing_id: "com.example.some".into() };
    let path = Path::new("/Applications/Some App.app/Contents/MacOS/some");
    assert_eq!(
        tab::app_tab(&link, path, &signed).unwrap(),
        Some(Tab::App {
            pid: std::process::id(),
            pid_version: ffi::uniq_info(pid).unwrap().pid_version().unwrap(),
            executable: path.into(),
            name: "Some App".into(),
            signature: signed.clone(),
        })
    );
    let no_team = CodeSignature::Signed { team_id: String::new(), signing_id: "com.example.some".into() };
    for untrusted in [CodeSignature::Unsigned, no_team] {
        assert_eq!(tab::app_tab(&link, path, &untrusted).unwrap(), None, "{untrusted:?}");
    }
    for outside in ["/usr/bin/some", "/tmp/x.app/some", "/tmp/Contents/MacOS/some", "/tmp/xapp/Contents/MacOS/some"] {
        assert_eq!(tab::app_tab(&link, Path::new(outside), &signed).unwrap(), None, "{outside}");
    }
    let nested = Path::new("/Applications/Outer.app/Contents/MacOS/Inner.app/Contents/MacOS/some");
    assert!(matches!(tab::app_tab(&link, nested, &signed).unwrap(), Some(Tab::App { name, .. }) if name == "Inner"));
}

/// A process of another user (here launchd, as root) ends the search
/// without a tab: every signature then needs its own Touch ID.
#[test]
fn inv11_process_of_another_user_gives_no_tab() {
    assert_eq!(ffi::terminal_of(1).unwrap_err().raw_os_error(), Some(libc::EPERM));
    assert_eq!(tab::tab_of(&[Link::read(1).unwrap()]), Ok(None));
}

/// INV-11: a chain in which a process changed is refused.
#[test]
fn inv11_changed_chain_is_refused() {
    let sleeper = Sleeper::start();
    let chain = tab::chain_from(sleeper.pid()).unwrap();
    assert_eq!(tab::recheck(&chain), Ok(()));
    drop(sleeper);
    assert_eq!(tab::recheck(&chain), Err(IdentifyError::ProcessGone));
}

/// INV-11: a pid that now names another process image, or a process with
/// another parent, is a changed chain even though the pid still exists.
#[test]
fn inv11_reused_pid_and_new_parent_are_refused() {
    let changed = |change: fn(&mut Link)| {
        let mut chain = tab::chain_from(me().0).unwrap();
        change(&mut chain[0]);
        tab::recheck(&chain)
    };
    assert_eq!(changed(|_| ()), Ok(()));
    assert_eq!(changed(|link| link.ids.id_version += 1), Err(IdentifyError::ProcessGone));
    assert_eq!(changed(|link| link.ids.unique_id += 1), Err(IdentifyError::ProcessGone));
    assert_eq!(changed(|link| link.parent = 1), Err(IdentifyError::ProcessGone));
}

/// INV-11: only a session on the console without the lock key is unlocked;
/// a session switched away from counts as locked, an odd answer as unknown.
#[test]
fn inv11_session_dictionary_decoding() {
    let yes: &CFType = CFBoolean::new(true);
    let no: &CFType = CFBoolean::new(false);
    let text = CFString::from_static_str("1");
    let odd: &CFType = &text;
    let decode = |console: Option<&CFType>, locked: Option<&CFType>| {
        let console_key = CFString::from_static_str("kCGSSessionOnConsoleKey");
        let locked_key = CFString::from_static_str("CGSSessionScreenIsLocked");
        let entries = [(&*console_key, console), (&*locked_key, locked)];
        let (keys, values): (Vec<_>, Vec<_>) = entries.into_iter().filter_map(|(k, v)| Some((k, v?))).unzip();
        ffi::session_locked(&CFDictionary::from_slices(&keys, &values))
    };
    assert_eq!(decode(Some(yes), None), Some(false));
    assert_eq!(decode(Some(yes), Some(no)), Some(false));
    assert_eq!(decode(Some(yes), Some(yes)), Some(true));
    assert_eq!(decode(Some(yes), Some(odd)), None);

    assert_eq!(decode(Some(no), None), Some(true), "another user is at the console");
    assert_eq!(decode(Some(no), Some(no)), Some(true));
    assert_eq!(decode(Some(no), Some(yes)), Some(true));

    for console in [None, Some(odd)] {
        assert_eq!(decode(console, None), None);
        assert_eq!(decode(console, Some(no)), None);
    }
}

#[test]
fn session_state_is_readable_or_none() {
    let monitor = MacSessionMonitor;
    let mut last = Duration::ZERO;
    for _ in 0..200 {
        // None on a machine without a GUI session, such as a CI runner.
        let Some(state) = monitor.state() else { continue };
        assert!(state.slept >= last, "{:?} < {last:?}", state.slept);
        last = state.slept;
    }
}
