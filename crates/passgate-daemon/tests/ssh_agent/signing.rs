// SPDX-License-Identifier: GPL-3.0-or-later
//! Signing with offered keys: what an unlock covers, and what ends it.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU32, Ordering};

use passgate_backend_api::VaultPort;
use passgate_domain::{ItemRef, PolicyChange, Tab};
use passgate_proto::SecretValue;
use passgate_ssh::{BindCheck, SessionBind, check_bind};
use tokio::process::Command;
use tokio::task::JoinHandle;

use super::*;

const HOUR: Duration = Duration::from_hours(1);

/// SSH login data for `user`, as `ssh` asks to sign it.
fn login(key: &[u8], user: &str) -> Vec<u8> {
    let parts = [
        string(&[1; 32]),
        vec![50],
        string(user.as_bytes()),
        string(b"ssh-connection"),
        string(b"publickey"),
        vec![1],
        string(b"ssh-ed25519"),
        string(key),
    ];
    parts.concat()
}

fn sshsig(namespace: &str) -> Vec<u8> {
    let parts = [&b"SSHSIG"[..], &string(namespace.as_bytes()), &string(b""), &string(b"sha512"), &string(&[3; 64])];
    parts.concat()
}

/// Asks for a signature like a new `ssh` process, with a pid of its own.
/// Returns the signature after checking it, or `None` on a refusal.
async fn sign(h: &Harness, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    ask(connect(h).await, key, data).await
}

/// A new process with a connection of its own.
async fn connect(h: &Harness) -> Client {
    static PID: AtomicU32 = AtomicU32::new(1000);
    h.as_pid(PID.fetch_add(1, Ordering::SeqCst));
    let mut client = Client::connect(&h.agent_socket).await;
    // Answered, so the daemon has identified it.
    client.ask(LIST).await.unwrap();
    client
}

async fn ask(mut client: Client, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let answer = client.ask(&sign_request(key, data)).await.expect("the connection stays open");
    if answer == FAILURE {
        return None;
    }
    assert_eq!(answer[0], 14, "a signature");
    let signature = answer[5..].to_vec();
    // A session binding is verified like any other signature.
    let signed = SessionBind {
        host_key: key.to_vec(),
        session_id: data.to_vec(),
        signature: signature.clone(),
        forwarding: false,
    };
    assert_eq!(check_bind(&signed), BindCheck::Valid);
    Some(signature)
}

/// Like [`sign`], in the background.
async fn start_sign(h: &Harness, key: &[u8], data: &[u8]) -> JoinHandle<Option<Vec<u8>>> {
    let (client, key, data) = (connect(h).await, key.to_vec(), data.to_vec());
    tokio::spawn(async move { ask(client, &key, &data).await })
}

async fn until(what: &str, condition: impl Fn() -> bool) {
    let wait = async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    tokio::time::timeout(PATIENCE, wait).await.unwrap_or_else(|_| panic!("never happened: {what}"));
}

fn blob(line: &str) -> Vec<u8> {
    parse_public(line).unwrap().blob
}

/// A daemon that offers the key "laptop" (item `item-new-1`), asked from tab 1.
async fn with_key() -> (Harness, Vec<u8>) {
    with_key_and(Policy::default()).await
}

async fn with_key_and(policy: Policy) -> (Harness, Vec<u8>) {
    let h = Harness::start_with(Some(policy)).await;
    let key = blob(&offer(&h, "laptop").await);
    h.in_tab(Some(tab(1)));
    (h, key)
}

/// The same, with tab 1 unlocked by a login.
async fn unlocked() -> (Harness, Vec<u8>) {
    let (h, key) = with_key().await;
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    (h, key)
}

/// Asserts that a login is refused after a prompt that the user cancels:
/// there is no unlock.
async fn assert_prompts(h: &Harness, key: &[u8], why: &str) {
    let before = h.prompts();
    h.user(UserAction::Cancel);
    assert_eq!(sign(h, key, &login(key, "git")).await, None, "{why}");
    assert_eq!(h.prompts(), before + 1, "{why}");
}

async fn assert_covered(h: &Harness, key: &[u8], why: &str) {
    let before = h.prompts();
    assert!(sign(h, key, &login(key, "git")).await.is_some(), "{why}");
    assert_eq!(h.prompts(), before, "{why}");
}

/// Asserts a refusal without a prompt.
async fn assert_refused(h: &Harness, key: &[u8], data: &[u8], why: &str) {
    let before = h.prompts();
    assert_eq!(sign(h, key, data).await, None, "{why}");
    assert_eq!(h.prompts(), before, "{why}");
}

async fn approved(h: &Harness, request: Request) -> Response {
    h.user(UserAction::Approve);
    h.call(request).await
}

async fn audit(h: &Harness) -> Vec<String> {
    match approved(h, Request::AuditTail { n: 1000 }).await {
        Response::Audit(lines) => lines,
        other => panic!("{other:?}"),
    }
}

fn last_prompt(h: &Harness) -> String {
    h.backend.prompts().last().unwrap().clone()
}

fn item(reference: &str) -> ItemRef {
    ItemRef::parse(reference).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn second_login_in_the_same_tab_needs_no_prompt() {
    let (h, key) = with_key().await;
    let before = h.prompts();
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    assert_eq!(h.prompts(), before + 1);
    let prompt = last_prompt(&h);
    assert!(prompt.contains("Use SSH key \"laptop\" (Work) to log in as git\nIn this tab for up to 8 h\n"), "{prompt}");
    // Another user, and a commit, in the same tab.
    for data in [login(&key, "git"), login(&key, "root"), git_data(), login(&key, "git")] {
        assert!(sign(&h, &key, &data).await.is_some());
    }
    assert_eq!(h.prompts(), before + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn git_signature_unlocks_too() {
    let (h, key) = with_key().await;
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &git_data()).await.is_some());
    assert!(last_prompt(&h).contains("to sign a git commit or tag\nIn this tab for up to 8 h\n"));
    assert_covered(&h, &key, "a login after a commit").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_other_tab_other_key_other_namespace_prompt_again() {
    let (h, key) = unlocked().await;
    let other_key = blob(&offer(&h, "server").await);
    assert_prompts(&h, &other_key, "another key").await;

    let app = Tab::App {
        pid: 51,
        pid_version: 1,
        executable: PathBuf::from("/Applications/X.app/Contents/MacOS/x"),
        name: "X".into(),
        signature: passgate_domain::CodeSignature::Apple { signing_id: "com.apple.x".into() },
    };
    let reused = Tab::Terminal { device: 1, leader_pid: 51, leader_version: 2 };
    for other in [tab(2), reused, app] {
        h.in_tab(Some(other.clone()));
        assert_prompts(&h, &key, &format!("{other:?}")).await;
    }
    h.in_tab(None);
    assert_prompts(&h, &key, "no tab").await;
    h.in_tab(Some(tab(1)));

    // Another namespace asks every time, and changes nothing.
    for namespace in ["file", "git2", "GIT"] {
        let before = h.prompts();
        for _ in 0..2 {
            h.user(UserAction::Approve);
            assert!(sign(&h, &key, &sshsig(namespace)).await.is_some());
            assert!(!last_prompt(&h).contains("for up to"), "{}", last_prompt(&h));
        }
        assert_eq!(h.prompts(), before + 2, "{namespace}");
    }
    assert_covered(&h, &key, "still unlocked").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_other_namespace_creates_no_unlock() {
    let (h, key) = with_key().await;
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &sshsig("file")).await.is_some());
    assert_prompts(&h, &key, "a login after a file signature").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_no_tab_prompts_every_time() {
    let (h, key) = with_key().await;
    h.in_tab(None);
    let before = h.prompts();
    for n in 1..=3 {
        h.user(UserAction::Approve);
        assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
        assert_eq!(h.prompts(), before + n);
        assert!(!last_prompt(&h).contains("for up to"), "{}", last_prompt(&h));
    }
    h.in_tab(Some(tab(1)));
    assert_prompts(&h, &key, "no unlock for a tab either").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_on_screen_lock() {
    let (h, key) = unlocked().await;
    h.session.set_locked(true);
    h.daemon.housekeeping().await;
    h.session.set_locked(false);
    assert_prompts(&h, &key, "after a screen lock").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_on_sleep() {
    let (h, key) = unlocked().await;
    // Within the error of the clock.
    h.session.sleep(Duration::from_millis(1));
    assert_covered(&h, &key, "no sleep").await;
    h.session.sleep(Duration::from_secs(1));
    assert_covered(&h, &key, "not more than a second").await;
    h.session.sleep(Duration::from_millis(1001));
    assert_prompts(&h, &key, "after a sleep").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_on_expiry_and_use_does_not_extend_it() {
    let (h, key) = unlocked().await;
    for hour in 1..8 {
        h.clock.advance(HOUR);
        assert_covered(&h, &key, &format!("after {hour} h")).await;
    }
    h.clock.advance(Duration::from_millis(60 * 60 * 1000 - 1));
    assert_covered(&h, &key, "just before 8 h").await;
    h.clock.advance(Duration::from_millis(1));
    assert_prompts(&h, &key, "after 8 h").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_when_the_tab_closes() {
    let (h, key) = unlocked().await;
    h.in_tab(Some(tab(2)));
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    h.session.kill_tab(tab(1));
    assert_covered(&h, &key, "the other tab").await;
    h.in_tab(Some(tab(1)));
    assert_prompts(&h, &key, "the closed tab").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_on_ssh_lock() {
    let (h, key) = unlocked().await;
    let before = h.prompts();
    assert!(matches!(h.call(Request::SshLock).await, Response::Ok));
    assert_eq!(h.prompts(), before, "locking asks nothing");
    assert_prompts(&h, &key, "after pgate ssh lock").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_on_policy_change() {
    let (h, key) = unlocked().await;
    // Any change, also one that has nothing to do with SSH.
    let changed = approved(&h, Request::PolicySet(PolicyChange::GrantTtl(30))).await;
    assert!(matches!(changed, Response::Policy(_)), "{changed:?}");
    assert_prompts(&h, &key, "after a policy change").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_on_remove() {
    for by_delete in [false, true] {
        let (h, key) = unlocked().await;
        let reference = item("pass://Work/item-new-1");
        let request =
            if by_delete { Request::Delete { reference } } else { Request::SshRemove { reference: reference.clone() } };
        assert!(matches!(approved(&h, request).await, Response::Ok));
        assert_refused(&h, &key, &login(&key, "git"), "not offered any more").await;
        if !by_delete {
            // Offering it again does not bring the unlock back.
            let added = approved(&h, Request::SshAdd { reference: item("pass://Work/laptop") }).await;
            assert!(matches!(added, Response::SshKey(_)), "{added:?}");
            assert_prompts(&h, &key, "offered again").await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_when_the_offered_key_is_replaced() {
    let (h, key) = unlocked().await;
    let offered_before = h.backend.offered_ssh_keys().unwrap().unwrap();
    let new = SigningKey::generate_ed25519("laptop").unwrap();
    h.vault.change_field("item-new-1", "private_key", &new.to_openssh().unwrap()).await;
    let added = approved(&h, Request::SshAdd { reference: item("pass://Work/laptop") }).await;
    assert!(matches!(added, Response::SshKey(_)), "{added:?}");
    assert_refused(&h, &key, &login(&key, "git"), "not offered any more").await;
    // Only the list is put back, so that a leftover unlock would show.
    h.backend.set_offered_ssh_keys(&offered_before).unwrap();
    assert_prompts(&h, &key, "the old key").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_on_logout() {
    let (h, key) = unlocked().await;
    let offered_before = h.backend.offered_ssh_keys().unwrap().unwrap();
    assert!(matches!(approved(&h, Request::Logout).await, Response::Ok));
    assert_refused(&h, &key, &login(&key, "git"), "logged out").await;
    // Only the list is put back, so that a leftover unlock would show.
    h.backend.set_offered_ssh_keys(&offered_before).unwrap();
    assert_refused(&h, &key, &login(&key, "git"), "no unlock, and nothing enrolled to ask with").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_even_if_the_logout_times_out() {
    let budgets = Budgets { request: Duration::from_millis(300), ..Budgets::default() };
    let h = Harness::start_with_budgets(Some(Policy::default()), budgets).await;
    let key = blob(&offer(&h, "laptop").await);
    h.in_tab(Some(tab(1)));
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    let _slow = h.vault.hold_writes().await;
    assert!(is_denied(&approved(&h, Request::Logout).await), "timed out");
    assert_prompts(&h, &key, "a logout was approved").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_ends_on_restart() {
    let (mut h, key) = unlocked().await;
    h.restart();
    assert_prompts(&h, &key, "after a restart").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sleep_is_noticed_before_the_housekeeping_tick() {
    let (h, key) = unlocked().await;
    h.session.sleep(Duration::from_secs(5));
    assert_prompts(&h, &key, "slept").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_session_state_ends_unlocks() {
    let (h, key) = unlocked().await;
    h.session.set_unknown();
    let before = h.prompts();
    for n in 1..=2 {
        h.user(UserAction::Approve);
        assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
        assert_eq!(h.prompts(), before + n, "no unlock while the state is unknown");
        assert!(!last_prompt(&h).contains("for up to"), "none is promised: {}", last_prompt(&h));
    }
    h.session.set_locked(false);
    assert_prompts(&h, &key, "known again").await;
}

#[cfg(feature = "insecure-dev")]
#[tokio::test(flavor = "multi_thread")]
async fn parallel_requests_share_one_prompt() {
    for answer in [UserAction::Approve, UserAction::Cancel] {
        let (h, key) = with_key().await;
        let before = h.prompts();
        h.backend.wait_for_answers();
        let mut asked = Vec::new();
        for data in [login(&key, "git"), git_data(), login(&key, "root"), login(&key, "git")] {
            asked.push(start_sign(&h, &key, &data).await);
        }
        until("all four wait", || h.daemon.ssh_waiting() == 4).await;
        h.user(answer);
        for signature in asked {
            assert_eq!(signature.await.unwrap().is_some(), answer == UserAction::Approve);
        }
        assert_eq!(h.prompts(), before + 1);
        // The next request starts afresh.
        h.user(UserAction::Approve);
        assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
        assert_eq!(h.prompts(), before + if answer == UserAction::Approve { 1 } else { 2 });
    }
}

#[cfg(feature = "insecure-dev")]
#[tokio::test(flavor = "multi_thread")]
async fn inv4_other_tabs_and_keys_do_not_share_a_prompt() {
    let (h, key) = with_key().await;
    let other_key = blob(&offer(&h, "server").await);
    let before = h.prompts();
    h.backend.wait_for_answers();
    let mut asked = vec![start_sign(&h, &key, &login(&key, "git")).await];
    asked.push(start_sign(&h, &other_key, &login(&other_key, "git")).await);
    h.in_tab(Some(tab(2)));
    asked.push(start_sign(&h, &key, &login(&key, "git")).await);
    until("each waits for its own prompt", || h.daemon.ssh_waiting() == 3).await;
    // One prompt is on screen at a time.
    for n in 1..=3 {
        until("the next prompt", || h.prompts() == before + n).await;
        h.user(UserAction::Approve);
    }
    for signature in asked {
        assert!(signature.await.unwrap().is_some());
    }
}

#[cfg(feature = "insecure-dev")]
#[tokio::test(flavor = "multi_thread")]
async fn shared_prompt_outlives_the_client_that_started_it() {
    let (h, key) = with_key().await;
    let before = h.prompts();
    h.backend.wait_for_answers();
    let mut starter = connect(&h).await;
    starter.0.write_all(&string(&sign_request(&key, &login(&key, "git")))).await.unwrap();
    until("the prompt", || h.prompts() == before + 1).await;
    let other = start_sign(&h, &key, &git_data()).await;
    until("both wait", || h.daemon.ssh_waiting() == 2).await;
    drop(starter);
    until("one waits", || h.daemon.ssh_waiting() == 1).await;
    assert_eq!(h.backend.cancellations(), 0);
    h.user(UserAction::Approve);
    assert!(other.await.unwrap().is_some());
    assert_eq!(h.prompts(), before + 1);
    assert!(!h.key_cell.is_unlocked());
}

#[tokio::test(flavor = "multi_thread")]
async fn inv11_prompt_is_dismissed_when_nobody_waits() {
    for from in [Some(tab(1)), None] {
        let (h, key) = with_key().await;
        h.in_tab(from.clone());
        let before = h.prompts();
        h.backend.wait_for_answers();
        let mut client = connect(&h).await;
        client.0.write_all(&string(&sign_request(&key, &login(&key, "git")))).await.unwrap();
        until("the prompt", || h.prompts() == before + 1).await;
        drop(client);
        until("the prompt is dismissed", || h.backend.cancellations() == 1).await;
        // The next request gets a prompt of its own.
        h.user(UserAction::Approve);
        assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
        assert_eq!(h.prompts(), before + 2);
        assert!(audit(&h).await.iter().any(|l| l.contains("ClientGone") && l.contains(r#"login as "git""#)));
    }
}

/// Sends a login request on a connection of its own and does not wait.
async fn send_login(h: &Harness, key: &[u8]) -> Client {
    let mut client = connect(h).await;
    client.0.write_all(&string(&sign_request(key, &login(key, "git")))).await.unwrap();
    client
}

/// Cutting off the read could lose a session token that Proton just renewed.
#[tokio::test(flavor = "multi_thread")]
async fn inv2_approved_read_finishes_but_nothing_is_kept_when_the_client_left() {
    let (h, key) = with_key().await;
    let reads = h.vault.hold_reads().await;
    let finished = h.vault.reads_finished();
    h.user(UserAction::Approve);
    let client = send_login(&h, &key).await;
    until("the read", || h.vault.reads_started() == finished + 1).await;
    drop(client);
    // Time for the daemon to notice, if it did cut the read off.
    let ticks = h.session.looks();
    until("a housekeeping tick", || h.session.looks() >= ticks + 2).await;
    assert!(h.key_cell.is_unlocked(), "the read still needs the local key");
    drop(reads);
    until("the read finishes", || h.vault.reads_finished() == finished + 1).await;
    until("the local key is dropped", || !h.key_cell.is_unlocked()).await;
    assert_prompts(&h, &key, "no unlock").await;
    let gone = audit(&h).await.iter().filter(|l| l.contains("ClientGone")).count();
    assert_eq!(gone, 1);
}

#[cfg(feature = "insecure-dev")]
#[tokio::test(flavor = "multi_thread")]
async fn a_new_client_can_join_during_the_read_of_one_that_left() {
    let (h, key) = with_key().await;
    let reads = h.vault.hold_reads().await;
    let started = h.vault.reads_started();
    h.user(UserAction::Approve);
    let before = h.prompts();
    let client = send_login(&h, &key).await;
    until("the read", || h.vault.reads_started() == started + 1).await;
    drop(client);
    until("nobody waits", || h.daemon.ssh_waiting() == 0).await;
    let joined = start_sign(&h, &key, &login(&key, "git")).await;
    until("one waits", || h.daemon.ssh_waiting() == 1).await;
    drop(reads);
    assert!(joined.await.unwrap().is_some());
    assert_eq!(h.prompts(), before + 1);
}

/// Shows a prompt for a login and leaves before it is answered.
async fn leave_at_the_prompt(h: &Harness, key: &[u8]) {
    let (prompts, dismissed) = (h.prompts(), h.backend.cancellations());
    let client = send_login(h, key).await;
    until("the prompt", || h.prompts() == prompts + 1).await;
    drop(client);
    until("the prompt is dismissed", || h.backend.cancellations() == dismissed + 1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn leaving_and_reconnecting_does_not_prompt_for_ever() {
    let (h, key) = unlocked().await;
    h.backend.wait_for_answers();
    h.in_tab(Some(tab(2)));
    for _ in 0..9 {
        leave_at_the_prompt(&h, &key).await;
    }
    // A few times Ctrl-C blocks nothing.
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &sshsig("file")).await.is_some());
    leave_at_the_prompt(&h, &key).await;

    for other in [Some(tab(2)), Some(tab(3)), None] {
        h.in_tab(other);
        assert_refused(&h, &key, &login(&key, "git"), "ten prompts in 300 s").await;
    }
    h.in_tab(Some(tab(1)));
    assert_covered(&h, &key, "an unlock keeps working").await;
    assert_eq!(value(&approved(&h, get("pass://Test/Github/username")).await), "octocat", "pgate is not affected");
    assert_eq!(audit(&h).await.iter().filter(|l| l.contains("RateLimited")).count(), 3);

    h.in_tab(Some(tab(2)));
    h.clock.advance(Duration::from_secs(299));
    assert_refused(&h, &key, &login(&key, "git"), "still within 300 s").await;
    h.clock.advance(Duration::from_secs(1));
    assert_prompts(&h, &key, "after 300 s").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_tab_per_request_does_not_escape_the_limit() {
    let (h, key) = with_key().await;
    for n in 0..10 {
        h.in_tab(Some(tab(n + 10)));
        let before = h.prompts();
        h.user(if n % 2 == 0 { UserAction::Cancel } else { UserAction::Ignore });
        assert_eq!(sign(&h, &key, &login(&key, "git")).await, None);
        assert_eq!(h.prompts(), before + 1, "prompt {n}");
    }
    h.in_tab(Some(tab(99)));
    assert_refused(&h, &key, &login(&key, "git"), "a new tab").await;
}

#[cfg(feature = "insecure-dev")]
#[tokio::test(flavor = "multi_thread")]
async fn queued_prompts_are_not_shown_after_the_third_cancel() {
    let h = Harness::start().await;
    let mut keys = Vec::new();
    for title in ["a", "b", "c", "d"] {
        keys.push(blob(&offer(&h, title).await));
    }
    h.in_tab(Some(tab(1)));
    h.backend.wait_for_answers();
    let before = h.prompts();
    let mut asked = Vec::new();
    for key in &keys {
        asked.push(start_sign(&h, key, &login(key, "git")).await);
    }
    until("all four wait", || h.daemon.ssh_waiting() == 4).await;
    for n in 1..=3 {
        until("the next prompt", || h.prompts() == before + n).await;
        h.user(UserAction::Cancel);
    }
    for signature in asked {
        assert_eq!(signature.await.unwrap(), None);
    }
    assert_eq!(h.prompts(), before + 3);
}

#[cfg(feature = "insecure-dev")]
#[tokio::test(flavor = "multi_thread")]
async fn queued_prompt_is_not_shown_on_a_locked_screen() {
    let (h, key) = with_key().await;
    let h = std::sync::Arc::new(h);
    h.backend.wait_for_answers();
    let before = h.prompts();
    let first = tokio::spawn({
        let h = std::sync::Arc::clone(&h);
        async move { h.call(get("pass://Test/Github/username")).await }
    });
    until("the first prompt", || h.prompts() == before + 1).await;
    let queued = start_sign(&h, &key, &login(&key, "git")).await;
    until("queued", || h.daemon.ssh_waiting() == 1).await;
    h.session.set_locked(true);
    h.user(UserAction::Cancel);
    assert!(is_denied(&first.await.unwrap()));
    assert_eq!(queued.await.unwrap(), None);
    assert_eq!(h.prompts(), before + 1);
    h.session.set_locked(false);
    assert!(audit(&h).await.iter().any(|l| l.contains("ScreenLocked")));
}

#[tokio::test(flavor = "multi_thread")]
async fn hanging_session_look_ends_unlocks_and_blocks_one_thread() {
    let (h, key) = unlocked().await;
    let hang = h.session.hang();
    let looks = h.session.looks();
    for _ in 0..3 {
        h.daemon.housekeeping().await;
    }
    // Unknown state: a prompt that promises nothing, without a long wait.
    let before = h.prompts();
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    assert_eq!(h.prompts(), before + 1);
    assert!(!last_prompt(&h).contains("for up to"), "{}", last_prompt(&h));
    assert!(h.session.looks() <= looks + 1, "one look hangs, no more are started");
    drop(hang);
    let known = async {
        loop {
            h.user(UserAction::Approve);
            assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
            if last_prompt(&h).contains("for up to 8 h") {
                break;
            }
        }
    };
    tokio::time::timeout(PATIENCE, known).await.expect("looks again once the old look ends");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv12_unlock_does_not_serve_when_the_audit_buffer_is_full() {
    let budgets = Budgets { audit_buffer: 3, ..Budgets::default() };
    let h = Harness::start_with_budgets(Some(Policy::default()), budgets).await;
    let key = blob(&offer(&h, "laptop").await);
    h.in_tab(Some(tab(1)));
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "user-0")).await.is_some());
    for n in 1..=3 {
        assert!(sign(&h, &key, &login(&key, &format!("user-{n}"))).await.is_some());
    }
    let before = h.prompts();
    h.user(UserAction::Cancel);
    assert_eq!(sign(&h, &key, &login(&key, "refused")).await, None);
    assert_eq!(h.prompts(), before + 1, "full: asks again");
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "user-4")).await.is_some());
    assert_eq!(h.prompts(), before + 2);
    assert_covered(&h, &key, "written out, so the unlock serves again").await;
    let lines = audit(&h).await;
    for n in 0..=4 {
        let user = format!("login as \"user-{n}\" ");
        assert_eq!(lines.iter().filter(|l| l.contains(&user)).count(), 1, "{user}: {lines:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn inv12_records_lost_by_a_failed_write_are_counted() {
    let (h, key) = unlocked().await;
    for _ in 0..3 {
        assert_covered(&h, &key, "buffered").await;
    }
    // A directory in its place makes the log unwritable.
    let (log, aside) = (h.state_dir().join("audit.log"), h.state_dir().join("aside"));
    std::fs::rename(&log, &aside).unwrap();
    std::fs::create_dir(&log).unwrap();
    assert_eq!(value(&approved(&h, get("pass://Test/Github/username")).await), "octocat");
    std::fs::remove_dir(&log).unwrap();
    std::fs::rename(&aside, &log).unwrap();
    // Three signatures and the record of the approval.
    let lines = audit(&h).await;
    assert!(lines.iter().any(|l| l.contains(r#"{"EventsDropped":{"count":4}}"#)), "{lines:?}");
}

#[cfg(feature = "insecure-dev")]
#[tokio::test(flavor = "multi_thread")]
async fn inv11_panicking_approval_denies_everyone_and_blocks_nobody() {
    let (h, key) = with_key().await;
    h.backend.wait_for_answers();
    h.vault.panic_on_next_read();
    let first = start_sign(&h, &key, &login(&key, "git")).await;
    let second = start_sign(&h, &key, &git_data()).await;
    until("both wait", || h.daemon.ssh_waiting() == 2).await;
    h.user(UserAction::Approve);
    assert_eq!(first.await.unwrap(), None);
    assert_eq!(second.await.unwrap(), None);
    until("the local key is dropped", || !h.key_cell.is_unlocked()).await;
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    assert!(audit(&h).await.iter().filter(|l| l.contains("InternalError")).count() >= 2);
}

/// The key is removed after the signing approval found it on the list, but
/// before it signs.
#[tokio::test(flavor = "multi_thread")]
async fn inv11_no_signature_when_the_key_is_removed_at_the_last_moment() {
    let (h, key) = with_key().await;
    let h = std::sync::Arc::new(h);
    // The delete is approved and about to happen.
    let writes = h.vault.hold_writes().await;
    let started = h.vault.writes_started();
    h.user(UserAction::Approve);
    let delete = tokio::spawn({
        let h = std::sync::Arc::clone(&h);
        async move { h.call(Request::Delete { reference: item("pass://Work/laptop") }).await }
    });
    until("the delete", || h.vault.writes_started() == started + 1).await;
    // The signature is approved, too, and its item is being read.
    let reads = h.vault.hold_reads().await;
    let started = h.vault.reads_started();
    h.user(UserAction::Approve);
    let signature = start_sign(&h, &key, &login(&key, "git")).await;
    until("the read", || h.vault.reads_started() == started + 1).await;
    // It finds the key on the list, and stops at the look at the session.
    let list_reads = h.backend.list_reads();
    let hang = h.session.hang();
    drop(reads);
    until("the list is checked", || h.backend.list_reads() == list_reads + 1).await;
    drop(writes);
    assert!(matches!(delete.await.unwrap(), Response::Ok));
    drop(hang);
    assert_eq!(signature.await.unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_time_zero_prompts_every_time() {
    let (h, key) = with_key_and(Policy::default().with_ssh_unlock(0).unwrap()).await;
    let before = h.prompts();
    for n in 1..=2 {
        h.user(UserAction::Approve);
        assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
        assert_eq!(h.prompts(), before + n);
        assert!(!last_prompt(&h).contains("for up to"), "{}", last_prompt(&h));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unlock_lasts_as_long_as_the_policy_says() {
    let (h, key) = with_key_and(Policy::default().with_ssh_unlock(90).unwrap()).await;
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    assert!(last_prompt(&h).contains("In this tab for up to 90 s"), "{}", last_prompt(&h));
    h.clock.advance(Duration::from_secs(89));
    assert_covered(&h, &key, "within 90 s").await;
    h.clock.advance(Duration::from_secs(1));
    assert_prompts(&h, &key, "after 90 s").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inv10_forged_policy_gives_no_unlock() {
    let (mut h, key) = with_key_and(Policy::default().with_ssh_unlock(0).unwrap()).await;
    // The forged file says 8 h, by leaving the setting out.
    let file = h.state_dir().join("policy.json");
    let mut stored: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    stored["policy"].as_object_mut().unwrap().remove("ssh_unlock_secs").unwrap();
    std::fs::write(&file, serde_json::to_vec(&stored).unwrap()).unwrap();
    // A new vault comes with a new daemon: put the item back.
    let pem = h.vault_key("item-new-1").await;
    h.restart();
    h.restore_key("laptop", &pem).await;

    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    assert!(last_prompt(&h).contains("for up to 8 h"), "nothing better is known yet: {}", last_prompt(&h));
    assert_prompts(&h, &key, "the verified policy is the strictest").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inv2_local_key_is_dropped_while_an_unlock_lives() {
    let (h, key) = unlocked().await;
    assert!(!h.key_cell.is_unlocked());
    assert_covered(&h, &key, "without the local key").await;
    assert!(!h.key_cell.is_unlocked());
    // The unlock opens nothing else.
    let before = h.prompts();
    h.user(UserAction::Cancel);
    assert!(is_denied(&h.call(get("pass://Test/Github/password")).await));
    assert_eq!(h.prompts(), before + 1);
    let Response::Status(status) = h.call(Request::Status).await else { panic!() };
    assert_eq!((status.unlocked, status.grants), (false, 0), "an unlock is not a grant");
}

/// The audit lines after `change`, and whether the offered list is untouched.
async fn refused_after_approval(h: &Harness, key: &[u8]) -> (Vec<String>, bool) {
    let list = h.backend.offered_ssh_keys().unwrap();
    let before = h.prompts();
    h.user(UserAction::Approve);
    assert_eq!(sign(h, key, &login(key, "git")).await, None);
    assert_eq!(h.prompts(), before + 1);
    assert!(!h.key_cell.is_unlocked());
    let unchanged = h.backend.offered_ssh_keys().unwrap() == list;
    (audit(h).await, unchanged)
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_key_in_item_is_denied_and_audited() {
    let (h, key) = with_key().await;
    let other = SigningKey::generate_ed25519("laptop").unwrap();
    // The public key field still shows the old key: it is not trusted.
    for private_key in [other.to_openssh().unwrap().as_str(), "not a key"] {
        h.vault.change_field("item-new-1", "private_key", private_key).await;
        let (lines, unchanged) = refused_after_approval(&h, &key).await;
        assert!(lines.iter().any(|l| l.contains("Tampered") && l.contains("ssh key item")), "{lines:?}");
        assert!(unchanged);
    }
    assert_prompts(&h, &key, "no unlock").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn renamed_item_is_denied_once_then_prompts_with_the_new_name() {
    let (h, key) = with_key().await;
    h.vault.rename_item("item-new-1", "production").await;
    let (lines, unchanged) = refused_after_approval(&h, &key).await;
    assert!(!unchanged);
    assert!(lines.iter().any(|l| l.contains("SshKeyUnavailable")), "{lines:?}");
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    assert!(last_prompt(&h).contains("Use SSH key \"production\" (Work)"), "{}", last_prompt(&h));
}

#[tokio::test(flavor = "multi_thread")]
async fn renamed_vault_is_denied_once_then_prompts_with_the_new_name() {
    let (h, key) = with_key().await;
    let list = String::from_utf8(h.backend.offered_ssh_keys().unwrap().unwrap()).unwrap();
    let harmless = list.replace(r#""vault":"Work""#, r#""vault":"Playground""#);
    assert_ne!(list, harmless);
    h.backend.set_offered_ssh_keys(harmless.as_bytes()).unwrap();
    refused_after_approval(&h, &key).await;
    assert_eq!(h.backend.offered_ssh_keys().unwrap().unwrap(), list.as_bytes());
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    assert!(last_prompt(&h).contains("\"laptop\" (Work)"), "{}", last_prompt(&h));
}

#[tokio::test(flavor = "multi_thread")]
async fn trashed_item_is_not_offered_any_more() {
    let (h, key) = with_key().await;
    let other_key = blob(&offer(&h, "server").await);
    h.vault.trash_item("item-new-1").await;
    let (lines, unchanged) = refused_after_approval(&h, &key).await;
    assert!(!unchanged);
    assert!(lines.iter().any(|l| l.contains("SshKeyUnavailable")), "{lines:?}");
    assert_refused(&h, &key, &login(&key, "git"), "no prompt for it any more").await;
    h.user(UserAction::Approve);
    assert!(sign(&h, &other_key, &login(&other_key, "git")).await.is_some(), "the other key stays");
}

#[tokio::test(flavor = "multi_thread")]
async fn trashed_item_ends_the_unlocks_of_its_key() {
    let (h, key) = unlocked().await;
    let list = h.backend.offered_ssh_keys().unwrap().unwrap();
    h.vault.trash_item("item-new-1").await;
    assert_covered(&h, &key, "nobody looked at the item yet").await;
    h.in_tab(Some(tab(2)));
    refused_after_approval(&h, &key).await;
    // Only the list is put back, so that a leftover unlock would show.
    h.backend.set_offered_ssh_keys(&list).unwrap();
    h.in_tab(Some(tab(1)));
    assert_prompts(&h, &key, "the unlock of the other tab").await;
}

/// Anything but certainty that the item is in the trash.
#[tokio::test(flavor = "multi_thread")]
async fn unreadable_item_stays_offered() {
    use passgate_backend_api::VaultError;
    let (h, key) = with_key().await;
    let text = || "test".to_owned();
    for error in [
        VaultError::NotFound(text()),
        VaultError::Ambiguous(text()),
        VaultError::Upstream(text()),
        VaultError::Invalid(text()),
        VaultError::NotLoggedIn,
        VaultError::Locked,
    ] {
        let what = error.to_string();
        h.vault.fail_next_read(error);
        let (_, unchanged) = refused_after_approval(&h, &key).await;
        assert!(unchanged, "{what}");
    }
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn item_titled_like_the_id_of_another_is_not_taken_for_it() {
    let (h, key) = with_key().await;
    let pem = h.vault_key("item-new-1").await;
    h.vault.trash_item("item-new-1").await;
    h.restore_key("item-new-1", &pem).await;
    let (_, unchanged) = refused_after_approval(&h, &key).await;
    assert!(unchanged, "the list is left alone");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_prompt_while_the_screen_is_locked() {
    let (h, key) = unlocked().await;
    h.session.set_locked(true);
    h.user(UserAction::Approve);
    assert_refused(&h, &key, &login(&key, "git"), "locked").await;
    h.in_tab(None);
    assert_refused(&h, &key, &sshsig("file"), "locked, no unlock possible").await;
    h.session.set_locked(false);
    h.in_tab(Some(tab(1)));
    let before = h.prompts();
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    assert_eq!(h.prompts(), before + 1, "the lock ended the unlock");
    assert_eq!(audit(&h).await.iter().filter(|l| l.contains("ScreenLocked")).count(), 2);
}

/// Moves the socket at `path` aside, as a relay would, and returns where to.
fn move_aside(path: &Path) -> PathBuf {
    let aside = path.with_file_name("aside.sock");
    std::fs::rename(path, &aside).unwrap();
    aside
}

#[tokio::test(flavor = "multi_thread")]
async fn inv8_replaced_agent_socket_gets_no_prompt_and_no_signature() {
    let (mut h, key) = unlocked().await;
    let path = h.agent_socket.clone();
    h.agent_socket = move_aside(&path);
    let relay = std::os::unix::net::UnixListener::bind(&path).unwrap();
    // What the relay passes on, from a tab of its own and from the owner's.
    h.user(UserAction::Approve);
    h.in_tab(Some(tab(2)));
    assert_refused(&h, &key, &login(&key, "relayed"), "another tab").await;
    h.in_tab(Some(tab(1)));
    assert_refused(&h, &key, &login(&key, "relayed"), "the unlock ended").await;
    // Putting the socket back changes nothing: the relay may be connected.
    drop(relay);
    std::fs::rename(&h.agent_socket, &path).unwrap();
    h.agent_socket = path;
    assert_refused(&h, &key, &login(&key, "relayed"), "until a restart").await;
    let refused = |l: &&String| l.contains("AgentSocketReplaced") && l.contains(r#"login as "relayed""#);
    assert_eq!(audit(&h).await.iter().filter(refused).count(), 3);
    h.restart();
    assert_prompts(&h, &key, "a restart recovers").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inv8_housekeeping_notices_a_missing_agent_socket() {
    let (h, key) = unlocked().await;
    let connected = connect(&h).await;
    let aside = move_aside(&h.agent_socket);
    h.daemon.housekeeping().await;
    std::fs::rename(aside, &h.agent_socket).unwrap();
    let Response::SshKeys(listed) = approved(&h, Request::SshList).await else { panic!() };
    assert!(!listed[0].unlocked_here, "the unlock ended");
    let before = h.prompts();
    assert_eq!(ask(connected, &key, &login(&key, "git")).await, None);
    assert_eq!(h.prompts(), before);
}

/// The request that notices the replacement may be gone before it is dealt
/// with. Counts warnings of the whole process, so it relies on nextest.
#[cfg(feature = "insecure-dev")]
#[tokio::test(flavor = "multi_thread")]
async fn inv8_replaced_agent_socket_ends_unlocks_although_the_client_left() {
    let (h, key) = unlocked().await;
    let log = h.state_dir().join("test-output");
    let writer = std::fs::File::create(&log).unwrap();
    tracing_subscriber::fmt().with_max_level(tracing::Level::WARN).with_writer(writer).with_ansi(false).init();
    let warnings = || std::fs::read_to_string(&log).unwrap().matches("the SSH agent socket was removed").count();

    let mut relay = connect(&h).await;
    assert_eq!(h.daemon.ssh_unlocked_tabs().await, 1);
    move_aside(&h.agent_socket);
    relay.0.write_all(&string(&sign_request(&key, &login(&key, "git")))).await.unwrap();
    relay.0.shutdown().await.unwrap();
    // Closed or refused: either way the daemon is done with the request.
    relay.answer().await;

    h.daemon.housekeeping().await;
    assert_eq!(h.daemon.ssh_unlocked_tabs().await, 0);
    until("the warning", || warnings() > 0).await;
    h.daemon.housekeeping().await;
    assert_eq!(warnings(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv8_agent_socket_moved_and_put_back_between_two_looks_is_noticed() {
    let (h, key) = unlocked().await;
    let connected = connect(&h).await;
    std::fs::rename(move_aside(&h.agent_socket), &h.agent_socket).unwrap();
    let before = h.prompts();
    assert_eq!(ask(connected, &key, &login(&key, "git")).await, None);
    assert_eq!(h.prompts(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv8_no_signature_when_the_agent_socket_is_replaced_during_the_approval() {
    let (h, key) = with_key().await;
    let replace = || async { drop(move_aside(&h.agent_socket)) };
    assert!(!during_the_read(&h, &key, replace).await);
    assert!(audit(&h).await.iter().any(|l| l.contains("AgentSocketReplaced")));
}

#[cfg(feature = "insecure-dev")]
#[tokio::test(flavor = "multi_thread")]
async fn inv8_queued_prompt_is_not_shown_once_the_agent_socket_is_replaced() {
    let (h, key) = with_key().await;
    let h = std::sync::Arc::new(h);
    h.backend.wait_for_answers();
    let before = h.prompts();
    let first = tokio::spawn({
        let h = std::sync::Arc::clone(&h);
        async move { h.call(get("pass://Test/Github/username")).await }
    });
    until("the first prompt", || h.prompts() == before + 1).await;
    let queued = start_sign(&h, &key, &login(&key, "git")).await;
    until("queued", || h.daemon.ssh_waiting() == 1).await;
    move_aside(&h.agent_socket);
    h.user(UserAction::Cancel);
    assert!(is_denied(&first.await.unwrap()));
    assert_eq!(queued.await.unwrap(), None);
    assert_eq!(h.prompts(), before + 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn replaced_main_socket_does_not_stop_the_agent() {
    let (mut h, key) = unlocked().await;
    h.socket = move_aside(&h.socket);
    h.daemon.housekeeping().await;
    assert_covered(&h, &key, "`pgate` verifies the daemon itself").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_prompt_while_not_logged_in_to_proton() {
    let (h, key) = unlocked().await;
    h.vault.set_logged_in(false).await;
    h.in_tab(Some(tab(2)));
    assert_refused(&h, &key, &login(&key, "nobody"), "the key could not be read").await;
    h.in_tab(None);
    assert_refused(&h, &key, &login(&key, "nobody"), "nor without a tab").await;
    h.in_tab(Some(tab(1)));
    assert_covered(&h, &key, "an unlock needs no Proton").await;
    h.vault.set_logged_in(true).await;
    h.in_tab(Some(tab(2)));
    assert_prompts(&h, &key, "logged in again").await;
    let refused = |l: &&String| l.contains("NotLoggedIn") && l.contains(r#"login as "nobody""#);
    assert_eq!(audit(&h).await.iter().filter(refused).count(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn three_cancels_block_the_tab_even_with_new_ssh_processes() {
    let (h, key) = with_key().await;
    for _ in 0..3 {
        assert_prompts(&h, &key, "cancelled").await;
    }
    h.user(UserAction::Approve);
    assert_refused(&h, &key, &login(&key, "git"), "blocked").await;
    // Not another tab, and not `pgate`.
    h.in_tab(Some(tab(2)));
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    assert_eq!(value(&approved(&h, get("pass://Test/Github/username")).await), "octocat");
    // Requests without a tab are counted together.
    h.in_tab(None);
    for _ in 0..3 {
        assert_prompts(&h, &key, "cancelled").await;
    }
    assert_refused(&h, &key, &login(&key, "git"), "blocked").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn other_data_is_refused_without_a_prompt() {
    let (h, key) = unlocked().await;
    h.user(UserAction::Approve);
    let other_key = SigningKey::generate_ed25519("other").unwrap().public().blob;
    for data in [&b"something else"[..], &login(&other_key, "git"), &[git_data(), vec![0]].concat()] {
        assert_refused(&h, &key, data, "not a login or a signature").await;
    }
    assert_refused(&h, &other_key, &login(&other_key, "git"), "a key that is not offered").await;
    assert_refused(&h, b"not a key", &git_data(), "not a key").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inv12_every_signature_is_audited() {
    let (h, key) = with_key().await;
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "first")).await.is_some());
    assert!(sign(&h, &key, &login(&key, "second")).await.is_some());
    assert!(sign(&h, &key, &git_data()).await.is_some());
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &sshsig("file")).await.is_some());
    h.user(UserAction::Cancel);
    assert!(sign(&h, &key, &sshsig("other")).await.is_none());
    let unknown = SigningKey::generate_ed25519("x").unwrap().public();
    assert!(sign(&h, &unknown.blob, &login(&unknown.blob, "stranger")).await.is_none());
    // Refused because of the connection.
    let mut client = connect(&h).await;
    let host = host_key();
    assert_eq!(client.ask(&bind_request(&host, &[7; 32], &[7; 32], true)).await.unwrap(), SUCCESS);
    assert_eq!(ask(client, &key, &login(&key, "forwarded")).await, None);

    // Records are nested JSON, with escaped quotes.
    let lines: Vec<String> = audit(&h).await.iter().map(|l| l.replace('\\', "")).collect();
    let one = |what: &str, outcome: &str| {
        let found: Vec<_> = lines.iter().filter(|l| l.contains(what)).collect();
        assert_eq!(found.len(), 1, "{what}: {found:?}");
        assert!(found[0].contains(outcome) && found[0].contains("in ttys 0x1"), "{}", found[0]);
        assert!(found[0].contains("SHA256:"), "{}", found[0]);
    };
    one(r#"login as "first""#, "Fresh");
    one(r#"login as "second""#, "SshUnlock");
    one("a git signature", "SshUnlock");
    one("signing data for \"file\"", "Fresh");
    one("signing data for \"other\"", "NotApproved");
    one(r#"login as "stranger""#, "SshKeyUnavailable");
    one(r#"login as "forwarded""#, "SshSession");
}

/// Approves a login while reading the item is slow, runs `meanwhile`, and
/// returns whether the login was signed.
async fn during_the_read<F: Future<Output = ()>>(h: &Harness, key: &[u8], meanwhile: impl FnOnce() -> F) -> bool {
    let reads = h.vault.hold_reads().await;
    h.user(UserAction::Approve);
    let asked = start_sign(h, key, &login(key, "git")).await;
    until("approved", || h.key_cell.is_unlocked()).await;
    meanwhile().await;
    drop(reads);
    asked.await.unwrap().is_some()
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_no_unlock_when_everything_ended_during_the_approval() {
    let (h, key) = with_key().await;
    let lock = || async { assert!(matches!(h.call(Request::SshLock).await, Response::Ok)) };
    assert!(during_the_read(&h, &key, lock).await, "approved, so signed once");
    assert_prompts(&h, &key, "ssh lock").await;
    let policy = || async {
        let changed = approved(&h, Request::PolicySet(PolicyChange::GrantTtl(30))).await;
        assert!(matches!(changed, Response::Policy(_)), "{changed:?}");
    };
    assert!(during_the_read(&h, &key, policy).await);
    assert_prompts(&h, &key, "policy change").await;
    // Seen by nobody until the unlock would be stored.
    let sleep = || async { h.session.sleep(Duration::from_secs(5)) };
    assert!(during_the_read(&h, &key, sleep).await);
    h.clock.advance(Duration::from_mins(2)); // the cancels above are forgotten
    assert_prompts(&h, &key, "sleep").await;
    // Locked and unlocked again: only the housekeeping saw it.
    let screen = || async {
        h.session.set_locked(true);
        h.daemon.housekeeping().await;
        h.session.set_locked(false);
    };
    assert!(during_the_read(&h, &key, screen).await);
    assert_prompts(&h, &key, "screen lock").await;
    // Locked while the unlock would be stored, and nobody looked before.
    h.clock.advance(Duration::from_mins(2));
    let locked = || async { h.session.set_locked(true) };
    assert!(during_the_read(&h, &key, locked).await);
    h.session.set_locked(false);
    assert_prompts(&h, &key, "locked at that moment").await;
    let closed = || async { h.session.kill_tab(tab(1)) };
    assert!(during_the_read(&h, &key, closed).await);
    let Response::SshKeys(listed) = approved(&h, Request::SshList).await else { panic!() };
    assert!(!listed[0].unlocked_here, "closed tab");
    let unknown = || async { h.session.set_unknown() };
    h.in_tab(Some(tab(2)));
    assert!(during_the_read(&h, &key, unknown).await);
    h.session.set_locked(false);
    h.clock.advance(Duration::from_mins(2));
    assert_prompts(&h, &key, "unknown state").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inv11_no_signature_when_the_key_was_removed_during_the_approval() {
    let (h, key) = with_key().await;
    let remove = || async {
        let removed = approved(&h, Request::SshRemove { reference: item("pass://Work/laptop") }).await;
        assert!(matches!(removed, Response::Ok), "{removed:?}");
    };
    assert!(!during_the_read(&h, &key, remove).await);
    assert!(audit(&h).await.iter().any(|l| l.contains("SshKeyUnavailable") && l.contains(r#"login as "git""#)));

    let added = approved(&h, Request::SshAdd { reference: item("pass://Work/laptop") }).await;
    assert!(matches!(added, Response::SshKey(_)), "{added:?}");
    // A rename seen at the same time must not offer it again.
    let remove_renamed = || async {
        remove().await;
        h.vault.rename_item("item-new-1", "renamed").await;
    };
    assert!(!during_the_read(&h, &key, remove_renamed).await);
    assert_eq!(connect(&h).await.ask(LIST).await.unwrap(), listing(&[]), "still removed");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv11_no_signature_after_a_logout_during_the_approval() {
    let (h, key) = with_key().await;
    let list = h.backend.offered_ssh_keys().unwrap().unwrap();
    let logout = || async {
        assert!(matches!(approved(&h, Request::Logout).await, Response::Ok));
        h.backend.set_offered_ssh_keys(&list).unwrap();
    };
    assert!(!during_the_read(&h, &key, logout).await);
}

/// The remote part of a logout can take long. Nothing approved before may
/// still happen then.
#[tokio::test(flavor = "multi_thread")]
async fn inv11_approved_logout_voids_pending_approvals_at_once() {
    let (h, key) = with_key().await;
    let h = std::sync::Arc::new(h);
    let new = SigningKey::generate_ed25519("other").unwrap();
    h.with_local_key().await;
    let pem = SecretValue::new(new.to_openssh().unwrap().as_str().to_owned());
    h.vault.create_ssh_key("Work", "other", pem, "", &[]).await.unwrap();
    h.key_cell.clear();
    let list = h.backend.offered_ssh_keys().unwrap();

    let reads = h.vault.hold_reads().await;
    let started = h.vault.reads_started();
    h.user(UserAction::Approve);
    let signature = start_sign(&h, &key, &login(&key, "git")).await;
    until("the first read", || h.vault.reads_started() == started + 1).await;
    let call = |request| {
        let h = std::sync::Arc::clone(&h);
        tokio::spawn(async move { h.call(request).await })
    };
    h.user(UserAction::Approve);
    let add = call(Request::SshAdd { reference: item("pass://Work/other") });
    until("the second read", || h.vault.reads_started() == started + 2).await;

    let writes = h.vault.hold_writes().await;
    let started = h.vault.writes_started();
    h.user(UserAction::Approve);
    let logout = call(Request::Logout);
    until("the remote logout", || h.vault.writes_started() == started + 1).await;
    drop(reads);
    assert_eq!(signature.await.unwrap(), None);
    let added = add.await.unwrap();
    assert!(matches!(added, Response::Error { .. }), "{added:?}");
    assert!(h.backend.offered_ssh_keys().unwrap() == list, "nothing was offered");
    drop(writes);
    assert!(matches!(logout.await.unwrap(), Response::Ok));
}

#[tokio::test(flavor = "multi_thread")]
async fn slow_item_read_is_given_up() {
    let budgets = Budgets { write: Duration::from_millis(300), ..Budgets::default() };
    let h = Harness::start_with_budgets(Some(Policy::default()), budgets).await;
    let key = blob(&offer(&h, "laptop").await);
    h.in_tab(Some(tab(1)));
    let _reads = h.vault.hold_reads().await;
    h.user(UserAction::Approve);
    assert_eq!(sign(&h, &key, &login(&key, "git")).await, None);
    assert!(!h.key_cell.is_unlocked());
}

#[tokio::test(flavor = "multi_thread")]
async fn list_shows_unlocked_here() {
    let (h, key) = unlocked().await;
    offer(&h, "server").await;
    let listed = || async {
        let Response::SshKeys(keys) = approved(&h, Request::SshList).await else { panic!() };
        keys.into_iter().map(|k| k.unlocked_here).collect::<Vec<_>>()
    };
    assert_eq!(listed().await, [true, false]);
    h.in_tab(Some(tab(2)));
    assert_eq!(listed().await, [false, false], "another tab");
    h.in_tab(None);
    assert_eq!(listed().await, [false, false], "no tab");
    h.in_tab(Some(tab(1)));
    assert_covered(&h, &key, "still unlocked").await;
    h.session.sleep(Duration::from_secs(5));
    assert_eq!(listed().await, [false, false], "after a sleep");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv9_signing_leaves_no_private_key_behind() {
    let h = Harness::start().await;
    let (pem, public) = passgate_testkit::canary::ssh_key();
    let import = Request::SshImport {
        vault: "Work".into(),
        title: "canary".into(),
        comment: None,
        private_key: SecretValue::new(pem.expose().to_owned()),
        passphrase: None,
    };
    assert!(matches!(approved(&h, import).await, Response::SshKey(_)));
    h.in_tab(Some(tab(1)));
    let key = blob(&public);
    h.user(UserAction::Approve);
    assert!(sign(&h, &key, &login(&key, "git")).await.is_some());
    assert_covered(&h, &key, "unlocked").await;
    audit(&h).await;
    for f in ["audit.log", "audit.head", "policy.json", "fake/fake-prompts.log", "fake/fake-ssh.keys"] {
        let text = std::fs::read_to_string(h.state_dir().join(f)).unwrap();
        passgate_testkit::canary::assert_no_canary(f, &text);
    }
}

/// Helpers that look into the fake vault.
impl Harness {
    /// The private key file in item `id`.
    async fn vault_key(&self, id: &str) -> String {
        self.with_local_key().await;
        let found = self.vault.read_item(&item(&format!("pass://Work/{id}"))).await.unwrap();
        let pem = found.field("private_key").unwrap().value.expose().to_owned();
        self.key_cell.clear();
        pem
    }

    /// Makes a key item, which gets the next id of this vault.
    async fn restore_key(&self, title: &str, pem: &str) {
        self.with_local_key().await;
        self.vault.create_ssh_key("Work", title, SecretValue::new(pem.to_owned()), "", &[]).await.unwrap();
        self.key_cell.clear();
    }

    /// Has the local key in memory, as during an approved request.
    async fn with_local_key(&self) {
        let backend = self.backend.clone();
        backend.script(UserAction::Approve);
        let prompt = passgate_domain::ApprovalPrompt { title: "test".into(), body_lines: vec![] };
        let unlock = move || backend.unlock(&prompt, &passgate_backend_api::PromptCancel::default());
        self.key_cell.set(tokio::task::spawn_blocking(unlock).await.unwrap().unwrap());
    }
}

/// A system tool that knows no agent and no home but the test's.
fn tool(h: &Harness, program: &str) -> Command {
    let mut command = Command::new(program);
    command.env_clear().env("SSH_AUTH_SOCK", &h.agent_socket).env("HOME", h.state_dir());
    command.stdin(Stdio::null()).kill_on_drop(true);
    command
}

async fn run(command: &mut Command) -> Output {
    tokio::time::timeout(PATIENCE, command.output()).await.expect("finishes").unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn git_commit_signature_verifies() {
    if !have_tool(SSH_KEYGEN) {
        return;
    }
    for kind in [&["-t", "ed25519"][..], &["-t", "ecdsa", "-b", "256"]] {
        let h = Harness::start().await;
        h.in_tab(Some(tab(1)));
        let file = |name: &str| h.state_dir().join(name);
        assert!(
            run(tool(&h, SSH_KEYGEN).args(["-q", "-N", ""]).args(kind).arg("-f").arg(file("made")))
                .await
                .status
                .success()
        );
        let import = Request::SshImport {
            vault: "Work".into(),
            title: "signing".into(),
            comment: None,
            private_key: SecretValue::new(std::fs::read_to_string(file("made")).unwrap()),
            passphrase: None,
        };
        let Response::SshKey(key) = approved(&h, import).await else { panic!("{kind:?}") };
        // From here on only the agent has the private key.
        std::fs::remove_file(file("made")).unwrap();
        std::fs::write(file("made.pub"), &key.public_key).unwrap();
        std::fs::write(file("allowed"), format!("me namespaces=\"git\" {}\n", key.public_key)).unwrap();
        let before = h.prompts();
        h.user(UserAction::Approve);
        for commit in ["one", "two"] {
            std::fs::write(file(commit), commit).unwrap();
            let sign = ["-Y", "sign", "-n", "git", "-f"];
            let signed = run(tool(&h, SSH_KEYGEN).args(sign).arg(file("made.pub")).arg(file(commit))).await;
            assert!(signed.status.success(), "{kind:?}: {signed:?}");
            let mut verify = tool(&h, SSH_KEYGEN);
            verify.args(["-Y", "verify", "-n", "git", "-I", "me", "-f"]).arg(file("allowed"));
            verify.arg("-s").arg(file(&format!("{commit}.sig")));
            verify.stdin(std::fs::File::open(file(commit)).unwrap());
            let verified = run(&mut verify).await;
            assert!(verified.status.success(), "{kind:?}: {verified:?}");
        }
        assert_eq!(h.prompts(), before + 1, "{kind:?}");
    }
}

/// A throwaway `sshd` on a loopback port, stopped when dropped. `None` if it
/// cannot run here.
struct Sshd {
    /// Killed on drop, by its own process handle.
    _process: tokio::process::Child,
    port: u16,
}

const SSHD: &str = "/usr/sbin/sshd";

async fn start_sshd(h: &Harness, authorized: &str) -> Option<Sshd> {
    let dir = h.state_dir().join("sshd");
    std::fs::create_dir(&dir).unwrap();
    let made = run(tool(h, SSH_KEYGEN).args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(dir.join("host"))).await;
    assert!(made.status.success());
    std::fs::write(dir.join("authorized_keys"), format!("{authorized}\n")).unwrap();
    // Another process may take the free port first: then try another one.
    for _ in 0..5 {
        let free = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
        let dir_text = dir.display();
        let config = format!(
            "Port {free}\nListenAddress 127.0.0.1\nHostKey \"{dir_text}/host\"\n\
             AuthorizedKeysFile \"{dir_text}/authorized_keys\"\nPidFile none\nStrictModes no\nUsePAM no\n\
             PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitUserRC no\n"
        );
        std::fs::write(dir.join("config"), config).unwrap();
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let mut command = tool(h, SSHD);
        command.env_remove("SSH_AUTH_SOCK").args(["-D", "-e", "-f"]).arg(dir.join("config"));
        let mut process = command.stdout(Stdio::null()).stderr(log).spawn().ok()?;
        let started = async {
            loop {
                let log = std::fs::read_to_string(dir.join("log")).unwrap_or_default();
                if log.contains("Server listening") {
                    return true;
                }
                if process.try_wait().unwrap().is_some() {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        if tokio::time::timeout(PATIENCE, started).await.unwrap_or(false) {
            return Some(Sshd { _process: process, port: free });
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_logs_in_twice_with_one_prompt() {
    const SSH: &str = "/usr/bin/ssh";
    if !have_tool(SSHD) || !have_tool(SSH) || !have_tool(SSH_KEYGEN) {
        return;
    }
    let h = Harness::start().await;
    let line = offer(&h, "laptop").await;
    h.in_tab(Some(tab(1)));
    let Some(sshd) = start_sshd(&h, &line).await else {
        eprintln!("skipped: sshd does not run as this user");
        return;
    };
    // Nothing of the user's own: no config, no keys, no known hosts.
    let config = h.state_dir().join("ssh_config");
    let text = format!(
        "Host test\nHostName 127.0.0.1\nPort {}\nIdentityAgent \"{}\"\nIdentityFile none\n\
         UserKnownHostsFile \"{}\"\nGlobalKnownHostsFile none\nStrictHostKeyChecking accept-new\n\
         UpdateHostKeys no\nBatchMode yes\nPreferredAuthentications publickey\n",
        sshd.port,
        h.agent_socket.display(),
        h.state_dir().join("known_hosts").display(),
    );
    std::fs::write(&config, text).unwrap();
    let before = h.prompts();
    h.user(UserAction::Approve);
    for n in 1..=2 {
        let mut ssh = tool(&h, SSH);
        ssh.env_remove("SSH_AUTH_SOCK").arg("-F").arg(&config).args(["test", "true"]);
        let output = run(&mut ssh).await;
        assert!(output.status.success(), "login {n}: {}", String::from_utf8_lossy(&output.stderr));
    }
    assert_eq!(h.prompts(), before + 1);
    assert!(last_prompt(&h).contains("to log in as "), "{}", last_prompt(&h));
}
