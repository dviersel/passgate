// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(missing_docs, clippy::doc_markdown)]
//! Making SSH keys and managing the list of offered keys.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use passgate_backend_api::{KeyGuard, VaultPort};
use passgate_backend_fake::UserAction;
use passgate_domain::{ItemRef, Policy};
use passgate_proto::{ErrorCode, Request, Response, SecretValue, SshKeyInfo};
use passgate_ssh::{SigningKey, parse_public};
use passgate_testkit::canary::{assert_no_canary, ssh_key};

fn r(s: &str) -> ItemRef {
    ItemRef::parse(s).unwrap()
}

fn create(title: &str) -> Request {
    Request::SshCreate { vault: "Work".into(), title: title.into(), comment: None }
}

fn import(title: &str, pem: &str, comment: Option<&str>, passphrase: Option<&str>) -> Request {
    Request::SshImport {
        vault: "Work".into(),
        title: title.into(),
        comment: comment.map(str::to_owned),
        private_key: SecretValue::new(pem.to_owned()),
        passphrase: passphrase.map(|p| SecretValue::new(p.to_owned())),
    }
}

fn add(reference: &str) -> Request {
    Request::SshAdd { reference: r(reference) }
}

fn remove(reference: &str) -> Request {
    Request::SshRemove { reference: r(reference) }
}

async fn approved(h: &Harness, req: Request) -> Response {
    h.user(UserAction::Approve);
    h.call(req).await
}

fn key_of(response: Response) -> SshKeyInfo {
    match response {
        Response::SshKey(k) => *k,
        other => panic!("expected a key, got {other:?}"),
    }
}

fn refusal(response: &Response) -> &str {
    match response {
        Response::Error { code: ErrorCode::BadRequest, message } => message,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The titles of the offered keys, read where the daemon stores them.
fn offered(h: &Harness) -> Vec<String> {
    let Some(data) = h.backend.offered_ssh_keys().unwrap() else { return Vec::new() };
    let stored: serde_json::Value = serde_json::from_slice(&data).unwrap();
    stored["keys"].as_array().unwrap().iter().map(|k| k["title"].as_str().unwrap().to_owned()).collect()
}

/// A throwaway key file made by the system's `ssh-keygen`, if there is one.
fn keygen(args: &[&str]) -> Option<String> {
    let tool = "/usr/bin/ssh-keygen";
    if !have_tool(tool) {
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key");
    let status =
        std::process::Command::new(tool).args(["-q", "-C", "keygen"]).args(args).arg("-f").arg(&file).status().unwrap();
    assert!(status.success());
    Some(std::fs::read_to_string(file).unwrap())
}

fn pem_with_comment(comment: &str) -> String {
    let key = SigningKey::generate_ed25519("ok").unwrap().with_comment(comment);
    key.to_openssh().unwrap().as_str().to_owned()
}

/// Puts an SSH key item into the fake vault, as another Proton client would.
async fn stored_elsewhere(h: &Harness, title: &str, private_key: &str, public_key: &str) {
    // A read grant keeps the key in memory, so the vault can be written.
    approved(h, get("pass://Test/Github/password")).await;
    h.vault.create_ssh_key("Work", title, SecretValue::new(private_key.to_owned()), public_key, &[]).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn create_offers_the_new_key() {
    let h = Harness::start().await;
    let made = key_of(approved(&h, create("laptop")).await);
    assert_eq!((made.title.as_str(), made.vault.as_str()), ("laptop", "Work"));
    assert_eq!(made.algorithm, "ssh-ed25519");
    assert!(made.public_key.starts_with("ssh-ed25519 ") && made.public_key.ends_with(" laptop"), "{made:?}");
    assert_eq!(made.fingerprint, parse_public(&made.public_key).unwrap().fingerprint);
    assert!(!made.unlocked_here);
    let Response::SshKeys(listed) = approved(&h, Request::SshList).await else { panic!() };
    assert_eq!(listed, [made]);
    let stored = h.backend.offered_ssh_keys().unwrap().unwrap();
    let stored = String::from_utf8(stored).unwrap();
    assert!(stored.contains(r#""vault_id":"share-Work""#) && stored.contains(r#""item_id":"item-new-1""#), "{stored}");
}

#[tokio::test(flavor = "multi_thread")]
async fn comment_is_the_title_unless_given() {
    let h = Harness::start().await;
    let named = Request::SshCreate { vault: "Work".into(), title: "a".into(), comment: Some("me@host".into()) };
    assert!(key_of(approved(&h, named).await).public_key.ends_with(" me@host"));
    let own = key_of(approved(&h, import("b", ssh_key().0.expose(), None, None)).await);
    assert_eq!(own.public_key, format!("{} canary", ssh_key().1.rsplit_once(' ').unwrap().0));
    let replaced = key_of(approved(&h, import("c", ssh_key().0.expose(), Some("new"), None)).await);
    assert!(replaced.public_key.ends_with(" new"));
    let empty = key_of(approved(&h, import("d", &pem_with_comment(""), None, None)).await);
    assert!(empty.public_key.ends_with(" d"), "{empty:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv4_create_import_add_remove_always_prompt() {
    let h = Harness::start().await;
    let pem = ssh_key().0;
    let requests = [
        create("one"),
        create("two"),
        import("three", pem.expose(), None, None),
        import("four", pem.expose(), None, None),
        add("pass://Work/one"),
        add("pass://Work/one"),
        remove("pass://Work/one"),
        remove("pass://Work/one"),
    ];
    for (n, request) in requests.into_iter().enumerate() {
        let response = approved(&h, request).await;
        let as_expected = matches!(
            (n, &response),
            (0..=5, Response::SshKey(_)) | (6, Response::Ok) | (7, Response::Error { code: ErrorCode::NotFound, .. })
        );
        assert!(as_expected, "request {n}: {response:?}");
        assert_eq!(h.prompts(), n + 1);
    }
    // "three" and "four" are the same key, so only the newest is listed.
    assert_eq!(offered(&h), ["two", "four"]);
    h.user(UserAction::Cancel);
    assert!(is_denied(&h.call(add("pass://Work/one")).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv6_prompts_name_the_key() {
    let h = Harness::start().await;
    approved(&h, create("one")).await;
    approved(&h, add("pass://Work/one")).await;
    approved(&h, remove("pass://Work/one")).await;
    let pem = ssh_key().0;
    let imported = key_of(approved(&h, import("two", pem.expose(), None, None)).await);
    let prompts = h.backend.prompts();
    let offers = "It will be offered to ssh and git";
    let create: Vec<&str> = prompts[0].lines().collect();
    assert_eq!(create[..2], ["Create SSH key \"one\" (Work)", offers], "{}", prompts[0]);
    let import: Vec<&str> = prompts[3].lines().collect();
    assert_eq!(import[..3], ["Import SSH key \"two\" (Work)", imported.fingerprint.as_str(), offers], "{}", prompts[3]);
    let Response::Audit(lines) = approved(&h, Request::AuditTail { n: 100 }).await else { panic!() };
    let audited = format!("import ssh key \"two\" in \"Work\" {}", imported.fingerprint);
    assert!(lines.iter().any(|l| l.contains(&audited) || l.contains(&audited.replace('"', "\\\""))), "{lines:?}");
    assert!(prompts[1].contains("Offer SSH key \"one\" (Work) to ssh and git"), "{}", prompts[1]);
    assert!(prompts[2].contains("Stop offering SSH key \"one\" (Work)"), "{}", prompts[2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn list_is_approved_like_item_list() {
    let h = Harness::start().await;
    h.user(UserAction::Cancel);
    assert!(is_denied(&h.call(Request::SshList).await));
    assert_eq!(approved(&h, Request::SshList).await, Response::SshKeys(Vec::new()));
    assert_eq!(h.call(Request::SshList).await, Response::SshKeys(Vec::new()), "served from the grant");
    assert_eq!(h.prompts(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_needs_no_approval() {
    let h = Harness::start().await;
    h.identify_fails();
    assert_eq!(h.call(Request::SshLock).await, Response::Ok);
    assert_eq!(h.prompts(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn inv10_ssh_writes_denied_when_writes_are_off() {
    let h = Harness::start_with(Some(Policy::new(60, true, false).unwrap())).await;
    let pem = ssh_key().0;
    let requests =
        [create("a"), import("b", pem.expose(), None, None), add("pass://Work/AWS"), remove("pass://Work/AWS")];
    for request in requests {
        assert!(is_denied(&approved(&h, request).await));
    }
    // Refused before the key is opened: a wrong passphrase makes no difference.
    if let Some(locked) = keygen(&["-t", "ed25519", "-N", "correct horse"]) {
        assert!(is_denied(&approved(&h, import("c", &locked, None, Some("wrong"))).await));
    }
    assert_eq!(h.prompts(), 0);
    assert!(offered(&h).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn unsupported_or_malformed_key_is_refused_before_prompt() {
    let h = Harness::start().await;
    let label = "RSA PRIVATE KEY";
    let old = format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
    let good = ssh_key().0;
    let good = good.expose();
    let mut cases = vec![
        (import("k", "not a key", None, None), "not a valid OpenSSH key"),
        (import("k", &old, None, None), "not a valid OpenSSH key"),
        (import("a/b", good, None, None), "title"),
        (import("k\u{202E}", good, None, None), "title"),
        (create("a/b"), "title"),
        (Request::SshCreate { vault: "a/b".into(), title: "k".into(), comment: None }, "vault"),
        (Request::SshCreate { vault: "Work".into(), title: "k".into(), comment: Some("a\nb".into()) }, "control"),
        (
            Request::SshCreate { vault: "Work".into(), title: "k".into(), comment: Some("a\u{202E}b".into()) },
            "invisible",
        ),
        (import("k", good, Some("a\u{200B}b"), None), "invisible"),
        (import("k", &pem_with_comment("a\nb"), None, None), "--comment"),
        (import("k", &pem_with_comment("a\u{202E}b"), None, None), "--comment"),
    ];
    if let Some(rsa) = keygen(&["-t", "rsa", "-b", "2048", "-N", ""]) {
        cases.push((import("k", &rsa, None, None), "ssh-rsa"));
    }
    if let Some(locked) = keygen(&["-t", "ed25519", "-N", "correct horse"]) {
        cases.push((import("k", &locked, None, None), "needs a passphrase"));
        cases.push((import("k", &locked, None, Some("wrong")), "wrong passphrase"));
    }
    for (request, expected) in cases {
        let response = approved(&h, request).await;
        assert!(refusal(&response).contains(expected), "{expected}: {response:?}");
    }
    assert_eq!(h.prompts(), 0);
    assert!(offered(&h).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_own_comment_is_replaced_by_a_given_one() {
    let h = Harness::start().await;
    let pem = pem_with_comment("a\u{202E}b");
    let made = key_of(approved(&h, import("k", &pem, Some("fine"), None)).await);
    assert!(made.public_key.ends_with(" fine"), "{made:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_key_is_stored_decrypted() {
    let h = Harness::start().await;
    let Some(locked) = keygen(&["-t", "ecdsa", "-b", "384", "-N", "correct horse"]) else { return };
    let made = key_of(approved(&h, import("k", &locked, None, Some("correct horse"))).await);
    assert_eq!(made.algorithm, "ecdsa-sha2-nistp384");
    // `add` refuses a stored key that still has a passphrase.
    assert_eq!(key_of(approved(&h, add("pass://Work/k")).await), made);
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_title_is_refused_and_not_offered() {
    let h = Harness::start().await;
    let pem = ssh_key().0;
    for request in [create("AWS"), import("AWS", pem.expose(), None, None)] {
        let response = approved(&h, request).await;
        assert!(refusal(&response).contains("already exists"), "{response:?}");
    }
    assert!(offered(&h).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_item_shows_the_fingerprint_and_key_type() {
    let h = Harness::start().await;
    let made = key_of(approved(&h, create("made")).await);
    let imported = key_of(approved(&h, import("imported", ssh_key().0.expose(), None, None)).await);
    // A read grant keeps the key in memory, so the vault can be read.
    approved(&h, get("pass://Test/Github/password")).await;
    for key in [made, imported] {
        let reference = ItemRef::new("Work", &key.title, None).unwrap();
        let item = h.vault.read_item(&reference).await.unwrap();
        let shown = |name: &str| item.field(name).map(|f| (f.secret, f.value.expose().to_owned()));
        assert_eq!(shown("Fingerprint"), Some((false, key.fingerprint)));
        assert_eq!(shown("Key type"), Some((false, "Ed25519".to_owned())));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_key_imported_again_is_offered_once() {
    let h = Harness::start().await;
    let pem = ssh_key().0;
    for title in ["first", "second"] {
        let response = approved(&h, import(title, pem.expose(), None, None)).await;
        assert!(matches!(response, Response::SshKey(_)), "{response:?}");
    }
    assert_eq!(offered(&h), ["second"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_vault_creates_nothing() {
    let h = Harness::start().await;
    let request = Request::SshCreate { vault: "Nope".into(), title: "k".into(), comment: None };
    let response = approved(&h, request).await;
    assert!(matches!(response, Response::Error { code: ErrorCode::NotFound, .. }), "{response:?}");
    assert!(offered(&h).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_cannot_be_offered_says_the_item_exists() {
    let h = Harness::start().await;
    std::fs::write(h.state_dir().join("fake/fake-ssh.keys"), b"garbage").unwrap();
    let Response::Error { code: ErrorCode::Internal, message } = approved(&h, create("k")).await else { panic!() };
    assert!(message.contains("created"), "{message}");
    assert!(message.contains("pgate ssh add \"pass://Work/item-new-1\""), "{message}");
    let Response::Items(items) = approved(&h, Request::ListItems { vault: Some("Work".into()) }).await else {
        panic!()
    };
    assert!(items.iter().any(|i| i.title == "k" && i.kind == "ssh_key"));
}

#[tokio::test(flavor = "multi_thread")]
async fn add_uses_the_public_key_of_the_private_key() {
    let h = Harness::start().await;
    let (pem, public) = ssh_key();
    let other = SigningKey::generate_ed25519("other").unwrap().public().line;
    stored_elsewhere(&h, "k", pem.expose(), &other).await;
    let added = key_of(approved(&h, add("pass://Work/k")).await);
    assert_eq!(parse_public(&added.public_key).unwrap().blob, parse_public(&public).unwrap().blob);
    assert_eq!(offered(&h), ["k"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn add_refuses_what_it_cannot_offer() {
    let h = Harness::start().await;
    let public = ssh_key().1;
    stored_elsewhere(&h, "odd", &pem_with_comment("a\u{202E}b"), &public).await;
    let mut cases = vec![("pass://Test/Github", "not an SSH key item"), ("pass://Work/odd", "fix the item")];
    if let Some(locked) = keygen(&["-t", "ed25519", "-N", "correct horse"]) {
        stored_elsewhere(&h, "locked", &locked, &public).await;
        cases.push(("pass://Work/locked", "this key has a passphrase; import it with pgate ssh import"));
    }
    if let Some(rsa) = keygen(&["-t", "rsa", "-b", "2048", "-N", ""]) {
        stored_elsewhere(&h, "rsa", &rsa, &public).await;
        cases.push(("pass://Work/rsa", "ssh-rsa"));
    }
    for (reference, expected) in cases {
        let response = approved(&h, add(reference)).await;
        assert!(refusal(&response).contains(expected), "{expected}: {response:?}");
    }
    assert!(offered(&h).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn remove_matches_vault_and_title_or_id() {
    let h = Harness::start().await;
    approved(&h, create("one")).await;
    approved(&h, create("two")).await;
    for wrong in ["pass://Test/one", "pass://Work/three"] {
        let response = approved(&h, remove(wrong)).await;
        assert!(matches!(response, Response::Error { code: ErrorCode::NotFound, .. }), "{response:?}");
    }
    assert_eq!(approved(&h, remove("pass://share-Work/item-new-2")).await, Response::Ok);
    assert_eq!(offered(&h), ["one"]);
    assert_eq!(approved(&h, remove("pass://Work/one")).await, Response::Ok);
    assert!(offered(&h).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_and_logout_stop_offering() {
    let h = Harness::start().await;
    for title in ["one", "two", "three"] {
        approved(&h, create(title)).await;
    }
    let delete = |reference: &str| Request::Delete { reference: r(reference) };
    assert_eq!(approved(&h, delete("pass://Work/one")).await, Response::Ok);
    assert_eq!(offered(&h), ["two", "three"]);
    // Renamed by another client: the item is matched, not the listed title.
    h.vault.rename_item("item-new-2", "renamed").await;
    assert_eq!(approved(&h, delete("pass://Work/renamed")).await, Response::Ok);
    assert_eq!(offered(&h), ["three"]);
    assert_eq!(approved(&h, Request::Logout).await, Response::Ok);
    assert_eq!(h.backend.offered_ssh_keys().unwrap(), None);
}

/// Waits for work the daemon finishes after it has answered.
async fn eventually(what: &str, mut done: impl AsyncFnMut() -> bool) {
    for _ in 0..500 {
        if done().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never happened: {what}");
}

async fn unlocked(h: &Harness) -> bool {
    let Response::Status(s) = h.call(Request::Status).await else { panic!() };
    s.unlocked
}

/// A daemon that gives up on a connection after one second.
async fn impatient() -> Harness {
    let budgets = Budgets { request: Duration::from_secs(1), ..Budgets::default() };
    Harness::start_with_budgets(Some(Policy::default()), budgets).await
}

fn late(response: &Response) -> &str {
    match response {
        Response::Error { code: ErrorCode::Internal, message } => message,
        other => panic!("expected a timeout, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approved_create_or_import_finishes_after_the_request_timed_out() {
    let pem = ssh_key().0;
    for request in [create("k"), import("k", pem.expose(), None, None)] {
        let h = impatient().await;
        let slow = h.vault.hold_writes().await;
        let response = approved(&h, request).await;
        let message = late(&response);
        for part in ["may exist", "`pgate ssh list`", "`pgate ssh add \"pass://Work/k\"`"] {
            assert!(message.contains(part), "{part}: {message}");
        }
        // The key stays for the work that is still running.
        h.daemon.housekeeping().await;
        assert!(unlocked(&h).await);
        assert!(offered(&h).is_empty());
        drop(slow);
        eventually("the key is offered", async || offered(&h) == ["k"]).await;
        eventually("the key is dropped", async || !unlocked(&h).await).await;
        assert_eq!(key_of(approved(&h, add("pass://Work/k")).await).title, "k");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_approved_delete_of_an_offered_key_finishes_after_the_request_timed_out() {
    let h = impatient().await;
    approved(&h, create("k")).await;
    let slow = h.vault.hold_writes().await;
    let response = approved(&h, Request::Delete { reference: r("pass://Work/k") }).await;
    let message = late(&response);
    assert!(message.contains("`pgate ssh list`"), "{message}");
    h.daemon.housekeeping().await;
    drop(slow);
    eventually("the key is withdrawn", async || offered(&h).is_empty()).await;
    assert_eq!(h.vault.trashed_titles().await, ["k"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_that_takes_too_long_is_given_up_and_says_how_to_check() {
    let budgets = Budgets { write: Duration::from_millis(100), ..Budgets::default() };
    let h = Harness::start_with_budgets(Some(Policy::default()), budgets).await;
    let slow = h.vault.hold_writes().await;
    let response = approved(&h, create("k")).await;
    assert!(late(&response).contains("`pgate ssh add"), "{response:?}");
    eventually("the key is dropped", async || !unlocked(&h).await).await;
    drop(slow);
    assert!(offered(&h).is_empty());
}

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn inv9_private_key_never_in_logs_prompts_or_audit() {
    let buf = Buf::default();
    let writer = buf.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .init();

    let h = Harness::start().await;
    let pem = ssh_key().0;
    let request = import("canary", pem.expose(), None, None);
    let seen = format!("{request:?}");
    let mut responses = vec![approved(&h, request).await];
    // The same key again (refused by the vault), then every other path.
    for request in [
        import("canary", pem.expose(), None, None),
        import("x/y", pem.expose(), None, None),
        add("pass://Work/canary"),
        Request::SshList,
        remove("pass://Work/canary"),
        add("pass://Work/canary"),
        Request::Delete { reference: r("pass://Work/canary") },
        Request::AuditTail { n: 100 },
    ] {
        responses.push(approved(&h, request).await);
    }
    let seen = [seen, format!("{responses:?}")].concat();

    let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("grant"), "tracing output was captured");
    assert_no_canary("tracing output", &logs);
    assert_no_canary("Debug of request and responses", &seen);
    for f in ["audit.log", "audit.head", "policy.json", "fake/fake-prompts.log", "fake/fake-ssh.keys"] {
        let text = std::fs::read_to_string(h.state_dir().join(f)).unwrap_or_default();
        assert_no_canary(f, &text);
    }
    assert!(std::fs::read_to_string(h.state_dir().join("audit.log")).unwrap().contains("canary"));
}
