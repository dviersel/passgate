// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(missing_docs, clippy::doc_markdown)]
//! Making SSH keys and managing the list of offered keys.

mod common;

use std::io::Write;
use std::sync::{Arc, Mutex};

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

/// A throwaway key file made by the system's `ssh-keygen`.
fn keygen(args: &[&str]) -> String {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("key");
    let status = std::process::Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-C", "keygen"])
        .args(args)
        .arg("-f")
        .arg(&file)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::read_to_string(file).unwrap()
}

fn pem_with_comment(comment: &str) -> String {
    let key = SigningKey::generate_ed25519("ok").unwrap().with_comment(comment);
    key.to_openssh().unwrap().as_str().to_owned()
}

/// Puts an SSH key item into the fake vault, as another Proton client would.
async fn stored_elsewhere(h: &Harness, title: &str, private_key: &str, public_key: &str) {
    // A read grant keeps the key in memory, so the vault can be written.
    approved(h, get("pass://Test/Github/password")).await;
    h.vault.create_ssh_key("Work", title, SecretValue::new(private_key.to_owned()), public_key).await.unwrap();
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
        approved(&h, request).await;
        assert_eq!(h.prompts(), n + 1);
    }
    assert_eq!(offered(&h), ["two", "three", "four"]);
    h.user(UserAction::Cancel);
    assert!(is_denied(&h.call(add("pass://Work/one")).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn inv6_prompts_name_the_key() {
    let h = Harness::start().await;
    approved(&h, create("one")).await;
    approved(&h, add("pass://Work/one")).await;
    approved(&h, remove("pass://Work/one")).await;
    let prompts = h.backend.prompts();
    assert!(prompts[0].contains("Create ssh key item \"one\" (Work)"), "{}", prompts[0]);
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
    assert_eq!(h.prompts(), 0);
    assert!(offered(&h).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn unsupported_or_malformed_key_is_refused_before_prompt() {
    let h = Harness::start().await;
    let rsa = keygen(&["-t", "rsa", "-b", "2048", "-N", ""]);
    let locked = keygen(&["-t", "ed25519", "-N", "correct horse"]);
    let label = "RSA PRIVATE KEY";
    let old = format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
    let good = ssh_key().0;
    let good = good.expose();
    let cases = [
        (import("k", &rsa, None, None), "ssh-rsa"),
        (import("k", "not a key", None, None), "not a valid OpenSSH key"),
        (import("k", &old, None, None), "not a valid OpenSSH key"),
        (import("k", &locked, None, None), "needs a passphrase"),
        (import("k", &locked, None, Some("wrong")), "wrong passphrase"),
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
    let locked = keygen(&["-t", "ecdsa", "-b", "384", "-N", "correct horse"]);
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
    stored_elsewhere(&h, "locked", &keygen(&["-t", "ed25519", "-N", "correct horse"]), &public).await;
    stored_elsewhere(&h, "rsa", &keygen(&["-t", "rsa", "-b", "2048", "-N", ""]), &public).await;
    stored_elsewhere(&h, "odd", &pem_with_comment("a\u{202E}b"), &public).await;
    for (reference, expected) in [
        ("pass://Test/Github", "not an SSH key item"),
        ("pass://Work/locked", "this key has a passphrase; import it with pgate ssh import"),
        ("pass://Work/rsa", "ssh-rsa"),
        ("pass://Work/odd", "fix the item"),
    ] {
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
