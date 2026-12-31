// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(missing_docs, clippy::doc_markdown)]
//! The SSH agent socket: listing keys, and refusing everything it should.

mod common;
#[path = "ssh_agent/signing.rs"]
mod signing;

use std::path::Path;
use std::process::Output;
use std::time::Duration;

use common::*;
use passgate_backend_api::KeyGuard;
use passgate_backend_fake::UserAction;
use passgate_domain::Policy;
use passgate_proto::{Request, Response};
use passgate_ssh::{AgentReply, MAX_MESSAGE, SigningKey, encode_reply, parse_public};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const CONNECTION_LIMIT: usize = 32;
/// Only reached when the daemon does not do what the test waits for.
const PATIENCE: Duration = Duration::from_secs(20);

const SSH_ADD: &str = "/usr/bin/ssh-add";
const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";

const LIST: &[u8] = &[11];
const REMOVE_ALL: &[u8] = &[19];
const FAILURE: &[u8] = &[5];
const SUCCESS: &[u8] = &[6];

fn string(value: &[u8]) -> Vec<u8> {
    let len = u32::try_from(value.len()).unwrap();
    [&len.to_be_bytes(), value].concat()
}

fn sign_request(key: &[u8], data: &[u8]) -> Vec<u8> {
    [&[13][..], &string(key), &string(data), &[0; 4]].concat()
}

/// An SSHSIG blob for the namespace `git`.
fn git_data() -> Vec<u8> {
    [b"SSHSIG".to_vec(), string(b"git"), string(b""), string(b"sha512"), string(&[3; 64])].concat()
}

fn bind_request(host: &SigningKey, session_id: &[u8], signed: &[u8], forwarding: bool) -> Vec<u8> {
    let parts = [
        vec![27],
        string(b"session-bind@openssh.com"),
        string(&host.public().blob),
        string(session_id),
        string(&host.sign(signed).unwrap()),
        vec![u8::from(forwarding)],
    ];
    parts.concat()
}

fn host_key() -> SigningKey {
    SigningKey::generate_ed25519("host").unwrap()
}

/// A client that speaks the protocol byte by byte.
struct Client(UnixStream);

impl Client {
    async fn connect(socket: &Path) -> Self {
        Self(UnixStream::connect(socket).await.unwrap())
    }

    /// Sends `body` as one message; `None` if the daemon closed instead of
    /// answering.
    async fn ask(&mut self, body: &[u8]) -> Option<Vec<u8>> {
        // Writing to a connection the daemon closed fails; reading tells.
        let _ = self.0.write_all(&string(body)).await;
        self.answer().await
    }

    async fn answer(&mut self) -> Option<Vec<u8>> {
        let read = async {
            let len = self.0.read_u32().await.ok()?;
            let mut body = vec![0; len as usize];
            self.0.read_exact(&mut body).await.ok()?;
            Some(body)
        };
        tokio::time::timeout(PATIENCE, read).await.expect("an answer or a closed connection")
    }

    async fn assert_closed(&mut self) {
        assert_eq!(self.answer().await, None, "closed without an answer");
    }
}

/// Makes a key through the main socket and returns its public key line.
async fn offer(h: &Harness, title: &str) -> String {
    h.user(UserAction::Approve);
    let request = Request::SshCreate { vault: "Work".into(), title: title.into(), comment: None };
    match h.call(request).await {
        Response::SshKey(k) => k.public_key,
        other => panic!("expected a key, got {other:?}"),
    }
}

/// The body of the answer that lists `lines`.
fn listing(lines: &[&str]) -> Vec<u8> {
    let keys = lines.iter().map(|l| parse_public(l).unwrap()).map(|k| (k.blob, k.comment)).collect();
    encode_reply(&AgentReply::Identities(keys))[4..].to_vec()
}

/// Runs the system's `ssh-add` against `socket`, and no other agent.
async fn ssh_add(socket: &Path, home: &Path, args: &[&str]) -> Output {
    let mut command = tokio::process::Command::new(SSH_ADD);
    command.env_clear().env("SSH_AUTH_SOCK", socket).env("HOME", home).args(args);
    // `ssh-add -x` asks for a password; this one is not a secret.
    command.env("SSH_ASKPASS", "/bin/echo").env("SSH_ASKPASS_REQUIRE", "force");
    command.stdin(std::process::Stdio::null()).kill_on_drop(true);
    tokio::time::timeout(PATIENCE, command.output()).await.unwrap().unwrap()
}

async fn with_agent_limits(message: Duration, idle: Duration) -> Harness {
    let budgets = Budgets { agent_message: message, agent_idle: idle, ..Budgets::default() };
    Harness::start_with_budgets(Some(Policy::default()), budgets).await
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_add_l_lists_offered_keys_without_a_prompt() {
    let h = Harness::start().await;
    let with_tool = have_tool(SSH_ADD);
    if with_tool {
        let none = ssh_add(&h.agent_socket, h.state_dir(), &["-L"]).await;
        assert_eq!(String::from_utf8(none.stdout).unwrap().trim(), "The agent has no identities.");
    }

    let lines = [offer(&h, "laptop").await, offer(&h, "server").await];
    let prompts = h.prompts();
    h.user(UserAction::Approve);
    let audit = || async {
        let Response::Audit(lines) = h.call(Request::AuditTail { n: 100 }).await else { panic!() };
        lines
    };
    let before = audit().await;

    for _ in 0..3 {
        let raw = Client::connect(&h.agent_socket).await.ask(LIST).await.unwrap();
        assert_eq!(raw, listing(&[&lines[0], &lines[1]]));
    }
    if with_tool {
        let listed = ssh_add(&h.agent_socket, h.state_dir(), &["-L"]).await;
        assert!(listed.status.success(), "{listed:?}");
        assert_eq!(String::from_utf8(listed.stdout).unwrap().lines().collect::<Vec<_>>(), lines);
        let short = ssh_add(&h.agent_socket, h.state_dir(), &["-l"]).await;
        let short = String::from_utf8(short.stdout).unwrap();
        for (line, shown) in lines.iter().zip(short.lines()) {
            assert!(shown.contains(&parse_public(line).unwrap().fingerprint), "{shown}");
        }
        assert_eq!(short.lines().count(), 2);
    }

    assert_eq!(h.prompts(), prompts + 1, "only the audit request asked");
    h.user(UserAction::Approve);
    let after = audit().await;
    // Reading the log is recorded itself.
    assert!(after.len() <= before.len() + 1, "{after:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv11_unreadable_list_is_a_failure() {
    let h = Harness::start().await;
    let line = offer(&h, "laptop").await;
    let good = h.backend.offered_ssh_keys().unwrap().unwrap();
    let mut client = Client::connect(&h.agent_socket).await;
    h.backend.set_offered_ssh_keys(b"{}").unwrap();
    assert_eq!(client.ask(LIST).await.unwrap(), FAILURE);
    h.backend.set_offered_ssh_keys(&good).unwrap();
    assert_eq!(client.ask(LIST).await.unwrap(), listing(&[&line]), "the connection stays usable");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv13_oversize_message_closes_connection() {
    // Without the time limit, which would close the connection as well.
    let h = with_agent_limits(Duration::from_mins(10), Duration::from_mins(10)).await;
    let mut largest = Client::connect(&h.agent_socket).await;
    assert_eq!(largest.ask(&vec![99; MAX_MESSAGE]).await.unwrap(), FAILURE);

    let mut client = Client::connect(&h.agent_socket).await;
    client.0.write_u32(u32::try_from(MAX_MESSAGE).unwrap() + 1).await.unwrap();
    client.assert_closed().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inv13_malformed_message_closes_connection() {
    let h = Harness::start().await;
    for body in [&[][..], &[11, 0], &[13, 255, 255, 255, 255]] {
        let mut client = Client::connect(&h.agent_socket).await;
        assert_eq!(client.ask(body).await, None, "{body:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn inv13_started_message_must_finish() {
    let h = with_agent_limits(Duration::from_millis(50), Duration::from_mins(10)).await;
    let mut idle = Client::connect(&h.agent_socket).await;
    assert_eq!(idle.ask(LIST).await.unwrap(), listing(&[]));
    // Part of the length, only the length, and part of the message.
    for part in [&[0][..], &[0, 0, 0, 9], &[0, 0, 0, 9, 11]] {
        let mut client = Client::connect(&h.agent_socket).await;
        client.0.write_all(part).await.unwrap();
        client.assert_closed().await;
    }
    assert_eq!(idle.ask(LIST).await.unwrap(), listing(&[]), "waiting between messages is fine");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv13_idle_connection_is_closed() {
    let h = with_agent_limits(Duration::from_mins(10), Duration::from_millis(50)).await;
    Client::connect(&h.agent_socket).await.assert_closed().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn inv13_client_must_read_its_answers() {
    let h = with_agent_limits(Duration::from_millis(50), Duration::from_mins(10)).await;
    let mut client = Client::connect(&h.agent_socket).await;
    let flood = async { while client.0.write_all(&string(LIST)).await.is_ok() {} };
    tokio::time::timeout(PATIENCE, flood).await.expect("the daemon hangs up");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv13_connection_cap() {
    let h = Harness::start().await;
    // Connections to the main socket do not count.
    let _main = UnixStream::connect(&h.socket).await.unwrap();
    let mut clients = Vec::new();
    for n in 0..CONNECTION_LIMIT {
        let mut client = Client::connect(&h.agent_socket).await;
        assert!(client.ask(LIST).await.is_some(), "connection {n}");
        clients.push(client);
    }
    Client::connect(&h.agent_socket).await.assert_closed().await;
    assert!(matches!(h.call(Request::Status).await, Response::Status(_)), "the main socket still answers");
    assert!(clients[0].ask(LIST).await.is_some(), "open connections are unaffected");

    // Once one ends (however badly), there is room again.
    clients.pop().unwrap().0.write_all(&[0, 0, 0, 9, 11]).await.unwrap();
    let served = async { while Client::connect(&h.agent_socket).await.ask(LIST).await.is_none() {} };
    tokio::time::timeout(PATIENCE, served).await.expect("the slot is released");
}

#[tokio::test(flavor = "multi_thread")]
async fn inv11_unidentified_client_is_closed() {
    let h = Harness::start().await;
    let mut known = Client::connect(&h.agent_socket).await;
    assert!(known.ask(LIST).await.is_some());
    h.identify_fails();
    assert_eq!(Client::connect(&h.agent_socket).await.ask(LIST).await, None);
    assert!(known.ask(LIST).await.is_some(), "a client is identified once, when it connects");
}

#[tokio::test(flavor = "multi_thread")]
async fn other_agent_operations_fail() {
    let h = Harness::start().await;
    let line = offer(&h, "laptop").await;
    let prompts = h.prompts();
    if have_tool(SSH_ADD) && have_tool(SSH_KEYGEN) {
        let home = tempfile::tempdir().unwrap();
        let file = home.path().join("key");
        let made = std::process::Command::new(SSH_KEYGEN)
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&file)
            .status()
            .unwrap();
        assert!(made.success());
        for args in [&[file.to_str().unwrap()][..], &["-D"], &["-x"]] {
            let output = ssh_add(&h.agent_socket, home.path(), args).await;
            assert!(!output.status.success(), "{args:?}: {output:?}");
        }
    }
    let mut client = Client::connect(&h.agent_socket).await;
    let query = [&[27][..], &string(b"query")].concat();
    // Add, remove, remove all, lock, unlock, an unknown extension and number.
    for body in [&[17, 1][..], &[18, 1], REMOVE_ALL, &[22, 1], &[23, 1], &query, &[200]] {
        assert_eq!(client.ask(body).await.unwrap(), FAILURE, "{body:?}");
    }
    assert_eq!(client.ask(LIST).await.unwrap(), listing(&[&line]));
    assert_eq!(h.prompts(), prompts);
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarded_connection_gets_no_signature() {
    let h = Harness::start().await;
    let key = parse_public(&offer(&h, "laptop").await).unwrap().blob;
    let prompts = h.prompts();
    h.user(UserAction::Approve);
    let mut client = Client::connect(&h.agent_socket).await;
    let host = host_key();
    assert_eq!(client.ask(&bind_request(&host, &[1; 32], &[1; 32], true)).await.unwrap(), SUCCESS);
    assert_eq!(client.ask(&sign_request(&key, &git_data())).await.unwrap(), FAILURE);
    // Binding the next hop does not undo it.
    assert_eq!(client.ask(&bind_request(&host, &[2; 32], &[2; 32], false)).await.unwrap(), SUCCESS);
    assert_eq!(client.ask(&sign_request(&key, &git_data())).await.unwrap(), FAILURE);
    assert_eq!(h.prompts(), prompts, "refused without asking");
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_bind_closes_connection() {
    let h = Harness::start().await;
    let host = host_key();
    let mut client = Client::connect(&h.agent_socket).await;
    assert_eq!(client.ask(&bind_request(&host, &[1; 32], &[2; 32], false)).await, None, "not the signed id");

    let mut client = Client::connect(&h.agent_socket).await;
    let bind = bind_request(&host, &[1; 32], &[1; 32], true);
    assert_eq!(client.ask(&bind).await.unwrap(), SUCCESS);
    assert_eq!(client.ask(&bind).await, None, "a repeated session id");

    let mut client = Client::connect(&h.agent_socket).await;
    assert_eq!(client.ask(&bind_request(&host, &[1; 32], &[1; 32], false)).await.unwrap(), SUCCESS);
    let next = bind_request(&host, &[2; 32], &[2; 32], true);
    assert_eq!(client.ask(&next).await, None, "a bind after one that does not forward");
}

#[tokio::test(flavor = "multi_thread")]
async fn several_requests_on_one_connection() {
    let h = Harness::start().await;
    let line = offer(&h, "laptop").await;
    let key = parse_public(&line).unwrap().blob;
    let mut client = Client::connect(&h.agent_socket).await;
    let bind = bind_request(&host_key(), &[1; 32], &[1; 32], false);
    let requests = [
        (LIST.to_vec(), listing(&[&line])),
        (REMOVE_ALL.to_vec(), FAILURE.to_vec()),
        (bind, SUCCESS.to_vec()),
        (sign_request(&key, b"not SSH data"), FAILURE.to_vec()),
        (LIST.to_vec(), listing(&[&line])),
    ];
    // All at once: the answers come in order.
    let sent: Vec<u8> = requests.iter().flat_map(|(body, _)| string(body)).collect();
    client.0.write_all(&sent).await.unwrap();
    for (n, (_, expected)) in requests.iter().enumerate() {
        assert_eq!(client.answer().await.as_ref(), Some(expected), "answer {n}");
    }
}

/// The real program: both sockets are served, and only the user can connect.
#[cfg(feature = "insecure-dev")]
#[tokio::test(flavor = "multi_thread")]
async fn pgated_serves_both_sockets() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let mut daemon = tokio::process::Command::new(env!("CARGO_BIN_EXE_pgated"))
        .arg("--fake-vault")
        .arg("--state-dir")
        .arg(dir.path())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let socket = dir.path().join("agent.sock");
    let connected = async {
        loop {
            match UnixStream::connect(&socket).await {
                Ok(s) => return Client(s),
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        }
    };
    let mut client = tokio::time::timeout(PATIENCE, connected).await.expect("the agent socket appears");
    assert_eq!(client.ask(LIST).await.unwrap(), listing(&[]));
    for name in ["agent.sock", "pgated.sock"] {
        let mode = std::fs::metadata(dir.path().join(name)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
    UnixStream::connect(dir.path().join("pgated.sock")).await.unwrap();
    daemon.kill().await.unwrap();
}
