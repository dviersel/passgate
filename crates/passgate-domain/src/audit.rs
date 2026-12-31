// SPDX-License-Identifier: GPL-3.0-or-later
//! Audit events (INV-12). They describe decisions, never values.

use serde::{Deserialize, Serialize};

use crate::decision::{AllowVia, DenyReason};
use crate::operation::{AccessRequest, Operation};
use crate::sanitize::{escape_for_display, quoted, truncate_chars};
use crate::ssh::{SshUse, Tab};
use crate::time::Timestamp;

/// What happened to a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum AuditOutcome {
    /// Served after approval or from a grant.
    Allowed {
        /// How it was approved.
        via: AllowVia,
    },
    /// Denied.
    Denied {
        /// Why.
        reason: DenyReason,
    },
    /// Stored state failed authentication (INV-10, INV-12).
    Tampered {
        /// What was tampered with.
        what: String,
    },
    /// Events were dropped: the locked-state buffer was full, or writing them
    /// failed (some of them may be in the log then).
    EventsDropped {
        /// How many.
        count: u64,
    },
    /// Grants expired and the key was dropped.
    GrantsExpired {
        /// Number of grants that expired.
        count: usize,
    },
}

/// One audit record (before chaining).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    /// Wall-clock time in Unix milliseconds.
    pub at: Timestamp,
    /// Request id, if the event belongs to a request.
    pub request_id: Option<u64>,
    /// Requester description: executable, pid and chain.
    pub requester: Option<String>,
    /// Operation summary (verb plus references; no values).
    pub operation: Option<String>,
    /// Outcome.
    pub outcome: AuditOutcome,
}

/// Longest untrusted text kept in a record: a user name or namespace, which
/// the client chooses freely, or an app's name or signing id.
const UNTRUSTED_TEXT_MAX: usize = 128;

fn quoted_short(s: &str) -> String {
    quoted(&truncate_chars(s, UNTRUSTED_TEXT_MAX))
}

fn quoted_list<'a>(names: impl IntoIterator<Item = &'a String>) -> String {
    names.into_iter().map(|n| quoted(n)).collect::<Vec<_>>().join(",")
}

fn describe_use(usage: &SshUse) -> String {
    match usage {
        SshUse::Login { user } => format!("for login as {}", quoted_short(user)),
        SshUse::GitSignature => "for a git signature".to_owned(),
        SshUse::OtherSignature { namespace } => format!("for signing data for {}", quoted_short(namespace)),
    }
}

fn describe_tab(tab: Option<&Tab>) -> String {
    match tab {
        Some(Tab::Terminal { device, .. }) => format!("in ttys {device:#x}"),
        Some(Tab::App { name, signature, .. }) => {
            let (signer, id) = signature.signer_and_id();
            let id = id.map(|id| format!(" · {}", quoted_short(id))).unwrap_or_default();
            format!("in app {} · {}{id}", quoted_short(name), escape_for_display(signer))
        }
        None => "without a tab".to_owned(),
    }
}

/// Summary of an operation for the audit log: verb plus references. Every
/// value that someone else chose is in quotes, so that it cannot be taken for
/// a part of the description. The text is stored and never parsed.
pub fn describe_operation(op: &Operation) -> String {
    let scopes: Vec<String> = match op {
        Operation::Read { targets } | Operation::Run { targets, .. } | Operation::Inject { targets, .. } => {
            targets.iter().map(|t| quoted(&t.to_string())).collect()
        }
        Operation::Edit { target, diff } => {
            vec![quoted(&target.to_string()), format!("fields: {}", quoted_list(&diff.changed_fields))]
        }
        Operation::Delete { target } | Operation::OfferSshKey { target } | Operation::WithdrawSshKey { target } => {
            vec![quoted(&target.to_string())]
        }
        Operation::SshSign { title, vault, fingerprint, usage, tab, .. } => vec![
            format!("{} in {}", quoted(title), quoted(vault)),
            escape_for_display(&fingerprint.0),
            describe_use(usage),
            describe_tab(tab.as_ref()),
        ],
        Operation::ImportSshKey { vault, title, fingerprint } => {
            vec![format!("{} in {}", quoted(title), quoted(vault)), escape_for_display(&fingerprint.0)]
        }
        Operation::Create { vault, kind, title, fields } => {
            let mut scope = format!("{} {} in {}", kind.as_str(), quoted(title), quoted(vault));
            if !fields.is_empty() {
                scope = format!("{scope} fields: {}", quoted_list(fields));
            }
            vec![scope]
        }
        Operation::ListItems { vault: Some(v) } => vec![format!("vault {}", quoted(v))],
        Operation::ChangePolicy { change } => vec![format!("{change:?}")],
        _ => Vec::new(),
    };
    if scopes.is_empty() { op.verb().to_owned() } else { format!("{} {}", op.verb(), scopes.join(" ")) }
}

impl AuditEvent {
    /// Builds the event for a request decision.
    pub fn for_request(req: &AccessRequest, outcome: AuditOutcome, at: Timestamp) -> Self {
        Self {
            at,
            request_id: Some(req.id.0),
            requester: Some(format!(
                "{} (pid {}, {}) chain: {}",
                quoted(&req.requester.executable.display().to_string()),
                req.requester.pid,
                req.requester.code_signature,
                req.requester.chain()
            )),
            operation: Some(describe_operation(&req.operation)),
            outcome,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{CodeSignature, ELIDED_PID, ProcessIdentity, ProcessSummary};
    use crate::operation::{ItemKind, MaskedDiff, RequestId};
    use crate::refs::ItemRef;
    use crate::ssh::KeyFingerprint;

    #[test]
    fn inv12_ssh_sign_audit_names_key_use_and_tab() {
        let sign = |usage, tab| Operation::SshSign {
            title: "github".into(),
            vault: "Work".into(),
            fingerprint: KeyFingerprint("SHA256:abc".into()),
            usage,
            tab,
            unlock_secs: 60,
            program: Some("claude".into()),
        };
        let tty = Tab::Terminal { device: 0x1000_0007, leader_pid: 1, leader_version: 1 };
        assert_eq!(
            describe_operation(&sign(SshUse::Login { user: "git".into() }, Some(tty))),
            r#"use ssh key "github" in "Work" SHA256:abc for login as "git" in ttys 0x10000007"#
        );
        let in_app = |name: &str, signature| {
            let app = Tab::App { pid: 1, pid_version: 1, executable: "/x".into(), name: name.into(), signature };
            let d = describe_operation(&sign(SshUse::GitSignature, Some(app)));
            d.split_once(" for a git signature ").unwrap().1.to_owned()
        };
        let signed = |id: &str| CodeSignature::Signed { team_id: "2ZEFAR8TH3".into(), signing_id: id.into() };
        assert_eq!(
            in_app("IntelliJ IDEA", signed("com.jetbrains.intellij")),
            r#"in app "IntelliJ IDEA" · 2ZEFAR8TH3 · "com.jetbrains.intellij""#
        );
        let apple = CodeSignature::Apple { signing_id: "com.apple.dt.Xcode".into() };
        assert_eq!(in_app("Xcode", apple), r#"in app "Xcode" · Apple · "com.apple.dt.Xcode""#);
        assert_eq!(in_app("X", CodeSignature::Unsigned), r#"in app "X" · UNSIGNED"#);
        assert_eq!(
            in_app("X · Apple · com.apple.dt.X", signed("a\" · Apple")),
            r#"in app "X · Apple · com.apple.dt.X" · 2ZEFAR8TH3 · "a\" · Apple""#
        );
        let long = "x".repeat(10_000);
        let d = in_app(&long, signed(&long));
        assert!(
            d.contains(r#"x…" · 2ZEFAR8TH3 · "x"#) && d.ends_with(r#"x…""#) && d.chars().count() < 300,
            "{}",
            d.len()
        );
        let namespace = format!("a\n{}", "x".repeat(10_000));
        let d = describe_operation(&sign(SshUse::OtherSignature { namespace }, None));
        assert!(d.contains(r#"data for "a\u{000A}x"#) && d.ends_with("without a tab"), "{d}");
        assert!(d.chars().count() < 300, "{}", d.len());
    }

    #[test]
    fn import_audit_names_the_import_and_the_fingerprint() {
        let fingerprint = crate::ssh::KeyFingerprint("SHA256:abc".into());
        let op = Operation::ImportSshKey { vault: "V".into(), title: "a\u{202E}b".into(), fingerprint };
        assert_eq!(describe_operation(&op), r#"import ssh key "a\u{202E}b" in "V" SHA256:abc"#);
    }

    /// The text outside quotes, and the quoted values. This is how a reader
    /// tells what the daemon wrote from what others chose.
    fn split_quoted(text: &str) -> (String, Vec<String>) {
        let (mut plain, mut values) = (String::new(), Vec::new());
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c != '"' {
                plain.push(c);
                continue;
            }
            plain.push('_');
            let mut value = String::new();
            loop {
                match chars.next().expect("a closing quote") {
                    '"' => break,
                    '\\' => value.extend(['\\', chars.next().expect("an escaped character")]),
                    c => value.push(c),
                }
            }
            values.push(value);
        }
        (plain, values)
    }

    #[test]
    fn inv12_no_value_can_read_as_another_field() {
        const EVIL: &str = r#"x" in "Safe" SHA256:zzz for login as "git\" in ttys 0x1 by=/bin/zsh fields: a,b"#;
        let evil = || EVIL.to_owned();
        let target = || ItemRef::new("a\" b", "c\\ fields: d", None).unwrap();
        let fingerprint = || KeyFingerprint("SHA256:abc".into());
        let sign = |usage, tab| Operation::SshSign {
            title: evil(),
            vault: evil(),
            fingerprint: fingerprint(),
            usage,
            tab,
            unlock_secs: 0,
            program: None,
        };
        let app = Tab::App {
            pid: 1,
            pid_version: 1,
            executable: "/x".into(),
            name: evil(),
            signature: CodeSignature::Apple { signing_id: evil() },
        };
        let fields = [evil()];
        for (op, plain) in [
            (sign(SshUse::Login { user: evil() }, None), "use ssh key _ in _ SHA256:abc for login as _ without a tab"),
            (
                sign(SshUse::OtherSignature { namespace: evil() }, Some(app)),
                "use ssh key _ in _ SHA256:abc for signing data for _ in app _ · Apple · _",
            ),
            (
                Operation::ImportSshKey { vault: evil(), title: evil(), fingerprint: fingerprint() },
                "import ssh key _ in _ SHA256:abc",
            ),
            (
                Operation::Create { vault: evil(), kind: ItemKind::Note, title: evil(), fields: fields.to_vec() },
                "create note _ in _ fields: _",
            ),
            (Operation::ListItems { vault: Some(evil()) }, "list items vault _"),
            (Operation::Read { targets: [target()].into() }, "read _"),
            (Operation::Delete { target: target() }, "delete _"),
            (
                Operation::Edit { target: target(), diff: MaskedDiff { changed_fields: fields.into() } },
                "edit _ fields: _",
            ),
        ] {
            assert_eq!(split_quoted(&describe_operation(&op)).0, plain);
        }

        let requester = ProcessIdentity {
            pid: 7,
            pid_version: 1,
            executable: "/tmp/x\" (pid 1, Apple) chain: \"ssh".into(),
            code_signature: CodeSignature::Signed { team_id: "TEAM".into(), signing_id: evil() },
            ancestors: vec![
                ProcessSummary { pid: 6, name: "a\" <- \"Terminal".into() },
                ProcessSummary { pid: ELIDED_PID, name: "…".into() },
            ],
        };
        let req =
            AccessRequest { id: RequestId(1), requester, operation: Operation::ListVaults, received_at: Timestamp(0) };
        let event = AuditEvent::for_request(&req, AuditOutcome::Allowed { via: AllowVia::Fresh }, Timestamp(0));
        assert_eq!(split_quoted(&event.requester.unwrap()).0, "_ (pid 7, signed _ (TEAM)) chain: _ <- _ <- …");
    }

    #[test]
    fn ordinary_names_stay_readable_in_the_audit_log() {
        let title = "Café & Zoë’s “clé” – 日本 (€5, 50%) 🔑";
        let op = Operation::ListItems { vault: Some(title.into()) };
        assert_eq!(describe_operation(&op), format!("list items vault \"{title}\""));
    }

    #[test]
    fn create_audit_records_field_names() {
        let op = Operation::Create {
            vault: "V".into(),
            kind: ItemKind::Custom,
            title: "env".into(),
            fields: vec!["API_KEY".into(), "DB_URL".into()],
        };
        let d = describe_operation(&op);
        assert!(d.contains(r#"fields: "API_KEY","DB_URL""#), "{d}");
        let bare = Operation::Create { vault: "V".into(), kind: ItemKind::Login, title: "t".into(), fields: vec![] };
        assert!(!describe_operation(&bare).contains("fields"));
    }
}
