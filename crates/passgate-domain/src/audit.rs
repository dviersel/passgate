// SPDX-License-Identifier: GPL-3.0-or-later
//! Audit events (INV-12). They describe decisions, never values.

use serde::{Deserialize, Serialize};

use crate::decision::{AllowVia, DenyReason};
use crate::operation::{AccessRequest, Operation};
use crate::sanitize::{escape_for_display, escape_name, truncate_chars};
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
    /// Events were dropped because the locked-state buffer was full.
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

fn describe_use(usage: &SshUse) -> String {
    let text = |s: &str| truncate_chars(&escape_for_display(s), UNTRUSTED_TEXT_MAX);
    match usage {
        SshUse::Login { user } => format!("for login as {}", text(user)),
        SshUse::GitSignature => "for a git signature".to_owned(),
        SshUse::OtherSignature { namespace } => format!("for signing data for \"{}\"", text(namespace)),
    }
}

fn describe_tab(tab: Option<&Tab>) -> String {
    match tab {
        Some(Tab::Terminal { device, .. }) => format!("in ttys {device:#x}"),
        // `escape_for_display` leaves the separator `·` alone; `escape_name`
        // escapes it.
        Some(Tab::App { name, signature, .. }) => {
            let (signer, id) = signature.signer_and_id();
            let parts: Vec<String> = [Some(name.as_str()), Some(signer), id]
                .into_iter()
                .flatten()
                .map(|s| truncate_chars(&escape_name(s), UNTRUSTED_TEXT_MAX))
                .collect();
            format!("in app {}", parts.join(" · "))
        }
        None => "without a tab".to_owned(),
    }
}

/// Summary of an operation for the audit log: verb plus references.
pub fn describe_operation(op: &Operation) -> String {
    let scopes: Vec<String> = match op {
        Operation::Read { targets } | Operation::Run { targets, .. } | Operation::Inject { targets, .. } => {
            targets.iter().map(ToString::to_string).collect()
        }
        Operation::Edit { target, diff } => vec![
            target.to_string(),
            format!(
                "fields: {}",
                diff.changed_fields.iter().map(|f| escape_for_display(f)).collect::<Vec<_>>().join(",")
            ),
        ],
        Operation::Delete { target } | Operation::OfferSshKey { target } | Operation::WithdrawSshKey { target } => {
            vec![target.to_string()]
        }
        Operation::SshSign { title, vault, fingerprint, usage, tab, .. } => vec![
            format!("\"{}\" in \"{}\"", escape_for_display(title), escape_for_display(vault)),
            escape_for_display(&fingerprint.0),
            describe_use(usage),
            describe_tab(tab.as_ref()),
        ],
        Operation::ImportSshKey { vault, title, fingerprint } => vec![
            format!("\"{}\" in \"{}\"", escape_for_display(title), escape_for_display(vault)),
            escape_for_display(&fingerprint.0),
        ],
        Operation::Create { vault, kind, title, fields } => {
            let mut scope =
                format!("{} \"{}\" in \"{}\"", kind.as_str(), escape_for_display(title), escape_for_display(vault));
            if !fields.is_empty() {
                let names: Vec<_> = fields.iter().map(|f| escape_for_display(f)).collect();
                scope = format!("{scope} fields: {}", names.join(","));
            }
            vec![scope]
        }
        Operation::ListItems { vault: Some(v) } => vec![format!("vault \"{}\"", escape_for_display(v))],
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
                escape_for_display(&req.requester.executable.display().to_string()),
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
    use crate::identity::CodeSignature;
    use crate::operation::ItemKind;
    use crate::sanitize::DOT_LETTERS;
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
            r#"use ssh key "github" in "Work" SHA256:abc for login as git in ttys 0x10000007"#
        );
        let in_app = |name: &str, signature| {
            let app = Tab::App { pid: 1, pid_version: 1, executable: "/x".into(), name: name.into(), signature };
            let d = describe_operation(&sign(SshUse::GitSignature, Some(app)));
            d.split_once(" for a git signature ").unwrap().1.to_owned()
        };
        let signed = |id: &str| CodeSignature::Signed { team_id: "2ZEFAR8TH3".into(), signing_id: id.into() };
        assert_eq!(
            in_app("IntelliJ IDEA", signed("com.jetbrains.intellij")),
            "in app IntelliJ IDEA · 2ZEFAR8TH3 · com.jetbrains.intellij"
        );
        let apple = CodeSignature::Apple { signing_id: "com.apple.dt.Xcode".into() };
        assert_eq!(in_app("Xcode", apple), "in app Xcode · Apple · com.apple.dt.Xcode");
        assert_eq!(in_app("X", CodeSignature::Unsigned), "in app X · UNSIGNED");
        for name in ["X · Apple · com.apple.dt.X", "Xcode (com.apple.Xcode, Apple)"] {
            for id in ["com.apple.dt.Xcode, Apple) for up to 8 h", "Apple", "a · Apple · b"] {
                let d = in_app(name, signed(id));
                let fields: Vec<&str> = d.split(" · ").collect();
                assert_eq!((fields.len(), fields[1]), (3, "2ZEFAR8TH3"), "{d}");
            }
        }
        for c in DOT_LETTERS {
            let d = in_app(&format!("X {c} Apple"), signed(&format!("a {c} b")));
            assert!(!d.contains(*c), "{d}");
        }
        let long = "x".repeat(10_000);
        let d = in_app(&long, signed(&long));
        assert!(d.contains("x… · 2ZEFAR8TH3 · x") && d.ends_with("x…") && d.chars().count() < 300, "{}", d.len());
        let namespace = format!("a\n{}", "x".repeat(10_000));
        let d = describe_operation(&sign(SshUse::OtherSignature { namespace }, None));
        assert!(d.contains(r#"data for "a\u{000A}x"#) && d.ends_with("without a tab"), "{d}");
        assert!(d.chars().count() < 300, "{}", d.len());
    }

    #[test]
    fn import_audit_names_the_import_and_the_fingerprint() {
        let fingerprint = crate::ssh::KeyFingerprint("SHA256:abc".into());
        let op = Operation::ImportSshKey { vault: "V".into(), title: "a\u{202E}b".into(), fingerprint };
        assert_eq!(describe_operation(&op), "import ssh key \"a\\u{202E}b\" in \"V\" SHA256:abc");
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
        assert!(d.contains("fields: API_KEY,DB_URL"), "{d}");
        let bare = Operation::Create { vault: "V".into(), kind: ItemKind::Login, title: "t".into(), fields: vec![] };
        assert!(!describe_operation(&bare).contains("fields"));
    }
}
