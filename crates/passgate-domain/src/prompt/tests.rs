// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::BTreeSet;
use std::path::PathBuf;

use proptest::prelude::*;

use super::*;
use crate::identity::{CodeSignature, ELIDED_PID, ProcessIdentity, ProcessSummary};
use crate::operation::{ItemKind, MaskedDiff, PolicyChange};
use crate::sanitize::{DOT_LETTERS, QUOTE_LETTERS};
use crate::sound::SystemSound;
use crate::ssh::{KeyFingerprint, SshUse, Tab};
use crate::test_support::*;

#[test]
fn inv6_prompt_contains_requester_and_items() {
    let req = request(1, identity(42), read(&["pass://Test/Github/password", "pass://Test/AWS"]));
    insta::assert_snapshot!(prompt_for(&req).render());
}

#[test]
fn inv6_edit_prompt_shows_field_names_only() {
    let diff = MaskedDiff { changed_fields: BTreeSet::from(["password".to_owned(), "url".to_owned()]) };
    let req = request(1, identity(42), Operation::Edit { target: r("pass://Test/Github"), diff });
    insta::assert_snapshot!(prompt_for(&req).render());
}

#[test]
fn every_operation_has_a_title() {
    let ops = vec![
        Operation::ListVaults,
        Operation::ListItems { vault: Some("Work".into()) },
        Operation::ListItems { vault: None },
        Operation::Run { targets: BTreeSet::from([r("pass://a/b/c")]), command: "npm".into() },
        Operation::Inject { targets: BTreeSet::from([r("pass://a/b/c")]), output: ".env".into() },
        Operation::Create { vault: "Work".into(), kind: ItemKind::Login, title: "New".into(), fields: vec![] },
        Operation::Edit { target: r("pass://a/b"), diff: MaskedDiff::default() },
        Operation::Delete { target: r("pass://a/b") },
        Operation::Login,
        Operation::Logout,
        Operation::ChangePolicy { change: PolicyChange::GrantTtl(30) },
        Operation::ChangePolicy { change: PolicyChange::AllowRun(false) },
        Operation::ChangePolicy { change: PolicyChange::AllowWrites(true) },
        Operation::ChangePolicy { change: PolicyChange::PromptSound(Some(SystemSound::Glass)) },
        Operation::ChangePolicy { change: PolicyChange::PromptSound(None) },
        Operation::ChangePolicy { change: PolicyChange::PromptSoundRepeat(15) },
        Operation::ChangePolicy { change: PolicyChange::PromptSoundRepeat(0) },
        Operation::ReadAudit,
        Operation::OfferSshKey { target: r("pass://Work/github") },
        Operation::WithdrawSshKey { target: r("pass://Work/github") },
        Operation::ListSshKeys,
        Operation::ChangePolicy { change: PolicyChange::SshUnlock(28_800) },
        import_key("Work", "github"),
        create_key("Work", "github"),
    ];
    let rendered: Vec<String> = ops.into_iter().map(|op| prompt_for(&request(1, identity(1), op)).render()).collect();
    insta::assert_snapshot!(rendered.join("\n---\n"));
}

const FINGERPRINT: &str = "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s";

fn import_key(vault: &str, title: &str) -> Operation {
    let fingerprint = KeyFingerprint(FINGERPRINT.into());
    Operation::ImportSshKey { vault: vault.into(), title: title.into(), fingerprint }
}

fn create_key(vault: &str, title: &str) -> Operation {
    Operation::Create { vault: vault.into(), kind: ItemKind::SshKey, title: title.into(), fields: vec![] }
}

#[test]
fn inv6_import_and_create_of_a_key_cannot_be_mistaken_for_each_other() {
    let long = "x".repeat(300);
    for (op, verb) in [(import_key(&long, &long), "Import"), (create_key(&long, &long), "Create")] {
        let p = prompt_for(&request(1, identity(1), op));
        assert!(p.title.starts_with(&format!("{verb} SSH key \"")), "{}", p.title);
        assert!(p.body_lines.contains(&"It will be offered to ssh and git".to_owned()), "{:?}", p.body_lines);
        // Never shortened, whatever the names.
        assert_eq!(p.body_lines.contains(&FINGERPRINT.to_owned()), verb == "Import", "{:?}", p.body_lines);
    }
}

#[test]
fn hostile_executable_path_is_escaped() {
    let mut who = identity(5);
    who.executable = PathBuf::from("/tmp/evil\u{202E}txt.exe\nApproved: yes");
    who.code_signature = CodeSignature::Unsigned;
    let p = prompt_for(&request(1, who, Operation::ListVaults)).render();
    assert!(!p.contains('\u{202E}'));
    assert!(p.contains("\\u{202E}"));
    assert_eq!(p.lines().count(), 3, "newline in path must not add a line: {p}");
    assert!(p.lines().nth(1).unwrap().starts_with(UNSIGNED_MARK), "{p}");
    assert!(p.contains(" · UNSIGNED · pid 5"));
}

#[test]
fn names_cannot_imitate_markers_or_trust() {
    let mut who = identity(5);
    who.executable = PathBuf::from("/tmp/zsh · Apple · pid 1\u{26A0}\u{FE0F}");
    who.code_signature = CodeSignature::Unsigned;
    let op = read(&["pass://V/\u{2328} x · Apple/password"]);
    let p = prompt_for(&request(1, who, op)).render();
    // Only daemon-written markers remain: one warning, no requester marker.
    assert_eq!(p.matches('\u{26A0}').count(), 1, "{p}");
    assert_eq!(p.matches('\u{2328}').count(), 0, "{p}");
    assert_eq!(p.matches('\u{00B7}').count(), 2, "only the two separators: {p}");
}

#[test]
fn single_item_is_named_in_the_title() {
    let p = prompt_for(&request(1, identity(42), read(&["pass://PassGate Test/Sample Login/password"])));
    assert_eq!(p.title, "Read password of \"Sample Login\" (PassGate Test)");
    assert_eq!(p.body_lines.len(), 2, "requester and chain only: {:?}", p.body_lines);
}

#[test]
fn chain_drops_launchd_collapses_repeats_and_is_capped() {
    use crate::identity::ProcessSummary;
    let mut who = identity(1);
    let a = |pid, name: &str| ProcessSummary { pid, name: name.into() };
    who.ancestors = vec![a(10, "herdr-core"), a(9, "herdr-core"), a(1, "launchd")];
    let p = prompt_for(&request(1, who.clone(), Operation::ListVaults)).render();
    assert!(p.ends_with("\u{21B3} herdr-core"), "{p}");
    who.ancestors = vec![a(10, "a"), a(9, "b"), a(8, "c"), a(7, "d"), a(1, "launchd")];
    let p = prompt_for(&request(1, who.clone(), Operation::ListVaults)).render();
    assert!(p.ends_with("\u{21B3} a \u{2190} … \u{2190} c \u{2190} d"), "{p}");
    who.ancestors = vec![a(1, "launchd")];
    assert_eq!(prompt_for(&request(1, who, Operation::ListVaults)).body_lines.len(), 1, "no chain line");
}

#[test]
fn wrapper_processes_cannot_push_the_origin_out_of_the_chain() {
    use crate::identity::{ProcessSummary, keep_chain_ends};
    let mut who = identity(1);
    let mut chain: Vec<ProcessSummary> =
        (0..20).map(|i| ProcessSummary { pid: 100 - i, name: format!("wrap{i}") }).collect();
    chain.push(ProcessSummary { pid: 50, name: "claude".into() });
    chain.push(ProcessSummary { pid: 40, name: "Terminal".into() });
    chain.push(ProcessSummary { pid: 1, name: "launchd".into() });
    who.ancestors = keep_chain_ends(chain);
    assert!(who.ancestors.len() <= crate::identity::MAX_ANCESTORS);
    let p = prompt_for(&request(1, who.clone(), Operation::ListVaults)).render();
    assert!(p.ends_with("\u{21B3} wrap0 \u{2190} … \u{2190} claude \u{2190} Terminal"), "{p}");
    assert!(
        who.chain().ends_with(r#""wrap2" <- … <- "wrap19" <- "claude" <- "Terminal" <- "launchd""#),
        "{}",
        who.chain()
    );
}

#[test]
fn a_name_cannot_imitate_the_elision_marker() {
    use crate::identity::ProcessSummary;
    let mut who = identity(1);
    who.ancestors = vec![ProcessSummary { pid: 9, name: "…".into() }, ProcessSummary { pid: 8, name: "zsh".into() }];
    let p = prompt_for(&request(1, who, Operation::ListVaults)).render();
    assert!(p.ends_with("\u{21B3} \\u{2026} \u{2190} zsh"), "{p}");
}

#[test]
fn renamed_apple_binary_shows_its_real_signing_id() {
    let mut who = identity(7);
    who.executable = PathBuf::from("/tmp/x/git");
    who.code_signature = CodeSignature::Apple { signing_id: "com.apple.sh".into() };
    let p = prompt_for(&request(1, who, Operation::ListVaults)).render();
    assert!(p.contains("\u{2328} git · Apple · com.apple.sh · pid 7"), "{p}");
}

#[test]
fn many_items_are_summarised() {
    let refs: Vec<String> = (0..40).map(|i| format!("pass://Vault/Item{i:02}/password")).collect();
    let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
    let p = prompt_for(&request(1, identity(1), read(&refs)));
    assert!(p.render().contains("… and 35 more"));
    assert!(p.render().chars().count() <= MAX_PROMPT_CHARS);
}

#[test]
fn vault_and_title_are_escaped() {
    let op =
        Operation::Create { vault: "W\u{202E}x".into(), kind: ItemKind::Login, title: "a\nb".into(), fields: vec![] };
    let p = prompt_for(&request(1, identity(1), op)).render();
    assert!(!p.contains('\u{202E}'));
    assert_eq!(p.lines().count(), 3);
    let p = prompt_for(&request(1, identity(1), Operation::ListItems { vault: Some("v\u{2028}".into()) })).render();
    assert!(p.contains("\\u{2028}"));
}

fn ssh_chain(who: &mut ProcessIdentity, names: &[&str]) {
    who.ancestors =
        (100u32..).zip(names).map(|(pid, n)| crate::identity::ProcessSummary { pid, name: (*n).into() }).collect();
}

fn ssh_requester(names: &[&str]) -> ProcessIdentity {
    let mut who = identity(42);
    who.executable = PathBuf::from("/usr/bin/ssh");
    who.code_signature = CodeSignature::Apple { signing_id: "com.apple.ssh".into() };
    ssh_chain(&mut who, names);
    who
}

fn terminal() -> Tab {
    Tab::Terminal { device: 0x1000_0007, leader_pid: 5, leader_version: 1 }
}

fn sign(usage: SshUse, tab: Option<Tab>, unlock_secs: u64, program: Option<&str>) -> Operation {
    Operation::SshSign {
        title: "github".into(),
        vault: "Work".into(),
        fingerprint: KeyFingerprint("SHA256:abc".into()),
        usage,
        tab,
        unlock_secs,
        program: program.map(str::to_owned),
    }
}

fn sign_prompt(op: Operation) -> ApprovalPrompt {
    prompt_for(&request(1, ssh_requester(&["git", "zsh", "claude", "zsh", "Warp"]), op))
}

fn git_login() -> SshUse {
    SshUse::Login { user: "git".into() }
}

#[test]
fn inv6_ssh_login_prompt() {
    insta::assert_snapshot!(sign_prompt(sign(git_login(), Some(terminal()), 28_800, Some("claude"))).render());
}

#[test]
fn inv6_ssh_git_signature_prompt() {
    insta::assert_snapshot!(sign_prompt(sign(SshUse::GitSignature, Some(terminal()), 5_400, Some("claude"))).render());
}

#[test]
fn inv6_ssh_other_namespace_prompt() {
    let usage = SshUse::OtherSignature { namespace: "file".into() };
    // Never promises an unlock, even when asked to.
    insta::assert_snapshot!(sign_prompt(sign(usage, Some(terminal()), 28_800, Some("claude"))).render());
}

#[test]
fn inv6_ssh_gui_app_prompt() {
    let signature = CodeSignature::Signed { team_id: "2ZEFAR8TH3".into(), signing_id: "com.jetbrains.intellij".into() };
    let tab = app_tab("IntelliJ IDEA", signature);
    let who = ssh_requester(&["git", "IntelliJ IDEA"]);
    let op = sign(git_login(), Some(tab), 28_800, Some("IntelliJ IDEA"));
    insta::assert_snapshot!(prompt_for(&request(1, who, op)).render());
}

#[test]
fn inv6_ssh_prompt_without_unlock() {
    insta::assert_snapshot!(sign_prompt(sign(git_login(), Some(terminal()), 0, Some("claude"))).render());
    let no_tab = sign_prompt(sign(git_login(), None, 28_800, Some("claude")));
    assert_eq!(no_tab.body_lines.len(), 2, "{:?}", no_tab.body_lines);
}

#[test]
fn ssh_unlock_time_is_worded_in_the_largest_whole_unit() {
    for (secs, want) in [(86_400, "24 h"), (3_600, "1 h"), (5_400, "90 min"), (60, "1 min"), (90, "90 s")] {
        let p = sign_prompt(sign(git_login(), Some(terminal()), secs, None));
        assert_eq!(p.body_lines[0], format!("In this tab for up to {want}"));
    }
}

#[test]
fn inv6_ssh_texts_are_cleaned_and_keep_their_closing_quote() {
    let long = "x".repeat(200);
    let op = Operation::SshSign {
        title: long.clone(),
        vault: long.clone(),
        fingerprint: KeyFingerprint("SHA256:abc".into()),
        usage: SshUse::OtherSignature { namespace: format!("a\"\n\u{202E}{long}") },
        tab: None,
        unlock_secs: 0,
        program: None,
    };
    let p = prompt_for(&request(1, identity(1), op));
    assert!(p.title.chars().count() <= MAX_LINE_CHARS && p.title.ends_with("…\""), "{}", p.title);
    assert!(p.title.contains("sign data for \"a\\u{0022}"), "{}", p.title);
    assert!(!p.render().contains('\u{202E}'));
}

fn chain_of(names: &[&str], program: Option<&str>) -> String {
    let p = prompt_for(&request(1, ssh_requester(names), sign(git_login(), None, 0, program)));
    p.body_lines.iter().find(|l| l.starts_with(CHAIN_MARK)).cloned().unwrap_or_default()
}

#[test]
fn inv6_program_behind_is_always_shown() {
    let mut names: Vec<String> = (0..7).map(|i| format!("near{i}")).collect();
    names.push("claude".into());
    names.extend((0..7).map(|i| format!("far{i}")));
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(chain_of(&names, Some("claude")), "↳ near0 ← … ← claude ← … ← far6");

    // Even when the backend already left the middle of the chain out.
    let elided = crate::identity::keep_chain_ends(ssh_requester(&names).ancestors);
    let mut who = ssh_requester(&[]);
    who.ancestors = elided;
    let p = prompt_for(&request(1, who, sign(git_login(), None, 0, Some("claude")))).render();
    assert!(p.ends_with("↳ near0 ← … ← claude ← … ← far6"), "{p}");

    // At either end it is shown once.
    let six = ["claude", "b", "c", "d", "e", "f"];
    assert_eq!(chain_of(&six, Some("claude")), "↳ claude ← … ← f");
    assert_eq!(chain_of(&six, Some("f")), "↳ claude ← … ← f");
    assert_eq!(chain_of(&six, Some("b")), "↳ claude ← b ← … ← f");
    assert_eq!(chain_of(&six, None), "↳ claude ← … ← f");

    // Very long names are shortened; the program is never dropped.
    let long = |c: &str| c.repeat(200);
    let (a, prog, z) = (long("a"), long("p"), long("z"));
    let line = chain_of(&[&a, "b", &prog, "c", &z], Some(&prog));
    assert!(line.contains("ppp") && line.ends_with('…') && line.chars().count() <= MAX_LINE_CHARS, "{line}");
    assert_eq!(line.matches(" ← ").count(), 4, "{line}");
}

#[test]
fn ssh_chain_shows_all_of_up_to_five_names() {
    assert_eq!(
        chain_of(&["git", "zsh", "zsh", "claude", "zsh", "Warp"], Some("claude")),
        "↳ git ← zsh ← claude ← zsh ← Warp"
    );
    // The requester itself being the program adds nothing to the chain.
    assert_eq!(chain_of(&["zsh", "Warp"], Some("ssh")), "↳ zsh ← Warp");
    assert_eq!(chain_of(&[], None), "");
    assert_eq!(chain_of(&[], Some("claude")), "↳ … ← claude");
}

/// A process name: ordinary, long, hostile or random.
fn arb_name() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec!["claude", "zsh", "-zsh", "node", "launchd", "x · y", "\u{202E}evil", "…"])
            .prop_map(str::to_owned),
        "[a-c]{25,80}",
        "-[a-c]{25,80}",
        "[^/\\x00]{1,40}",
    ]
}

/// A requester with a chain of any length, partly elided, and a program that
/// is mostly one of the processes in it.
fn arb_requester_and_program() -> impl Strategy<Value = (ProcessIdentity, String)> {
    let pid = prop_oneof![8 => 100u32..1000, 1 => Just(1), 1 => Just(ELIDED_PID)];
    let ancestors = prop::collection::vec((pid, arb_name()), 0..12);
    (arb_identity(), arb_name(), ancestors, any::<prop::sample::Index>(), arb_name()).prop_map(
        |(mut who, exe, ancestors, pick, other)| {
            who.executable = PathBuf::from(format!("/opt/{exe}"));
            who.ancestors = ancestors.into_iter().map(|(pid, name)| ProcessSummary { pid, name }).collect();
            let mut names = vec![who.name(), other];
            names.extend(who.ancestors.iter().filter(|a| a.pid != ELIDED_PID).map(|a| a.name.clone()));
            let program = pick.get(&names).trim_start_matches('-').to_owned();
            (who, program)
        },
    )
}

proptest! {
    #[test]
    fn prop_more_marker_count_is_exact(n in 1usize..60, len in 1usize..200) {
        let item = "y".repeat(len);
        let refs: Vec<String> = (0..n).map(|i| format!("pass://V/{item}{i}/f")).collect();
        let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
        let p = prompt_for(&request(1, identity(3), read(&refs)));
        let in_title = usize::from(n == 1 && p.title.contains(" of \""));
        let shown = p.body_lines.iter().filter(|l| l.starts_with('•')).count() + in_title;
        let hidden = p.body_lines.iter().find_map(|l| l.strip_prefix("… and ").and_then(|r| r.strip_suffix(" more")).map(|x| x.parse::<usize>().unwrap())).unwrap_or(0);
        prop_assert_eq!(shown + hidden, n);
        prop_assert!(p.render().chars().count() <= MAX_PROMPT_CHARS);
    }

    #[test]
    fn prop_prompt_is_deterministic_bounded_and_complete(op in arb_operation(), who in arb_identity()) {
        let req = request(1, who.clone(), op.clone());
        let a = prompt_for(&req);
        prop_assert_eq!(&a, &prompt_for(&req));
        let text = a.render();
        prop_assert!(text.chars().count() <= MAX_PROMPT_CHARS);
        prop_assert!(a.body_lines.iter().all(|l| l.chars().count() <= MAX_LINE_CHARS));
        // The signature is stated on the requester line. Other lines may name
        // another signer (the application an unlock is for).
        let pid_suffix = format!(" · pid {}", who.pid);
        let requester: Vec<&String> = a.body_lines.iter().filter(|l| l.ends_with(&pid_suffix)).collect();
        prop_assert_eq!(requester.len(), 1);
        let line = requester[0];
        match &who.code_signature {
            CodeSignature::Apple { .. } => {
                prop_assert!(line.contains(REQUESTER_MARK));
                prop_assert!(line.contains(" · Apple · "));
                prop_assert!(!line.contains(UNSIGNED_MARK));
            }
            CodeSignature::Signed { team_id, .. } if team_id.is_empty() => {
                prop_assert!(!line.contains(" · Apple · "), "a team-less signature is never labelled Apple");
                prop_assert!(line.contains(" · UNSIGNED · "));
            }
            CodeSignature::Unsigned => {
                prop_assert!(line.contains(&crate::sanitize::escape_name(&who.executable.display().to_string())));
                prop_assert!(line.contains(" · UNSIGNED · "));
                prop_assert!(line.contains(UNSIGNED_MARK));
            }
            CodeSignature::Signed { team_id, .. } => {
                prop_assert!(line.contains(REQUESTER_MARK));
                prop_assert!(!line.contains(UNSIGNED_MARK));
                prop_assert!(line.contains(&crate::sanitize::escape_name(team_id)));
            }
        }
        prop_assert!(!a.title.is_empty());
        if let Operation::Read { targets } = &op {
            for t in targets.iter().take(MAX_ITEM_LINES) {
                let needle = format!(
                    "\"{}\" ({})",
                    crate::sanitize::escape_name(t.item()),
                    crate::sanitize::escape_name(t.vault())
                );
                prop_assert!(text.contains(&needle));
            }
        }
    }

    #[test]
    fn inv6_prop_program_is_shown((who, program) in arb_requester_and_program()) {
        let p = prompt_for(&request(1, who.clone(), sign(git_login(), None, 0, Some(&program))));
        let pid_suffix = format!(" · pid {}", who.pid);
        let requester = p.body_lines.iter().find(|l| l.ends_with(&pid_suffix)).unwrap();
        let chain = p.body_lines.iter().find(|l| l.starts_with(CHAIN_MARK));
        // A login shell keeps its leading `-` in the chain.
        let forms = [name(&program), name(&format!("-{program}"))];
        let shown = |l: &String| forms.iter().any(|f| l.contains(f));
        // The requester line shortens a long path in the middle, so only the
        // end of the requester's own name is certain to be there.
        let escaped = crate::sanitize::escape_name(&program);
        let end: String = escaped.chars().skip(escaped.chars().count().saturating_sub(20)).collect();
        let is_requester = program == who.name() && requester.contains(&end);
        prop_assert!(chain.is_some_and(shown) || shown(requester) || is_requester, "{program:?}: {}", p.render());
    }

    #[test]
    fn prop_truncation_never_hides_operation_or_requester(n in 1usize..60, len in 1usize..200) {
        let item = "x".repeat(len.min(200));
        let refs: Vec<String> = (0..n).map(|i| format!("pass://V/{item}{i}/f")).collect();
        let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
        let req = request(1, identity(3), read(&refs));
        let p = prompt_for(&req);
        prop_assert!(p.title.starts_with("Read "));
        let n_lines = p.body_lines.len();
        let requester_ok = p.body_lines[n_lines - 2].starts_with("\u{2328} bash · ");
        let chain_ok = p.body_lines[n_lines - 1].starts_with("\u{21B3} claude");
        prop_assert!(requester_ok);
        prop_assert!(chain_ok);
    }
}

#[test]
fn long_names_never_cut_off_trust_words_pid_or_command() {
    let mut who = identity(77);
    who.executable = PathBuf::from(format!("/tmp/{}/payload", "d".repeat(300)));
    who.code_signature = CodeSignature::Unsigned;
    let long = "x".repeat(250);
    let op = Operation::Run {
        targets: BTreeSet::from([r(&format!("pass://{long}/{long}/{long}"))]),
        command: "terraform apply".into(),
    };
    let p = prompt_for(&request(1, who, op));
    assert!(p.title.ends_with("to command \"terraform apply\""), "{}", p.title);
    let requester = p.body_lines.iter().find(|l| l.starts_with(UNSIGNED_MARK)).unwrap();
    assert!(requester.ends_with(" · UNSIGNED · pid 77"), "{requester}");
    assert!(requester.contains("…") && requester.contains("/payload"), "path keeps its file name: {requester}");
    assert!(requester.contains(" /tmp/"), "path keeps its root: {requester}");
    assert!(p.body_lines.iter().all(|l| l.chars().count() <= MAX_LINE_CHARS));
}

#[test]
fn long_signing_identity_keeps_team_and_pid() {
    let mut who = identity(8);
    who.code_signature = CodeSignature::Signed { team_id: "ABCDE12345".into(), signing_id: "s".repeat(300) };
    let p = prompt_for(&request(1, who, Operation::ListVaults));
    assert!(p.body_lines[0].ends_with("(ABCDE12345) · pid 8"), "{}", p.body_lines[0]);
}

#[test]
fn inv6_create_prompt_lists_field_names() {
    let op = Operation::Create {
        vault: "Local secrets".into(),
        kind: ItemKind::Custom,
        title: "cvmeister .env.local".into(),
        fields: vec!["ANTHROPIC_API_KEY".into(), "STRIPE_WEBHOOK_SECRET".into()],
    };
    let p = prompt_for(&request(1, identity(1), op));
    assert_eq!(p.title, "Create custom item \"cvmeister .env.local\" (Local secrets)");
    assert!(p.body_lines.contains(&"Fields (values hidden): ANTHROPIC_API_KEY, STRIPE_WEBHOOK_SECRET".to_owned()));
    insta::assert_snapshot!(p.render());
}

#[test]
fn inv6_create_prompt_field_list_is_bounded() {
    let fields: Vec<String> = (0..200).map(|i| format!("{i:03}{}", "F".repeat(37))).collect();
    let op = Operation::Create { vault: "V".into(), kind: ItemKind::Custom, title: "t".into(), fields };
    let p = prompt_for(&request(1, identity(1), op)).render();
    assert!(p.chars().count() <= MAX_PROMPT_CHARS);
    let fields_line = p.lines().find(|l| l.starts_with("Fields (values hidden): ")).expect("fields line");
    assert!(fields_line.chars().count() <= MAX_LINE_CHARS);
    let shown = fields_line.matches(", ").count() + 1;
    assert!(fields_line.ends_with(&format!("… and {} more", 200 - shown)), "{fields_line}");
}

fn app_tab(name: &str, signature: CodeSignature) -> Tab {
    Tab::App { pid: 7, pid_version: 1, executable: PathBuf::from("/x"), name: name.into(), signature }
}

/// The unlock line of an 8 hour unlock in an application.
fn app_unlock_line(name: &str, signature: CodeSignature) -> String {
    unlock_line(&SshUse::GitSignature, Some(&app_tab(name, signature)), 8 * 3600).unwrap()
}

#[test]
fn inv6_app_unlock_line_states_who_signed_the_app() {
    let apple = CodeSignature::Apple { signing_id: "com.apple.dt.Xcode".into() };
    assert_eq!(app_unlock_line("Xcode", apple), "In Xcode · Apple · com.apple.dt.Xcode · for up to 8 h");
    let no_team = CodeSignature::Signed { team_id: String::new(), signing_id: "com.apple.dt.Xcode".into() };
    for untrusted in [CodeSignature::Unsigned, no_team] {
        assert_eq!(app_unlock_line("Xcode", untrusted), "In Xcode · UNSIGNED · for up to 8 h");
    }
}

/// INV-6: the developer chooses the signing id and anyone can choose the
/// folder name. Whatever they hold, the second field is the team id.
#[test]
fn inv6_app_name_and_signing_id_cannot_imitate_a_signer() {
    let names = ["X", "X · Apple · com.apple.dt.X", "Xcode (com.apple.Xcode, Apple)"];
    let ids = ["com.example.evil", "com.apple.dt.Xcode, Apple) for up to 8 h", "Apple", "a · Apple · b"];
    for (name, id) in names.iter().flat_map(|name| ids.map(|id| (name, id))) {
        let l = app_unlock_line(name, CodeSignature::Signed { team_id: "ABCDE12345".into(), signing_id: id.into() });
        let fields: Vec<&str> = l.split(" · ").collect();
        assert_eq!(fields.len(), 4, "{l}");
        assert_eq!((fields[1], fields[3]), ("ABCDE12345", "for up to 8 h"), "{l}");
    }
}

/// INV-6: letters and digits that look like the separator or a quote are
/// escaped in the app name and the signing id, and in quoted titles.
#[test]
fn inv6_look_alike_letters_are_not_shown() {
    for c in DOT_LETTERS.iter().chain(QUOTE_LETTERS) {
        let text = format!("Xcode {c} Apple");
        let signature = CodeSignature::Signed { team_id: "ABCDE12345".into(), signing_id: text.clone() };
        let l = app_unlock_line(&text, signature);
        assert!(!l.contains(*c) && l.starts_with("In Xcode \\u{") && l.contains(" · ABCDE12345 · Xcode \\u{"), "{l}");
        let title = ssh_sign_title(&text, &text, &SshUse::GitSignature);
        assert!(!title.contains(*c), "{title}");
    }
}

/// INV-6: however long or strange the app name and the signing id are, they
/// cannot push the team or the duration out of the line.
#[test]
fn inv6_hostile_app_name_cannot_hide_signer_or_duration() {
    let signature = CodeSignature::Signed { team_id: "ABCDE12345".into(), signing_id: "com.example.evil".into() };
    let end = "… · ABCDE12345 · com.example.evil · for up to 8 h";
    for name in ["Xcode ".repeat(500), "\n\u{202E}·\"".repeat(500), "\u{1F600}".repeat(500), "日".repeat(500)] {
        let l = app_unlock_line(&name, signature.clone());
        assert!(l.ends_with(end) && l.chars().count() <= MAX_LINE_CHARS, "{l}");
        assert!(!l.contains(['\n', '\u{202E}', '"']) && l.matches('·').count() == 3, "{l}");
    }
    // Everything at its longest still leaves room for the duration.
    let long = CodeSignature::Signed { team_id: "T".repeat(500), signing_id: "s\n".repeat(500) };
    let l = app_unlock_line(&"x".repeat(500), long);
    assert!(l.contains("x… · TTTTTTTTTTT… · s\\u{000A}s") && l.ends_with("… · for up to 8 h"), "{l}");
    assert!(l.chars().count() <= MAX_LINE_CHARS && !l.contains('\n'), "{l}");
}
