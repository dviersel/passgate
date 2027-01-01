// SPDX-License-Identifier: GPL-3.0-or-later
use std::path::PathBuf;
use std::time::Duration;

use proptest::prelude::*;

use super::*;
use crate::identity::CodeSignature;
use crate::test_support::*;

const T0: Timestamp = Timestamp(1_000);
const TTL: Duration = Duration::from_secs(60);

fn key(s: &str) -> KeyFingerprint {
    KeyFingerprint(s.into())
}

fn tty(device: u32) -> Tab {
    Tab::Terminal { device, leader_pid: 40, leader_version: 2 }
}

fn app(name: &str) -> Tab {
    app_signed(name, CodeSignature::Signed { team_id: "ABCDE12345".into(), signing_id: "com.example.x".into() })
}

fn app_signed(name: &str, signature: CodeSignature) -> Tab {
    let executable = PathBuf::from("/Applications/X.app/x");
    Tab::App { pid: 40, pid_version: 2, executable, name: name.into(), signature }
}

fn login() -> SshUse {
    SshUse::Login { user: "git".into() }
}

#[test]
fn inv4_unlock_serves_only_its_key_and_tab() {
    let mut set = SshUnlockSet::default();
    set.insert(key("SHA256:a"), tty(1), T0, TTL);
    assert!(set.covers(&key("SHA256:a"), Some(&tty(1)), &login(), T0));
    assert!(set.covers(&key("SHA256:a"), Some(&tty(1)), &SshUse::GitSignature, T0));
    assert!(!set.covers(&key("SHA256:b"), Some(&tty(1)), &login(), T0));
    assert!(!set.covers(&key("SHA256:a"), Some(&tty(2)), &login(), T0));
    let reused = Tab::Terminal { device: 1, leader_pid: 40, leader_version: 3 };
    assert!(!set.covers(&key("SHA256:a"), Some(&reused), &login(), T0));
    assert!(!set.covers(&key("SHA256:a"), Some(&app("X")), &login(), T0));
}

#[test]
fn inv4_unlock_does_not_pass_to_another_signature() {
    let mut set = SshUnlockSet::default();
    set.insert(key("SHA256:a"), app("X"), T0, TTL);
    assert!(set.covers(&key("SHA256:a"), Some(&app("X")), &login(), T0));
    let other = CodeSignature::Signed { team_id: "ZZZZZ12345".into(), signing_id: "com.example.x".into() };
    assert!(!set.covers(&key("SHA256:a"), Some(&app_signed("X", other)), &login(), T0));
}

#[test]
fn inv4_unlock_never_serves_other_namespaces_or_no_tab() {
    let mut set = SshUnlockSet::default();
    set.insert(key("SHA256:a"), tty(1), T0, TTL);
    let other = SshUse::OtherSignature { namespace: "file".into() };
    assert!(!other.may_unlock() && login().may_unlock() && SshUse::GitSignature.may_unlock());
    assert!(!set.covers(&key("SHA256:a"), Some(&tty(1)), &other, T0));
    assert!(!set.covers(&key("SHA256:a"), None, &login(), T0));
}

#[test]
fn inv4_unlock_expires_and_use_does_not_extend_it() {
    let mut set = SshUnlockSet::default();
    set.insert(key("SHA256:a"), tty(1), T0, TTL);
    let last = Timestamp(T0.plus(TTL).0 - 1);
    for now in [T0, Timestamp(30_000), last] {
        assert!(set.covers(&key("SHA256:a"), Some(&tty(1)), &login(), now));
    }
    assert!(!set.covers(&key("SHA256:a"), Some(&tty(1)), &login(), T0.plus(TTL)));
}

#[test]
fn insert_replaces_the_same_key_and_tab() {
    let mut set = SshUnlockSet::default();
    set.insert(key("SHA256:a"), tty(1), T0, Duration::from_secs(600));
    set.insert(key("SHA256:a"), tty(1), T0, TTL);
    assert!(!set.covers(&key("SHA256:a"), Some(&tty(1)), &login(), T0.plus(TTL)));
    assert_eq!(set.retain(T0.plus(TTL), |_| true), 1);
}

#[test]
fn retain_drops_dead_tabs() {
    let mut set = SshUnlockSet::default();
    set.insert(key("SHA256:a"), tty(1), T0, TTL);
    set.insert(key("SHA256:a"), tty(2), T0, TTL);
    set.insert(key("SHA256:b"), tty(2), T0, TTL);
    assert_eq!(set.retain(T0, |t| *t != tty(2)), 2);
    assert!(set.holds(&key("SHA256:a")) && !set.holds(&key("SHA256:b")));
    assert_eq!(set.retain(T0.plus(TTL), |_| true), 1);
    assert!(!set.holds(&key("SHA256:a")));
}

#[test]
fn remove_key_and_clear() {
    let mut set = SshUnlockSet::default();
    set.insert(key("SHA256:a"), tty(1), T0, TTL);
    set.insert(key("SHA256:a"), tty(2), T0, TTL);
    set.insert(key("SHA256:b"), tty(1), T0, TTL);
    set.remove_key(&key("SHA256:a"));
    assert!(!set.holds(&key("SHA256:a")) && set.holds(&key("SHA256:b")));
    set.clear();
    assert!(!set.holds(&key("SHA256:b")));
}

#[test]
fn zero_ttl_creates_nothing() {
    let mut set = SshUnlockSet::default();
    set.insert(key("SHA256:a"), tty(1), T0, Duration::ZERO);
    assert!(!set.holds(&key("SHA256:a")));
    assert!(!set.covers(&key("SHA256:a"), Some(&tty(1)), &login(), T0));
}

#[test]
fn limiter_keys_are_per_tab_and_never_a_real_requester() {
    let tabs = [
        tty(1),
        tty(2),
        app("X"),
        app("Y"),
        app_signed("X", CodeSignature::Signed { team_id: "ABCDE12345".into(), signing_id: "com.example.y".into() }),
        app_signed("X", CodeSignature::Signed { team_id: "ZZZZZ12345".into(), signing_id: "com.example.x".into() }),
        app_signed("X", CodeSignature::Apple { signing_id: "com.example.x".into() }),
        app_signed("X", CodeSignature::Unsigned),
    ];
    let mut keys: Vec<_> = tabs.iter().map(|t| Tab::limiter_key(Some(t))).collect();
    keys.push(Tab::limiter_key(None));
    assert_eq!(keys.last().unwrap().pid, 0);
    assert_eq!(Tab::limiter_key(None), Tab::limiter_key(None));
    assert_eq!(Tab::limiter_key(Some(&tty(1))), keys[0]);
    for (i, a) in keys.iter().enumerate() {
        // No OS path holds a NUL byte, so no real process can have this key.
        assert!(a.executable.as_os_str().as_encoded_bytes().contains(&0), "{a:?}");
        assert!(keys.iter().skip(i + 1).all(|b| a != b), "{a:?}");
    }
    assert_ne!(keys[2], identity(40).requester_key());
}

#[test]
fn program_behind_skips_shells_and_git() {
    let behind = |names: &[&'static str]| program_behind(names.iter().copied());
    assert_eq!(behind(&["git", "zsh", "claude", "zsh", "Warp"]), Some("claude"));
    assert_eq!(behind(&["zsh", "login"]), None);
    assert_eq!(behind(&[]), None);
    let skipped = [
        "sh",
        "bash",
        "zsh",
        "fish",
        "dash",
        "tcsh",
        "csh",
        "ksh",
        "login",
        "git",
        "ssh",
        "ssh-keygen",
        "ssh-add",
        "pgate",
        "pgate-ssh-sign",
        "git-remote-https",
        "-zsh",
        "-bash",
    ];
    assert_eq!(behind(&skipped), None);
    assert_eq!(behind(&["-zsh", "-tool"]), Some("tool"));
    assert_eq!(behind(&["gitui"]), Some("gitui"));
}

fn arb_tab() -> impl Strategy<Value = Tab> {
    prop_oneof![(1u32..3).prop_map(tty), prop_oneof![Just("X"), Just("Y")].prop_map(app)]
}

fn arb_use() -> impl Strategy<Value = SshUse> {
    prop_oneof![Just(login()), Just(SshUse::GitSignature), Just(SshUse::OtherSignature { namespace: "file".into() }),]
}

proptest! {
    #[test]
    fn prop_unlock_never_widens(
        inserts in proptest::collection::vec(("[ab]", arb_tab(), 0u64..100_000, 0u64..100), 0..8),
        asked in "[ab]",
        tab in proptest::option::of(arb_tab()),
        usage in arb_use(),
        now in 0u64..200_000,
    ) {
        let mut set = SshUnlockSet::default();
        for (k, t, at, ttl) in &inserts {
            set.insert(key(k), t.clone(), Timestamp(*at), Duration::from_secs(*ttl));
        }
        if set.covers(&key(&asked), tab.as_ref(), &usage, Timestamp(now)) {
            let tab = tab.expect("no tab is never covered");
            prop_assert!(usage.may_unlock());
            // The newest effective insert for this key and tab is still live.
            let newest = inserts.iter().rev().find(|(k, t, _, ttl)| *k == asked && *t == tab && *ttl > 0);
            let (_, _, at, ttl) = newest.expect("covered without an insert");
            prop_assert!(now < at + ttl * 1_000);
        }
    }
}
