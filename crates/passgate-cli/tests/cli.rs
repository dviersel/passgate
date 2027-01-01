// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(missing_docs, clippy::doc_markdown, clippy::unused_async)]
//! CLI tests: the real `pgate` binary against an in-process daemon with the
//! fake backend, FakeVault and real (process table) peer identification.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use assert_cmd::Command;
use passgate_backend_api::{KeyCell, KeyGuard};
use passgate_backend_fake::{FakeBackend, FakePeerIdentifier, FakeSession};
use passgate_daemon::clock::SystemClock;
use passgate_daemon::policy_store::PolicyStore;
use passgate_daemon::{Components, Daemon};
use passgate_domain::Policy;
use passgate_testkit::canary::{AWS_SECRET, CUSTOM_TOKEN, GITHUB_PASSWORD, NOTE_TEXT, assert_no_canary};
use predicates::prelude::*;

struct Env {
    dir: tempfile::TempDir,
    socket: PathBuf,
    _rt: tokio::runtime::Runtime,
}

impl Env {
    fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let backend = FakeBackend::new(&dir.path().join("fake")).unwrap();
        let key = backend.enroll().unwrap();
        PolicyStore::new(dir.path()).commit(&backend, &key, &Policy::default()).unwrap();
        let key_cell = KeyCell::new();
        let c = Components {
            approval: Arc::new(backend.clone()),
            keys: Arc::new(backend),
            peers: Arc::new(FakePeerIdentifier::system()),
            vault: Arc::new(passgate_testkit::FakeVault::seeded(key_cell.clone())),
            key_cell,
            clock: Arc::new(SystemClock::default()),
            sound: Arc::new(passgate_daemon::NoSound),
            session: Arc::new(FakeSession::default()),
        };
        let daemon = Arc::new(Daemon::new(c, dir.path(), true).unwrap());
        let socket = dir.path().join("pgated.sock");
        let s2 = socket.clone();
        rt.block_on(async move {
            let listener = tokio::net::UnixListener::bind(&s2).unwrap();
            tokio::spawn(Arc::clone(&daemon).serve(listener));
            let agent = tokio::net::UnixListener::bind(s2.with_file_name("agent.sock")).unwrap();
            tokio::spawn(daemon.serve_agent(agent));
        });
        Self { dir, socket, _rt: rt }
    }

    fn user(&self, action: &str) {
        std::fs::write(self.dir.path().join("fake/fake-approval"), action).unwrap();
    }

    fn pgate(&self) -> Command {
        let mut c = Command::cargo_bin("pgate").unwrap();
        c.env("PASSGATE_SOCKET", &self.socket).env_remove("PASSGATE_FAKE_DAEMON_VERIFY");
        c
    }

    fn path(&self, p: &str) -> PathBuf {
        self.dir.path().join(p)
    }

    fn prompt_count(&self) -> usize {
        std::fs::read_to_string(self.path("fake/fake-prompts.log")).unwrap_or_default().matches("---").count()
    }

    /// `pgate env import` with the test-only checklist that keeps the pre-ticked rows.
    fn env_import(&self, file: &Path) -> Command {
        let mut c = self.pgate();
        c.env("PGATE_TEST_ENV_IMPORT_SELECT", "preselected").args(["env", "import", "--vault", "Work"]).arg(file);
        c
    }

    /// `<tmp>/proj/.env` with `content`; the default item title is `proj .env`.
    fn env_file(&self, content: &str) -> PathBuf {
        std::fs::create_dir_all(self.path("proj")).unwrap();
        let f = self.path("proj/.env");
        std::fs::write(&f, content).unwrap();
        f
    }
}

fn backup_of(file: &Path) -> PathBuf {
    let mut name = file.file_name().unwrap().to_owned();
    name.push(".pgate-backup");
    file.with_file_name(name)
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn status_needs_no_approval() {
    let e = Env::start();
    e.pgate().arg("status").assert().success().stdout(predicate::str::contains("logged in     true"));
    let out = e.pgate().args(["status", "--json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["policy"]["grant_ttl_secs"], 60);
    assert_eq!(v["logged_in"], true);
}

#[test]
fn get_prints_value_after_approval_only() {
    let e = Env::start();
    e.user("cancel");
    e.pgate()
        .args(["get", "pass://Test/Github/password"])
        .assert()
        .code(3)
        .stdout("")
        .stderr(predicate::str::contains("not approved"));
    e.user("approve");
    e.pgate().args(["get", "pass://Test/Github/password"]).assert().success().stdout(GITHUB_PASSWORD);
    e.pgate()
        .args(["get", "--newline", "pass://Test/Github/password"])
        .assert()
        .success()
        .stdout(format!("{GITHUB_PASSWORD}\n"));
}

#[test]
fn grant_is_shared_by_calls_from_the_same_parent() {
    let e = Env::start();
    e.user("approve");
    e.pgate().args(["get", "pass://Test/Github/password"]).assert().success();
    e.user("cancel");
    // Same parent (this test process): served from the grant.
    e.pgate().args(["get", "pass://Test/Github/password"]).assert().success().stdout(GITHUB_PASSWORD);
    // Through an intermediate shell, the requester is that shell: denied.
    let bin = assert_cmd::cargo::cargo_bin("pgate");
    let cmd = format!("{} get pass://Test/Github/password; echo done", bin.display());
    let out =
        std::process::Command::new("/bin/sh").arg("-c").arg(cmd).env("PASSGATE_SOCKET", &e.socket).output().unwrap();
    assert!(!String::from_utf8_lossy(&out.stdout).contains(GITHUB_PASSWORD));
}

#[test]
fn completions_need_no_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let pgate = || {
        let mut c = Command::cargo_bin("pgate").unwrap();
        c.env("PASSGATE_SOCKET", dir.path().join("missing.sock"));
        c
    };
    for (shell, marker) in [("zsh", "#compdef pgate"), ("bash", "_pgate()"), ("fish", "complete -c pgate")] {
        pgate()
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains(marker).and(predicate::str::contains("inject")));
    }
    pgate().args(["completions", "nope"]).assert().code(2);
}

#[test]
fn exit_codes() {
    let e = Env::start();
    e.user("approve");
    e.pgate().args(["get", "pass://Test/Nope/password"]).assert().code(6);
    e.pgate()
        .args(["get", "pass://Test/Github"])
        .assert()
        .code(8)
        .stderr(predicate::str::contains("must name a field"));
    e.pgate().args(["get", "not-a-ref"]).assert().code(8);
    e.pgate().arg("bogus").assert().code(2);
    e.pgate().env("PASSGATE_SOCKET", e.path("missing.sock")).arg("status").assert().code(4);
}

#[test]
fn inv8_refuses_unverified_daemon() {
    let e = Env::start();
    e.user("approve");
    e.pgate()
        .env("PASSGATE_FAKE_DAEMON_VERIFY", "fail")
        .args(["get", "pass://Test/Github/password"])
        .assert()
        .code(5)
        .stdout("")
        .stderr(predicate::str::contains("refusing to talk to the daemon"));
    let prompts = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap_or_default();
    assert!(prompts.is_empty(), "request never sent");
}

#[test]
fn item_view_masks_unless_reveal() {
    let e = Env::start();
    e.user("approve");
    let out = e.pgate().args(["item", "view", "pass://Test/Github"]).assert().success().get_output().stdout.clone();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("username: octocat") && text.contains("password: ********"));
    assert_no_canary("masked item view", &text);
    e.pgate()
        .args(["item", "view", "pass://Test/Github", "--fields", "password", "--reveal", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains(GITHUB_PASSWORD));
}

#[test]
fn lists() {
    let e = Env::start();
    e.user("approve");
    e.pgate().args(["vault", "list"]).assert().success().stdout("Test\nWork\n");
    let out = e.pgate().args(["item", "list", "--vault", "Work", "--json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["title"], "AWS");
}

#[test]
fn run_injects_env_with_one_approval() {
    let e = Env::start();
    e.user("approve");
    let envf = e.path("app.env");
    std::fs::write(&envf, "AWS=pass://Work/AWS/password\nPLAIN=hello\n").unwrap();
    let out = e
        .pgate()
        .env("GH", "pass://Test/Github/password")
        .args(["run", "--env-file"])
        .arg(&envf)
        .args(["--", "/bin/sh", "-c", "echo \"$GH|$AWS|$PLAIN\""])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), format!("{GITHUB_PASSWORD}|{AWS_SECRET}|hello\n"));
    let prompts = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap();
    assert_eq!(prompts.matches("---").count(), 1, "one approval for all refs");
    assert!(prompts.contains("command \"sh\"") && prompts.contains("\"AWS\"") && prompts.contains("\"Github\""));
    assert_no_canary("stderr", &String::from_utf8_lossy(&out.stderr));
}

/// direnv exports the references of `.env`; an env file given to `run` must
/// still win, and the overridden references must not be asked for.
#[test]
fn run_env_file_literal_overrides_inherited_reference() {
    let e = Env::start();
    e.user("deny");
    let envf = e.env_file("KEY=local\n");
    e.pgate()
        .env("KEY", "pass://Test/Github/password")
        .args(["run", "--env-file"])
        .arg(&envf)
        .args(["--", "/bin/sh", "-c", "echo \"$KEY\""])
        .assert()
        .success()
        .stdout("local\n");
}

#[test]
fn run_resolves_only_the_last_reference_for_a_name() {
    let e = Env::start();
    e.user("approve");
    let envf = e.env_file("KEY=pass://Work/AWS/password\n");
    e.pgate()
        .env("KEY", "pass://Test/Github/password")
        .args(["run", "--env-file"])
        .arg(&envf)
        .args(["--", "/bin/sh", "-c", "echo \"$KEY\""])
        .assert()
        .success()
        .stdout(format!("{AWS_SECRET}\n"));
    let prompts = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap();
    assert!(prompts.contains("\"AWS\"") && !prompts.contains("\"Github\""), "{prompts}");
}

#[test]
fn inject_writes_0600_and_refuses_overwrite() {
    let e = Env::start();
    e.user("approve");
    let tpl = e.path("t.tpl");
    let out = e.path("out.cfg");
    std::fs::write(&tpl, "user={{ pass://Test/Github/username }}\npw={{pass://Test/Github/password}}\n").unwrap();
    e.pgate().args(["inject", "-i"]).arg(&tpl).arg("-o").arg(&out).assert().success();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), format!("user=octocat\npw={GITHUB_PASSWORD}\n"));
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    e.pgate()
        .args(["inject", "-i"])
        .arg(&tpl)
        .arg("-o")
        .arg(&out)
        .assert()
        .code(8)
        .stderr(predicate::str::contains("--force"));
    std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o644)).unwrap();
    e.pgate().args(["inject", "--force", "-i"]).arg(&tpl).arg("-o").arg(&out).assert().success();
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn writes_take_values_from_stdin_only() {
    let e = Env::start();
    e.user("approve");
    e.pgate()
        .args(["item", "create", "--vault", "Work", "--title", "DB", "--username", "admin", "--password-stdin"])
        .write_stdin("from-stdin\n")
        .assert()
        .success();
    e.pgate().args(["get", "pass://Work/DB/password"]).assert().success().stdout("from-stdin");
    e.pgate()
        .args(["item", "edit", "pass://Work/DB", "--set", "password=literal"])
        .assert()
        .code(8)
        .stderr(predicate::str::contains("never accepted as arguments"));
    e.pgate()
        .args(["item", "edit", "pass://Work/DB", "--set", "password=-"])
        .write_stdin("changed\n")
        .assert()
        .success();
    e.pgate().args(["item", "delete", "pass://Work/DB"]).assert().success();
    e.pgate().args(["get", "pass://Work/DB/password"]).assert().code(6);
}

#[test]
fn item_create_custom_with_note_from_stdin() {
    let e = Env::start();
    e.user("approve");
    e.pgate()
        .args(["item", "create", "--vault", "Work", "--type", "custom", "--title", "X", "--password-stdin"])
        .write_stdin("hello\n")
        .assert()
        .success();
    let list = e.pgate().args(["item", "list", "--vault", "Work", "--json"]).output().unwrap();
    let items: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let x = items.as_array().unwrap().iter().find(|i| i["title"] == "X").expect("custom item listed");
    assert_eq!(x["type"], "custom");
    let view = e.pgate().args(["item", "view", "pass://Work/X", "--json"]).output().unwrap();
    let fields: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    let names: Vec<&str> = fields.as_array().unwrap().iter().map(|f| f["name"].as_str().unwrap()).collect();
    assert!(!names.contains(&"password"), "custom item has no password field: {names:?}");
    assert!(names.contains(&"note"));
}

#[test]
fn item_create_custom_rejects_username() {
    let e = Env::start();
    e.user("approve");
    e.pgate()
        .args(["item", "create", "--vault", "Work", "--type", "custom", "--title", "Y", "--username", "u"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("username"));
}

#[test]
fn policy_prompt_sound_settings() {
    let e = Env::start();
    e.pgate()
        .args(["policy", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prompt-sound         off"))
        .stdout(predicate::str::contains("prompt-sound-repeat  once"));
    let bad = e.pgate().args(["policy", "set", "prompt-sound", "nope"]).assert().code(8);
    let err = String::from_utf8(bad.get_output().stderr.clone()).unwrap();
    assert!(err.contains("Glass") && err.contains("Basso") && err.contains("off"), "{err}");
    e.pgate().args(["policy", "set", "prompt-sound-repeat", "3"]).assert().code(8);
    e.user("approve");
    e.pgate()
        .args(["policy", "set", "prompt-sound", "glass"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prompt-sound         Glass"));
    e.user("approve");
    e.pgate()
        .args(["policy", "set", "prompt-sound-repeat", "15"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prompt-sound-repeat  every 15 s"));
}

#[test]
fn policy_and_audit() {
    let e = Env::start();
    e.pgate().args(["policy", "show"]).assert().success().stdout(predicate::str::contains("grant-ttl            60 s"));
    e.user("cancel");
    e.pgate().args(["policy", "set", "grant-ttl", "120"]).assert().code(3);
    e.user("approve");
    e.pgate().args(["policy", "set", "grant-ttl", "120"]).assert().success().stdout(predicate::str::contains("120 s"));
    let before = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap().matches("---").count();
    e.pgate().args(["policy", "set", "grant-ttl", "301"]).assert().code(8);
    let after = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap().matches("---").count();
    assert_eq!(before, after, "invalid values are rejected before prompting");
    e.pgate().args(["policy", "set", "nope", "1"]).assert().code(8);
    let out = e.pgate().args(["audit", "tail", "-n", "3"]).assert().success().get_output().stdout.clone();
    assert!(String::from_utf8(out).unwrap().contains("change the security policy"));
}

#[allow(dead_code)]
fn unused(_: &Path) {}

/// Slice 4 acceptance: a loop script needs one Touch ID per item.
#[test]
fn loop_script_needs_one_approval_per_item() {
    let e = Env::start();
    e.user("approve");
    let bin = assert_cmd::cargo::cargo_bin("pgate");
    let b = bin.display();
    let script = format!(
        "for i in 1 2 3 4 5; do {b} get pass://Test/Github/password >/dev/null || exit 9; \
         {b} get pass://Work/AWS/password >/dev/null || exit 9; done"
    );
    let out =
        std::process::Command::new("/bin/sh").arg("-c").arg(script).env("PASSGATE_SOCKET", &e.socket).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let log = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap_or_default();
    assert_eq!(log.matches(" · pid ").count(), 2, "one prompt per item for 10 reads:\n{log}");
}

#[test]
fn env_import_refuses_without_terminal() {
    let e = Env::start();
    e.user("approve");
    let src = "API_KEY=dummyvalue123\n";
    let f = e.env_file(src);
    e.pgate()
        .args(["env", "import", "--vault", "Work"])
        .arg(&f)
        .assert()
        .code(2)
        .stdout("")
        .stderr(predicate::str::contains("interactive terminal"));
    assert_eq!(std::fs::read_to_string(&f).unwrap(), src);
    assert!(!backup_of(&f).exists());
    assert_eq!(e.prompt_count(), 0);
}

/// INV-6, INV-9: values move into one item with one prompt; no value is printed.
#[test]
fn inv9_env_import_moves_preselected_values() {
    let e = Env::start();
    e.user("approve");
    let src = format!(
        "API_KEY=dummyvalue123\nPORT=3000\n# c\nNEXT_PUBLIC_X=y\nexport SECRET_TOKEN='{CUSTOM_TOKEN}'\n\
         DESCRIPTION={NOTE_TEXT}\nAMBIG_KEY=abc # x\nDUP_KEY=first\nDUP_KEY=second-dummy\nREF=pass://Work/AWS/password\n"
    );
    let f = e.env_file(&src);
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = e.env_import(&f).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(stdout, "");
    assert_no_canary("env import stderr", &stderr);
    assert!(!stderr.contains("dummyvalue123") && !stderr.contains("second-dummy"), "{stderr}");
    assert!(stderr.contains("line 7: AMBIG_KEY") && stderr.contains("ambiguous"), "{stderr}");
    assert!(stderr.contains("line 8: DUP_KEY") && stderr.contains("earlier assignment left as is"), "{stderr}");
    assert!(stderr.contains("Moved 4 values to pass://Work/proj .env"), "{stderr}");
    assert!(stderr.contains("[ ] PORT  len 4  number") && stderr.contains("[x] API_KEY  len 13  text"), "{stderr}");
    assert!(stderr.contains("0600") && stderr.contains("Backup:"), "{stderr}");

    let want = "API_KEY=\"pass://Work/proj .env/API_KEY\"\nPORT=3000\n# c\nNEXT_PUBLIC_X=y\n\
         export SECRET_TOKEN=\"pass://Work/proj .env/SECRET_TOKEN\"\n\
         DESCRIPTION=\"pass://Work/proj .env/DESCRIPTION\"\nAMBIG_KEY=abc # x\n\
         DUP_KEY=first\nDUP_KEY=\"pass://Work/proj .env/DUP_KEY\"\nREF=pass://Work/AWS/password\n";
    assert_eq!(std::fs::read_to_string(&f).unwrap(), want);
    assert_eq!(mode(&f), 0o600);
    let backup = backup_of(&f);
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), src);
    assert_eq!(mode(&backup), 0o600);

    assert_eq!(e.prompt_count(), 1, "one prompt for the whole file");
    let prompts = std::fs::read_to_string(e.path("fake/fake-prompts.log")).unwrap();
    assert!(prompts.contains("API_KEY") && prompts.contains("SECRET_TOKEN"), "{prompts}");
    assert_no_canary("prompt", &prompts);
    assert!(!prompts.contains("dummyvalue123"), "{prompts}");

    let out = e
        .pgate()
        .args(["run", "--env-file"])
        .arg(&f)
        .args(["--", "/bin/sh", "-c"])
        .arg(format!(
            "test \"$API_KEY\" = dummyvalue123 && test \"$SECRET_TOKEN\" = {CUSTOM_TOKEN} \
             && test \"$DESCRIPTION\" = {NOTE_TEXT} && test \"$DUP_KEY\" = second-dummy && test \"$PORT\" = 3000"
        ))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn env_import_denied_leaves_file_untouched() {
    let e = Env::start();
    e.user("cancel");
    let src = "API_KEY=dummyvalue123\n";
    let f = e.env_file(src);
    e.env_import(&f).assert().code(3).stdout("");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), src);
    assert!(!backup_of(&f).exists());
}

#[test]
fn env_import_existing_title_refused() {
    let e = Env::start();
    e.user("approve");
    e.pgate()
        .args(["item", "create", "--vault", "Work", "--type", "custom", "--title", "proj .env"])
        .assert()
        .success();
    let src = "API_KEY=dummyvalue123\n";
    let f = e.env_file(src);
    e.env_import(&f).assert().failure().stdout("").stderr(predicate::str::contains("already exists"));
    assert_eq!(std::fs::read_to_string(&f).unwrap(), src);
    assert!(!backup_of(&f).exists());
}

#[test]
fn env_import_refuses_more_than_200() {
    let e = Env::start();
    e.user("approve");
    let src = (0..201).map(|n| format!("KEY_{n}=dummy-value-{n}")).collect::<Vec<_>>().join("\n");
    let f = e.env_file(&src);
    e.env_import(&f).assert().failure().stderr(predicate::str::contains("200"));
    assert_eq!(e.prompt_count(), 0, "refused before the prompt");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), src);
    assert!(!backup_of(&f).exists());
}

#[test]
fn env_import_rerun_offers_nothing_new() {
    let e = Env::start();
    e.user("approve");
    let f = e.env_file("API_KEY=dummyvalue123\n# c\nEMPTY=\n");
    e.env_import(&f).assert().success();
    std::fs::remove_file(backup_of(&f)).unwrap();
    let after_first = std::fs::read_to_string(&f).unwrap();
    e.env_import(&f).assert().success().stderr(predicate::str::contains("nothing to import"));
    assert_eq!(std::fs::read_to_string(&f).unwrap(), after_first);
    assert!(!backup_of(&f).exists());
    assert_eq!(e.prompt_count(), 1);
}

#[test]
fn env_import_as_login_stores_hidden_fields_and_no_note() {
    let e = Env::start();
    e.user("approve");
    let f = e.env_file("API_KEY=dummyvalue123\n");
    e.env_import(&f).args(["--type", "login"]).assert().success().stdout("");
    let list = e.pgate().args(["item", "list", "--vault", "Work", "--json"]).output().unwrap();
    let items: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let item = items.as_array().unwrap().iter().find(|i| i["title"] == "proj .env").expect("item listed");
    assert_eq!(item["type"], "login");
    let view = e.pgate().args(["item", "view", "pass://Work/proj .env", "--json"]).output().unwrap();
    let fields: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    let fields = fields.as_array().unwrap();
    let key = fields.iter().find(|f| f["name"] == "API_KEY").expect("API_KEY field");
    assert_eq!(key["secret"], true);
    assert!(fields.iter().all(|f| f["name"] != "note"), "no note: {fields:?}");
}

#[test]
fn env_import_skips_keys_that_differ_only_in_case() {
    let e = Env::start();
    e.user("approve");
    let f = e.env_file("api_key=dummyvalue123\nAPI_KEY=dummyvalue456\n");
    let out = e.env_import(&f).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("line 2: API_KEY clashes with line 1"), "{stderr}");
    assert!(!stderr.contains("duplicate field name"), "{stderr}");
    assert!(stderr.contains("Moved 1 value to"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(&f).unwrap(),
        "api_key=\"pass://Work/proj .env/api_key\"\nAPI_KEY=dummyvalue456\n"
    );
}

#[test]
fn env_import_refuses_existing_backup_before_the_checklist() {
    let e = Env::start();
    e.user("approve");
    let src = "API_KEY=dummyvalue123\n";
    let f = e.env_file(src);
    std::fs::write(backup_of(&f), "old").unwrap();
    let out = e.env_import(&f).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("already exists"), "{stderr}");
    assert!(!stderr.contains("Import from"), "no checklist: {stderr}");
    assert_eq!(e.prompt_count(), 0);
    assert_eq!(std::fs::read_to_string(&f).unwrap(), src);
    assert_eq!(std::fs::read_to_string(backup_of(&f)).unwrap(), "old");
}

/// Runs `pgate ssh ...` and returns (stdout, stderr).
fn ssh(e: &Env, args: &[&str], stdin: &str) -> (String, String) {
    let out = e.pgate().arg("ssh").args(args).write_stdin(stdin).assert().success().get_output().clone();
    (String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn ssh_create_prints_only_the_public_key_on_stdout() {
    let e = Env::start();
    e.user("approve");
    let (out, err) = ssh(&e, &["create", "--vault", "Work", "--title", "GitHub (work)"], "");
    assert!(out.starts_with("ssh-ed25519 ") && out.ends_with(" GitHub (work)\n"), "{out:?}");
    assert_eq!(out.lines().count(), 1);
    for line in [
        "Save the public key as ~/.ssh/github-work.pub, then add this above any \"Host *\" in ~/.ssh/config:",
        "Host github.com",
        "  IdentityAgent \"~/Library/Application Support/Passgate/agent.sock\"",
        "  IdentityFile ~/.ssh/github-work.pub",
        "  IdentitiesOnly yes",
        "To sign git commits with this key:",
        "  git config --global gpg.format ssh",
        "  git config --global gpg.ssh.program /usr/local/bin/pgate-ssh-sign",
        "  git config --global user.signingkey ~/.ssh/github-work.pub",
    ] {
        assert!(err.lines().any(|l| l == line), "{line:?} not in {err}");
    }
}

#[test]
fn ssh_create_denied_prints_nothing_on_stdout() {
    let e = Env::start();
    e.user("cancel");
    e.pgate()
        .args(["ssh", "create", "--vault", "Work", "--title", "k"])
        .assert()
        .code(3)
        .stdout("")
        .stderr(predicate::str::contains("not approved").and(predicate::str::contains("IdentityFile").not()));
}

#[test]
fn ssh_import_reads_stdin_and_never_echoes_it() {
    let e = Env::start();
    e.user("approve");
    let (pem, public) = passgate_testkit::canary::ssh_key();
    let (out, err) = ssh(&e, &["import", "--vault", "Work", "--title", "k"], pem.expose());
    assert_eq!(out, format!("{public}\n"));
    assert_no_canary("stderr of ssh import", &err);
    // Refused input is not echoed either.
    let damaged = pem.expose().replace("-----END", "-----");
    e.pgate()
        .args(["ssh", "import", "--vault", "Work", "--title", "k2"])
        .write_stdin(damaged)
        .assert()
        .code(8)
        .stdout("")
        .stderr("pgate: not a valid OpenSSH key\n");
}

#[test]
fn ssh_import_refuses_before_the_daemon_is_asked() {
    let e = Env::start();
    e.user("approve");
    let import = |stdin: String| {
        let mut c = e.pgate();
        c.args(["ssh", "import", "--vault", "Work", "--title", "k"]).write_stdin(stdin);
        c.assert().stdout("")
    };
    for label in ["RSA PRIVATE KEY", "DSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY"] {
        import(format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n")).code(8).stderr(
            predicate::str::contains("not in OpenSSH format").and(predicate::str::contains("ssh-keygen -p -f <file>")),
        );
    }
    // Encrypted, and no terminal to type the passphrase on.
    let keygen = "/usr/bin/ssh-keygen";
    if std::path::Path::new(keygen).exists() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("key");
        let made = std::process::Command::new(keygen)
            .args(["-q", "-t", "ed25519", "-N", "correct horse", "-f"])
            .arg(&file)
            .status()
            .unwrap();
        assert!(made.success());
        import(std::fs::read_to_string(file).unwrap()).code(2).stderr(predicate::str::contains("passphrase"));
    } else {
        eprintln!("skipped in part: no {keygen} on this machine");
    }
    import("x".repeat(64 * 1024 + 1)).code(8).stderr(predicate::str::contains("larger than 64 KiB"));
    assert_eq!(e.prompt_count(), 0);
}

#[test]
fn ssh_create_rejects_type_pq() {
    let e = Env::start();
    e.user("approve");
    e.pgate().args(["ssh", "create", "--vault", "Work", "--title", "k", "--type", "pq"]).assert().code(2).stdout("");
    assert_eq!(e.prompt_count(), 0);
    ssh(&e, &["create", "--vault", "Work", "--title", "k", "--type", "ed25519"], "");
}

#[test]
fn ssh_list_add_remove_and_lock() {
    let e = Env::start();
    e.user("approve");
    let (public, _) = ssh(&e, &["create", "--vault", "Work", "--title", "k", "--comment", "me"], "");
    let (listed, _) = ssh(&e, &["list"], "");
    assert!(listed.starts_with("Work/k\tssh-ed25519\tSHA256:") && listed.ends_with("\tlocked\n"), "{listed:?}");
    let out = e.pgate().args(["ssh", "list", "--json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["public_key"], public.trim_end());
    assert_eq!((&v[0]["title"], &v[0]["vault"], &v[0]["unlocked_here"]), (&"k".into(), &"Work".into(), &false.into()));
    let (out, err) = ssh(&e, &["remove", "pass://Work/k"], "");
    assert!(out.is_empty() && err.contains("No longer offered"), "{out:?} {err:?}");
    assert_eq!(ssh(&e, &["list"], "").0, "");
    let (out, err) = ssh(&e, &["add", "pass://Work/k"], "");
    assert_eq!(out, public);
    assert!(err.contains("IdentityFile ~/.ssh/k.pub"), "{err}");
    e.user("cancel");
    assert_eq!(ssh(&e, &["lock"], "").0, "");
}

#[test]
fn policy_show_includes_ssh_unlock() {
    let e = Env::start();
    e.pgate()
        .args(["policy", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ssh-unlock           28800 s\n"));
    let out = e.pgate().args(["policy", "show", "--json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ssh_unlock_secs"], 28800);
}

#[test]
fn policy_set_ssh_unlock() {
    let e = Env::start();
    e.pgate().args(["policy", "set", "ssh-unlock", "8h"]).assert().code(8);
    e.pgate().args(["policy", "set", "ssh-unlock", "86401"]).assert().code(8);
    assert_eq!(e.prompt_count(), 0, "invalid values are rejected before prompting");
    e.user("approve");
    e.pgate()
        .args(["policy", "set", "ssh-unlock", "0"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ssh-unlock           0 s\n"));
    let unknown = e.pgate().args(["policy", "set", "nope", "1"]).assert().code(8);
    assert!(String::from_utf8_lossy(&unknown.get_output().stderr).contains("ssh-unlock"));
}

const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";

/// `pgate` under its second name, as the installed symlink gives it.
fn sign_helper(dir: &Path) -> PathBuf {
    let helper = dir.join("pgate-ssh-sign");
    std::os::unix::fs::symlink(assert_cmd::cargo::cargo_bin("pgate"), &helper).unwrap();
    helper
}

#[test]
fn git_commit_is_signed_through_the_helper() {
    let has_git = std::process::Command::new("git").arg("--version").output().is_ok_and(|o| o.status.success());
    if !has_git || !Path::new(SSH_KEYGEN).exists() {
        eprintln!("skipped: needs git and {SSH_KEYGEN}");
        return;
    }
    let e = Env::start();
    e.user("approve");
    let (public, _) = ssh(&e, &["create", "--vault", "Work", "--title", "git"], "");
    let helper = sign_helper(e.dir.path());
    std::fs::write(e.path("key.pub"), &public).unwrap();
    std::fs::write(e.path("allowed_signers"), format!("test@example.com {public}")).unwrap();
    let config = format!(
        "[user]\n\tname = Test\n\temail = test@example.com\n\tsigningkey = {}\n\
         [gpg]\n\tformat = ssh\n\
         [gpg \"ssh\"]\n\tprogram = {}\n\tallowedSignersFile = {}\n",
        e.path("key.pub").display(),
        helper.display(),
        e.path("allowed_signers").display(),
    );
    std::fs::write(e.path("gitconfig"), config).unwrap();
    std::fs::create_dir(e.path("repo")).unwrap();
    // A cleared environment: neither the user's git config nor their SSH
    // agent can take part.
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(e.path("repo"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", e.dir.path())
            .env("TMPDIR", e.dir.path())
            .env("GIT_CONFIG_GLOBAL", e.path("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("PASSGATE_AGENT_SOCKET", e.path("agent.sock"))
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "git {args:?}: {stderr}");
        stderr
    };
    git(&["init", "--quiet"]);
    let before = e.prompt_count();
    git(&["commit", "--quiet", "--allow-empty", "-S", "-m", "signed"]);
    let verified = git(&["verify-commit", "HEAD"]);
    assert!(verified.contains("Good \"git\" signature for test@example.com"), "{verified}");
    assert_eq!(e.prompt_count(), before + 1, "one prompt, for the signature");
}

#[test]
fn sign_helper_passes_arguments_streams_and_exit_code_through() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    if !Path::new(SSH_KEYGEN).exists() {
        eprintln!("skipped: no {SSH_KEYGEN} on this machine");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let helper = sign_helper(dir.path());
    let (_, public) = passgate_testkit::canary::ssh_key();
    // A file name that is not UTF-8 and does not exist, and a key on stdin.
    let missing = OsStr::from_bytes(b"no-such-\xff-file");
    let cases: [(&[&OsStr], &str); 2] =
        [(&["-l".as_ref(), "-f".as_ref(), missing], ""), (&["-l".as_ref(), "-f".as_ref(), "-".as_ref()], &public)];
    for (args, stdin) in cases {
        let run = |program: &Path| {
            let mut c = Command::from_std(std::process::Command::new(program));
            c.args(args).current_dir(dir.path()).env("HOME", dir.path()).write_stdin(stdin).output().unwrap()
        };
        let (ours, real) = (run(&helper), run(Path::new(SSH_KEYGEN)));
        assert_eq!(ours.status.code(), real.status.code(), "{args:?}");
        assert_eq!((ours.stdout, ours.stderr), (real.stdout, real.stderr), "{args:?}");
    }
}
