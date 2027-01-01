// SPDX-License-Identifier: GPL-3.0-or-later
//! Compatibility with the system `ssh-keygen`. Every key is made at run time in
//! a temporary directory; no key text is committed.

use std::fs;
use std::path::Path;
use std::process::Command;

use passgate_ssh::{KeyError, SigningKey, parse_public};

fn have_ssh_keygen() -> bool {
    let found = Command::new("ssh-keygen").arg("-?").output().is_ok();
    if !found {
        eprintln!("skipped: no ssh-keygen on this machine");
    }
    found
}

fn run(args: &[&str]) -> Option<String> {
    let out = Command::new("ssh-keygen").args(args).output().expect("run ssh-keygen");
    out.status.success().then(|| String::from_utf8(out.stdout).expect("utf-8"))
}

/// Makes a key pair at `dir/name`; `None` when this `ssh-keygen` cannot.
fn keygen(dir: &Path, name: &str, type_args: &[&str], passphrase: &str) -> Option<String> {
    let path = dir.join(name);
    let path = path.to_str().expect("utf-8 path");
    let mut args = vec!["-q", "-C", "a comment", "-N", passphrase, "-f", path];
    args.extend_from_slice(type_args);
    run(&args)?;
    Some(fs::read_to_string(path).expect("private key file"))
}

/// The `SHA256:...` column of `ssh-keygen -lf`.
fn fingerprint_of(public_file: &Path) -> String {
    let out = run(&["-lf", public_file.to_str().expect("utf-8 path")]).expect("ssh-keygen -lf");
    out.split_whitespace().nth(1).expect("fingerprint").into()
}

fn key_part(line: &str) -> String {
    line.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
}

#[test]
fn generated_key_is_accepted_by_ssh_keygen() {
    use std::os::unix::fs::PermissionsExt as _;
    if !have_ssh_keygen() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::generate_ed25519("laptop").unwrap();
    let path = dir.path().join("k");
    fs::write(&path, key.to_openssh().unwrap().as_bytes()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let printed = run(&["-y", "-f", path.to_str().unwrap()]).expect("ssh-keygen reads the key");
    assert_eq!(key_part(&printed), key_part(&key.public().line));
    assert_eq!(key.public().algorithm, "ssh-ed25519");
}

#[test]
fn imports_ed25519_and_ecdsa_made_by_ssh_keygen() {
    if !have_ssh_keygen() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cases: [(&str, &[&str], &str); 4] = [
        ("ed", &["-t", "ed25519"], "ssh-ed25519"),
        ("p256", &["-t", "ecdsa", "-b", "256"], "ecdsa-sha2-nistp256"),
        ("p384", &["-t", "ecdsa", "-b", "384"], "ecdsa-sha2-nistp384"),
        ("p521", &["-t", "ecdsa", "-b", "521"], "ecdsa-sha2-nistp521"),
    ];
    for (name, type_args, algorithm) in cases {
        let pem = keygen(dir.path(), name, type_args, "").expect("keygen");
        let key = SigningKey::from_openssh(&pem, None).expect(name);
        let public = key.public();
        let pub_file = dir.path().join(format!("{name}.pub"));
        let written = fs::read_to_string(&pub_file).unwrap();

        assert_eq!(public.algorithm, algorithm);
        assert_eq!(public.comment, "a comment");
        assert_eq!(public.line, written.trim_end());
        assert_eq!(public.fingerprint, fingerprint_of(&pub_file));
        assert_eq!(parse_public(&written).unwrap(), public);
        // Signing works for every accepted type.
        assert!(!key.sign(b"data").unwrap().is_empty());
    }
}

#[test]
fn imports_encrypted_key_with_passphrase() {
    if !have_ssh_keygen() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let pem = keygen(dir.path(), "k", &["-t", "ed25519"], "test passphrase").expect("keygen");

    let none = SigningKey::from_openssh(&pem, None).err();
    assert_eq!(none, Some(KeyError::Encrypted));
    let wrong = SigningKey::from_openssh(&pem, Some("not it")).err();
    assert_eq!(wrong, Some(KeyError::WrongPassphrase));

    let key = SigningKey::from_openssh(&pem, Some("test passphrase")).unwrap();
    assert_eq!(key.public().fingerprint, fingerprint_of(&dir.path().join("k.pub")));
    let exported = key.to_openssh().unwrap();
    assert!(!exported.contains('\r'));
    let again = SigningKey::from_openssh(&exported, None).expect("unencrypted");
    assert_eq!(again.public(), key.public());
}

#[test]
fn imports_key_with_crlf_and_without_final_newline() {
    if !have_ssh_keygen() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let pem = keygen(dir.path(), "k", &["-t", "ed25519"], "").expect("keygen");
    let expected = SigningKey::from_openssh(&pem, None).unwrap().public();

    for variant in
        [pem.replace('\n', "\r\n"), pem.trim_end().to_owned(), pem.replace('\n', "\r\n").trim_end().to_owned()]
    {
        let key = SigningKey::from_openssh(&variant, None).expect("variant");
        assert_eq!(key.public(), expected);
    }
}

#[test]
fn refuses_rsa_and_post_quantum_by_name() {
    if !have_ssh_keygen() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let cases: [(&str, &[&str], &str); 2] =
        [("rsa", &["-t", "rsa", "-b", "2048"], "ssh-rsa"), ("pq", &["-t", "mldsa44-ed25519"], "ssh-mldsa44-ed25519")];
    for (name, type_args, expected) in cases {
        for passphrase in ["", "test passphrase"] {
            let file = format!("{name}{}", passphrase.len());
            let Some(pem) = keygen(dir.path(), &file, type_args, passphrase) else {
                eprintln!("skipped: this ssh-keygen cannot make {expected}");
                continue;
            };
            let public = fs::read_to_string(dir.path().join(format!("{file}.pub"))).unwrap();
            // Some OpenSSH versions add their domain to the post-quantum name.
            let named = public.split_whitespace().next().unwrap();
            assert_eq!(named.strip_suffix("@openssh.com").unwrap_or(named), expected);
            // Refused by name, whether or not it is encrypted.
            assert_eq!(SigningKey::from_openssh(&pem, None).err(), Some(KeyError::Unsupported(named.into())));
            assert_eq!(parse_public(&public).err(), Some(KeyError::Unsupported(named.into())));
        }
    }
}
