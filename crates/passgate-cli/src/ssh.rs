// SPDX-License-Identifier: GPL-3.0-or-later
//! `pgate ssh`: stdout carries public keys and the list only; hints go to
//! stderr. A private key passes through on import and is never printed
//! (INV-9).

use std::io::{IsTerminal as _, Read as _};
use std::path::Path;

use passgate_domain::naming;
use passgate_domain::sanitize::escape_for_display;
use passgate_proto::{Request, Response, SecretValue, SshKeyInfo};
use passgate_ssh::{KeyError, SigningKey};
use serde_json::json;
use zeroize::Zeroizing;

use crate::SshCmd;
use crate::commands::{call, parse_ref, print_json};
use crate::exit::Failure;

/// The longest file name suggested for a public key.
const MAX_FILE_NAME: usize = 64;
/// The largest private key file read from stdin.
const MAX_KEY_INPUT: usize = 64 * 1024;
/// PEM headers of the private key formats older than `OpenSSH`'s.
const OLD_HEADERS: [&str; 5] = [
    "BEGIN RSA PRIVATE KEY",
    "BEGIN DSA PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN PRIVATE KEY",
    "BEGIN ENCRYPTED PRIVATE KEY",
];

/// `--type` values.
#[derive(Clone, Copy, clap::ValueEnum)]
pub enum KeyTypeArg {
    /// Ed25519.
    Ed25519,
}

/// Runs one `pgate ssh` command.
pub(crate) async fn run(socket: &Path, json_out: bool, cmd: SshCmd) -> Result<(), Failure> {
    let request = match cmd {
        // Ed25519 is the only type there is to ask for.
        SshCmd::Create { vault, title, kind: KeyTypeArg::Ed25519, comment } => {
            Request::SshCreate { vault, title, comment }
        }
        SshCmd::Import { vault, title, comment } => {
            let (private_key, passphrase) = read_private_key()?;
            Request::SshImport { vault, title, comment, private_key, passphrase }
        }
        SshCmd::Add { reference } => Request::SshAdd { reference: item_reference(&reference)? },
        SshCmd::Remove { reference } => Request::SshRemove { reference: item_reference(&reference)? },
        SshCmd::List => Request::SshList,
        SshCmd::Lock => Request::SshLock,
    };
    let removing = matches!(request, Request::SshRemove { .. });
    match call(socket, request).await? {
        Response::SshKey(key) => print_key(json_out, &key),
        Response::SshKeys(keys) => print_list(json_out, &keys),
        Response::Ok => eprintln!("{}", if removing { "No longer offered." } else { "SSH keys locked." }),
        r => return Err(Failure::unexpected(&r)),
    }
    Ok(())
}

fn item_reference(reference: &str) -> Result<passgate_domain::ItemRef, Failure> {
    let r = parse_ref(reference, false)?;
    if r.field().is_some() {
        return Err(Failure::bad_request("use pass://<vault>/<item>"));
    }
    Ok(r)
}

/// Reads the key file from stdin and, if it is encrypted, asks for the
/// passphrase. The daemon checks both again.
fn read_private_key() -> Result<(SecretValue, Option<SecretValue>), Failure> {
    refuse_terminal(std::io::stdin().is_terminal())?;
    // Sized up front, so that no unzeroized copy is left by reallocation.
    let mut input = Zeroizing::new(Vec::with_capacity(MAX_KEY_INPUT + 1));
    std::io::stdin()
        .lock()
        .take(MAX_KEY_INPUT as u64 + 1)
        .read_to_end(&mut input)
        .map_err(|e| Failure::error(format!("cannot read stdin: {e}")))?;
    if input.len() > MAX_KEY_INPUT {
        return Err(Failure::bad_request("the key file is larger than 64 KiB"));
    }
    let text = std::str::from_utf8(&input).map_err(|_| Failure::bad_request(KeyError::Malformed.to_string()))?;
    let passphrase = match SigningKey::from_openssh(text, None) {
        Ok(_) => None,
        Err(KeyError::Encrypted) => Some(ask_passphrase()?),
        Err(e) => return Err(Failure::bad_request(refusal(text, &e))),
    };
    Ok((SecretValue::new(text.to_owned()), passphrase))
}

/// A key typed or pasted at a terminal would be echoed to the screen.
fn refuse_terminal(stdin_is_terminal: bool) -> Result<(), Failure> {
    if stdin_is_terminal {
        return Err(Failure::usage(
            "the private key is read from stdin, not typed: use `pgate ssh import … < key-file`, \
             or `pbpaste | pgate ssh import …`",
        ));
    }
    Ok(())
}

fn refusal(text: &str, error: &KeyError) -> String {
    if text.lines().any(|line| OLD_HEADERS.contains(&line.trim().trim_matches('-'))) {
        "the file is not in OpenSSH format; convert a copy with `ssh-keygen -p -f <file>`".to_owned()
    } else {
        error.to_string()
    }
}

fn ask_passphrase() -> Result<SecretValue, Failure> {
    // Stdin holds the key. Without a terminal, say so instead of waiting on
    // one that nobody sees.
    if !std::io::stderr().is_terminal() {
        return Err(Failure::usage("the key is encrypted; run this on a terminal to type the passphrase"));
    }
    rpassword::prompt_password("Passphrase of the key: ")
        .map(SecretValue::new)
        .map_err(|e| Failure::error(format!("cannot read the passphrase: {e}")))
}

fn key_json(k: &SshKeyInfo) -> serde_json::Value {
    json!({
        "title": k.title, "vault": k.vault, "type": k.algorithm, "fingerprint": k.fingerprint,
        "public_key": k.public_key, "unlocked_here": k.unlocked_here,
    })
}

/// The public key on stdout, so it can be redirected into a file, and how to
/// use it on stderr.
fn print_key(json_out: bool, key: &SshKeyInfo) {
    if json_out {
        print_json(&key_json(key));
    } else {
        println!("{}", key.public_key);
    }
    let name = file_name(&key.title);
    eprintln!(
        "Save the public key as ~/.ssh/{name}.pub, then add this above any \"Host *\" in ~/.ssh/config:\n\n\
         Host github.com\n  \
         IdentityAgent \"~/Library/Application Support/Passgate/agent.sock\"\n  \
         IdentityFile ~/.ssh/{name}.pub\n  \
         IdentitiesOnly yes\n\n\
         To sign git commits with this key:\n  \
         git config --global gpg.format ssh\n  \
         git config --global gpg.ssh.program {helper}\n  \
         git config --global user.signingkey ~/.ssh/{name}.pub",
        helper = naming::SSH_SIGN_BINARY
    );
}

fn print_list(json_out: bool, keys: &[SshKeyInfo]) {
    if json_out {
        print_json(&json!(keys.iter().map(key_json).collect::<Vec<_>>()));
        return;
    }
    for k in keys {
        // Titles come from Proton Pass and could hold terminal controls.
        println!(
            "{}/{}\t{}\t{}\t{}",
            escape_for_display(&k.vault),
            escape_for_display(&k.title),
            k.algorithm,
            k.fingerprint,
            if k.unlocked_here { "unlocked" } else { "locked" }
        );
    }
}

/// A file name made from a title: lowercase, with every run of characters
/// outside `[a-z0-9._-]` as `-`, at most [`MAX_FILE_NAME`] long. It holds no
/// path separator and neither starts nor ends with a dot or dash.
fn file_name(title: &str) -> String {
    let mut name = String::new();
    let mut replaced = false;
    for c in title.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
            name.push(c);
            replaced = false;
        } else if !replaced {
            name.push('-');
            replaced = true;
        }
    }
    let edge = ['.', '-'];
    // All ASCII by now, so the length counts characters.
    let name = name.trim_start_matches(edge);
    let name = name[..name.len().min(MAX_FILE_NAME)].trim_end_matches(edge);
    if name.is_empty() { "passgate".to_owned() } else { name.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::{file_name, refuse_terminal};

    #[test]
    fn file_names_from_titles() {
        for (title, name) in [
            ("github", "github"),
            ("GitHub (work)", "github-work"),
            ("key.-.", "key"),
            ("my.key_2-a", "my.key_2-a"),
            ("a  /  b", "a-b"),
            ("../../etc/passwd", "etc-passwd"),
            (".env", "env"),
            ("-rf", "rf"),
            ("日本", "passgate"),
            ("..", "passgate"),
            ("-.-", "passgate"),
            ("", "passgate"),
        ] {
            assert_eq!(file_name(title), name, "{title:?}");
        }
        assert_eq!(file_name(&"a".repeat(200)), "a".repeat(64));
        // Cut before a separator, which must not end up last.
        assert_eq!(file_name(&format!("{} b", "a".repeat(63))), "a".repeat(63));
    }

    #[test]
    fn a_terminal_on_stdin_is_refused_before_reading() {
        let refused = refuse_terminal(true).unwrap_err();
        assert_eq!(refused.code, crate::exit::USAGE);
        for form in ["pgate ssh import … < key-file", "pbpaste | pgate ssh import …"] {
            assert!(refused.message.contains(form), "{}", refused.message);
        }
        refuse_terminal(false).unwrap();
    }
}
