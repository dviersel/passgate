// SPDX-License-Identifier: GPL-3.0-or-later
//! What is being signed. Only an SSH login and an `SSHSIG` signature can be
//! described to the user, so nothing else is signed (INV-6, INV-11).

use crate::wire::{Malformed, Reader};

/// `SSH_MSG_USERAUTH_REQUEST`.
const USERAUTH_REQUEST: u8 = 50;
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";

/// The recognised kinds of data to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignData {
    /// A public key login (RFC 4252 section 7).
    Login {
        /// The user name on the server.
        user: String,
        /// The identifier of the SSH connection.
        session_id: Vec<u8>,
    },
    /// An `SSHSIG` signature, as `ssh-keygen -Y sign` and Git make them.
    SshSig {
        /// What the signature is for, for example `git` or `file`.
        namespace: String,
    },
}

/// Classifies `data` that is to be signed with the key `key_blob`. The layout
/// must match exactly, and a login must name that same key.
pub fn classify(data: &[u8], key_blob: &[u8]) -> Result<SignData, Malformed> {
    match data.strip_prefix(SSHSIG_MAGIC) {
        Some(rest) => sshsig(rest),
        None => login(data, key_blob),
    }
}

fn sshsig(data: &[u8]) -> Result<SignData, Malformed> {
    let mut reader = Reader::new(data);
    let namespace = reader.name()?.to_owned();
    let _reserved = reader.string()?;
    let hash_len = match reader.string()? {
        b"sha256" => 32,
        b"sha512" => 64,
        _ => return Err(Malformed),
    };
    if reader.string()?.len() != hash_len {
        return Err(Malformed);
    }
    reader.finish()?;
    Ok(SignData::SshSig { namespace })
}

fn login(data: &[u8], key_blob: &[u8]) -> Result<SignData, Malformed> {
    let mut reader = Reader::new(data);
    let session_id = reader.string()?;
    if session_id.is_empty() || reader.byte()? != USERAUTH_REQUEST {
        return Err(Malformed);
    }
    let user = reader.name()?.to_owned();
    if reader.string()? != b"ssh-connection" {
        return Err(Malformed);
    }
    let hostbound = match reader.string()? {
        b"publickey" => false,
        b"publickey-hostbound-v00@openssh.com" => true,
        _ => return Err(Malformed),
    };
    if !reader.boolean()? {
        return Err(Malformed);
    }
    let algorithm = reader.string()?;
    let key = reader.string()?;
    if key != key_blob || Reader::new(key).string()? != algorithm {
        return Err(Malformed);
    }
    if hostbound {
        reader.string()?;
    }
    reader.finish()?;
    Ok(SignData::Login { user, session_id: session_id.to_vec() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::put_string;

    fn blob(fill: u8) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, b"ssh-ed25519");
        put_string(&mut out, &[fill; 32]);
        out
    }

    fn login(service: &str, method: &str, user: &str, key: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, &[9; 32]);
        out.push(50);
        put_string(&mut out, user.as_bytes());
        put_string(&mut out, service.as_bytes());
        put_string(&mut out, method.as_bytes());
        out.push(1);
        put_string(&mut out, b"ssh-ed25519");
        put_string(&mut out, key);
        if method == HOSTBOUND {
            put_string(&mut out, &blob(2));
        }
        out
    }

    fn sshsig(namespace: &str, hash_alg: &str, hash: &[u8]) -> Vec<u8> {
        let mut out = b"SSHSIG".to_vec();
        put_string(&mut out, namespace.as_bytes());
        put_string(&mut out, b"");
        put_string(&mut out, hash_alg.as_bytes());
        put_string(&mut out, hash);
        out
    }

    const HOSTBOUND: &str = "publickey-hostbound-v00@openssh.com";

    #[test]
    fn classifies_login_and_hostbound_login() {
        let key = blob(1);
        for method in ["publickey", HOSTBOUND] {
            assert_eq!(
                classify(&login("ssh-connection", method, "git", &key), &key),
                Ok(SignData::Login { user: "git".into(), session_id: vec![9; 32] })
            );
        }
    }

    #[test]
    fn classifies_sshsig_namespace() {
        for (namespace, hash_alg, len) in [("git", "sha512", 64), ("file", "sha256", 32)] {
            assert_eq!(
                classify(&sshsig(namespace, hash_alg, &vec![3; len]), &blob(1)),
                Ok(SignData::SshSig { namespace: namespace.into() })
            );
        }
    }

    #[test]
    fn inv11_rejects_other_data() {
        let key = blob(1);
        let good = login("ssh-connection", "publickey", "git", &key);
        let hostbound = login("ssh-connection", HOSTBOUND, "git", &key);
        let signature = sshsig("git", "sha512", &[3; 64]);
        let mut bad: Vec<Vec<u8>> = vec![
            Vec::new(),
            (0..=255).collect(),
            b"SSHSIG".to_vec(),
            login("x", "publickey", "git", &key),
            login("ssh-connection", "password", "git", &key),
            login("ssh-connection", "publickey", "git", &blob(7)),
            login("ssh-connection", "publickey", "", &key),
            login("ssh-connection", "publickey", "git\nroot", &key),
            sshsig("", "sha512", &[3; 64]),
            sshsig("git\u{1b}", "sha512", &[3; 64]),
            sshsig("git", "md5", &[3; 16]),
            sshsig("git", "sha512", &[3; 32]),
        ];
        for data in [&good, &hostbound, &signature] {
            // A trailing byte, and every truncation.
            bad.push([data.as_slice(), &[0]].concat());
            bad.extend((0..data.len()).map(|end| data[..end].to_vec()));
        }
        // The message number and the "signature follows" flag.
        let mut number = good.clone();
        number[36] = 51;
        bad.push(number);
        let flag = good.len() - (4 + key.len()) - (4 + "ssh-ed25519".len()) - 1;
        assert_eq!(good[flag], 1);
        let mut unsigned = good.clone();
        unsigned[flag] = 0;
        bad.push(unsigned);

        for data in bad {
            assert_eq!(classify(&data, &key), Err(Malformed), "{data:?}");
        }
    }
}
