// SPDX-License-Identifier: GPL-3.0-or-later
//! Canary secrets (INV-9): unique strings seeded into the fake vault. Tests
//! scan logs, stderr, audit files and argv for them.

use passgate_proto::SecretValue;
use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData};
use ssh_key::{LineEnding, PrivateKey};

/// Every canary value seeded by [`crate::FakeVault::seeded`]. Leak checks use
/// [`all_canaries`], which also covers [`ssh_key`].
pub const CANARIES: &[&str] = &[GITHUB_PASSWORD, GITHUB_TOTP, AWS_SECRET, NOTE_TEXT, CUSTOM_TOKEN];

/// `pass://Test/Github/password`.
pub const GITHUB_PASSWORD: &str = "canary-gh-pw-7f3a9c";
/// `pass://Test/Github/totp`.
pub const GITHUB_TOTP: &str = "otpauth://totp/canary-totp-51e2?secret=CANARYTOTPSEED";
/// `pass://Work/AWS/password`.
pub const AWS_SECRET: &str = "canary-aws-secret-b81d";
/// `pass://Test/Recovery codes/note`.
pub const NOTE_TEXT: &str = "canary-note-text-0c44";
/// `pass://Test/Github/api-token` (custom field).
pub const CUSTOM_TOKEN: &str = "canary-custom-token-e9a0";

/// The seed of the canary SSH key. It is not a secret: it only gives the
/// tests a private key they can recognize, without committing a key file.
const SSH_SEED: [u8; Ed25519PrivateKey::BYTE_SIZE] = *b"passgate canary ssh key, no use!";

/// A fixed, test-only Ed25519 key: the unencrypted OpenSSH private key file
/// and the public key line.
pub fn ssh_key() -> (SecretValue, String) {
    let keypair = Ed25519Keypair::from(Ed25519PrivateKey::from_bytes(&SSH_SEED));
    let key = PrivateKey::new(KeypairData::from(keypair), "canary").expect("valid key");
    let pem = key.to_openssh(LineEnding::LF).expect("encodable");
    let public = key.public_key().to_openssh().expect("encodable");
    (SecretValue::new(pem.as_str().to_owned()), public)
}

/// Pieces of the base64 body of [`ssh_key`] that encode its private seed.
/// Each is short, so that some survive re-wrapping of the body.
pub fn ssh_key_pieces() -> Vec<String> {
    /// The base64 characters made only of seed bytes (161..193 of the file).
    const SEED_CHARS: std::ops::Range<usize> = 215..257;
    let (pem, _) = ssh_key();
    let body: String = pem.expose().lines().filter(|l| !l.starts_with("-----")).collect();
    body.as_bytes()[SEED_CHARS].chunks(14).map(|c| String::from_utf8_lossy(c).into_owned()).collect()
}

/// Every string that must never leak: [`CANARIES`] and the private SSH key.
pub fn all_canaries() -> Vec<String> {
    CANARIES.iter().map(|c| (*c).to_owned()).chain(ssh_key_pieces()).collect()
}

/// Panics if `haystack` contains any canary. `what` names the source.
pub fn assert_no_canary(what: &str, haystack: &str) {
    for c in all_canaries() {
        assert!(!haystack.contains(&c), "INV-9 violated: canary secret found in {what}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base64_decode(text: &str) -> Vec<u8> {
        let (mut bits, mut n, mut out) = (0u32, 0, Vec::new());
        for c in text.bytes() {
            let v = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            bits = (bits << 6) | u32::try_from(v.iter().position(|&x| x == c).expect("base64")).unwrap();
            n += 6;
            if n >= 8 {
                n -= 8;
                out.push(u8::try_from((bits >> n) & 0xff).expect("one byte"));
            }
        }
        out
    }

    fn body(pem: &str) -> String {
        pem.lines().filter(|l| !l.starts_with("-----")).collect()
    }

    #[test]
    fn inv9_ssh_canaries_cover_the_secret_part_of_the_key() {
        let (pem, public) = ssh_key();
        assert!(ssh_key().0.expose() == pem.expose(), "not deterministic");
        let pieces = ssh_key_pieces();
        let joined = pieces.concat();
        // The pieces are the base64 of the seed: chars 216..256 decode to
        // bytes 162..192 of the file, and the seed starts at byte 161.
        let start = body(pem.expose()).find(&joined).expect("pieces are in the key file");
        assert_eq!(start, 215);
        assert!(base64_decode(&joined[1..41]) == SSH_SEED[1..31], "pieces are not the seed");
        for piece in &pieces {
            assert!(piece.len() >= 12);
            assert!(!public.contains(piece), "a piece of the public key is not a canary");
            assert!(all_canaries().contains(piece));
        }
    }

    #[test]
    fn inv9_wrapped_and_escaped_key_files_are_caught() {
        let (pem, public) = ssh_key();
        assert_no_canary("public key", &public);
        for text in [pem.expose().to_owned(), format!("{:?}", pem.expose()), body(pem.expose())] {
            assert!(all_canaries().iter().any(|c| text.contains(c.as_str())));
        }
        for width in [40, 64, 70, 76] {
            let wrapped: Vec<String> =
                body(pem.expose()).as_bytes().chunks(width).map(|c| String::from_utf8_lossy(c).into()).collect();
            let wrapped = wrapped.join("\n");
            assert!(all_canaries().iter().any(|c| wrapped.contains(c.as_str())), "width {width}");
        }
    }
}
