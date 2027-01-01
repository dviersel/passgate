// SPDX-License-Identifier: GPL-3.0-or-later
//! SSH keys: import, export, the public line and signing.
//!
//! Only Ed25519 and ECDSA P-256/384/521 are accepted. Private keys are never
//! printed or put in an error (INV-9).

use rand::RngCore as _;
use rand::rngs::OsRng;
use signature::{Signer as _, Verifier as _};
use ssh_key::encoding::pem::PemLabel;
use ssh_key::encoding::{Decode, DecodePem as _, Decoder, Encode as _};
use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, Signature};
use zeroize::Zeroizing;

use crate::wire::{self, breaks_line};

/// The key types Passgate accepts.
const SUPPORTED: [&str; 4] = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"];
/// Far above any key file of a supported type.
const MAX_KEY_FILE: usize = 64 * 1024;
const MAX_PUBLIC_LINE: usize = 16 * 1024;
/// `ssh-keygen` uses 24 rounds. The bound keeps a hostile file from tying up
/// the process.
const MAX_KDF_ROUNDS: u32 = 2048;
const MAX_COMMENT_CHARS: usize = 256;

/// Why a key was not accepted. No variant carries key material.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// A key type (or cipher) Passgate does not handle, by its SSH name.
    #[error("unsupported SSH key: {0} (use Ed25519 or ECDSA){note}", note = post_quantum_note(.0))]
    Unsupported(String),
    /// The key needs a passphrase.
    #[error("the private key is encrypted and needs a passphrase")]
    Encrypted,
    /// The passphrase does not open the key.
    #[error("wrong passphrase for the private key")]
    WrongPassphrase,
    /// Not a well-formed OpenSSH key.
    #[error("not a valid OpenSSH key")]
    Malformed,
}

fn post_quantum_note(name: &str) -> &'static str {
    if name.strip_suffix("@openssh.com").unwrap_or(name) == "ssh-mldsa44-ed25519" {
        "; post-quantum keys are not supported yet"
    } else {
        ""
    }
}

/// The public half of a key. Every text field is free of line breaks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyLine {
    /// The `authorized_keys` line: type, base64 key and comment.
    pub line: String,
    /// The SSH name of the key type.
    pub algorithm: String,
    /// `SHA256:...`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
    /// The wire encoding of the public key, as agent requests carry it.
    pub blob: Vec<u8>,
    /// The comment, with control characters replaced by spaces.
    pub comment: String,
}

/// A private key of a supported type. It cannot be cloned, its `Debug` output
/// is redacted and the key material is zeroized on drop (INV-9).
pub struct SigningKey(PrivateKey);

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey").finish_non_exhaustive()
    }
}

impl SigningKey {
    /// A new Ed25519 key from the operating system's random source. Check the
    /// comment with [`comment_problem`] first.
    pub fn generate_ed25519(comment: &str) -> Result<Self, KeyError> {
        let mut seed = Zeroizing::new([0u8; Ed25519PrivateKey::BYTE_SIZE]);
        OsRng.fill_bytes(seed.as_mut());
        let keypair = Ed25519Keypair::from(Ed25519PrivateKey::from_bytes(&seed));
        let key = PrivateKey::new(KeypairData::from(keypair), comment).map_err(|_| KeyError::Malformed)?;
        Self::checked(key)
    }

    /// Imports an OpenSSH private key file. The passphrase is ignored when the
    /// key is not encrypted. Anything that is not fully valid is refused
    /// (INV-11).
    pub fn from_openssh(pem: &str, passphrase: Option<&str>) -> Result<Self, KeyError> {
        if pem.len() > MAX_KEY_FILE {
            return Err(KeyError::Malformed);
        }
        // Sized up front, so that no unzeroized copy is left by reallocation.
        let mut text = Zeroizing::new(String::with_capacity(pem.len() + 1));
        text.extend(pem.trim().chars().filter(|&c| c != '\r'));
        text.push('\n');

        // Name the type from the public part first: the library cannot parse
        // every type it might be handed.
        let header = Header::decode_pem(text.as_bytes()).map_err(|_| KeyError::Malformed)?;
        header.check()?;

        let key = PrivateKey::from_openssh(text.as_bytes()).map_err(|_| KeyError::Malformed)?;
        if !key.is_encrypted() {
            return Self::checked(key);
        }
        let passphrase = passphrase.ok_or(KeyError::Encrypted)?;
        let key = key.decrypt(passphrase).map_err(|error| match error {
            ssh_key::Error::PublicKey => KeyError::Malformed,
            _ => KeyError::WrongPassphrase,
        })?;
        Self::checked(key)
    }

    /// Proves that the private key belongs to the public key stored with it,
    /// so that what [`Self::public`] reports is what signs. The library does
    /// not check this for ECDSA.
    fn checked(key: PrivateKey) -> Result<Self, KeyError> {
        const PROBE: &[u8] = b"passgate key check";
        let signature: Signature = key.key_data().try_sign(PROBE).map_err(|_| KeyError::Malformed)?;
        key.public_key().key_data().verify(PROBE, &signature).map_err(|_| KeyError::Malformed)?;
        Ok(Self(key))
    }

    /// The key's own comment, unaltered, to check before it is kept;
    /// `None` if it is not UTF-8.
    pub fn comment(&self) -> Option<&str> {
        self.0.comment().as_str().ok()
    }

    /// Replaces the comment. Check it with [`comment_problem`] first.
    #[must_use]
    pub fn with_comment(mut self, comment: &str) -> Self {
        self.0.set_comment(comment);
        self
    }

    /// The unencrypted OpenSSH private key file, with LF line endings.
    pub fn to_openssh(&self) -> Result<Zeroizing<String>, KeyError> {
        self.0.to_openssh(LineEnding::LF).map_err(|_| KeyError::Malformed)
    }

    /// The public key belonging to this private key.
    pub fn public(&self) -> PublicKeyLine {
        describe(self.0.public_key().key_data(), self.0.comment().as_str_lossy())
            .expect("a checked key has an encodable public key")
    }

    /// Signs `data` and returns the SSH signature blob. The caller must have
    /// approval for exactly this data (INV-5).
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyError> {
        let signature: Signature = self.0.key_data().try_sign(data).map_err(|_| KeyError::Malformed)?;
        signature.encode_vec().map_err(|_| KeyError::Malformed)
    }
}

/// Why `comment` must not be given to a new or imported key, if it must not.
pub fn comment_problem(comment: &str) -> Option<&'static str> {
    if comment.chars().any(breaks_line) {
        Some("the comment has control characters")
    } else if comment.chars().count() > MAX_COMMENT_CHARS {
        Some("the comment is longer than 256 characters")
    } else {
        None
    }
}

/// Parses one public key line (`type base64 [comment]`).
pub fn parse_public(line: &str) -> Result<PublicKeyLine, KeyError> {
    let line = line.trim();
    if line.len() > MAX_PUBLIC_LINE || line.contains(['\n', '\r']) {
        return Err(KeyError::Malformed);
    }
    let name = line.split_whitespace().next().ok_or(KeyError::Malformed)?;
    if !SUPPORTED.contains(&name) {
        let is_key_type = ["ssh-", "ecdsa-", "sk-", "rsa-"].iter().any(|prefix| name.starts_with(prefix));
        return Err(if is_key_type && is_type_name(name) {
            KeyError::Unsupported(name.into())
        } else {
            KeyError::Malformed
        });
    }
    let public = PublicKey::from_openssh(line).map_err(|_| KeyError::Malformed)?;
    describe(public.key_data(), public.comment().as_str_lossy())
}

/// The `SHA256:…` fingerprint of a public key in wire encoding; `None` if
/// `blob` is not a public key.
pub fn blob_fingerprint(blob: &[u8]) -> Option<String> {
    PublicKey::from_bytes(blob).ok().map(|key| key.fingerprint(HashAlg::Sha256).to_string())
}

fn describe(key: &KeyData, comment: &str) -> Result<PublicKeyLine, KeyError> {
    let comment: String = comment.chars().map(|c| if breaks_line(c) { ' ' } else { c }).collect();
    let public = PublicKey::new(key.clone(), "");
    let mut line = public.to_openssh().map_err(|_| KeyError::Malformed)?;
    if !comment.is_empty() {
        line.push(' ');
        line.push_str(&comment);
    }
    Ok(PublicKeyLine {
        line,
        algorithm: public.algorithm().as_str().into(),
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
        blob: public.to_bytes().map_err(|_| KeyError::Malformed)?,
        comment,
    })
}

/// A name that is safe to repeat in an error message.
fn is_type_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_graphic())
}

/// The unencrypted start of an `openssh-key-v1` file.
struct Header {
    cipher: Vec<u8>,
    kdf: Vec<u8>,
    kdf_options: Vec<u8>,
    public_key: Vec<u8>,
}

impl PemLabel for Header {
    const PEM_LABEL: &'static str = "OPENSSH PRIVATE KEY";
}

impl Decode for Header {
    type Error = ssh_key::Error;

    fn decode(reader: &mut Decoder<impl ssh_key::encoding::Reader>) -> Result<Self, Self::Error> {
        let mut magic = [0u8; 15];
        reader.read(&mut magic)?;
        if &magic != b"openssh-key-v1\0" {
            return Err(ssh_key::Error::FormatEncoding);
        }
        let cipher = Vec::decode(reader)?;
        let kdf = Vec::decode(reader)?;
        let kdf_options = Vec::decode(reader)?;
        if u32::decode(reader)? != 1 {
            return Err(ssh_key::Error::FormatEncoding);
        }
        let public_key = Vec::decode(reader)?;
        // The private part is left to the library.
        reader.drain(reader.remaining_len())?;
        Ok(Self { cipher, kdf, kdf_options, public_key })
    }
}

impl Header {
    /// Refuses, before any key derivation, what Passgate does not handle.
    fn check(&self) -> Result<(), KeyError> {
        let name = wire::Reader::new(&self.public_key)
            .string()
            .ok()
            .and_then(|name| std::str::from_utf8(name).ok())
            .filter(|name| is_type_name(name))
            .ok_or(KeyError::Malformed)?;
        if !SUPPORTED.contains(&name) {
            return Err(KeyError::Unsupported(name.into()));
        }
        // The one OpenSSH cipher that is not built in.
        if self.cipher == b"3des-cbc" {
            return Err(KeyError::Unsupported("3des-cbc encryption".into()));
        }
        if self.kdf == b"bcrypt" {
            let mut options = wire::Reader::new(&self.kdf_options);
            let rounds = options.string().and_then(|_salt| options.uint32()).map_err(|_| KeyError::Malformed)?;
            if rounds > MAX_KDF_ROUNDS {
                return Err(KeyError::Malformed);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::private::EcdsaKeypair;
    use ssh_key::sec1;

    fn base64(data: &[u8]) -> String {
        const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let mut n = 0u32;
            for i in 0..3 {
                n = (n << 8) | u32::from(chunk.get(i).copied().unwrap_or(0));
            }
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn string(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
        out.extend_from_slice(value);
    }

    /// The public part of an `openssh-key-v1` file, with no private material.
    fn container(cipher: &str, kdf: &str, options: &[u8], key_type: &str) -> String {
        let mut public = Vec::new();
        string(&mut public, key_type.as_bytes());
        string(&mut public, &[0; 32]);
        let mut body = b"openssh-key-v1\0".to_vec();
        string(&mut body, cipher.as_bytes());
        string(&mut body, kdf.as_bytes());
        string(&mut body, options);
        body.extend_from_slice(&1u32.to_be_bytes());
        string(&mut body, &public);
        string(&mut body, &[0; 64]);
        let lines: Vec<String> =
            base64(&body).as_bytes().chunks(70).map(|c| String::from_utf8(c.to_vec()).unwrap()).collect();
        let label = "OPENSSH PRIVATE KEY";
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    }

    fn refusal(pem: &str) -> Option<KeyError> {
        SigningKey::from_openssh(pem, None).err()
    }

    #[test]
    fn inv9_signing_key_debug_is_redacted() {
        let key = SigningKey::generate_ed25519("secret-comment").unwrap();
        let debug = format!("{key:?}");
        assert!(!debug.contains("PRIVATE"));
        for line in key.to_openssh().unwrap().lines() {
            assert!(!debug.contains(line));
        }
        assert_eq!(debug, "SigningKey { .. }");
    }

    #[test]
    fn unsupported_types_are_named_from_the_public_part() {
        for name in ["ssh-rsa", "ssh-dss", "ssh-mldsa44-ed25519", "sk-ssh-ed25519@openssh.com"] {
            assert_eq!(refusal(&container("none", "none", &[], name)), Some(KeyError::Unsupported(name.into())));
        }
    }

    #[test]
    fn post_quantum_keys_are_refused_as_not_supported_yet() {
        // OpenSSH versions differ in the suffix.
        for name in ["ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519@openssh.com"] {
            let pq = KeyError::Unsupported(name.into()).to_string();
            assert!(pq.ends_with("post-quantum keys are not supported yet"), "{pq}");
        }
        let rsa = KeyError::Unsupported("ssh-rsa".into()).to_string();
        assert_eq!(rsa, "unsupported SSH key: ssh-rsa (use Ed25519 or ECDSA)");
    }

    #[test]
    fn own_comment_is_returned_unaltered() {
        let key = SigningKey::generate_ed25519("ok").unwrap().with_comment("a\nb");
        assert_eq!(key.comment(), Some("a\nb"));
    }

    #[test]
    fn inv13_refuses_oversized_and_hostile_files() {
        // A type name that could forge terminal output is not echoed.
        let hostile = container("none", "none", &[], "ssh-rsa\n\x1b[2J");
        assert_eq!(refusal(&hostile), Some(KeyError::Malformed));
        // A file asking for an unbounded key derivation is refused before it runs.
        let mut options = Vec::new();
        string(&mut options, &[1; 16]);
        options.extend_from_slice(&u32::MAX.to_be_bytes());
        let slow = container("aes256-ctr", "bcrypt", &options, "ssh-ed25519");
        assert_eq!(SigningKey::from_openssh(&slow, Some("x")).err(), Some(KeyError::Malformed));
        assert_eq!(refusal(&"a".repeat(1 << 20)), Some(KeyError::Malformed));
        assert_eq!(refusal(""), Some(KeyError::Malformed));
        assert_eq!(refusal("not a key"), Some(KeyError::Malformed));
    }

    #[test]
    fn inv13_damaged_key_files_never_panic() {
        let pem = SigningKey::generate_ed25519("c").unwrap().to_openssh().unwrap();
        for end in 0..pem.len() {
            let _ = SigningKey::from_openssh(&pem[..end], None);
        }
        let bytes = pem.as_bytes();
        for at in 0..bytes.len() {
            let mut damaged = bytes.to_vec();
            damaged[at] = if damaged[at] == b'A' { b'B' } else { b'A' };
            let _ = SigningKey::from_openssh(std::str::from_utf8(&damaged).unwrap(), None);
        }
    }

    #[test]
    fn inv11_private_key_must_match_its_public_key() {
        // The P-256 base point is the public key of the scalar 1: both values
        // are public constants, not anyone's key.
        const G: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
                         4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        let point: Vec<u8> = (0..G.len()).step_by(2).map(|i| u8::from_str_radix(&G[i..i + 2], 16).unwrap()).collect();
        let pair = |scalar: u8| {
            let mut private = [0; 32];
            private[31] = scalar;
            let pair = EcdsaKeypair::NistP256 {
                public: sec1::EncodedPoint::<sec1::consts::U32>::from_bytes(&point).unwrap(),
                private: private.into(),
            };
            PrivateKey::new(KeypairData::from(pair), "").unwrap()
        };
        assert!(SigningKey::checked(pair(1)).is_ok());
        assert_eq!(SigningKey::checked(pair(2)).err(), Some(KeyError::Malformed));
    }

    #[test]
    fn comments_cannot_break_the_public_line() {
        assert_eq!(comment_problem("work laptop"), None);
        assert_eq!(comment_problem(&"é".repeat(256)), None);
        assert!(comment_problem(&"a".repeat(257)).is_some());
        for bad in ["a\nb", "a\rb", "a\x1bb", "a\u{2028}b"] {
            assert!(comment_problem(bad).is_some(), "{bad:?}");
            let public = SigningKey::generate_ed25519("ok").unwrap().with_comment(bad).public();
            assert_eq!(public.comment, "a b");
            assert!(public.line.ends_with(" a b"), "{:?}", public.line);
            assert_eq!(public.line.lines().count(), 1);
        }
    }

    #[test]
    fn parses_public_lines_strictly() {
        let public = SigningKey::generate_ed25519("two words").unwrap().public();
        assert_eq!(parse_public(&public.line), Ok(public.clone()));
        assert_eq!(parse_public(&format!("{}\r\n", public.line)), Ok(public.clone()));
        let two = format!("{}\n{}", public.line, public.line);
        assert_eq!(parse_public(&two), Err(KeyError::Malformed));
        assert_eq!(parse_public("ssh-ed25519 ????"), Err(KeyError::Malformed));
        assert_eq!(parse_public(""), Err(KeyError::Malformed));
        assert_eq!(parse_public("hello world"), Err(KeyError::Malformed));
    }
}
