// SPDX-License-Identifier: GPL-3.0-or-later
//! The part of the SSH agent protocol Passgate speaks: listing, signing and
//! `session-bind@openssh.com`. Everything else is unsupported.

use signature::Verifier as _;
use ssh_key::public::KeyData;
use ssh_key::{PublicKey, Signature};

use crate::wire::{Malformed, Reader, put_len, put_string};

/// The largest message body accepted (INV-13).
pub const MAX_MESSAGE: usize = 256 * 1024;

const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;
const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// A request from an SSH client.
#[derive(Debug, PartialEq, Eq)]
pub enum AgentRequest {
    /// List the offered keys.
    List,
    /// Sign `data` with the key `key_blob`. The flags only select RSA hashes
    /// and are ignored.
    Sign {
        /// The public key that is to sign.
        key_blob: Vec<u8>,
        /// The data to sign; see [`crate::classify`].
        data: Vec<u8>,
    },
    /// The client names the connection it is about to use the agent for.
    SessionBind(SessionBind),
    /// Anything else, including adding and removing keys.
    Unsupported,
}

/// The contents of `session-bind@openssh.com`. Trust it only after
/// [`check_bind`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionBind {
    /// The server's public host key.
    pub host_key: Vec<u8>,
    /// The identifier of the SSH connection.
    pub session_id: Vec<u8>,
    /// The host key's signature over the session identifier.
    pub signature: Vec<u8>,
    /// Whether the agent is being forwarded to this host.
    pub forwarding: bool,
}

/// An answer to an SSH client.
#[derive(Debug, PartialEq, Eq)]
pub enum AgentReply {
    /// The request was refused or not understood.
    Failure,
    /// The request was accepted.
    Success,
    /// The offered keys, as `(key blob, comment)`.
    Identities(Vec<(Vec<u8>, String)>),
    /// An SSH signature blob.
    Signature(Vec<u8>),
}

/// Parses one message body (without the length prefix).
pub fn parse_request(body: &[u8]) -> Result<AgentRequest, Malformed> {
    if body.len() > MAX_MESSAGE {
        return Err(Malformed);
    }
    let mut reader = Reader::new(body);
    let request = match reader.byte()? {
        REQUEST_IDENTITIES => AgentRequest::List,
        SIGN_REQUEST => {
            let key_blob = reader.string()?.to_vec();
            let data = reader.string()?.to_vec();
            let _flags = reader.uint32()?;
            AgentRequest::Sign { key_blob, data }
        }
        EXTENSION => {
            if reader.string()? != SESSION_BIND {
                return Ok(AgentRequest::Unsupported);
            }
            AgentRequest::SessionBind(SessionBind {
                host_key: reader.string()?.to_vec(),
                session_id: reader.string()?.to_vec(),
                signature: reader.string()?.to_vec(),
                forwarding: reader.boolean()?,
            })
        }
        _ => return Ok(AgentRequest::Unsupported),
    };
    reader.finish()?;
    Ok(request)
}

/// Encodes a reply, with its length prefix.
pub fn encode_reply(r: &AgentReply) -> Vec<u8> {
    let mut body = Vec::new();
    match r {
        AgentReply::Failure => body.push(FAILURE),
        AgentReply::Success => body.push(SUCCESS),
        AgentReply::Identities(identities) => {
            body.push(IDENTITIES_ANSWER);
            put_len(&mut body, identities.len());
            for (key_blob, comment) in identities {
                put_string(&mut body, key_blob);
                put_string(&mut body, comment.as_bytes());
            }
        }
        AgentReply::Signature(signature) => {
            body.push(SIGN_RESPONSE);
            put_string(&mut body, signature);
        }
    }
    let mut message = Vec::with_capacity(body.len() + 4);
    put_string(&mut message, &body);
    message
}

/// The result of [`check_bind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindCheck {
    /// The host key signed this session identifier.
    Valid,
    /// It did not, or the binding cannot be parsed.
    Invalid,
    /// A host key type that cannot be checked here (for example RSA).
    UnknownAlgorithm,
}

/// Verifies the host key's signature over the session identifier.
pub fn check_bind(b: &SessionBind) -> BindCheck {
    let Ok(algorithm) = Reader::new(&b.host_key).string() else {
        return BindCheck::Invalid;
    };
    if !matches!(algorithm, b"ssh-ed25519" | b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521") {
        return BindCheck::UnknownAlgorithm;
    }
    let verified = PublicKey::from_bytes(&b.host_key).ok().and_then(|key| {
        let signature = Signature::try_from(b.signature.as_slice()).ok()?;
        let key: &KeyData = key.key_data();
        key.verify(&b.session_id, &signature).ok()
    });
    if verified.is_some() { BindCheck::Valid } else { BindCheck::Invalid }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SigningKey;
    use crate::wire::put_string;

    fn sign_request() -> Vec<u8> {
        let mut body = vec![13];
        put_string(&mut body, b"key");
        put_string(&mut body, b"data");
        body.extend_from_slice(&0u32.to_be_bytes());
        body
    }

    fn bind_request(name: &[u8], forwarding: u8) -> Vec<u8> {
        let mut body = vec![27];
        put_string(&mut body, name);
        put_string(&mut body, b"host");
        put_string(&mut body, b"session");
        put_string(&mut body, b"signature");
        body.push(forwarding);
        body
    }

    const BIND: &[u8] = b"session-bind@openssh.com";

    #[test]
    fn inv13_rejects_truncated_requests() {
        for request in [sign_request(), bind_request(BIND, 0)] {
            assert!(parse_request(&request).is_ok());
            for end in 0..request.len() {
                // A cut extension name is still a short string, so every prefix fails.
                assert_eq!(parse_request(&request[..end]), Err(Malformed), "{end}");
            }
            let trailing = [request.as_slice(), &[0]].concat();
            assert_eq!(parse_request(&trailing), Err(Malformed));
        }
        assert_eq!(parse_request(&[11, 0]), Err(Malformed));
        assert_eq!(parse_request(&bind_request(BIND, 2)), Err(Malformed));
        assert_eq!(parse_request(&vec![99; MAX_MESSAGE + 1]), Err(Malformed));
        // A length that points past the end.
        assert_eq!(parse_request(&[13, 255, 255, 255, 255]), Err(Malformed));
    }

    #[test]
    fn round_trips_requests_and_replies() {
        assert_eq!(parse_request(&[11]), Ok(AgentRequest::List));
        assert_eq!(
            parse_request(&sign_request()),
            Ok(AgentRequest::Sign { key_blob: b"key".to_vec(), data: b"data".to_vec() })
        );
        assert_eq!(
            parse_request(&bind_request(BIND, 1)),
            Ok(AgentRequest::SessionBind(SessionBind {
                host_key: b"host".to_vec(),
                session_id: b"session".to_vec(),
                signature: b"signature".to_vec(),
                forwarding: true,
            }))
        );
        assert_eq!(parse_request(&bind_request(b"query", 0)), Ok(AgentRequest::Unsupported));
        // Adding, removing and locking are not offered.
        for number in [17, 18, 19, 22, 25] {
            assert_eq!(parse_request(&[number, 1, 2]), Ok(AgentRequest::Unsupported));
        }

        assert_eq!(encode_reply(&AgentReply::Failure), [0, 0, 0, 1, 5]);
        assert_eq!(encode_reply(&AgentReply::Success), [0, 0, 0, 1, 6]);
        assert_eq!(
            encode_reply(&AgentReply::Signature(b"sig".to_vec())),
            [0, 0, 0, 8, 14, 0, 0, 0, 3, b's', b'i', b'g']
        );
        assert_eq!(
            encode_reply(&AgentReply::Identities(vec![(b"k".to_vec(), "c".into())])),
            [0, 0, 0, 15, 12, 0, 0, 0, 1, 0, 0, 0, 1, b'k', 0, 0, 0, 1, b'c']
        );
        assert_eq!(encode_reply(&AgentReply::Identities(Vec::new())), [0, 0, 0, 5, 12, 0, 0, 0, 0]);
    }

    #[test]
    fn bind_signature_is_checked() {
        let host = SigningKey::generate_ed25519("host").unwrap();
        let session_id = vec![5; 32];
        let mut bind = SessionBind {
            host_key: host.public().blob,
            signature: host.sign(&session_id).unwrap(),
            session_id,
            forwarding: false,
        };
        assert_eq!(check_bind(&bind), BindCheck::Valid);

        *bind.signature.last_mut().unwrap() ^= 1;
        assert_eq!(check_bind(&bind), BindCheck::Invalid);
        *bind.signature.last_mut().unwrap() ^= 1;

        let mut other_session = bind.clone();
        other_session.session_id[0] ^= 1;
        assert_eq!(check_bind(&other_session), BindCheck::Invalid);

        let mut trailing = bind.clone();
        trailing.signature.push(0);
        assert_eq!(check_bind(&trailing), BindCheck::Invalid);

        let mut other_key = bind.clone();
        other_key.host_key = SigningKey::generate_ed25519("other").unwrap().public().blob;
        assert_eq!(check_bind(&other_key), BindCheck::Invalid);

        let mut rsa = bind.clone();
        rsa.host_key.clear();
        put_string(&mut rsa.host_key, b"ssh-rsa");
        put_string(&mut rsa.host_key, &[1, 0, 1]);
        put_string(&mut rsa.host_key, &[1; 256]);
        assert_eq!(check_bind(&rsa), BindCheck::UnknownAlgorithm);

        bind.host_key.truncate(3);
        assert_eq!(check_bind(&bind), BindCheck::Invalid);
    }
}
