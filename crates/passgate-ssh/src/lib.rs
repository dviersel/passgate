// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure SSH base of Passgate: key formats, the agent wire protocol and the
//! parsing of what is about to be signed.
//!
//! This crate performs no I/O. Everything it parses is untrusted: parsers are
//! strict and bounded, and anything they do not fully understand is refused
//! (INV-11, INV-13). Private keys never appear in `Debug` output or errors
//! (INV-9).

mod agent;
mod key;
mod signdata;
mod wire;

pub use agent::{
    AgentReply, AgentRequest, BindCheck, MAX_MESSAGE, SessionBind, check_bind, encode_reply, parse_request,
};
pub use key::{KeyError, PublicKeyLine, SigningKey, blob_fingerprint, comment_problem, parse_public};
pub use signdata::{SignData, classify};
pub use wire::Malformed;
