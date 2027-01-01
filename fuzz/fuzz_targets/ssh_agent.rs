// SPDX-License-Identifier: GPL-3.0-or-later
//! Arbitrary agent messages and data to sign never panic the SSH parsers.
#![no_main]

use libfuzzer_sys::fuzz_target;
use passgate_ssh::{AgentRequest, check_bind, classify, parse_request};

fuzz_target!(|data: &[u8]| {
    match parse_request(data) {
        Ok(AgentRequest::Sign { key_blob, data }) => {
            let _ = classify(&data, &key_blob);
        }
        Ok(AgentRequest::SessionBind(bind)) => {
            let _ = check_bind(&bind);
        }
        _ => {}
    }
    // The signed data is also reachable on its own, without a valid frame.
    let _ = classify(data, data);
});
