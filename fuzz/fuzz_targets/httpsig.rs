//! Parsing a federation request's HTTP message signature headers
//! (`ax-fed`, RFC 9421): the first thing a hub does with a peer's request,
//! before it knows who sent it. Must never panic.
#![no_main]

use arbitrary::Arbitrary;
use ax_fed::httpsig::{Received, parse};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Request<'a> {
    method: &'a str,
    target_uri: &'a str,
    signature_input: Option<&'a str>,
    signature: Option<&'a str>,
    content_digest: Option<&'a str>,
    body: Option<&'a [u8]>,
    now: i64,
}

fuzz_target!(|r: Request<'_>| {
    let received = Received {
        method: r.method,
        target_uri: r.target_uri,
        signature_input: r.signature_input,
        signature: r.signature,
        content_digest: r.content_digest,
        body: r.body,
    };
    let _ = parse(&received, r.now);
});
