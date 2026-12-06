//! RFC 9421 HTTP Message Signatures, the profile `fed/v1` section 4 uses:
//! Ed25519 over `@method`, `@target-uri`, `content-digest` (RFC 9530,
//! SHA-256) when there is a body, with `created`, `keyid`, `alg`, and
//! `tag` parameters. `tag` is the sender's hub ID: the receiver accepts the
//! key only as that hub's, so a key several hubs list (a rotated key that
//! another hub copied into its well-known document) is never ambiguous.
//!
//! The signer writes `Signature-Input: sig1=(...)`, `Signature: sig1=:…:`,
//! and `Content-Digest`. The verifier parses them strictly, rebuilds the
//! signature base from the request it received, and returns what the
//! caller needs to look up and check the key ([`Parsed`]).

use data_encoding::BASE64;
use sha2::{Digest, Sha256};

/// How far `created` may be from the receiver's clock, in seconds.
pub const MAX_SKEW_SECS: i64 = 300;

/// The signature label this hub writes.
const LABEL: &str = "sig1";

/// The one algorithm `fed/v1` uses.
pub const ALG: &str = "ed25519";

/// Longest `Signature-Input` or `Signature` value accepted.
const MAX_HEADER: usize = 1024;

/// Why a request's signature can't be accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SigError(pub String);

fn err(m: impl Into<String>) -> SigError {
    SigError(m.into())
}

/// The headers that sign a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureHeaders {
    /// `Signature-Input`.
    pub signature_input: String,
    /// `Signature`.
    pub signature: String,
    /// `Content-Digest`, when the request has a body.
    pub content_digest: Option<String>,
}

/// `Content-Digest` (RFC 9530) of a body: `sha-256=:<base64>:`.
#[must_use]
pub fn content_digest(body: &[u8]) -> String {
    format!("sha-256=:{}:", BASE64.encode(&Sha256::digest(body)))
}

/// An RFC 9421 signature base: one line per component, then the
/// signature parameters.
#[must_use]
pub fn signature_base(components: &[(&str, &str)], params: &str) -> String {
    let mut base = String::new();
    for (name, value) in components {
        base.push('"');
        base.push_str(name);
        base.push_str("\": ");
        base.push_str(value);
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(params);
    base
}

/// The components a request covers: `@method`, `@target-uri`, and
/// `content-digest` when it has a body.
fn covered(has_body: bool) -> &'static [&'static str] {
    if has_body {
        &["@method", "@target-uri", "content-digest"]
    } else {
        &["@method", "@target-uri"]
    }
}

fn params(components: &[&str], created: i64, keyid: &str, hub: &str) -> String {
    let list: Vec<String> = components.iter().map(|c| format!("\"{c}\"")).collect();
    format!(
        "({});created={created};keyid=\"{keyid}\";alg=\"{ALG}\";tag=\"{hub}\"",
        list.join(" ")
    )
}

/// Sign a request as hub `hub`. `sign` signs the signature base with the
/// key `keyid` names.
///
/// # Errors
/// Whatever `sign` returns.
pub fn sign<E>(
    method: &str,
    target_uri: &str,
    body: Option<&[u8]>,
    created: i64,
    keyid: &str,
    hub: &str,
    sign: impl FnOnce(&[u8]) -> Result<[u8; 64], E>,
) -> Result<SignatureHeaders, E> {
    let digest = body.map(content_digest);
    let components = covered(digest.is_some());
    let params = params(components, created, keyid, hub);
    let mut values = vec![("@method", method), ("@target-uri", target_uri)];
    if let Some(d) = &digest {
        values.push(("content-digest", d.as_str()));
    }
    let base = signature_base(&values, &params);
    let sig = sign(base.as_bytes())?;
    Ok(SignatureHeaders {
        signature_input: format!("{LABEL}={params}"),
        signature: format!("{LABEL}=:{}:", BASE64.encode(&sig)),
        content_digest: digest,
    })
}

/// A request as received, for verification.
#[derive(Debug, Clone, Copy)]
pub struct Received<'a> {
    /// The method, upper case.
    pub method: &'a str,
    /// The full target URI as the sender addressed it (the receiver's
    /// public base URL plus the path and query).
    pub target_uri: &'a str,
    /// `Signature-Input`.
    pub signature_input: Option<&'a str>,
    /// `Signature`.
    pub signature: Option<&'a str>,
    /// `Content-Digest`.
    pub content_digest: Option<&'a str>,
    /// The body; `None` or empty when there is none.
    pub body: Option<&'a [u8]>,
}

/// A parsed, well-formed signature, not yet verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// The signing key's ID.
    pub keyid: String,
    /// The hub the sender says it is (the `tag` parameter, signed).
    pub hub: String,
    /// When the sender signed (Unix seconds).
    pub created: i64,
    /// The signature base to verify.
    pub base: String,
    /// The signature.
    pub signature: [u8; 64],
}

/// Split `label=rest` at the first `=`, checking the label is a token.
fn member(value: &str) -> Result<(&str, &str), SigError> {
    let (label, rest) = value
        .split_once('=')
        .ok_or_else(|| err("not a signature dictionary member"))?;
    let ok = !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.*".contains(&b));
    if !ok {
        return Err(err("bad signature label"));
    }
    Ok((label, rest))
}

/// A quoted structured-field string at the start of `s`, and what follows.
fn sf_string(s: &str) -> Result<(String, &str), SigError> {
    let rest = s
        .strip_prefix('"')
        .ok_or_else(|| err("expected a string"))?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &rest[i + 1..])),
            '\\' => match chars.next() {
                Some((_, e @ ('"' | '\\'))) => out.push(e),
                _ => return Err(err("bad escape in a string")),
            },
            ' '..='~' => out.push(c),
            _ => return Err(err("non-printable character in a string")),
        }
    }
    Err(err("unterminated string"))
}

/// The parsed parameters of a signature.
struct Params {
    components: Vec<String>,
    created: Option<i64>,
    expires: Option<i64>,
    keyid: Option<String>,
    alg: Option<String>,
    tag: Option<String>,
}

/// Parse `("a" "b");k=v;...` strictly.
fn parse_inner_list(s: &str) -> Result<Params, SigError> {
    let mut rest = s.strip_prefix('(').ok_or_else(|| err("expected a list"))?;
    let mut components = Vec::new();
    loop {
        rest = rest.trim_start_matches(' ');
        if let Some(r) = rest.strip_prefix(')') {
            rest = r;
            break;
        }
        let (c, r) = sf_string(rest)?;
        components.push(c);
        rest = r;
        if !(rest.starts_with(' ') || rest.starts_with(')')) {
            return Err(err("bad component list"));
        }
    }
    let mut p = Params {
        components,
        created: None,
        expires: None,
        keyid: None,
        alg: None,
        tag: None,
    };
    while let Some(r) = rest.strip_prefix(';') {
        let (name, value) = r.split_once('=').ok_or_else(|| err("bad parameter"))?;
        let (parsed, after) = if value.starts_with('"') {
            let (v, after) = sf_string(value)?;
            (ParamValue::Str(v), after)
        } else {
            let end = value.find(';').unwrap_or(value.len());
            let (digits, after) = value.split_at(end);
            let n: i64 = digits.parse().map_err(|_| err("bad integer parameter"))?;
            (ParamValue::Int(n), after)
        };
        let dup = || err(format!("repeated parameter {name}"));
        match (name, parsed) {
            ("created", ParamValue::Int(n)) if p.created.is_none() => p.created = Some(n),
            ("expires", ParamValue::Int(n)) if p.expires.is_none() => p.expires = Some(n),
            ("keyid", ParamValue::Str(v)) if p.keyid.is_none() => p.keyid = Some(v),
            ("alg", ParamValue::Str(v)) if p.alg.is_none() => p.alg = Some(v),
            ("tag", ParamValue::Str(v)) if p.tag.is_none() => p.tag = Some(v),
            ("nonce", ParamValue::Str(_)) => {}
            ("created" | "expires" | "keyid" | "alg" | "tag", _) => return Err(dup()),
            _ => return Err(err(format!("unsupported parameter {name}"))),
        }
        rest = after;
    }
    if !rest.is_empty() {
        return Err(err("trailing characters after the parameters"));
    }
    Ok(p)
}

enum ParamValue {
    Int(i64),
    Str(String),
}

/// Parse and check a received request's signature headers against the
/// request, and build the signature base. The caller still has to find
/// the key ([`Parsed::keyid`]), check it was valid at [`Parsed::created`],
/// and verify [`Parsed::signature`] over [`Parsed::base`].
///
/// # Errors
/// Missing or malformed headers, a signature that doesn't cover what
/// `fed/v1` requires, a body that doesn't match its digest, or a
/// `created` more than [`MAX_SKEW_SECS`] from `now`.
pub fn parse(r: &Received<'_>, now: i64) -> Result<Parsed, SigError> {
    let input = r
        .signature_input
        .ok_or_else(|| err("the request is not signed (no Signature-Input)"))?;
    let sig = r
        .signature
        .ok_or_else(|| err("the request is not signed (no Signature)"))?;
    if input.len() > MAX_HEADER || sig.len() > MAX_HEADER {
        return Err(err("signature headers are too long"));
    }
    if input.contains(',') || sig.contains(',') {
        return Err(err("exactly one signature is expected"));
    }
    let (label, list) = member(input.trim())?;
    let (sig_label, value) = member(sig.trim())?;
    if label != sig_label {
        return Err(err(
            "Signature and Signature-Input name different signatures",
        ));
    }
    let encoded = value
        .strip_prefix(':')
        .and_then(|v| v.strip_suffix(':'))
        .ok_or_else(|| err("the signature is not a byte sequence"))?;
    let signature: [u8; 64] = BASE64
        .decode(encoded.as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| err("the signature is not 64 bytes of base64"))?;
    let p = parse_inner_list(list)?;
    let has_body = r.body.is_some_and(|b| !b.is_empty());
    let want = covered(has_body);
    if p.components.len() != want.len() || p.components.iter().zip(want).any(|(a, b)| a != b) {
        return Err(err(format!(
            "the signature must cover exactly {}",
            want.join(", ")
        )));
    }
    if let Some(alg) = &p.alg
        && alg != ALG
    {
        return Err(err(format!("unsupported algorithm {alg:?}")));
    }
    let keyid = p.keyid.ok_or_else(|| err("the signature has no keyid"))?;
    let hub = p
        .tag
        .ok_or_else(|| err("the signature has no tag (the sender's hub ID)"))?;
    let created = p
        .created
        .ok_or_else(|| err("the signature has no created time"))?;
    if (now - created).abs() > MAX_SKEW_SECS {
        return Err(err(format!(
            "the signature was created {}s from this hub's clock; at most {MAX_SKEW_SECS}s is accepted",
            now - created
        )));
    }
    if p.expires.is_some_and(|e| e < now) {
        return Err(err("the signature has expired"));
    }
    let mut values = vec![("@method", r.method), ("@target-uri", r.target_uri)];
    if has_body {
        let digest = r
            .content_digest
            .ok_or_else(|| err("a request with a body needs Content-Digest"))?;
        if digest.trim() != content_digest(r.body.unwrap_or_default()) {
            return Err(err("Content-Digest does not match the body"));
        }
        values.push(("content-digest", digest.trim()));
    }
    Ok(Parsed {
        keyid,
        hub,
        created,
        base: signature_base(&values, list),
        signature,
    })
}

#[cfg(test)]
mod tests {
    use ax_crypto::SigningKey;

    use super::*;

    /// RFC 9421 appendix B.2.6: the Ed25519 example, to check the
    /// signature base format and the signature itself against the RFC.
    #[test]
    fn rfc9421_ed25519_example() {
        // test-key-ed25519 (RFC 9421 appendix B.1.4), the seed inside its
        // PKCS#8 encoding.
        let seed: [u8; 32] = data_encoding::HEXLOWER
            .decode(b"9f8362f87a484a954e6e740c5b4c0e84229139a20aa8ab56ff66586f6a7d29c5")
            .unwrap()
            .try_into()
            .unwrap();
        let key = SigningKey::from_secret_bytes(&seed);
        let params = "(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \
                      \"content-length\");created=1618884473;keyid=\"test-key-ed25519\"";
        let base = signature_base(
            &[
                ("date", "Tue, 20 Apr 2021 02:07:55 GMT"),
                ("@method", "POST"),
                ("@path", "/foo"),
                ("@authority", "example.com"),
                ("content-type", "application/json"),
                ("content-length", "18"),
            ],
            params,
        );
        let sig = key.sign_http_message(base.as_bytes()).unwrap();
        assert_eq!(
            BASE64.encode(&sig),
            "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw=="
        );
    }

    #[test]
    fn content_digest_matches_rfc9530() {
        // RFC 9530 section 2's example body.
        assert_eq!(
            content_digest(b"{\"hello\": \"world\"}"),
            "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
        );
    }

    fn signed(
        key: &SigningKey,
        method: &str,
        uri: &str,
        body: Option<&[u8]>,
        at: i64,
    ) -> SignatureHeaders {
        let keyid = key.key_id().to_string();
        let hub = key.public_key().hub_id().to_string();
        sign(method, uri, body, at, &keyid, &hub, |b| {
            key.sign_http_message(b)
        })
        .unwrap()
    }

    fn check(
        key: &SigningKey,
        h: &SignatureHeaders,
        method: &str,
        uri: &str,
        body: Option<&[u8]>,
        now: i64,
    ) -> Result<(), SigError> {
        let p = parse(
            &Received {
                method,
                target_uri: uri,
                signature_input: Some(&h.signature_input),
                signature: Some(&h.signature),
                content_digest: h.content_digest.as_deref(),
                body,
            },
            now,
        )?;
        assert_eq!(p.keyid, key.key_id().to_string());
        assert_eq!(p.hub, key.public_key().hub_id().to_string());
        key.public_key()
            .verify_http_message(p.base.as_bytes(), &p.signature)
            .map_err(|e| err(e.to_string()))
    }

    #[test]
    fn requests_verify_only_as_signed() {
        let key = SigningKey::generate().unwrap();
        let uri = "https://hub.example/fed/v1/feed?after=c_1&limit=100";
        let h = signed(&key, "GET", uri, None, 1000);
        assert!(
            h.signature_input
                .starts_with("sig1=(\"@method\" \"@target-uri\");created=1000;keyid=\"k_")
        );
        assert!(
            h.signature_input.contains(";tag=\"h_"),
            "{}",
            h.signature_input
        );
        check(&key, &h, "GET", uri, None, 1000).unwrap();
        check(&key, &h, "GET", uri, None, 1300).unwrap();
        // Another method, URI, or host: the signature no longer verifies.
        assert!(check(&key, &h, "POST", uri, None, 1000).is_err());
        assert!(
            check(
                &key,
                &h,
                "GET",
                "https://hub.example/fed/v1/feed",
                None,
                1000
            )
            .is_err()
        );
        assert!(check(&key, &h, "GET", &uri.replace("hub.", "evil."), None, 1000).is_err());
        // Too old, or from the future.
        let e = check(&key, &h, "GET", uri, None, 1301).unwrap_err();
        assert!(e.0.contains("300s"), "{e}");
        assert!(check(&key, &h, "GET", uri, None, 699).is_err());
        // Another key.
        let other = SigningKey::generate().unwrap();
        let forged = signed(&other, "GET", uri, None, 1000);
        let mut swapped = forged.clone();
        swapped.signature_input = h.signature_input.clone();
        assert!(check(&key, &swapped, "GET", uri, None, 1000).is_err());
    }

    #[test]
    fn bodies_are_covered_by_their_digest() {
        let key = SigningKey::generate().unwrap();
        let uri = "https://hub.example/fed/v1/publish";
        let body = br#"{"items":[]}"#;
        let h = signed(&key, "POST", uri, Some(body), 50);
        assert!(h.signature_input.contains("\"content-digest\""));
        check(&key, &h, "POST", uri, Some(body), 50).unwrap();
        let e = check(&key, &h, "POST", uri, Some(br#"{"items":[1]}"#), 50).unwrap_err();
        assert!(e.0.contains("Content-Digest"), "{e}");
        // A body the signature doesn't cover is refused.
        let bare = signed(&key, "POST", uri, None, 50);
        let e = check(&key, &bare, "POST", uri, Some(body), 50).unwrap_err();
        assert!(e.0.contains("cover"), "{e}");
    }

    #[test]
    fn malformed_signatures_are_refused() {
        let key = SigningKey::generate().unwrap();
        let uri = "https://hub.example/fed/v1/feed";
        let good = signed(&key, "GET", uri, None, 10);
        let cases: Vec<(String, String, &str)> = vec![
            (
                good.signature_input.replace("sig1=", "sig2="),
                good.signature.clone(),
                "different",
            ),
            (
                format!("{}, sig2=()", good.signature_input),
                good.signature.clone(),
                "exactly one",
            ),
            (
                good.signature_input
                    .replace(";alg=\"ed25519\"", ";alg=\"rsa-pss-sha512\""),
                good.signature.clone(),
                "algorithm",
            ),
            (
                good.signature_input.replace("\"@target-uri\"", "\"@path\""),
                good.signature.clone(),
                "cover",
            ),
            (
                good.signature_input.replace(";created=10", ""),
                good.signature.clone(),
                "created",
            ),
            (
                format!("{};created=11", good.signature_input),
                good.signature.clone(),
                "repeated",
            ),
            (
                good.signature_input
                    .split(";tag=")
                    .next()
                    .unwrap()
                    .to_owned(),
                good.signature.clone(),
                "no tag",
            ),
            (
                format!("{};tag=\"h_x\"", good.signature_input),
                good.signature.clone(),
                "repeated",
            ),
            (
                format!("{};foo=1", good.signature_input),
                good.signature.clone(),
                "unsupported parameter",
            ),
            (
                good.signature_input.clone(),
                "sig1=:AAAA:".to_owned(),
                "64 bytes",
            ),
            (
                good.signature_input.clone(),
                "sig1=abc".to_owned(),
                "byte sequence",
            ),
        ];
        for (input, sig, why) in cases {
            let r = parse(
                &Received {
                    method: "GET",
                    target_uri: uri,
                    signature_input: Some(&input),
                    signature: Some(&sig),
                    content_digest: None,
                    body: None,
                },
                10,
            );
            let e = r.unwrap_err();
            assert!(e.0.contains(why), "{input} / {sig}: {e}");
        }
        let unsigned = parse(
            &Received {
                method: "GET",
                target_uri: uri,
                signature_input: None,
                signature: None,
                content_digest: None,
                body: None,
            },
            10,
        );
        assert!(unsigned.unwrap_err().0.contains("not signed"));
    }
}
