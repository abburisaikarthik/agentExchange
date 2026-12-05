//! Text encodings used in identifiers and signatures.

use std::sync::LazyLock;

use data_encoding::{BASE64URL_NOPAD, Encoding, HEXLOWER, Specification};

/// RFC 4648 base32 alphabet in lowercase, without padding.
pub(crate) static BASE32_LOWER: LazyLock<Encoding> = LazyLock::new(|| {
    let mut spec = Specification::new();
    spec.symbols.push_str("abcdefghijklmnopqrstuvwxyz234567");
    spec.encoding()
        .expect("static base32 specification is valid")
});

pub(crate) fn base32(bytes: &[u8]) -> String {
    BASE32_LOWER.encode(bytes)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    HEXLOWER.encode(bytes)
}

pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    HEXLOWER.decode(s.as_bytes()).ok()
}

pub(crate) fn b64url(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

pub(crate) fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    BASE64URL_NOPAD.decode(s.as_bytes()).ok()
}
