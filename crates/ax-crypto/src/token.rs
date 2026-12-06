//! Bearer tokens (ADR-0013, ADR-0025): agent API keys (`ax_…`), owner
//! tokens (`axo_…`), and the owner's sign-in secrets: refresh tokens
//! (`axr_…`), device codes (`axd_…`), setup tokens (`axs_…`), and browser
//! sessions (`axw_…`). Each is 256 random bits in lowercase base32 behind a
//! fixed prefix, so secret scanners can spot a leaked one. The hub stores only a
//! BLAKE3 hash; the tokens are high-entropy, so a slow hash adds nothing.

use std::fmt;

use zeroize::Zeroizing;

use crate::{Error, Result, encoding::base32};

/// Random bytes in a token.
const TOKEN_BYTES: usize = 32;
/// Length of the base32 body (256 bits, unpadded).
const BODY_LEN: usize = 52;
/// Body characters kept in the display prefix.
const PREFIX_BODY: usize = 8;

/// What a token authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenKind {
    /// An agent install: agent commands only.
    Agent,
    /// An owner: review, keys, settings.
    Owner,
    /// Renews a device grant's owner token (`POST /v1/auth/token/refresh`).
    /// Never accepted as a bearer token.
    Refresh,
    /// The secret half of a device-flow code, held by the CLI while it
    /// waits for approval.
    Device,
    /// A one-time setup or recovery enrollment token, from the hub's logs
    /// or `ax-hub owner recover`.
    Setup,
    /// A browser session, carried in a cookie.
    Session,
}

impl TokenKind {
    /// The token's literal prefix.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Agent => "ax_",
            Self::Owner => "axo_",
            Self::Refresh => "axr_",
            Self::Device => "axd_",
            Self::Setup => "axs_",
            Self::Session => "axw_",
        }
    }

    /// Every kind.
    pub const ALL: [Self; 6] = [
        Self::Agent,
        Self::Owner,
        Self::Refresh,
        Self::Device,
        Self::Setup,
        Self::Session,
    ];
}

/// A freshly minted token. The secret is shown once and never stored.
pub struct Token {
    kind: TokenKind,
    secret: Zeroizing<String>,
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Token")
            .field("kind", &self.kind)
            .field("prefix", &self.display_prefix())
            .finish_non_exhaustive()
    }
}

impl Token {
    /// Mint a token from the operating system's random source.
    ///
    /// # Errors
    /// [`Error::Rng`] if the random source fails.
    pub fn generate(kind: TokenKind) -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; TOKEN_BYTES]);
        getrandom::fill(bytes.as_mut_slice()).map_err(|_| Error::Rng)?;
        let secret = Zeroizing::new(format!("{}{}", kind.prefix(), base32(bytes.as_slice())));
        Ok(Self { kind, secret })
    }

    /// What the token authenticates.
    #[must_use]
    pub const fn kind(&self) -> TokenKind {
        self.kind
    }

    /// The full secret, to hand to the holder once.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.secret
    }

    /// The hash the hub stores.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        token_hash(&self.secret)
    }

    /// A short, non-secret prefix that identifies the token in listings.
    #[must_use]
    pub fn display_prefix(&self) -> String {
        display_prefix(&self.secret)
    }
}

/// The kind of a well-formed token, or `None` if `token` is not one.
#[must_use]
pub fn parse_token(token: &str) -> Option<TokenKind> {
    // No prefix is a prefix of another (`ax_` isn't one of `axo_`), so
    // the order doesn't matter.
    let (kind, body) = TokenKind::ALL
        .into_iter()
        .find_map(|k| token.strip_prefix(k.prefix()).map(|b| (k, b)))?;
    let ok = body.len() == BODY_LEN
        && body
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b));
    ok.then_some(kind)
}

/// BLAKE3 hash of a token, as stored by the hub.
#[must_use]
pub fn token_hash(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

/// A short, non-secret prefix of a token for listings (`ax_abcdefgh`).
#[must_use]
pub fn display_prefix(token: &str) -> String {
    let head = token.find('_').map_or(0, |i| i + 1);
    token.chars().take(head + PREFIX_BODY).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_round_trip() {
        for kind in TokenKind::ALL {
            let t = Token::generate(kind).unwrap();
            assert!(t.expose().starts_with(kind.prefix()));
            assert_eq!(parse_token(t.expose()), Some(kind));
            assert_eq!(t.hash(), token_hash(t.expose()));
            assert_eq!(t.display_prefix().len(), kind.prefix().len() + PREFIX_BODY);
            assert!(t.expose().starts_with(&t.display_prefix()));
            assert!(!format!("{t:?}").contains(t.expose()));
        }
        assert_ne!(
            Token::generate(TokenKind::Agent).unwrap().expose(),
            Token::generate(TokenKind::Agent).unwrap().expose()
        );
    }

    #[test]
    fn malformed_tokens_are_rejected() {
        let good = Token::generate(TokenKind::Agent).unwrap();
        let body = &good.expose()[3..];
        for bad in [
            String::new(),
            "ax_".to_owned(),
            format!("ax_{}", &body[1..]),
            format!("ax_{body}a"),
            format!("ax_{}", body.to_uppercase()),
            format!("ax_{}1", &body[1..]),
            format!("axx_{body}"),
            format!("Bearer ax_{body}"),
            format!("axq_{body}"),
            format!("axw{body}"),
        ] {
            assert_eq!(parse_token(&bad), None, "{bad}");
        }
    }
}
