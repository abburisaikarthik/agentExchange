//! Error-signature normalization and hashing, shared by client and server.
//!
//! An error signature is a set of keys derived from raw error output. Each
//! key is a normalized error line with machine- and run-specific parts
//! (paths, line numbers, addresses, versions, ports, timestamps) replaced by
//! typed placeholders, hashed for exact lookup.
//!
//! Keys come at two levels (ADR-0011, ADR-0016, spike d):
//!
//! - [`Level::Exact`] keeps identity-bearing tokens: error codes, quoted
//!   identifiers, package names inside dependency paths, file extensions,
//!   well-known ports. An exact hit means "the same error", which can still
//!   have several causes, so callers report how many records share a key.
//! - [`Level::Shape`] generalizes to the error family (quoted values, paths,
//!   identifiers with digits become placeholders) and adds clause and tail
//!   keys for wrapped errors. Shape hits feed ranking, never the hook pointer.
//!
//! Keys are ordered specific to general; the first exact key is the primary
//! error (the innermost exception where the ecosystem has one). Hashes mix in
//! [`SIG_VERSION`] and the level, so a normalizer change never collides with
//! keys stored by an older version: bump the version and re-index.

mod extract;
mod normalize;

use std::{fmt, str::FromStr, sync::LazyLock};

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

pub use normalize::{normalize_line, shape_line};

/// Normalizer version. Stored with every signature; bump on any change that
/// alters key text.
pub const SIG_VERSION: u32 = 1;

/// Maximum keys per signature.
pub const MAX_KEYS: usize = 32;
/// Maximum key length in bytes.
const MAX_KEY_BYTES: usize = 400;
/// A key needs this many words (two or more letters, outside placeholders).
const MIN_WORDS: usize = 4;
/// Clause keys and tail keys are cut from lines longer than this many tokens.
const TAIL_FROM_TOKENS: usize = 8;
const TAIL_TOKENS: usize = 6;

/// How specific a key is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Same error, identity tokens kept.
    Exact,
    /// Same error family.
    Shape,
}

impl Level {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Shape => "shape",
        }
    }
}

/// Toolchain that most likely produced the output. A ranking hint only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ecosystem {
    /// Python and pip.
    Python,
    /// Node.js, npm, pnpm, yarn, bundlers.
    Node,
    /// TypeScript compiler.
    Typescript,
    /// Rust and cargo.
    Rust,
    /// Go.
    Go,
    /// Java, Kotlin, Gradle, Maven.
    Jvm,
    /// `PostgreSQL`.
    Postgres,
    /// Docker and `BuildKit`.
    Docker,
    /// Git.
    Git,
    /// `PowerShell`.
    Powershell,
    /// Unknown.
    Other,
}

/// 128-bit key hash, written as 32 lowercase hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SigHash([u8; 16]);

impl SigHash {
    /// Hash of a key: `SHA-256("axsig/<version>\n<level>\n<text>")[..16]`.
    #[must_use]
    pub fn of(level: Level, text: &str) -> Self {
        let mut h = Sha256::new();
        h.update(format!("axsig/{SIG_VERSION}\n{}\n", level.as_str()).as_bytes());
        h.update(text.as_bytes());
        let digest = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[..16]);
        Self(out)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for SigHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for SigHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigHash({self})")
    }
}

/// Malformed [`SigHash`] text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("signature hash must be 32 lowercase hex digits")]
pub struct SigHashError;

impl FromStr for SigHash {
    type Err = SigHashError;

    fn from_str(s: &str) -> Result<Self, SigHashError> {
        if s.len() != 32
            || !s
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(SigHashError);
        }
        let mut out = [0u8; 16];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| SigHashError)?;
        }
        Ok(Self(out))
    }
}

impl Serialize for SigHash {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SigHash {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// One signature key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigKey {
    /// Specificity.
    pub level: Level,
    /// Normalized text. Contains no paths, hosts, or user names from the input.
    pub text: String,
    /// Lookup hash.
    pub hash: SigHash,
}

impl SigKey {
    fn new(level: Level, text: String) -> Self {
        let hash = SigHash::of(level, &text);
        Self { level, text, hash }
    }
}

/// The signature of one error output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    /// [`SIG_VERSION`] that produced the keys.
    pub version: u32,
    /// Likely ecosystem.
    pub ecosystem: Ecosystem,
    /// Keys, specific to general. Empty when nothing error-like was found.
    pub keys: Vec<SigKey>,
}

impl Signature {
    /// The primary exact key, if any.
    #[must_use]
    pub fn primary(&self) -> Option<&SigKey> {
        self.keys.iter().find(|k| k.level == Level::Exact)
    }

    /// Hashes at one level.
    pub fn hashes(&self, level: Level) -> impl Iterator<Item = SigHash> + '_ {
        self.keys
            .iter()
            .filter(move |k| k.level == level)
            .map(|k| k.hash)
    }

    /// Whether no key was produced.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// A sentence ends at `.` or `?`; `!` is part of tool prefixes (`npm ERR!`, `BUG!`).
static SENTENCE_END: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[.?](?:\s|$)").expect("static regex"));
static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<[^<>\s]+>").expect("static regex"));
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[a-z_]{2,}").expect("static regex"));
/// An error-type token that starts an inner message: `urlerror:`,
/// `error ts2307:`, `error[e0658]:`, `fatal:`, `[ssl: `.
static MARKER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:[a-z_][\w.]*)?(?:error|exception|fatal|panic|warning)(?:\s?\[[\w-]+\]|\s[a-z]{1,4}\d+)?:|\[[a-z_]+:\s")
        .expect("static regex")
});
/// Lines that say a tool failed without saying why: never keys.
static GENERIC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"command failed with exit code|exited with (?:exit )?code|process completed with exit code",
        r"|^npm err! (?:a complete log|code elifecycle|errno|failed at the|this is probably not a problem)",
        r"|^error: could not compile|aborting due to|for more information about this error",
        r"|^warning: build failed|^(?:error: )?(?:build|compilation|tests?) failed$|^error: (?:script|lifecycle)",
        r"|^elifecycle|^err_pnpm_recursive_run_first_fail|^make(?:\[<n>\])?: \*\*\*",
        r"|returned a non-zero code|did not complete successfully: exit code|^the above exception was",
    ))
    .expect("static regex")
});

fn first_sentence(s: &str) -> &str {
    SENTENCE_END.find(s).map_or(s, |m| &s[..m.start()])
}

/// Trim trailing punctuation and unbalanced closing brackets.
fn trim_key(s: &str) -> String {
    let trim = |t: &str| {
        t.trim_end_matches(|c: char| c.is_whitespace() || ".,;:!".contains(c))
            .to_owned()
    };
    let mut t = trim(s.trim_start());
    while let Some(last) = t.chars().last() {
        let open = match last {
            ')' => '(',
            ']' => '[',
            '>' => '<',
            '}' => '{',
            _ => break,
        };
        if t.matches(last).count() <= t.matches(open).count() {
            break;
        }
        t.pop();
        t = trim(&t);
    }
    let mut end = t.len().min(MAX_KEY_BYTES);
    while !t.is_char_boundary(end) {
        end -= 1;
    }
    t.truncate(end);
    t
}

fn word_count(s: &str) -> usize {
    WORD.find_iter(&PLACEHOLDER.replace_all(s, " ")).count()
}

fn usable(key: &str) -> bool {
    word_count(key) >= MIN_WORDS && !GENERIC.is_match(key)
}

/// Clause keys (after each `": "`) and the tail of a long shape key.
fn shape_parts(shape: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, _) in shape.match_indices(": ") {
        out.push(trim_key(&shape[i + 2..]));
    }
    let tokens: Vec<&str> = shape.split_whitespace().collect();
    if tokens.len() > TAIL_FROM_TOKENS {
        out.push(trim_key(&tokens[tokens.len() - TAIL_TOKENS..].join(" ")));
    }
    out
}

/// Compute the signature of raw error output (a failed command's stderr, a
/// stack trace, a compiler message). Never fails; output with nothing
/// error-like yields an empty key list.
#[must_use]
pub fn signature(error_text: &str) -> Signature {
    let lines = extract::clean_lines(error_text);
    let ecosystem = extract::ecosystem(&lines.join("\n"));

    let mut exact: Vec<String> = Vec::new();
    for span in extract::spans(&lines) {
        let norm = normalize_line(&span);
        let full = trim_key(first_sentence(&norm));
        exact.push(full.clone());
        for m in MARKER.find_iter(&full).filter(|m| m.start() > 0) {
            exact.push(trim_key(&full[m.start()..]));
        }
    }

    // A generic line yields no keys at all, including its clauses and tail.
    exact.retain(|e| !GENERIC.is_match(e));

    let mut shape: Vec<String> = Vec::new();
    for e in &exact {
        let s = shape_line(e);
        let parts = shape_parts(&s);
        shape.push(s);
        shape.extend(parts);
    }

    let mut keys: Vec<SigKey> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (level, texts) in [(Level::Exact, exact), (Level::Shape, shape)] {
        for text in texts {
            if keys.len() >= MAX_KEYS {
                break;
            }
            if usable(&text) && seen.insert((level, text.clone())) {
                keys.push(SigKey::new(level, text));
            }
        }
    }
    Signature {
        version: SIG_VERSION,
        ecosystem,
        keys,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exact(s: &str) -> Vec<String> {
        signature(s)
            .keys
            .into_iter()
            .filter(|k| k.level == Level::Exact)
            .map(|k| k.text)
            .collect()
    }

    #[test]
    fn hash_is_pinned() {
        // Changing this value orphans every stored signature: bump SIG_VERSION instead.
        let h = SigHash::of(
            Level::Exact,
            "modulenotfounderror: no module named 'distutils'",
        );
        assert_eq!(h.to_string().parse::<SigHash>().unwrap(), h);
        assert_ne!(
            h,
            SigHash::of(
                Level::Shape,
                "modulenotfounderror: no module named 'distutils'"
            )
        );
        assert_eq!(h.to_string(), PINNED_HASH);
    }

    const PINNED_HASH: &str = "af103281fb24109d6b3d3038d16e31c4";

    #[test]
    fn primary_is_the_innermost_error() {
        let sig = signature(
            "Traceback (most recent call last):\n  File \"/home/u/a.py\", line 3, in <module>\n    import yaml\nModuleNotFoundError: No module named 'yaml'",
        );
        assert_eq!(sig.ecosystem, Ecosystem::Python);
        assert_eq!(
            sig.primary().unwrap().text,
            "modulenotfounderror: no module named 'yaml'"
        );
    }

    #[test]
    fn wrapped_errors_yield_inner_keys() {
        let keys = exact(
            "urllib.error.URLError: <urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:997)>",
        );
        assert!(
            keys.contains(&"[ssl: certificate_verify_failed] certificate verify failed: unable to get local issuer certificate (_ssl.c:<n>)".to_owned()),
            "{keys:?}"
        );
    }

    #[test]
    fn generic_failure_lines_are_not_keys() {
        assert!(signature("error Command failed with exit code 1.").is_empty());
        assert!(
            signature("error: could not compile `foo` (lib) due to 2 previous errors").is_empty()
        );
        let keys = exact(
            "error[E0382]: borrow of moved value: `config`\nerror: aborting due to 1 previous error",
        );
        assert_eq!(keys[0], "error[e0382]: borrow of moved value: `config`");
        assert!(keys.iter().all(|k| !k.contains("aborting")));
    }

    #[test]
    fn short_or_empty_input() {
        assert!(signature("").is_empty());
        assert!(signature("Killed").is_empty());
        assert!(!signature("Segmentation fault (core dumped)").is_empty());
    }

    #[test]
    fn keys_hold_no_user_data() {
        let sig = signature(
            "Error: EACCES: permission denied, open '/home/alice/proj/.env' (user alice@example.com, host 10.0.0.7:6543)",
        );
        for k in &sig.keys {
            assert!(
                !k.text.contains("alice")
                    && !k.text.contains("10.0.0.7")
                    && !k.text.contains("6543"),
                "{k:?}"
            );
        }
    }

    #[test]
    fn serde_round_trip() {
        let sig = signature("fatal: refusing to merge unrelated histories");
        let json = serde_json::to_string(&sig).unwrap();
        assert_eq!(serde_json::from_str::<Signature>(&json).unwrap(), sig);
        assert!(json.contains("\"level\":\"exact\""));
    }
}
