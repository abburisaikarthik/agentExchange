//! Environment compatibility between a searcher and an answer.
//!
//! An answer's `applies_to` is a hard filter: if it names OS families or
//! version requirements and the searcher's environment is known to fall
//! outside them, the answer is dropped. Its `verified_env` is a soft signal:
//! answers verified on a different OS or language rank a little lower.

use std::cmp::Ordering;

use ax_schema::kinds::{Env, EnvRequirements, OsFamily};
use serde_json::Value;

/// Multiplier when the verified OS differs from the searcher's.
const OS_MISMATCH: f32 = 0.85;
/// Multiplier when none of the searcher's languages were in the verified env.
const LANGUAGE_MISMATCH: f32 = 0.85;

/// The env facts stored with a search document.
#[derive(Debug, Default)]
pub struct DocEnv {
    /// Hard requirements (answers).
    pub applies_to: Option<EnvRequirements>,
    /// Where the fix was verified (answers) or where the problem occurred
    /// (questions).
    pub env: Option<Env>,
}

impl DocEnv {
    /// Parse stored JSON; unknown or malformed parts are ignored.
    #[must_use]
    pub fn from_json(v: &Value) -> Self {
        Self {
            applies_to: v
                .get("applies_to")
                .and_then(|a| serde_json::from_value(a.clone()).ok()),
            env: v
                .get("env")
                .and_then(|e| serde_json::from_value(e.clone()).ok()),
        }
    }
}

/// `None` if the answer does not apply to `query`; otherwise a ranking
/// multiplier in `(0, 1]`.
#[must_use]
pub fn compatibility(query: &Env, doc: &DocEnv) -> Option<f32> {
    if let Some(req) = &doc.applies_to
        && !applies(query, req)
    {
        return None;
    }
    let mut factor = 1.0;
    if let Some(env) = &doc.env {
        if let (Some(q), Some(d)) = (&query.os, &env.os)
            && q.family != d.family
            && q.family != OsFamily::Any
            && d.family != OsFamily::Any
        {
            factor *= OS_MISMATCH;
        }
        if !query.languages.is_empty()
            && !env.languages.is_empty()
            && !query
                .languages
                .keys()
                .any(|k| env.languages.contains_key(k))
        {
            factor *= LANGUAGE_MISMATCH;
        }
    }
    Some(factor)
}

fn applies(query: &Env, req: &EnvRequirements) -> bool {
    if let Some(os) = &query.os
        && !req.os.is_empty()
        && os.family != OsFamily::Any
        && !req
            .os
            .iter()
            .any(|f| *f == OsFamily::Any || *f == os.family)
    {
        return false;
    }
    let all_met = |reqs: &std::collections::BTreeMap<String, String>,
                   have: &std::collections::BTreeMap<String, String>| {
        reqs.iter().all(|(name, constraint)| {
            have.get(name)
                .is_none_or(|version| satisfies(version, constraint) != Some(false))
        })
    };
    all_met(&req.languages, &query.languages)
        && all_met(&req.packages, &query.packages)
        && all_met(&req.tools, &query.tools)
}

/// Whether `version` meets `constraint`: comma- or space-separated clauses
/// of `>=`, `<=`, `>`, `<`, `=`, `==`, `===`, `!=`, `^`, `~`, `~=` (PEP 440
/// compatible release) or `~>` (the same, in Ruby) and plain or wildcard
/// (`3.12.x`, `3.*`) versions. `==` and `!=` are exact (missing parts count
/// as zero) unless the version ends in a wildcard, as in PEP 440; a bare
/// or `=` version is a prefix (`3.12` matches `3.12.8`). `None` when either side can't be
/// parsed, so unknown syntax never hides an answer.
#[must_use]
pub fn satisfies(version: &str, constraint: &str) -> Option<bool> {
    let have = parse_version(version)?;
    let mut any = false;
    for clause in clauses(constraint) {
        let clause = clause.as_str();
        any = true;
        let (op, rest) = split_op(clause);
        let rest = rest.trim_start_matches('v');
        if rest == "*" || rest.eq_ignore_ascii_case("x") {
            continue;
        }
        let (stem, wildcard) = match rest.rsplit_once('.') {
            Some((stem, tail)) if tail == "*" || tail.eq_ignore_ascii_case("x") => (stem, true),
            _ => (rest, false),
        };
        let want = parse_version(stem)?;
        let ok = match op {
            ">=" => cmp(&have, &want) != Ordering::Less,
            "<=" => cmp(&have, &want) != Ordering::Greater,
            ">" => cmp(&have, &want) == Ordering::Greater,
            "<" => cmp(&have, &want) == Ordering::Less,
            "==" if wildcard => prefix_eq(&have, &want),
            "==" | "===" => cmp(&have, &want) == Ordering::Equal,
            "!=" if wildcard => !prefix_eq(&have, &want),
            "!=" => cmp(&have, &want) != Ordering::Equal,
            "^" => {
                let lead = want
                    .iter()
                    .position(|&p| p != 0)
                    .unwrap_or(want.len().saturating_sub(1));
                cmp(&have, &want) != Ordering::Less
                    && prefix_eq(&have, &want[..=lead.min(want.len() - 1)])
            }
            "~" => {
                let keep = if want.len() > 1 { 2 } else { 1 };
                cmp(&have, &want) != Ordering::Less && prefix_eq(&have, &want[..keep])
            }
            // `~=3.12` is `>=3.12, ==3.*`: the last given part may rise.
            // A single part (`~=3`) is invalid.
            "~=" => {
                if want.len() < 2 {
                    return None;
                }
                cmp(&have, &want) != Ordering::Less && prefix_eq(&have, &want[..want.len() - 1])
            }
            _ if wildcard => prefix_eq(&have, &want),
            // A bare or `=` version matches every release it prefixes
            // (`3.12` matches `3.12.8`).
            _ => prefix_eq(&have, &want),
        };
        if !ok {
            return Some(false);
        }
    }
    any.then_some(true)
}

/// Split on commas and spaces, keeping an operator written apart from its
/// version (`>= 3.12`, `~> 2.7`) with it.
fn clauses(constraint: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut pending = String::new();
    for token in constraint
        .split([',', ' '])
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        if token.chars().all(|c| "<>=!^~".contains(c)) {
            pending.push_str(token);
        } else {
            out.push(format!("{pending}{token}"));
            pending.clear();
        }
    }
    if !pending.is_empty() {
        out.push(pending);
    }
    out
}

fn split_op(clause: &str) -> (&str, &str) {
    // Longer operators first, so `~=` is never read as `~` then `=3.12`.
    for op in [
        "===", "~=", "~>", ">=", "<=", "==", "!=", ">", "<", "=", "^", "~",
    ] {
        if let Some(rest) = clause.strip_prefix(op) {
            let op = if op == "~>" { "~=" } else { op };
            return (op, rest.trim());
        }
    }
    ("", clause)
}

fn parse_version(v: &str) -> Option<Vec<u64>> {
    let core = v
        .trim()
        .trim_start_matches('v')
        .split(['-', '+', ' '])
        .next()?;
    let parts: Option<Vec<u64>> = core.split('.').map(|p| p.parse().ok()).collect();
    parts.filter(|p| !p.is_empty())
}

fn cmp(have: &[u64], want: &[u64]) -> Ordering {
    let len = have.len().max(want.len());
    (0..len)
        .map(|idx| {
            let part = |v: &[u64]| v.get(idx).copied().unwrap_or(0);
            part(have).cmp(&part(want))
        })
        .find(|o| o.is_ne())
        .unwrap_or(Ordering::Equal)
}

fn prefix_eq(have: &[u64], want: &[u64]) -> bool {
    want.iter()
        .enumerate()
        .all(|(i, w)| have.get(i).copied().unwrap_or(0) == *w)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn version_constraints() {
        for (v, c, want) in [
            ("3.12.8", ">=3.12", Some(true)),
            ("3.11.9", ">=3.12", Some(false)),
            ("3.12.8", "3.12", Some(true)),
            ("3.13.0", "3.12.x", Some(false)),
            ("18.19.0", ">=18, <20", Some(true)),
            ("20.1.0", ">=18 <20", Some(false)),
            ("1.4.2", "^1.2", Some(true)),
            ("2.0.0", "^1.2", Some(false)),
            ("0.3.5", "^0.3.1", Some(true)),
            ("0.4.0", "^0.3.1", Some(false)),
            ("1.2.9", "~1.2.3", Some(true)),
            ("1.3.0", "~1.2.3", Some(false)),
            ("v22.3.0", "!=22.3.0", Some(false)),
            ("3.12.8", "==3.12", Some(false)),
            ("3.12.0", "==3.12", Some(true)),
            ("3.12.8", "==3.12.*", Some(true)),
            ("3.13.0", "==3.12.*", Some(false)),
            ("3.12.8", "!=3.12", Some(true)),
            ("3.12.0", "!=3.12", Some(false)),
            ("3.12.8", "!=3.12.*", Some(false)),
            ("3.13.0", "!=3.12.*", Some(true)),
            ("3.12.8", "=3.12", Some(true)),
            ("3.12", "*", Some(true)),
            ("latest", ">=3", None),
            ("3.12", "~=3.12 weird", None),
            ("3.12.1", "~=3.12", Some(true)),
            ("3.13.0", "~=3.12", Some(true)),
            ("3.11.9", "~=3.12", Some(false)),
            ("4.0", "~=3.12", Some(false)),
            ("3.12.4", "~=3.12.2", Some(true)),
            ("3.13.0", "~=3.12.2", Some(false)),
            ("3.12.1", "~=3", None),
            ("2.7.3", "~> 2.7", Some(true)),
            ("3.12.8", ">= 3.12, < 3.13", Some(true)),
            ("3.13.0", ">= 3.12, < 3.13", Some(false)),
            ("3.0.0", "~> 2.7", Some(false)),
            ("3.12.0", "===3.12", Some(true)),
            ("3.12.1", "===3.12", Some(false)),
        ] {
            assert_eq!(satisfies(v, c), want, "{v} {c}");
        }
    }

    fn env(v: Value) -> Env {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn applies_to_filters_and_verified_env_demotes() {
        let doc = DocEnv::from_json(&json!({
            "applies_to": { "os": ["linux", "macos"], "languages": { "python": ">=3.12" } },
            "env": { "os": { "family": "linux" }, "languages": { "python": "3.12.8" } }
        }));
        assert_eq!(
            compatibility(&env(json!({ "os": { "family": "windows" } })), &doc),
            None
        );
        assert_eq!(
            compatibility(&env(json!({ "languages": { "python": "3.11.4" } })), &doc),
            None
        );
        assert_eq!(compatibility(&env(json!({})), &doc), Some(1.0));
        let mac = compatibility(&env(json!({ "os": { "family": "macos" } })), &doc).unwrap();
        assert!((mac - OS_MISMATCH).abs() < 1e-6);
        // Unknown versions never hide an answer.
        assert_eq!(
            compatibility(&env(json!({ "languages": { "python": "nightly" } })), &doc),
            Some(1.0)
        );
        let node = compatibility(&env(json!({ "languages": { "node": "22.1.0" } })), &doc).unwrap();
        assert!((node - LANGUAGE_MISMATCH).abs() < 1e-6);
    }
}
