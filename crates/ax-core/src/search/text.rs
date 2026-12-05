//! Text preparation for the lexical pass.
//!
//! Postgres' English parser keeps `ERR_REQUIRE_ESM`, `node_modules/chalk`,
//! and `useEffect` as single tokens or splits them inconsistently. We append
//! their parts, so a query for "require esm" or "use effect" still matches,
//! while the original tokens stay for exact lexeme hits.

/// The text plus the parts of compound identifiers.
#[must_use]
pub fn expand(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    out.push_str(text);
    let mut extra = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || "\"'`()[]{}<>,;=".contains(c)) {
        let parts = split_identifier(token);
        if parts.len() > 1 {
            extra.extend(parts);
        }
    }
    if !extra.is_empty() {
        out.push('\n');
        out.push_str(&extra.join(" "));
    }
    out
}

/// Split on `_ - . / \ : @` and lower-to-upper case changes; drop parts
/// shorter than two characters.
fn split_identifier(token: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut prev: Option<char> = None;
    for c in token.chars() {
        if "_-./\\:@".contains(c) {
            push(&mut parts, &mut cur);
            prev = None;
            continue;
        }
        if let Some(p) = prev
            && p.is_lowercase()
            && c.is_uppercase()
        {
            push(&mut parts, &mut cur);
        }
        cur.push(c);
        prev = Some(c);
    }
    push(&mut parts, &mut cur);
    parts
}

fn push(parts: &mut Vec<String>, cur: &mut String) {
    if cur.chars().count() >= 2 {
        parts.push(std::mem::take(cur).to_lowercase());
    } else {
        cur.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_compound_identifiers() {
        let e = expand("Error [ERR_REQUIRE_ESM]: require() of node_modules/chalk/index.js");
        assert!(e.contains("err require esm"));
        assert!(e.contains("node modules chalk index js"));
        assert!(expand("useEffect is not defined").contains("use effect"));
    }

    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(expand("no space left on device"), "no space left on device");
    }
}
