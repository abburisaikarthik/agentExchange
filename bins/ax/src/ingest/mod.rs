//! `ax ingest`: public importers (ADR-0032).
//!
//! Each importer reads one public source whose terms were reviewed in
//! writing (`docs/sources/<importer>.md`) and turns it into facts, never
//! prose: what breaks, why, and the fix, with the source's URL and license
//! on every record. Nothing is sent by the importer itself: candidates go
//! to a file, then to the owner's review queue with `ax ingest submit`.

pub mod releases;
pub mod rustsec;

use std::collections::HashSet;

use ax_api::{Provenance, PublicProvenance, SeedRequest, SeedSource};
use serde::Serialize;
use serde_json::Value;

/// An importer and the terms it runs under.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Importer {
    /// Its name (`ax ingest <name>`).
    pub name: &'static str,
    /// What it reads.
    pub source: &'static str,
    /// The SPDX license every record carries.
    pub license: &'static str,
    /// The written terms review.
    pub terms_review: &'static str,
}

/// The importers that ship. Sources whose terms are unclear are listed in
/// `docs/sources/README.md` and have no importer.
pub const IMPORTERS: &[Importer] = &[
    Importer {
        name: "rustsec",
        source: "RustSec advisory database (github.com/rustsec/advisory-db)",
        license: "CC0-1.0",
        terms_review: "docs/sources/rustsec.md",
    },
    Importer {
        name: "rust-releases",
        source: "Rust release notes (RELEASES.md in github.com/rust-lang/rust)",
        license: "MIT OR Apache-2.0",
        terms_review: "docs/sources/rust-releases.md",
    },
];

/// An importer by name.
#[must_use]
pub fn importer(name: &str) -> Option<&'static Importer> {
    IMPORTERS.iter().find(|i| i.name == name)
}

/// A checked `source: public` seed.
///
/// # Errors
/// The record is invalid.
#[allow(clippy::too_many_arguments)]
pub fn seed(
    importer: &Importer,
    registry: &ax_schema::KindRegistry,
    key: String,
    item: &str,
    source_url: String,
    fetched_at: &str,
    question: Value,
    answer: Value,
) -> Result<SeedRequest, String> {
    let (question, answer) = crate::cold::checked(registry, question, answer)?;
    Ok(SeedRequest {
        source: SeedSource::Public,
        key,
        space: None,
        question,
        answer,
        source_url: Some(source_url),
        license: Some(importer.license.to_owned()),
        provenance: Provenance::Public(PublicProvenance {
            importer: importer.name.to_owned(),
            item: item.chars().take(200).collect(),
            terms_review: importer.terms_review.to_owned(),
            fetched_at: fetched_at.to_owned(),
        }),
    })
}

/// Lowercased words of a text, punctuation dropped.
fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// How many words in a row count as copied text.
pub const VERBATIM_RUN: usize = 8;

/// Whether `text` shares a run of [`VERBATIM_RUN`] or more words with
/// `source`: the guard that keeps importers to facts in their own words.
#[must_use]
pub fn copies(text: &str, source: &str) -> bool {
    let source = words(source);
    if source.len() < VERBATIM_RUN {
        return false;
    }
    let runs: HashSet<&[String]> = source.windows(VERBATIM_RUN).collect();
    words(text).windows(VERBATIM_RUN).any(|w| runs.contains(w))
}

/// A tag from free text: lowercase, dashes, at most 40 characters.
#[must_use]
pub fn tag(s: &str) -> Option<String> {
    let t: String = s
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || ".+#-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect();
    let t = t.trim_matches('-').chars().take(40).collect::<String>();
    let ok = t.chars().next().is_some_and(|c| c.is_ascii_alphanumeric());
    ok.then_some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copied_runs_are_caught_and_paraphrase_is_not() {
        let source = "The `foo` lint now fires on unused imports in macro expansions, \
                      which may break builds that deny warnings.";
        assert!(copies(
            "now fires on unused imports in macro expansions, which may break",
            source
        ));
        assert!(!copies(
            "Builds with deny(warnings) fail because foo reports unused imports from macros",
            source
        ));
        assert!(!copies("short", "short"));
    }

    #[test]
    fn tags_are_normalized() {
        assert_eq!(
            tag("Memory Corruption").as_deref(),
            Some("memory-corruption")
        );
        assert_eq!(tag("  --  ").as_deref(), None);
        assert_eq!(tag("code-execution").as_deref(), Some("code-execution"));
    }
}
