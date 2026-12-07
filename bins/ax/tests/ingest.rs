//! `ax ingest` on synthetic sources with a fake extractor: no `claude`,
//! no network.

use std::sync::Mutex;

use ax::{
    cold,
    extract::{Error, Extractor, Task},
    ingest::{self, releases, rustsec},
};
use ax_api::{Provenance, SeedSource};
use serde_json::{Value, json};

const AT: &str = "2031-06-01T00:00:00Z";

fn advisory(id: &str, krate: &str, extra: &str, patched: &str) -> String {
    format!(
        "```toml\n[advisory]\nid = \"{id}\"\npackage = \"{krate}\"\ndate = \"2031-01-02\"\n\
         categories = [\"denial-of-service\"]\naliases = [\"CVE-2031-1234\"]\n{extra}\n\n\
         [versions]\npatched = [{patched}]\n```\n\n# Title\n\nSome prose that stays out.\n"
    )
}

#[test]
fn the_rustsec_importer_keeps_only_cc0_advisories_with_a_fix() {
    let dir = tempfile::tempdir().unwrap();
    let write = |krate: &str, id: &str, text: String| {
        let d = dir.path().join("crates").join(krate);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(format!("{id}.md")), text).unwrap();
    };
    write(
        "fake-a",
        "RUSTSEC-2031-0001",
        advisory(
            "RUSTSEC-2031-0001",
            "fake-a",
            "",
            "\">= 2.0.1\", \"^1.9.4\"",
        ),
    );
    write(
        "fake-a",
        "RUSTSEC-2031-0002",
        advisory(
            "RUSTSEC-2031-0002",
            "fake-a",
            "license = \"CC-BY-4.0\"",
            "\">= 3\"",
        ),
    );
    write(
        "fake-b",
        "RUSTSEC-2031-0003",
        advisory(
            "RUSTSEC-2031-0003",
            "fake-b",
            "withdrawn = \"2031-02-01\"",
            "\">= 1\"",
        ),
    );
    write(
        "fake-b",
        "RUSTSEC-2031-0004",
        advisory("RUSTSEC-2031-0004", "fake-b", "", ""),
    );
    std::fs::write(
        dir.path().join("crates/fake-b/README.md"),
        "not an advisory",
    )
    .unwrap();

    let (seeds, s) = rustsec::import(dir.path(), None, 100, AT, None);
    assert_eq!(
        (s.read, s.records, s.not_cc0, s.withdrawn, s.no_fix),
        (4, 1, 1, 1, 1)
    );
    let seed = &seeds[0];
    assert_eq!(seed.source, SeedSource::Public);
    assert_eq!(seed.license.as_deref(), Some("CC0-1.0"));
    assert!(seed.question.to_string().contains("RUSTSEC-2031-0001"));
    assert!(
        seed.answer["cause"]
            .as_str()
            .unwrap()
            .contains(">= 2.0.1 or ^1.9.4")
    );
    assert!(!seed.answer.to_string().contains("prose that stays out"));

    let only_b = rustsec::import(dir.path(), Some("fake-b"), 100, AT, None).1;
    assert_eq!(only_b.read, 2);
    let capped = rustsec::import(dir.path(), None, 0, AT, None).0;
    assert_eq!(capped.len(), 0);

    // Candidates round-trip, and the review view names source and license.
    let file = dir.path().join("out.jsonl");
    cold::write_candidates(&file, &seeds).unwrap();
    let back = cold::read_candidates(&file).unwrap();
    assert_eq!(back, seeds);
    let mut shown = Vec::new();
    cold::show(&back[0], &mut shown).unwrap();
    let shown = String::from_utf8(shown).unwrap();
    assert!(
        shown.contains("rustsec") && shown.contains("CC0-1.0"),
        "{shown}"
    );
    assert!(shown.contains("https://rustsec.org/advisories/RUSTSEC-2031-0001.html"));
}

const RELEASES: &str = "\
Version 9.3.0 (2031-07-01)
==========================

Compatibility Notes
-------------------
- [The `frobnicate` lint now fires on unused generic parameters in trait
  impls, which breaks crates that build with warnings denied.](https://example.invalid/pull/10)
- [Support for the imaginary-os target was removed.](https://example.invalid/pull/11)
- [`Widget::spin` now panics when called with a zero count instead of returning
  an empty iterator.](https://example.invalid/pull/12)

Version 9.2.0 (2031-05-01)
==========================

Compatibility Notes
-------------------
- [Something older changed in a way that matters for
  nobody in this test.](https://example.invalid/pull/9)
";

/// Answers with a canned extraction and records what it was asked.
struct Fake {
    answer: Value,
    asked: Mutex<Vec<String>>,
}

impl Extractor for Fake {
    fn name(&self) -> String {
        "fake".into()
    }

    fn extract(&self, task: &Task<'_>) -> Result<Value, Error> {
        self.asked.lock().unwrap().push(task.input.to_owned());
        Ok(self.answer.clone())
    }
}

#[test]
fn release_notes_become_facts_and_copied_wording_is_dropped() {
    let rs = releases::parse(RELEASES);
    assert_eq!(rs.len(), 2);
    let fake = Fake {
        answer: json!({ "items": [
            {
                "note": 1, "verdict": "fix",
                "symptom": "Builds that deny warnings fail after the upgrade with frobnicate \
                            errors on trait impls",
                "error_text": "error: unused generic parameter (frobnicate)",
                "cause": "The frobnicate lint was extended to generic parameters of trait \
                          impls in 9.3.0.",
                "steps": [
                    { "op": "note", "text": "Remove the unused generic parameter, or allow \
                                             frobnicate on that impl." },
                    { "op": "config", "target": "Cargo.toml", "key": "lints.rust.frobnicate",
                      "value": "warn" }
                ],
                "tags": ["Lints", "warnings"]
            },
            { "note": 2, "verdict": "skip" },
            {
                "note": 3, "verdict": "fix",
                "symptom": "Widget::spin now panics when called with a zero count instead of \
                            returning an empty iterator",
                "cause": "Changed behavior.",
                "steps": [{ "op": "note", "text": "Check the count first." }]
            },
            { "note": 99, "verdict": "fix", "symptom": "x", "cause": "y",
              "steps": [{ "op": "run", "cmd": "cargo build" }] },
            { "note": 1, "verdict": "fix", "symptom": "x", "cause": "y", "steps": [] }
        ]}),
        asked: Mutex::new(Vec::new()),
    };
    let registry = ax_schema::KindRegistry::builtin();
    let floor = releases::numbers("9.3");
    let newer: Vec<_> = rs.into_iter().filter(|r| r.numbers() >= floor).collect();
    let (seeds, s) = releases::import(&newer, &fake, &registry, AT, |_| {});
    assert_eq!(fake.asked.lock().unwrap().len(), 1, "only 9.3.0 was sent");
    assert_eq!(
        (
            s.releases, s.notes, s.records, s.skipped, s.copied, s.invalid
        ),
        (1, 3, 1, 1, 1, 2)
    );
    let seed = &seeds[0];
    assert_eq!(seed.license.as_deref(), Some("MIT OR Apache-2.0"));
    assert_eq!(
        seed.source_url.as_deref(),
        Some("https://github.com/rust-lang/rust/blob/master/RELEASES.md#version-930-2031-07-01")
    );
    assert_eq!(seed.answer["applies_to"]["languages"]["rust"], ">=9.3.0");
    assert_eq!(
        seed.question["problem"]["env"]["languages"]["rust"],
        "9.3.0"
    );
    let tags = seed.question["tags"].to_string();
    assert!(
        tags.contains("rust-9.3") && tags.contains("lints"),
        "{tags}"
    );
    let Provenance::Public(p) = &seed.provenance else {
        panic!()
    };
    assert_eq!(p.importer, "rust-releases");
    assert_eq!(p.terms_review, "docs/sources/rust-releases.md");
    assert!(seed.key.starts_with("public:rust-releases:9.3.0:"));
}

#[test]
fn every_shipped_importer_has_a_terms_review_and_a_redistributable_license() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for i in ingest::IMPORTERS {
        let review = std::fs::read_to_string(root.join(i.terms_review))
            .unwrap_or_else(|e| panic!("{}: {e}", i.terms_review));
        assert!(
            review.contains(i.license),
            "{} doesn't state {}",
            i.terms_review,
            i.license
        );
        assert!(
            ax_schema::License::new(i.license).allows_redistribution(),
            "{}",
            i.license
        );
    }
    assert!(root.join("docs/sources/README.md").exists());
}
