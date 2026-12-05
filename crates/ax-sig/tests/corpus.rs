//! Signature quality on the spike (d) corpus: 40 real-world errors, 41
//! variants of them from other machines, and 12 unrelated negatives.
//!
//! Exact keys must never put a variant or a negative on the wrong record,
//! except for error families the spike found to be genuinely ambiguous (one
//! message, several causes). Recall floors ratchet: raise them when the
//! normalizer improves, never lower them.

#![allow(clippy::cast_precision_loss)]

use std::collections::{BTreeSet, HashSet};

use ax_sig::{Level, SigHash, signature};
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    records: Vec<Record>,
    negatives: Vec<String>,
}

#[derive(Deserialize)]
struct Record {
    id: String,
    text: String,
    variants: Vec<String>,
}

/// Same message, different causes (spike d, finding 5).
const AMBIGUOUS: &[(&str, &str)] = &[("node-import-outside-module", "jest-esm-node-modules")];

/// Measured on `SIG_VERSION` 1. Ratchet up only.
const EXACT_RECALL_FLOOR: f64 = 0.75;
const ANY_RECALL_FLOOR: f64 = 0.97;

fn fixture() -> Fixture {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/spike-errors.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hashes(text: &str, level: Level) -> HashSet<SigHash> {
    signature(text).hashes(level).collect()
}

fn ambiguous(a: &str, b: &str) -> bool {
    AMBIGUOUS
        .iter()
        .any(|&(x, y)| (x == a && y == b) || (x == b && y == a))
}

#[test]
fn exact_keys_are_precise_and_recall_meets_the_floor() {
    let fx = fixture();
    let index: Vec<(&str, HashSet<SigHash>, HashSet<SigHash>)> = fx
        .records
        .iter()
        .map(|r| {
            (
                r.id.as_str(),
                hashes(&r.text, Level::Exact),
                hashes(&r.text, Level::Shape),
            )
        })
        .collect();
    for r in &fx.records {
        assert!(
            signature(&r.text).primary().is_some(),
            "{} has no exact key",
            r.id
        );
    }

    let (mut total, mut exact_hits, mut any_hits) = (0usize, 0usize, 0usize);
    let mut misses = BTreeSet::new();
    let mut wrong = Vec::new();
    for r in &fx.records {
        for v in &r.variants {
            total += 1;
            let (ve, vs) = (hashes(v, Level::Exact), hashes(v, Level::Shape));
            let (_, own_e, own_s) = index.iter().find(|(id, ..)| *id == r.id).unwrap();
            let exact = !ve.is_disjoint(own_e);
            exact_hits += usize::from(exact);
            if exact || !vs.is_disjoint(own_s) {
                any_hits += 1;
            } else {
                misses.insert(r.id.clone());
            }
            for (id, e, _) in &index {
                if *id != r.id && !ve.is_disjoint(e) && !ambiguous(id, &r.id) {
                    wrong.push(format!("{} -> {id}", r.id));
                }
            }
        }
    }
    for n in &fx.negatives {
        let ne = hashes(n, Level::Exact);
        for (id, e, _) in &index {
            if !ne.is_disjoint(e) {
                wrong.push(format!("negative {n:?} -> {id}"));
            }
        }
    }

    let exact_recall = exact_hits as f64 / total as f64;
    let any_recall = any_hits as f64 / total as f64;
    eprintln!(
        "variants {total}: exact {exact_recall:.2}, exact+shape {any_recall:.2}; unmatched: {misses:?}"
    );
    assert!(wrong.is_empty(), "wrong exact hits: {wrong:#?}");
    assert!(
        exact_recall >= EXACT_RECALL_FLOOR,
        "exact recall {exact_recall:.2} < {EXACT_RECALL_FLOOR}"
    );
    assert!(
        any_recall >= ANY_RECALL_FLOOR,
        "exact+shape recall {any_recall:.2} < {ANY_RECALL_FLOOR}"
    );
}

#[test]
fn ambiguous_families_share_an_exact_key() {
    let fx = fixture();
    for (a, b) in AMBIGUOUS {
        let text = |id: &str| fx.records.iter().find(|r| r.id == id).unwrap().text.clone();
        assert!(
            !hashes(&text(a), Level::Exact).is_disjoint(&hashes(&text(b), Level::Exact)),
            "{a} / {b}"
        );
    }
}
