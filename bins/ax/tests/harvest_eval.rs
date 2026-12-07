//! Harvest on synthetic, labeled transcripts: the detector's precision and
//! recall (`tests/fixtures/harvest` tuned the rules; `harvest-holdout` was
//! written before the detector ever ran on it), and the whole scan with a
//! fake extractor. Nothing here calls `claude` or reads real transcripts.

use std::path::Path;

use ax::{
    extract::{Error, Extractor, Task},
    harvest::{self, Outcome, Summary, transcript::Harness},
};
use serde_json::{Value, json};

fn fixtures(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn the_detector_meets_its_precision_and_recall_floors() {
    let tuned = harvest::score_detection(Harness::ClaudeCode, &fixtures("harvest")).unwrap();
    assert!(tuned.precision >= 0.95 && tuned.recall >= 0.95, "{tuned:?}");
    // Held out: one routine `git push` rejection is found too (precision
    // 0.80 when written); the extractor is told to skip such episodes.
    let held_out =
        harvest::score_detection(Harness::ClaudeCode, &fixtures("harvest-holdout")).unwrap();
    assert!(
        held_out.precision >= 0.75 && held_out.recall >= 0.95,
        "{held_out:?}"
    );
}

/// Answers every episode with all its recorded fix actions, and records
/// what it was shown.
struct Fake {
    seen: std::sync::Mutex<Vec<String>>,
}

impl Extractor for Fake {
    fn name(&self) -> String {
        "fake".into()
    }

    fn extract(&self, task: &Task<'_>) -> Result<Value, Error> {
        self.seen.lock().unwrap().push(task.input.to_owned());
        let input: Value = serde_json::from_str(task.input).unwrap();
        let refs: Vec<Value> = input["fix_actions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| json!({ "ref": a["ref"], "why": "it fixed the error" }))
            .collect();
        if input["failing_command"] == "git push" {
            return Ok(json!({ "verdict": "skip", "skip_reason": "routine git workflow" }));
        }
        Ok(json!({
            "verdict": "fix",
            "symptom": "a command failed until the fix",
            "cause": "the project was set up wrong",
            "fix_steps": refs,
            "env": { "os": "linux" },
            "tags": ["harvest-test"]
        }))
    }
}

#[test]
fn a_scan_turns_episodes_into_valid_redacted_candidates() {
    let mut files = harvest::transcript::files(&fixtures("harvest"), None);
    files.extend(harvest::transcript::files(
        &fixtures("harvest-holdout"),
        None,
    ));
    let mut summary = Summary::default();
    let prepared = harvest::prepared_episodes(Harness::ClaudeCode, &files, 100, &mut summary);
    assert_eq!(summary.sessions, 9);
    assert_eq!(prepared.len(), 12);
    let fake = Fake {
        seen: std::sync::Mutex::default(),
    };
    let registry = ax_schema::KindRegistry::builtin();
    let mut candidates = Vec::new();
    let mut skipped = 0;
    for p in &prepared {
        match harvest::extract_one(p, &fake, &registry).unwrap() {
            Outcome::Candidate(c) => candidates.push(*c),
            Outcome::Skipped(_) => skipped += 1,
            Outcome::Invalid(why) => panic!("{}: {why}", p.key),
        }
    }
    assert_eq!((candidates.len(), skipped), (11, 1));
    // The extractor saw paths relative to the project, never the absolute
    // working directory.
    for input in fake.seen.lock().unwrap().iter() {
        assert!(!input.contains("/work/demo-app"), "{input}");
    }
    let keys: std::collections::BTreeSet<_> = candidates.iter().map(|c| c.key.clone()).collect();
    assert_eq!(keys.len(), candidates.len(), "keys are unique per episode");
    // The harness's "Exit code N" line is not part of the error.
    for c in &candidates {
        let error = c.question["problem"]["error_text"]
            .as_str()
            .unwrap_or_default();
        assert!(!error.starts_with("Exit code"), "{}: {error}", c.key);
    }

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("candidates.jsonl");
    ax::cold::write_candidates(&file, &candidates).unwrap();
    let back = ax::cold::read_candidates(&file).unwrap();
    assert_eq!(back, candidates);
    let mut shown = Vec::new();
    for c in &back {
        ax::cold::show(c, &mut shown).unwrap();
    }
    let shown = String::from_utf8(shown).unwrap();
    // Diffs are printed in full, under a warning.
    assert!(shown.contains("this diff comes from your code"), "{shown}");
    assert!(
        shown.contains("   | +#[derive(Debug, serde::Deserialize)]"),
        "{shown}"
    );
}
