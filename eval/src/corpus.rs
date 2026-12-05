//! The golden set and loading it through the real write pipeline.

use std::{collections::HashMap, path::Path};

use ax_core::{Caller, Hub, PostSolution, QuestionRef, Review};
use ax_store::records::RecordStatus;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::BoxError;

/// One solved problem: becomes a question and its answer.
#[derive(Debug, Deserialize)]
pub struct GoldenRecord {
    pub id: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub symptom: Option<String>,
    #[serde(default)]
    pub error_text: Option<String>,
    pub cause: String,
}

/// A labeled query.
#[derive(Debug, Clone, Deserialize)]
pub struct GoldenQuery {
    pub q: String,
    pub kind: String,
    /// The golden record that answers it; `None` for negatives.
    pub expect: Option<String>,
}

/// Read `records.json` and `queries.json`, checking every label.
pub fn read(dir: &Path) -> Result<(Vec<GoldenRecord>, Vec<GoldenQuery>), BoxError> {
    let records: Vec<GoldenRecord> =
        serde_json::from_str(&std::fs::read_to_string(dir.join("records.json"))?)?;
    let queries: Vec<GoldenQuery> =
        serde_json::from_str(&std::fs::read_to_string(dir.join("queries.json"))?)?;
    let mut ids = std::collections::HashSet::new();
    for r in &records {
        if !ids.insert(r.id.as_str()) {
            return Err(format!("duplicate record id {}", r.id).into());
        }
    }
    let mut seen = std::collections::HashSet::new();
    for q in &queries {
        if !seen.insert(q.q.as_str()) {
            return Err(format!("duplicate query {:?}", q.q).into());
        }
        match &q.expect {
            Some(id) if !ids.contains(id.as_str()) => {
                return Err(format!("query {:?} expects unknown record {id}", q.q).into());
            }
            None if q.kind != "negative" => {
                return Err(format!("query {:?} has no label", q.q).into());
            }
            _ => {}
        }
    }
    Ok((records, queries))
}

/// Post every record with `post_solution` and approve any the scanner held,
/// so the eval measures ranking rather than the scanner. Returns the answer
/// record ID → golden ID map.
pub async fn load(
    hub: &Hub,
    caller: &Caller,
    owner: ax_store::sqlx::types::Uuid,
    records: &[GoldenRecord],
) -> Result<HashMap<String, String>, BoxError> {
    let mut labels = HashMap::new();
    let mut held = 0;
    for r in records {
        let mut problem = json!({ "env": {} });
        for (field, value) in [("error_text", &r.error_text), ("symptom", &r.symptom)] {
            if let Some(v) = value.as_deref().filter(|v| !v.trim().is_empty()) {
                problem[field] = Value::from(v);
            }
        }
        let posted = hub
            .post_solution(
                caller,
                PostSolution {
                    question: json!({
                        "problem": problem,
                        "attempts": [ { "tried": "searched for the error", "result": "no fix found" } ],
                        "tags": r.tags,
                    }),
                    answer: json!({
                        "cause": r.cause,
                        "fix": [ { "op": "note", "text": "apply the fix the cause describes" } ],
                        "verify": { "cmd": "true" },
                        "verified_env": {},
                        "tags": r.tags,
                    }),
                    space: None,
                    confirm_new: true,
                },
            )
            .await
            .map_err(|e| format!("posting {}: {e}", r.id))?;
        if let QuestionRef::Created(question) = &posted.question
            && question.status == RecordStatus::Quarantined
        {
            held += 1;
            hub.review(owner, &question.id, Review::Approve, Some("eval corpus"))
                .await?;
        }
        let answer = posted.answer;
        if answer.status == RecordStatus::Quarantined {
            held += 1;
            hub.review(owner, &answer.id, Review::Approve, Some("eval corpus"))
                .await?;
        }
        labels.insert(answer.id.to_string(), r.id.clone());
    }
    if held > 0 {
        eprintln!("note: approved {held} records the scanner held for review");
    }
    Ok(labels)
}
