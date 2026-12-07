//! Shared pieces of the cold-start commands (`ax harvest`, `ax drill`,
//! `ax ingest`): candidate files, showing seeds for review, and sending
//! them (ADR-0030).

use std::{
    io::{BufRead as _, Write},
    path::Path,
};

use ax_api::{Provenance, QuestionRef, SeedRequest};
use ax_client::Client;
use serde_json::Value;

use crate::{
    BoxError,
    output::{clean, safe_json},
};

/// Redact a question and an answer with `ax-scan` and validate them
/// against their kinds, before anything leaves the machine.
///
/// # Errors
/// Names the kind and the JSON pointers that are invalid.
pub fn checked(
    registry: &ax_schema::KindRegistry,
    question: Value,
    answer: Value,
) -> Result<(Value, Value), String> {
    let mut bodies = Vec::new();
    for (kind, body) in [
        (ax_schema::KindName::question(), question),
        (ax_schema::KindName::answer(), answer),
    ] {
        let spec = registry
            .latest(&kind)
            .ok_or_else(|| format!("unknown kind {kind}"))?;
        let body = ax_scan::Pipeline::builtin()
            .scan(&body, &spec.config().command_fields)
            .body;
        spec.validate(&body).map_err(|issues| {
            let at: Vec<String> = issues
                .iter()
                .map(|i| format!("{} {}", i.pointer, i.message))
                .collect();
            format!("the {kind} is invalid: {}", at.join("; "))
        })?;
        bodies.push(body);
    }
    let answer = bodies.pop().unwrap_or_default();
    let question = bodies.pop().unwrap_or_default();
    Ok((question, answer))
}

/// Largest candidates file read.
const MAX_FILE: u64 = 64 * 1024 * 1024;

/// Write seeds as JSON Lines.
///
/// # Errors
/// I/O errors.
pub fn write_candidates(path: &Path, seeds: &[SeedRequest]) -> Result<(), BoxError> {
    let mut text = String::new();
    for s in seeds {
        text.push_str(&serde_json::to_string(s)?);
        text.push('\n');
    }
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

/// Append seeds as JSON Lines, creating the file.
///
/// # Errors
/// I/O errors.
pub fn append_candidates(path: &Path, seeds: &[SeedRequest]) -> Result<(), BoxError> {
    use std::io::Write as _;
    let mut text = String::new();
    for s in seeds {
        text.push_str(&serde_json::to_string(s)?);
        text.push('\n');
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(text.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

/// Read seeds written by [`write_candidates`].
///
/// # Errors
/// I/O errors and malformed lines (named by number).
pub fn read_candidates(path: &Path) -> Result<Vec<SeedRequest>, BoxError> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.len() > MAX_FILE {
        return Err(format!("{} is larger than {MAX_FILE} bytes", path.display()).into());
    }
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in std::io::BufReader::new(file).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        out.push(
            serde_json::from_str(&line)
                .map_err(|e| format!("{} line {}: {e}", path.display(), n + 1))?,
        );
    }
    Ok(out)
}

fn first_line(v: &Value) -> String {
    v.as_str()
        .and_then(|s| s.lines().find(|l| !l.trim().is_empty()))
        .unwrap_or_default()
        .chars()
        .take(160)
        .collect()
}

/// Print a seed for review: what it says, how it was made, and every diff
/// in full under a warning.
///
/// # Errors
/// Write errors.
pub fn show(seed: &SeedRequest, out: &mut dyn Write) -> std::io::Result<()> {
    let q = &seed.question["problem"];
    let a = &seed.answer;
    writeln!(out, "== {} ({})", clean(&seed.key), seed.source.as_str())?;
    let error = first_line(&q["error_text"]);
    if !error.is_empty() {
        writeln!(out, "error     {}", clean(&error))?;
    }
    if let Some(s) = q["symptom"].as_str() {
        writeln!(out, "symptom   {}", clean(s))?;
    }
    writeln!(
        out,
        "cause     {}",
        clean(a["cause"].as_str().unwrap_or_default())
    )?;
    write_provenance(
        out,
        &seed.provenance,
        seed.source_url.as_deref(),
        seed.license.as_deref(),
    )?;
    writeln!(out, "fix")?;
    let mut diffs = Vec::new();
    for (i, step) in a["fix"].as_array().into_iter().flatten().enumerate() {
        let n = i + 1;
        match step["op"].as_str() {
            Some("run") => writeln!(
                out,
                "  {n}. run   {}",
                clean(step["cmd"].as_str().unwrap_or_default())
            )?,
            Some("edit") => {
                let path = step["path_hint"].as_str().unwrap_or_default();
                writeln!(out, "  {n}. edit  {} (diff below)", clean(path))?;
                diffs.push((n, path, step["diff"].as_str().unwrap_or_default()));
            }
            Some("config") => writeln!(
                out,
                "  {n}. config {} {} = {}",
                clean(step["target"].as_str().unwrap_or_default()),
                clean(step["key"].as_str().unwrap_or_default()),
                clean(step["value"].as_str().unwrap_or_default())
            )?,
            _ => writeln!(
                out,
                "  {n}. note  {}",
                clean(step["text"].as_str().unwrap_or_default())
            )?,
        }
    }
    writeln!(
        out,
        "verify    {}",
        clean(a["verify"]["cmd"].as_str().unwrap_or_default())
    )?;
    write_diffs(out, &diffs, seed.source.as_str())?;
    writeln!(out)?;
    Ok(())
}

/// Print how a seeded record was made: for drills, the sandbox it ran
/// in and verify before and after; for harvests, the transcript; for
/// public imports, the source and its terms review.
///
/// # Errors
/// Write errors.
pub fn write_provenance(
    out: &mut dyn Write,
    provenance: &Provenance,
    source_url: Option<&str>,
    license: Option<&str>,
) -> std::io::Result<()> {
    match provenance {
        Provenance::Harvest(h) => {
            writeln!(
                out,
                "from      {} transcript, session {}, resolved by {}, extracted by {}",
                clean(&h.harness),
                clean(&h.session),
                clean(&h.detector),
                clean(&h.extractor)
            )?;
            if h.has_edits {
                writeln!(
                    out,
                    "          its fix edits files from your code (diffs below)"
                )?;
            }
        }
        Provenance::Drill(d) => {
            writeln!(
                out,
                "from      drill {} with {}, started {}",
                clean(&d.drill),
                clean(&d.agent),
                clean(&d.started_at)
            )?;
            writeln!(
                out,
                "sandbox   {}@{} on {}{}",
                clean(&d.image),
                clean(&d.image_digest),
                clean(&d.runtime),
                if d.rootless_daemon { " (rootless)" } else { "" }
            )?;
            writeln!(
                out,
                "          user {}, capabilities dropped: {}, network: {}",
                clean(&d.user),
                clean(&d.capabilities_dropped.join(", ")),
                clean(&d.network)
            )?;
            if !d.versions.is_empty() {
                let v: Vec<String> = d.versions.iter().map(|(k, v)| format!("{k} {v}")).collect();
                writeln!(out, "versions  {}", clean(&v.join(", ")))?;
            }
            writeln!(
                out,
                "verify    `{}` exited {} before the fix, {} after it{}",
                clean(&d.verify_cmd),
                d.failure_exit,
                d.verify_exit,
                if d.replayed {
                    ", replayed in a fresh sandbox"
                } else {
                    ""
                }
            )?;
        }
        Provenance::Public(p) => {
            writeln!(
                out,
                "from      {} item {}, fetched {}",
                clean(&p.importer),
                clean(&p.item),
                clean(&p.fetched_at)
            )?;
            writeln!(
                out,
                "source    {} ({}); terms review {}",
                clean(source_url.unwrap_or_default()),
                clean(license.unwrap_or_default()),
                clean(&p.terms_review)
            )?;
        }
    }
    Ok(())
}

/// The `edit` steps of a fix: step number, path, and diff.
#[must_use]
pub fn edits(fix: &Value) -> Vec<(usize, String, String)> {
    fix.as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .filter(|(_, s)| s["op"] == "edit")
        .map(|(i, s)| {
            (
                i + 1,
                s["path_hint"].as_str().unwrap_or_default().to_owned(),
                s["diff"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

/// Print diffs in full, each under a warning that says where it came from.
///
/// # Errors
/// Write errors.
pub fn write_diffs<P: AsRef<str>, D: AsRef<str>>(
    out: &mut dyn Write,
    diffs: &[(usize, P, D)],
    source: &str,
) -> std::io::Result<()> {
    for (n, path, diff) in diffs {
        let path = clean(path.as_ref());
        if source == "harvested" {
            writeln!(
                out,
                "!! step {n} changes {path}: this diff comes from your code. Check it holds \
                 nothing proprietary before you approve it."
            )?;
        } else {
            writeln!(
                out,
                "!! step {n} changes {path}: read the whole diff before you approve it."
            )?;
        }
        for line in diff.as_ref().lines() {
            writeln!(out, "   | {}", clean(line))?;
        }
    }
    Ok(())
}

/// Totals of a submit.
#[derive(Debug, Default, serde::Serialize)]
pub struct Submitted {
    /// New seeds held for review.
    pub held: usize,
    /// Seeds the hub had already.
    pub already_seeded: usize,
    /// Seeds the hub refused, with why.
    pub refused: Vec<(String, String)>,
    /// Answers attached to an existing question.
    pub joined_existing: usize,
}

/// Send seeds to the hub's review queue, in `space` if given.
///
/// # Errors
/// Write errors; a refused seed is counted, not an error.
pub async fn submit(
    client: &Client,
    seeds: Vec<SeedRequest>,
    space: Option<&str>,
    err: &mut dyn Write,
) -> Result<Submitted, BoxError> {
    let mut totals = Submitted::default();
    for mut seed in seeds {
        if let Some(space) = space {
            seed.space = Some(space.to_owned());
        }
        match client.seed(&seed).await {
            Ok(r) if r.already_seeded => totals.already_seeded += 1,
            Ok(r) => {
                totals.held += 1;
                if matches!(r.question, QuestionRef::Existing { .. }) {
                    totals.joined_existing += 1;
                }
            }
            Err(e) => {
                let why = crate::output::clean_message(&e.to_string()).into_owned();
                writeln!(err, "refused {}: {why}", clean(&seed.key))?;
                totals.refused.push((seed.key.clone(), why));
            }
        }
    }
    Ok(totals)
}

/// Print a submit's totals.
///
/// # Errors
/// Write errors.
pub fn report_submitted(t: &Submitted, json: bool, out: &mut dyn Write) -> Result<(), BoxError> {
    if json {
        writeln!(out, "{}", safe_json(t)?)?;
        return Ok(());
    }
    writeln!(
        out,
        "{} held for review, {} already sent, {} refused. Review them with `ax review list` or \
         in the web UI.",
        t.held,
        t.already_seeded,
        t.refused.len()
    )?;
    Ok(())
}
