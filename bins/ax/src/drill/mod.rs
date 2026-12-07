//! `ax drill`: sandbox drills (ADR-0008, ADR-0030).
//!
//! A drill (`drills/<id>.yaml`) names a base image, setup commands that
//! break something, a goal, and a verify command. A run:
//! 1. starts a throwaway sandbox, runs the setup, and checks that verify
//!    now fails (else the drill proves nothing);
//! 2. lets an agent fix it inside the sandbox, and checks verify passes;
//! 3. replays the agent's recorded steps in a **fresh** sandbox and checks
//!    verify passes there too, so the posted fix is exactly what worked;
//! 4. records the environment (image digest, runtime, measured versions)
//!    and builds a `source: drill` seed for the owner's review queue.

pub mod agent;
pub mod mcp;
pub mod sandbox;
pub mod spec;

use std::{collections::BTreeMap, time::Duration};

use ax_api::{DrillProvenance, Provenance, SeedRequest, SeedSource};
use serde_json::{Value, json};

use self::{
    agent::{Agent, Report, Step},
    sandbox::{Runtime, Sandbox},
    spec::Drill,
};
use crate::harvest::{head_tail, redact};

/// Longest verify output kept in provenance.
const MAX_PROVENANCE_OUTPUT: usize = 4000;

/// Why a run produced no seed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The sandbox failed.
    #[error(transparent)]
    Sandbox(#[from] sandbox::Error),
    /// A setup command failed.
    #[error("setup step {0} failed (exit {1}): {2}")]
    Setup(usize, i32, String),
    /// Verify passed, or exited 0, before any fix: the setup broke nothing
    /// an agent could search for.
    #[error("verify must fail with a non-zero exit right after setup (it exited {0})")]
    NotBroken(i32),
    /// The agent failed.
    #[error("the agent failed: {0}")]
    Agent(String),
    /// Verify still fails after the agent's fix.
    #[error("verify still fails after the agent's fix (exit {0}): {1}")]
    NotFixed(i32, String),
    /// The recorded steps don't reproduce the fix in a fresh sandbox.
    #[error("replaying the recorded fix in a fresh sandbox failed: {0}")]
    Replay(String),
    /// The result is not a valid record.
    #[error("the result is not a valid record: {0}")]
    Invalid(String),
}

/// What a run recorded.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    /// The seed to send for review.
    pub seed: SeedRequest,
    /// The agent's steps as replayed.
    pub steps: usize,
}

/// Run the setup in a sandbox.
fn setup(drill: &Drill, s: &dyn Sandbox, timeout: Duration) -> Result<(), Error> {
    for (i, cmd) in drill.setup.iter().enumerate() {
        let r = s.exec(cmd, timeout)?;
        if r.exit != 0 {
            return Err(Error::Setup(i + 1, r.exit, tail_text(&r.output, 400)));
        }
    }
    Ok(())
}

fn tail_text(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.len() <= max {
        return s.to_owned();
    }
    let mut start = s.len() - max;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &s[start..])
}

/// Measure versions with the drill's probes: the first version-looking
/// word of each probe's output.
fn probe(drill: &Drill, s: &dyn Sandbox) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for (section, probes) in [
        ("languages", &drill.probe.languages),
        ("tools", &drill.probe.tools),
        ("packages", &drill.probe.packages),
    ] {
        let mut found = BTreeMap::new();
        for (name, cmd) in probes {
            let Ok(r) = s.exec(cmd, Duration::from_secs(60)) else {
                continue;
            };
            if r.exit != 0 {
                continue;
            }
            let version = version_in(&r.output);
            if let Some(v) = version {
                found.insert(name.clone(), v);
            }
        }
        if !found.is_empty() {
            out.insert(section.to_owned(), found);
        }
    }
    out
}

/// The first version-looking word of a probe's output: `v20.18.1`,
/// `go1.22.12`, and `1.85.0` all count, with the letter prefix dropped.
fn version_in(output: &str) -> Option<String> {
    output
        .split_whitespace()
        .map(|w| {
            w.trim_start_matches(|c: char| c.is_ascii_alphabetic())
                .trim_end_matches([',', ';', ')'])
        })
        .find(|w| w.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.contains('.'))
        .map(|w| w.chars().take(64).collect())
}

/// The OS facts of a sandbox: distro and architecture.
fn os_facts(s: &dyn Sandbox) -> Value {
    let mut os = json!({ "family": "linux" });
    if let Ok(r) = s.exec(
        ". /etc/os-release 2>/dev/null; echo \"$ID $VERSION_ID\"; uname -m",
        Duration::from_secs(30),
    ) && r.exit == 0
    {
        let mut lines = r.output.lines();
        if let Some(d) = lines.next().map(str::trim).filter(|d| !d.is_empty()) {
            let mut parts = d.split_whitespace();
            if let Some(id) = parts.next() {
                os["distro"] = Value::String(id.chars().take(64).collect());
            }
            if let Some(v) = parts.next() {
                os["version"] = Value::String(v.chars().take(64).collect());
            }
        }
        let arch = match lines.next().map(str::trim) {
            Some("x86_64" | "amd64") => "x86_64",
            Some("aarch64" | "arm64") => "aarch64",
            Some(a) if a.starts_with("arm") => "arm",
            Some(_) => "other",
            None => "",
        };
        if !arch.is_empty() {
            os["arch"] = Value::String(arch.into());
        }
    }
    os
}

/// Apply a report's steps to a fresh sandbox: run commands, write files
/// with the content the agent left. Returns each written file's content
/// before the write (the setup's version), for the diffs.
fn replay(
    report: &Report,
    contents: &BTreeMap<String, String>,
    s: &dyn Sandbox,
    timeout: Duration,
) -> Result<BTreeMap<String, String>, Error> {
    let mut before = BTreeMap::new();
    for step in &report.steps {
        match step {
            Step::Run { cmd, .. } => {
                let r = s.exec(cmd, timeout)?;
                if r.exit != 0 {
                    return Err(Error::Replay(format!(
                        "`{cmd}` exited {}: {}",
                        r.exit,
                        tail_text(&r.output, 300)
                    )));
                }
            }
            Step::Write { path, .. } => {
                let content = contents
                    .get(path)
                    .ok_or_else(|| Error::Replay(format!("no content recorded for {path}")))?;
                if !before.contains_key(path) {
                    before.insert(path.clone(), s.read(path)?.unwrap_or_default());
                }
                s.write(path, content)?;
            }
            Step::Note { .. } => {}
        }
    }
    Ok(before)
}

/// Run a drill with an agent.
///
/// # Errors
/// See [`Error`]; nothing is posted on any error.
pub fn run<R: Runtime>(drill: &Drill, runtime: &R, agent: &dyn Agent) -> Result<Outcome, Error> {
    let timeout = Duration::from_secs(drill.timeout_secs);
    let started_at = ax_schema::Timestamp::now().to_string();

    // 1. Break it, and check it is broken.
    let first = runtime.create(drill)?;
    setup(drill, &first, timeout)?;
    let failure = first.exec(&drill.verify.cmd, timeout)?;
    if failure.exit == 0 || drill.verify.passed(failure.exit, &failure.output) {
        return Err(Error::NotBroken(failure.exit));
    }

    // 2. Let the agent fix it.
    let report = agent
        .solve(drill, &first, &failure.output)
        .map_err(Error::Agent)?;
    let after = first.exec(&drill.verify.cmd, timeout)?;
    if !drill.verify.passed(after.exit, &after.output) {
        return Err(Error::NotFixed(after.exit, tail_text(&after.output, 400)));
    }
    let mut contents = BTreeMap::new();
    for step in &report.steps {
        if let Step::Write { path, .. } = step
            && !contents.contains_key(path)
        {
            let content = first
                .read(path)?
                .ok_or_else(|| Error::Replay(format!("the agent's {path} is gone")))?;
            contents.insert(path.clone(), content);
        }
    }
    drop(first);

    // 3. Replay the recorded steps in a fresh sandbox.
    let fresh = runtime.create(drill)?;
    setup(drill, &fresh, timeout)?;
    let before = replay(&report, &contents, &fresh, timeout)?;
    let verified = fresh.exec(&drill.verify.cmd, timeout)?;
    if !drill.verify.passed(verified.exit, &verified.output) {
        return Err(Error::Replay(format!(
            "verify exited {}: {}",
            verified.exit,
            tail_text(&verified.output, 300)
        )));
    }

    // 4. Record the environment and build the seed.
    let versions = probe(drill, &fresh);
    let os = os_facts(&fresh);
    drop(fresh);
    let digest = runtime.image_digest(&drill.image)?;
    let info = runtime.info();
    let seed = seed(
        drill,
        &report,
        &contents,
        &before,
        &Measured {
            versions,
            os,
            digest,
            info,
            started_at,
            failure,
            verified,
            agent: agent.name(),
        },
    )?;
    Ok(Outcome {
        steps: report.steps.len(),
        seed,
    })
}

/// What a run measured.
struct Measured {
    versions: BTreeMap<String, BTreeMap<String, String>>,
    os: Value,
    digest: String,
    info: sandbox::RuntimeInfo,
    started_at: String,
    failure: sandbox::Exec,
    verified: sandbox::Exec,
    agent: String,
}

fn seed(
    drill: &Drill,
    report: &Report,
    contents: &BTreeMap<String, String>,
    before: &BTreeMap<String, String>,
    m: &Measured,
) -> Result<SeedRequest, Error> {
    let mut env = json!({ "os": m.os });
    for (section, values) in &m.versions {
        env[section] = json!(values);
    }
    let mut fix = Vec::new();
    for step in &report.steps {
        let mut v = match step {
            Step::Run { cmd, .. } => json!({ "op": "run", "cmd": cmd, "shell": "sh" }),
            Step::Write { path, .. } => {
                let old = before.get(path).map_or("", String::as_str);
                let new = contents.get(path).map_or("", String::as_str);
                json!({
                    "op": "edit",
                    "path_hint": path,
                    "diff": crate::harvest::transcript::unified_diff(path, old, new),
                })
            }
            Step::Note { text } => json!({ "op": "note", "text": text }),
        };
        if let Step::Run { why: Some(w), .. } | Step::Write { why: Some(w), .. } = step {
            v["why"] = Value::String(w.chars().take(200).collect());
        }
        fix.push(v);
    }
    let error = redact(&head_tail(&m.failure.output, 8000), false);
    let mut problem = json!({ "error_text": error, "env": env });
    if let Some(t) = &drill.problem.trigger {
        problem["trigger"] = Value::String(t.clone());
    }
    if let Some(t) = &drill.problem.symptom {
        problem["symptom"] = Value::String(t.clone());
    }
    let mut question = json!({ "problem": problem });
    let mut answer = json!({
        "cause": report.cause.chars().take(500).collect::<String>(),
        "fix": fix,
        "verify": drill.verify.to_body(),
        "verified_env": env,
    });
    if let Some(a) = &drill.applies_to {
        answer["applies_to"] = a.clone();
    }
    if !drill.problem.tags.is_empty() {
        let mut tags = drill.problem.tags.clone();
        tags.push("drill".into());
        tags.sort();
        tags.dedup();
        question["tags"] = json!(tags);
        answer["tags"] = json!(tags);
    }
    let (question, answer) =
        crate::cold::checked(&ax_schema::KindRegistry::builtin(), question, answer)
            .map_err(Error::Invalid)?;
    let mut flat_versions = BTreeMap::new();
    for values in m.versions.values() {
        for (k, v) in values {
            flat_versions.insert(k.clone(), v.clone());
        }
    }
    let fix_hash = blake3::hash(answer["fix"].to_string().as_bytes()).to_hex();
    let digest_short: String = m
        .digest
        .trim_start_matches("sha256:")
        .chars()
        .take(16)
        .collect();
    Ok(SeedRequest {
        source: SeedSource::Drill,
        key: format!("drill:{}:{digest_short}:{}", drill.id, &fix_hash[..16]),
        space: None,
        question,
        answer,
        source_url: None,
        license: None,
        provenance: Provenance::Drill(Box::new(DrillProvenance {
            drill: drill.id.clone(),
            image: drill.image.clone(),
            image_digest: m.digest.chars().take(200).collect(),
            runtime: m.info.runtime.chars().take(200).collect(),
            rootless_daemon: m.info.rootless,
            user: sandbox::USER.into(),
            capabilities_dropped: vec!["ALL".into()],
            network: drill.network.as_str().into(),
            agent: m.agent.chars().take(200).collect(),
            versions: flat_versions,
            started_at: m.started_at.clone(),
            verify_cmd: drill.verify.cmd.chars().take(200).collect(),
            failure_exit: m.failure.exit,
            failure_output: redact(&tail_text(&m.failure.output, MAX_PROVENANCE_OUTPUT), false),
            verify_exit: m.verified.exit,
            verify_output: redact(&tail_text(&m.verified.output, MAX_PROVENANCE_OUTPUT), false),
            replayed: true,
        })),
    })
}

#[cfg(test)]
mod tests {
    use super::version_in;

    #[test]
    fn versions_are_read_from_probe_output() {
        for (out, v) in [
            (
                "v20.18.1
",
                Some("20.18.1"),
            ),
            (
                "go version go1.22.12 linux/amd64
",
                Some("1.22.12"),
            ),
            (
                "rustc 1.85.0 (4d91de4e4 2025-02-17)
",
                Some("1.85.0"),
            ),
            (
                "pip 24.0 from /usr/local/lib/python3.12 (python 3.12)
",
                Some("24.0"),
            ),
            (
                "Python 3.12.7
",
                Some("3.12.7"),
            ),
            (
                "no version here
",
                None,
            ),
        ] {
            assert_eq!(version_in(out).as_deref(), v, "{out}");
        }
    }
}
