//! Cold-start seeds (ADR-0008, ADR-0030): question-and-answer pairs that
//! `ax harvest`, `ax drill`, and `ax ingest` send for the owner's review.
//!
//! Only owner credentials reach `POST /v1/owner/seeds`: an agent key can't
//! claim that a sandbox verified its fix. Every seed is held for review,
//! whatever the scanner finds, and its answer starts with zero outcomes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agent::{Posted, QuestionRef};

/// Longest seed key.
pub const MAX_SEED_KEY: usize = 200;
/// Longest short provenance text (names, versions, digests).
pub const MAX_PROVENANCE_SHORT: usize = 200;
/// Longest provenance output excerpt (a verify run's tail).
pub const MAX_PROVENANCE_OUTPUT: usize = 4096;
/// Most entries in a provenance version map.
pub const MAX_PROVENANCE_VERSIONS: usize = 30;

/// Where a seed came from. `live` records are posted by agents, never
/// seeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum SeedSource {
    /// Extracted from the owner's agent transcripts by `ax harvest`.
    Harvested,
    /// Fixed by an agent in a sandbox drill whose verify passed (`ax drill`).
    Drill,
    /// Facts from a public source whose terms were reviewed (`ax ingest`).
    Public,
}

impl SeedSource {
    /// The wire name, as records carry it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Harvested => "harvested",
            Self::Drill => "drill",
            Self::Public => "public",
        }
    }
}

/// `POST /v1/owner/seeds`: a question and its answer for the review queue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct SeedRequest {
    /// Where it came from; must match `provenance`.
    pub source: SeedSource,
    /// A stable key for what was seeded (an episode, a drill run, an
    /// advisory). Sending the same key again returns the first seed and
    /// stores nothing, so re-running a harvest or import is harmless.
    pub key: String,
    /// The space; the owner's `default` space if absent. Harvested seeds
    /// must go to a private space.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<String>,
    /// Question body (`question` kind).
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub question: Value,
    /// Answer body (`answer` kind).
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub answer: Value,
    /// The page the facts came from (`public` only): an `https` URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    /// The source's license, an SPDX expression (`public` only; it must
    /// allow redistribution). Other seeds take the space's license.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// How it was produced, for the reviewer.
    pub provenance: Provenance,
}

/// How a seed was produced, shown to the owner in review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Provenance {
    /// A harvested episode.
    Harvest(HarvestProvenance),
    /// A drill run.
    Drill(Box<DrillProvenance>),
    /// A public import.
    Public(PublicProvenance),
}

impl Provenance {
    /// The source this provenance belongs to.
    #[must_use]
    pub const fn source(&self) -> SeedSource {
        match self {
            Self::Harvest(_) => SeedSource::Harvested,
            Self::Drill(_) => SeedSource::Drill,
            Self::Public(_) => SeedSource::Public,
        }
    }

    /// Check field lengths and characters.
    ///
    /// # Errors
    /// What is wrong, naming the field.
    pub fn check(&self) -> Result<(), String> {
        match self {
            Self::Harvest(h) => {
                short("harness", &h.harness)?;
                short("detector", &h.detector)?;
                short("session", &h.session)?;
                short("extractor", &h.extractor)?;
            }
            Self::Drill(d) => {
                short("drill", &d.drill)?;
                short("image", &d.image)?;
                short("image_digest", &d.image_digest)?;
                short("runtime", &d.runtime)?;
                short("network", &d.network)?;
                short("agent", &d.agent)?;
                short("user", &d.user)?;
                short("started_at", &d.started_at)?;
                short("verify_cmd", &d.verify_cmd)?;
                text("verify_output", &d.verify_output, MAX_PROVENANCE_OUTPUT)?;
                text("failure_output", &d.failure_output, MAX_PROVENANCE_OUTPUT)?;
                if d.versions.len() > MAX_PROVENANCE_VERSIONS {
                    return Err(format!(
                        "provenance.versions has more than {MAX_PROVENANCE_VERSIONS} entries"
                    ));
                }
                for (k, v) in &d.versions {
                    short("versions key", k)?;
                    short("versions value", v)?;
                }
                for c in &d.capabilities_dropped {
                    short("capabilities_dropped", c)?;
                }
            }
            Self::Public(p) => {
                short("importer", &p.importer)?;
                short("item", &p.item)?;
                short("terms_review", &p.terms_review)?;
                short("fetched_at", &p.fetched_at)?;
            }
        }
        Ok(())
    }
}

fn short(field: &str, value: &str) -> Result<(), String> {
    text(field, value, MAX_PROVENANCE_SHORT)
}

fn text(field: &str, value: &str, max: usize) -> Result<(), String> {
    if value.chars().count() > max {
        return Err(format!(
            "provenance.{field} is longer than {max} characters"
        ));
    }
    if value
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(format!("provenance.{field} has control characters"));
    }
    Ok(())
}

/// How `ax harvest` found and extracted an episode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct HarvestProvenance {
    /// The harness whose transcript it came from (`claude-code`, `codex`).
    pub harness: String,
    /// What showed it was resolved: `same_step` (the failing command later
    /// succeeded) or `tests_pass` (a test run passed after the fix).
    pub detector: String,
    /// A hash of the session ID (never the ID or the transcript path).
    pub session: String,
    /// What extracted the record, e.g. `claude -p 2.1.0`.
    pub extractor: String,
    /// The answer has `edit` steps: diffs that may hold proprietary code.
    pub has_edits: bool,
}

/// How `ax drill` verified a fix in a throwaway container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DrillProvenance {
    /// The drill's ID (its file name in `drills/`).
    pub drill: String,
    /// The image reference the drill names.
    pub image: String,
    /// The image digest the run used (`sha256:…`).
    pub image_digest: String,
    /// The container runtime and version, e.g. `docker 29.1`.
    pub runtime: String,
    /// Whether the runtime's daemon runs rootless.
    pub rootless_daemon: bool,
    /// The user the drill ran as inside the container.
    pub user: String,
    /// Capabilities dropped (`ALL`).
    pub capabilities_dropped: Vec<String>,
    /// Network policy: `none`, or `registries` (egress through the
    /// allowlist proxy only).
    pub network: String,
    /// The agent that found the fix (`claude -p 2.1.0`, `reference`).
    pub agent: String,
    /// Tool and language versions measured in the container.
    pub versions: BTreeMap<String, String>,
    /// When the run started (RFC 3339).
    pub started_at: String,
    /// The verify command.
    pub verify_cmd: String,
    /// Verify's exit code before the fix (non-zero: the setup broke it).
    pub failure_exit: i32,
    /// The tail of verify's output before the fix (redacted).
    pub failure_output: String,
    /// Verify's exit code after replaying the fix in a fresh container.
    pub verify_exit: i32,
    /// The tail of verify's output after the fix (redacted).
    pub verify_output: String,
    /// The fix was replayed from the recorded steps in a fresh container,
    /// not only applied by the agent.
    pub replayed: bool,
}

/// Where `ax ingest` took the facts from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PublicProvenance {
    /// The importer (`rustsec`, `rust-releases`).
    pub importer: String,
    /// The item in the source (an advisory ID, a release and entry).
    pub item: String,
    /// The terms review the importer shipped with (a path under `docs/`).
    pub terms_review: String,
    /// When the source was read (RFC 3339).
    pub fetched_at: String,
}

/// Result of a seed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SeedResult {
    /// The question: new, or an existing one with the same error signature.
    pub question: QuestionRef,
    /// The answer, held for review.
    pub answer: Posted,
    /// The key was seeded before; nothing new was stored.
    pub already_seeded: bool,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn drill() -> DrillProvenance {
        DrillProvenance {
            drill: "node-require-esm".into(),
            image: "node:20-bookworm-slim".into(),
            image_digest: "sha256:00".into(),
            runtime: "docker 29.1".into(),
            rootless_daemon: false,
            user: "1000:1000".into(),
            capabilities_dropped: vec!["ALL".into()],
            network: "none".into(),
            agent: "reference".into(),
            versions: BTreeMap::from([("node".into(), "20.18.0".into())]),
            started_at: "2026-12-07T00:00:00Z".into(),
            verify_cmd: "node main.cjs".into(),
            failure_exit: 1,
            failure_output: "Error [ERR_REQUIRE_ESM]".into(),
            verify_exit: 0,
            verify_output: "ok\n".into(),
            replayed: true,
        }
    }

    #[test]
    fn provenance_is_tagged_by_kind() {
        let p = Provenance::Harvest(HarvestProvenance {
            harness: "claude-code".into(),
            detector: "same_step".into(),
            session: "b3:ab".into(),
            extractor: "claude -p".into(),
            has_edits: true,
        });
        let wire = serde_json::to_value(&p).unwrap();
        assert_eq!(wire["kind"], json!("harvest"));
        assert_eq!(serde_json::from_value::<Provenance>(wire).unwrap(), p);
        assert_eq!(p.source(), SeedSource::Harvested);
    }

    #[test]
    fn oversized_or_hidden_provenance_text_is_refused() {
        let mut d = drill();
        assert!(Provenance::Drill(Box::new(d.clone())).check().is_ok());
        d.verify_output = "x".repeat(MAX_PROVENANCE_OUTPUT + 1);
        assert!(Provenance::Drill(Box::new(d.clone())).check().is_err());
        d.verify_output = "ok\x1b[2J".into();
        let err = Provenance::Drill(Box::new(d)).check().unwrap_err();
        assert!(err.contains("verify_output"), "{err}");
    }

    #[test]
    fn seed_requests_refuse_unknown_fields() {
        let wire = json!({
            "source": "drill",
            "key": "k",
            "question": {},
            "answer": {},
            "provenance": serde_json::to_value(Provenance::Drill(Box::new(drill()))).unwrap(),
            "outcomes": 3,
        });
        assert!(serde_json::from_value::<SeedRequest>(wire).is_err());
    }
}
