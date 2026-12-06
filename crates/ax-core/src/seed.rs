//! Cold-start seeds (ADR-0008, ADR-0028): question-and-answer pairs from
//! `ax harvest`, `ax drill`, and `ax ingest`, sent by the owner.
//!
//! Every seed is held for the owner's review whatever the scanner finds,
//! keeps its source (`harvested`, `drill`, `public`) in the signed
//! envelope, and its answer starts with zero outcomes. A per-owner key makes
//! sending the same seed twice harmless.

use ax_api::{Provenance, QuestionRef, SeedRequest, SeedResult, SeedSource};
use ax_schema::{KindName, License, RecordId, Source};
use ax_store::{
    StoreError,
    audit::ActorKind,
    identity::{self, Agent, Space, Visibility},
    records,
    seeds::{self, NewSeed},
    sqlx::PgConnection,
};

use crate::{
    CoreError, Hub, OwnerCaller, RequestContext, Result,
    pipeline::{self, Author},
};

/// Longest source URL a public seed may carry.
const MAX_SOURCE_URL: usize = 2048;
/// Longest license expression.
const MAX_LICENSE: usize = 128;

/// The agent install seeds of a source are attributed to. It never gets a
/// key; its name says which tool wrote the record.
const fn seed_agent_name(source: SeedSource) -> &'static str {
    match source {
        SeedSource::Harvested => "ax harvest",
        SeedSource::Drill => "ax drill",
        SeedSource::Public => "ax ingest",
    }
}

const fn schema_source(source: SeedSource) -> Source {
    match source {
        SeedSource::Harvested => Source::Harvested,
        SeedSource::Drill => Source::Drill,
        SeedSource::Public => Source::Public,
    }
}

impl Hub {
    /// Store a seeded question and answer, held for the owner's review.
    ///
    /// # Errors
    /// [`CoreError::BadRequest`] for a malformed seed (a provenance of the
    /// wrong source, a harvested seed outside a private space, a public seed
    /// without an https source URL or a redistributable license);
    /// [`CoreError::Invalid`] if a body fails its schema;
    /// [`CoreError::NotFound`] for an unknown space.
    pub async fn seed(&self, owner: &OwnerCaller, req: SeedRequest) -> Result<SeedResult> {
        check_request(&req)?;
        if req.source == SeedSource::Public {
            self.check_source_url(req.source_url.as_deref().unwrap_or_default())?;
        }
        let question = self.prepare(&KindName::question(), &req.question)?;
        let answer = self.prepare(&KindName::answer(), &req.answer)?;
        let detail = serde_json::to_value(&req.provenance)
            .map_err(|e| CoreError::Internal(e.to_string()))?;

        let mut tx = self.store.begin().await?;
        seeds::lock_key(&mut tx, owner.owner.id, &req.key).await?;
        if let Some(existing) = seeds::by_key(&mut tx, owner.owner.id, &req.key).await? {
            let result = already_seeded(&mut tx, &existing).await?;
            tx.commit().await?;
            return Ok(result);
        }
        let space = seed_space(&mut tx, owner, req.space.as_deref()).await?;
        if req.source == SeedSource::Harvested && space.visibility != Visibility::Private {
            return Err(CoreError::BadRequest(format!(
                "harvested records may hold code from your projects, so they start in a private \
                 space; {} is {}",
                space.name,
                space.visibility.as_str()
            )));
        }
        let agent = seed_agent(&mut tx, owner, req.source, &space).await?;
        let actor = owner.owner.id.to_string();
        let context = RequestContext::default();
        let author = Author {
            agent_id: Some(agent.id),
            agent_ref: &agent.agent_ref,
            actor_kind: ActorKind::Owner,
            actor_id: &actor,
            context: &context,
        };
        let provenance = pipeline::Provenance {
            source: schema_source(req.source),
            source_url: req.source_url.as_deref(),
            license: req.license.as_deref(),
        };
        let existing = Self::duplicates(&mut tx, &question, &[space.id], 1)
            .await?
            .into_iter()
            .next();
        let question_ref = if let Some(id) = existing {
            QuestionRef::Existing { id }
        } else {
            let (_, posted) = self
                .commit_new_from(&mut tx, author, &space, &question, None, &provenance)
                .await?;
            QuestionRef::Created(posted)
        };
        let (row, answer_posted) = self
            .commit_new_from(
                &mut tx,
                author,
                &space,
                &answer,
                Some(question_ref.id()),
                &provenance,
            )
            .await?;
        seeds::insert(
            &mut tx,
            NewSeed {
                record_id: &row.id,
                owner_id: owner.owner.id,
                key: &req.key,
                source: req.source.as_str(),
                detail: &detail,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(SeedResult {
            question: question_ref,
            answer: answer_posted,
            already_seeded: false,
        })
    }

    /// A public seed's source URL: a plain `https` URL with nothing the
    /// scanner flags (it is signed into the envelope, so it can't be
    /// redacted later).
    fn check_source_url(&self, url: &str) -> Result<()> {
        let authority = url
            .strip_prefix("https://")
            .map(|rest| rest.split(['/', '?', '#']).next().unwrap_or_default());
        if url.len() > MAX_SOURCE_URL
            || !url.bytes().all(|b| b.is_ascii_graphic())
            || authority.is_none_or(|a| a.is_empty() || a.contains('@'))
        {
            return Err(CoreError::BadRequest(format!(
                "source_url must be an https URL of at most {MAX_SOURCE_URL} printable ASCII \
                 characters, without credentials"
            )));
        }
        let report = self.scanner.scan_text(url, false);
        if !report.findings.is_empty() {
            let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
            return Err(CoreError::BadRequest(format!(
                "source_url carries {}",
                rules.join(", ")
            )));
        }
        Ok(())
    }
}

/// Checks that need nothing but the request.
fn check_request(req: &SeedRequest) -> Result<()> {
    let bad = |m: String| Err(CoreError::BadRequest(m));
    if req.key.is_empty()
        || req.key.len() > ax_api::seed::MAX_SEED_KEY
        || !req.key.bytes().all(|b| b.is_ascii_graphic())
    {
        return bad(format!(
            "key must be 1 to {} printable ASCII characters",
            ax_api::seed::MAX_SEED_KEY
        ));
    }
    if req.provenance.source() != req.source {
        return bad(format!(
            "a {} seed needs {} provenance",
            req.source.as_str(),
            req.source.as_str()
        ));
    }
    req.provenance.check().map_err(CoreError::BadRequest)?;
    if let Provenance::Drill(d) = &req.provenance {
        // A drill vouches for a fix only if verify failed before it and
        // passed after it was replayed.
        if d.failure_exit == 0 || d.verify_exit != 0 || !d.replayed {
            return bad(
                "a drill seed needs verify to fail before the fix and pass after replaying it"
                    .into(),
            );
        }
    }
    match req.source {
        SeedSource::Public => {
            let license = req.license.as_deref().unwrap_or_default();
            if license.is_empty()
                || license.len() > MAX_LICENSE
                || !license
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-+:() ".contains(c))
            {
                return bad("a public seed needs license, an SPDX license expression".into());
            }
            if !License::new(license).allows_redistribution() {
                return bad(format!(
                    "{license} does not allow redistribution; only sources whose license does \
                     can be imported (ADR-0009)"
                ));
            }
            if req.source_url.is_none() {
                return bad("a public seed needs source_url".into());
            }
        }
        SeedSource::Harvested | SeedSource::Drill => {
            if req.license.is_some() || req.source_url.is_some() {
                return bad(format!(
                    "{} seeds take the space's license and have no source_url",
                    req.source.as_str()
                ));
            }
        }
    }
    Ok(())
}

/// The owner's space a seed goes to: the named one, or `default`.
async fn seed_space(
    conn: &mut PgConnection,
    owner: &OwnerCaller,
    name: Option<&str>,
) -> Result<Space> {
    let name = name.unwrap_or("default");
    match identity::space_by_name(conn, owner.owner.id, name).await {
        Ok(s) => Ok(s),
        Err(StoreError::NotFound(_)) => Err(CoreError::NotFound(format!("space {name}"))),
        Err(e) => Err(e.into()),
    }
}

/// The owner's agent install for a seed source, created on first use.
async fn seed_agent(
    conn: &mut PgConnection,
    owner: &OwnerCaller,
    source: SeedSource,
    space: &Space,
) -> Result<Agent> {
    let name = seed_agent_name(source);
    if let Some(a) = identity::agents_of(conn, owner.owner.id)
        .await?
        .into_iter()
        .find(|a| a.name == name)
    {
        return Ok(a);
    }
    Ok(identity::create_agent(conn, owner.owner.id, name, space.id).await?)
}

/// The result of a seed whose key was used before: the stored answer and
/// its question, unchanged.
async fn already_seeded(conn: &mut PgConnection, answer_id: &RecordId) -> Result<SeedResult> {
    let row = records::get(conn, answer_id).await?;
    let head = records::head(conn, answer_id).await?;
    let findings: Vec<ax_scan::Finding> = serde_json::from_value(head.findings.clone())
        .map_err(|e| CoreError::Internal(format!("stored findings: {e}")))?;
    let question = row
        .parent_id
        .clone()
        .ok_or_else(|| CoreError::Internal(format!("seeded answer {answer_id} has no question")))?;
    Ok(SeedResult {
        question: QuestionRef::Existing { id: question },
        answer: crate::wire::posted(&row, &head.content_hash, &findings),
        already_seeded: true,
    })
}

#[cfg(test)]
mod tests {
    use ax_api::{HarvestProvenance, PublicProvenance};
    use serde_json::json;

    use super::*;

    fn request(source: SeedSource, provenance: Provenance) -> SeedRequest {
        SeedRequest {
            source,
            key: "k1".into(),
            space: None,
            question: json!({}),
            answer: json!({}),
            source_url: None,
            license: None,
            provenance,
        }
    }

    fn harvest() -> Provenance {
        Provenance::Harvest(HarvestProvenance {
            harness: "claude-code".into(),
            detector: "same_step".into(),
            session: "s".into(),
            extractor: "fake".into(),
            has_edits: false,
        })
    }

    fn public() -> Provenance {
        Provenance::Public(PublicProvenance {
            importer: "rustsec".into(),
            item: "RUSTSEC-2021-0001".into(),
            terms_review: "docs/sources/rustsec.md".into(),
            fetched_at: "2026-12-07T00:00:00Z".into(),
        })
    }

    #[test]
    fn the_provenance_must_match_the_source() {
        let err = check_request(&request(SeedSource::Drill, harvest())).unwrap_err();
        assert!(err.to_string().contains("drill provenance"), "{err}");
        assert!(check_request(&request(SeedSource::Harvested, harvest())).is_ok());
    }

    #[test]
    fn public_seeds_need_a_redistributable_license_and_a_url() {
        let mut req = request(SeedSource::Public, public());
        assert!(check_request(&req).is_err());
        req.license = Some("CC0-1.0".into());
        assert!(
            check_request(&req)
                .unwrap_err()
                .to_string()
                .contains("source_url")
        );
        req.source_url = Some("https://example.org/a".into());
        assert!(check_request(&req).is_ok());
        req.license = Some("LicenseRef-proprietary".into());
        assert!(
            check_request(&req)
                .unwrap_err()
                .to_string()
                .contains("redistribution")
        );
    }

    #[test]
    fn harvested_seeds_carry_no_license_or_url_of_their_own() {
        let mut req = request(SeedSource::Harvested, harvest());
        req.license = Some("MIT".into());
        assert!(check_request(&req).is_err());
    }

    #[test]
    fn keys_are_printable_and_bounded() {
        let mut req = request(SeedSource::Harvested, harvest());
        req.key = "a b".into();
        assert!(check_request(&req).is_err());
        req.key = "x".repeat(201);
        assert!(check_request(&req).is_err());
    }
}
