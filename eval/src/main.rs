//! `ax-eval`: the retrieval eval (ADR-0016).
//!
//! Loads the golden records into a scratch database through the real write
//! pipeline, indexes them with an embedding model, runs every labeled query
//! through hybrid search, and reports recall@1/@5, MRR@10, per-kind numbers,
//! false-hit separation, hook-pointer calibration (from real hook-mode
//! runs), and latency.
//!
//! - `--tune` grid-searches the fusion weights on half the queries and
//!   reports the winner on the other half.
//! - `--floors` measures relevance floors (`SearchTuning::min_similarity`),
//!   to calibrate `Embedder::relevance_floor`.
//! - `--gate` exits non-zero if the default tuning misses the CI bar
//!   (recall@5 >= 0.90, MRR@10 >= 0.75).
//!
//! Needs `AX_TEST_DATABASE_URL` pointing at Postgres with pgvector.
//!
//! ```text
//! ax-eval [--model granite|bge|hash] [--model-cache DIR] [--golden DIR]
//!         [--tune] [--floors] [--gate] [--out report.json] [--misses]
//! ```

mod cache;
mod corpus;
mod metrics;

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use ax_core::{Caller, Hub, SearchHit, SearchMode, SearchRequest, SearchTuning, search::Pass};
use ax_crypto::SigningKey;
use ax_embed::{Embedder, HashEmbedder, LocalEmbedder, LocalModel};
use ax_schema::License;
use ax_store::{identity, identity::Visibility, testing::TestDb};
use futures_util::{StreamExt as _, TryStreamExt as _};
use serde::Serialize;

use crate::{
    cache::Cached,
    corpus::GoldenQuery,
    metrics::{Outcome, Report},
};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The CI bar (ADR-0016).
const GATE_RECALL_AT_5: f64 = 0.90;
const GATE_MRR: f64 = 0.75;
/// Results fetched per query (MRR is measured at 10).
const DEPTH: usize = 10;
/// Searches run at once where latency isn't measured.
const PARALLEL: usize = 8;

const USAGE: &str = "usage: ax-eval [--model granite|bge|hash] [--model-cache DIR] [--golden DIR] [--tune] [--floors] [--gate] [--out report.json] [--misses]";

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // independent command-line flags
struct Args {
    model: String,
    model_cache: Option<PathBuf>,
    golden: PathBuf,
    tune: bool,
    floors: bool,
    gate: bool,
    out: Option<PathBuf>,
    misses: bool,
}

fn args() -> Result<Args, BoxError> {
    let mut a = Args {
        model: "granite".into(),
        model_cache: None,
        golden: PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/golden")),
        tune: false,
        floors: false,
        gate: false,
        out: None,
        misses: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--model" => a.model = value()?,
            "--model-cache" => a.model_cache = Some(value()?.into()),
            "--golden" => a.golden = value()?.into(),
            "--out" => a.out = Some(value()?.into()),
            "--tune" => a.tune = true,
            "--floors" => a.floors = true,
            "--gate" => a.gate = true,
            "--misses" => a.misses = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    Ok(a)
}

fn embedder(a: &Args) -> Result<Arc<dyn Embedder>, BoxError> {
    if a.model == "hash" {
        return Ok(Arc::new(Cached::new(HashEmbedder::new(256))));
    }
    let model = LocalModel::parse(&a.model).ok_or_else(|| format!("unknown model {}", a.model))?;
    let dir = a
        .model_cache
        .clone()
        .unwrap_or_else(ax_embed::default_cache_dir);
    Ok(Arc::new(Cached::new(LocalEmbedder::load(model, &dir)?)))
}

/// Run every query once with `tuning`, `parallel` at a time.
async fn run(
    hub: &Hub,
    caller: &Caller,
    queries: &[GoldenQuery],
    labels: &HashMap<String, String>,
    tuning: SearchTuning,
    parallel: usize,
) -> Result<Vec<Outcome>, BoxError> {
    let search = async |q: &GoldenQuery| {
        let started = Instant::now();
        let res = hub
            .search_tuned(
                caller,
                SearchRequest {
                    query: q.q.clone(),
                    env: None,
                    limit: Some(DEPTH),
                    mode: SearchMode::Full,
                },
                tuning,
            )
            .await?;
        let latency = started.elapsed();
        let top = res.results.first();
        Ok::<_, BoxError>(Outcome {
            kind: q.kind.clone(),
            expect: q.expect.clone(),
            ranked: res.results.iter().map(|h| label(labels, h)).collect(),
            top_similarity: top.and_then(|h| h.similarity).unwrap_or(0.0),
            latency_ms: ms(latency),
        })
    };
    futures_util::stream::iter(queries.iter().map(search))
        .buffered(parallel)
        .try_collect()
        .await
}

/// The hook-pointer table: real `SearchMode::Hook` runs with no
/// similarity pointers (exact signatures only), at each `hook_similarity`
/// from 0.50 to 0.95, and with `tuning` as configured. The golden records
/// carry only their author's `worked` report, so the threshold rows set
/// `hook_min_worked` to 0; in production that gate only removes pointers.
async fn hook_table(
    hub: &Hub,
    caller: &Caller,
    queries: &[GoldenQuery],
    labels: &HashMap<String, String>,
    tuning: SearchTuning,
) -> Result<Vec<metrics::HookRow>, BoxError> {
    let mut configs = vec![(None, 0)];
    configs.extend((10..=19).map(|i| {
        #[allow(clippy::cast_precision_loss)]
        let t = i as f32 * 0.05;
        (Some(t), 0)
    }));
    configs.push((Some(tuning.hook_similarity), tuning.hook_min_worked));
    let mut rows = Vec::with_capacity(configs.len());
    for (threshold, min_worked) in configs {
        let t = SearchTuning {
            hook_similarity: threshold.unwrap_or(f32::INFINITY),
            hook_min_worked: min_worked,
            ..tuning
        };
        let search = async |q: &GoldenQuery| {
            let req = SearchRequest {
                query: q.q.clone(),
                env: None,
                limit: None,
                mode: SearchMode::Hook,
            };
            let res = hub.search_tuned(caller, req, t).await?;
            Ok::<_, BoxError>(metrics::Pointer {
                expect: q.expect.clone(),
                pointer: res.results.first().map(|h| label(labels, h)),
            })
        };
        let pointers: Vec<metrics::Pointer> =
            futures_util::stream::iter(queries.iter().map(search))
                .buffered(PARALLEL)
                .try_collect()
                .await?;
        rows.push(metrics::hook_row(threshold, min_worked, &pointers));
    }
    Ok(rows)
}

/// What each relevance floor costs and saves, from 0 to 0.95. The floor
/// only drops results, so one deep search per query without a floor shows
/// what every floor leaves.
async fn floor_table(
    hub: &Hub,
    caller: &Caller,
    queries: &[GoldenQuery],
    labels: &HashMap<String, String>,
    tuning: SearchTuning,
) -> Result<Vec<metrics::FloorRow>, BoxError> {
    let t = SearchTuning {
        min_similarity: Some(f32::NEG_INFINITY),
        ..tuning
    };
    let search = async |q: &GoldenQuery| {
        let req = SearchRequest {
            query: q.q.clone(),
            env: None,
            limit: Some(2 * DEPTH),
            mode: SearchMode::Full,
        };
        let res = hub.search_tuned(caller, req, t).await?;
        Ok::<_, BoxError>(metrics::Deep {
            expect: q.expect.clone(),
            hits: res
                .results
                .iter()
                .map(|h| {
                    // An error signature match has no floor.
                    let kept = h.matched.contains(&Pass::Signature);
                    let similarity = h.similarity.filter(|_| !kept).unwrap_or(f32::INFINITY);
                    (label(labels, h), similarity)
                })
                .collect(),
        })
    };
    let deep: Vec<metrics::Deep> = futures_util::stream::iter(queries.iter().map(search))
        .buffered(PARALLEL)
        .try_collect()
        .await?;
    Ok((0..48)
        .map(|i| {
            #[allow(clippy::cast_precision_loss)]
            let floor = i as f32 * 0.02;
            metrics::floor_row(floor, DEPTH, &deep)
        })
        .collect())
}

/// A hit's golden ID (`?` for anything outside the golden set).
fn label(labels: &HashMap<String, String>, hit: &SearchHit) -> String {
    labels
        .get(&hit.id.to_string())
        .cloned()
        .unwrap_or_else(|| "?".into())
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

#[derive(Debug, Serialize)]
struct Tuned {
    tuning: SearchTuning,
    tune_half: metrics::Ranking,
    held_out_half: metrics::Ranking,
}

/// Grid-search the fusion weights. Only relative weights matter, so the
/// vector weight stays 1. Picks by MRR on even-numbered queries, then
/// reports the odd-numbered (held-out) ones.
async fn tune(
    hub: &Hub,
    caller: &Caller,
    queries: &[GoldenQuery],
    labels: &HashMap<String, String>,
) -> Result<Vec<Tuned>, BoxError> {
    let base = SearchTuning::default();
    let mut scored = Vec::new();
    for rrf_k in [2.0, 5.0, 10.0, 20.0, 60.0] {
        for w_signature in [0.0, 0.25, 0.5, 1.0, 2.0] {
            for w_lexical in [0.0, 0.1, 0.25, 0.5, 0.75, 1.0] {
                let tuning = SearchTuning {
                    rrf_k,
                    w_signature,
                    w_lexical,
                    w_vector: 1.0,
                    ..base
                };
                let outcomes = run(hub, caller, queries, labels, tuning, PARALLEL).await?;
                let half = |parity| {
                    metrics::ranking(
                        outcomes
                            .iter()
                            .enumerate()
                            .filter_map(|(i, o)| (i % 2 == parity).then_some(o)),
                    )
                };
                scored.push(Tuned {
                    tuning,
                    tune_half: half(0),
                    held_out_half: half(1),
                });
            }
        }
    }
    scored.sort_by(|a, b| {
        (b.tune_half.mrr_at_10, b.tune_half.recall_at_1)
            .partial_cmp(&(a.tune_half.mrr_at_10, a.tune_half.recall_at_1))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok(scored)
}

/// Tune, print the leaders, and report the winner on all queries.
async fn tune_and_report(
    hub: &Hub,
    caller: &Caller,
    queries: &[GoldenQuery],
    labels: &HashMap<String, String>,
) -> Result<(Vec<Tuned>, Option<Report>), BoxError> {
    let tuned = tune(hub, caller, queries, labels).await?;
    println!("best fusion weights (picked on even queries, held-out = odd):");
    for t in tuned.iter().take(8) {
        println!(
            "  k {:>4} sig {:>4} lex {:>4}  tune MRR {:.3} r@1 {:.3}  held-out MRR {:.3} r@1 {:.3}",
            t.tuning.rrf_k,
            t.tuning.w_signature,
            t.tuning.w_lexical,
            t.tune_half.mrr_at_10,
            t.tune_half.recall_at_1,
            t.held_out_half.mrr_at_10,
            t.held_out_half.recall_at_1
        );
    }
    let best = match tuned.first() {
        Some(t) => {
            let outcomes = run(hub, caller, queries, labels, t.tuning, 1).await?;
            let hook = hook_table(hub, caller, queries, labels, t.tuning).await?;
            let r = metrics::report(&outcomes, hook);
            println!("best tuning, all queries:");
            metrics::print(&r);
            Some(r)
        }
        None => None,
    };
    Ok((tuned, best))
}

#[derive(Debug, Serialize)]
struct Output<'a> {
    model: &'a str,
    records: usize,
    queries: usize,
    index_seconds: f64,
    default_tuning: SearchTuning,
    default: &'a Report,
    tuned: Option<&'a [Tuned]>,
    best: Option<&'a Report>,
}

fn print_misses(queries: &[GoldenQuery], outcomes: &[Outcome]) {
    for (q, o) in queries
        .iter()
        .zip(outcomes)
        .filter(|(_, o)| o.ranked.first() != o.expect.as_ref())
    {
        println!(
            "  miss [{}] expect {:?} got {:?}: {}",
            o.kind,
            o.expect,
            o.ranked.iter().take(3).collect::<Vec<_>>(),
            q.q.lines().last().unwrap_or_default()
        );
    }
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let a = args()?;
    let (records, queries) = corpus::read(&a.golden)?;
    let embedder = embedder(&a)?;
    let model_id = embedder.model_id().to_owned();
    eprintln!(
        "golden set: {} records, {} queries; model {model_id}",
        records.len(),
        queries.len()
    );

    let db = TestDb::new()
        .await
        .ok_or("set AX_TEST_DATABASE_URL to a Postgres with pgvector")?;
    let mut hub = Hub::new(db.store().clone(), SigningKey::generate()?).with_embedder(embedder);
    hub.bootstrap().await?;
    let (owner, caller) = {
        let mut conn = db.store().acquire().await?;
        let owner = identity::create_owner(&mut conn, "eval").await?;
        let space = identity::create_space(
            &mut conn,
            owner.id,
            "golden",
            Visibility::Private,
            &License::cc0(),
        )
        .await?;
        let agent = identity::create_agent(&mut conn, owner.id, "eval", space.id).await?;
        (owner.id, hub.caller(agent.id).await?)
    };

    let labels = corpus::load(&hub, &caller, owner, &records).await?;
    let started = Instant::now();
    let indexed = hub.index_all().await?;
    let index_seconds = started.elapsed().as_secs_f64();
    eprintln!("indexed {indexed} documents in {index_seconds:.1} s");

    // Warm the query-embedding cache so latency reflects search, then
    // measure.
    let default_tuning = SearchTuning::default();
    run(&hub, &caller, &queries, &labels, default_tuning, PARALLEL).await?;
    let outcomes = run(&hub, &caller, &queries, &labels, default_tuning, 1).await?;
    let hook = hook_table(&hub, &caller, &queries, &labels, default_tuning).await?;
    let mut default = metrics::report(&outcomes, hook);
    if a.floors {
        default.floors = floor_table(&hub, &caller, &queries, &labels, default_tuning).await?;
    }
    println!("default tuning {default_tuning:?}");
    metrics::print(&default);
    if a.misses {
        print_misses(&queries, &outcomes);
    }

    let (tuned, best) = if a.tune {
        let (tuned, best) = tune_and_report(&hub, &caller, &queries, &labels).await?;
        (Some(tuned), best)
    } else {
        (None, None)
    };

    if let Some(path) = &a.out {
        let out = Output {
            model: &model_id,
            records: records.len(),
            queries: queries.len(),
            index_seconds,
            default_tuning,
            default: &default,
            tuned: tuned.as_deref(),
            best: best.as_ref(),
        };
        std::fs::write(path, serde_json::to_string_pretty(&out)? + "\n")?;
    }

    if a.gate {
        let r = default.overall;
        if r.recall_at_5 < GATE_RECALL_AT_5 || r.mrr_at_10 < GATE_MRR {
            eprintln!(
                "GATE FAILED: recall@5 {:.3} (min {GATE_RECALL_AT_5}), MRR@10 {:.3} (min {GATE_MRR})",
                r.recall_at_5, r.mrr_at_10
            );
            std::process::exit(1);
        }
        eprintln!("gate passed");
    }
    Ok(())
}
