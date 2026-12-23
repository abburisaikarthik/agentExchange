//! Retrieval metrics over one run of the golden queries.

use std::collections::BTreeMap;

use serde::Serialize;

/// One query's ranked results, mapped back to golden IDs.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub kind: String,
    pub expect: Option<String>,
    /// Golden IDs, best first (`?` for anything outside the golden set).
    pub ranked: Vec<String>,
    /// The top hit's cosine similarity (0 when the vector pass missed it).
    pub top_similarity: f32,
    pub latency_ms: f64,
}

impl Outcome {
    fn rank(&self) -> Option<usize> {
        let expect = self.expect.as_ref()?;
        self.ranked
            .iter()
            .position(|id| id == expect)
            .map(|i| i + 1)
    }

    fn top_correct(&self) -> bool {
        self.rank() == Some(1)
    }

    /// A top hit that would be a wrong pointer: any hit for a negative, or
    /// a misranked one for a positive.
    fn false_top(&self) -> bool {
        !self.ranked.is_empty() && !self.top_correct()
    }
}

/// Recall and MRR for a set of positive queries.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Ranking {
    pub n: usize,
    pub recall_at_1: f64,
    pub recall_at_5: f64,
    pub mrr_at_10: f64,
}

/// One hook-mode query: what it should point to and what it did.
#[derive(Debug, Clone)]
pub struct Pointer {
    pub expect: Option<String>,
    pub pointer: Option<String>,
}

/// One row of the hook-pointer calibration table, from real
/// `SearchMode::Hook` runs.
#[derive(Debug, Clone, Serialize)]
pub struct HookRow {
    /// `hook_similarity` (`None`: no similarity pointers, exact signature
    /// matches only).
    pub threshold: Option<f32>,
    /// `hook_min_worked` for the run.
    pub min_worked: i64,
    /// Correct pointers / positive queries.
    pub coverage: f64,
    /// Correct pointers / all pointers.
    pub precision: f64,
    /// Wrong pointers, including any pointer for a negative query.
    pub false_pointers: usize,
}

/// One query's results without a relevance floor: golden IDs, best first,
/// each with its similarity (infinite if no floor may drop it).
#[derive(Debug, Clone)]
pub struct Deep {
    pub expect: Option<String>,
    pub hits: Vec<(String, f32)>,
}

/// One row of the relevance-floor calibration table.
#[derive(Debug, Clone, Serialize)]
pub struct FloorRow {
    /// `min_similarity`.
    pub floor: f32,
    pub recall_at_1: f64,
    pub recall_at_5: f64,
    pub mrr_at_10: f64,
    /// Negative queries that got no result at all / negative queries.
    pub empty_negatives: f64,
    /// Results per negative query, of at most ten.
    pub negative_results: f64,
}

/// Everything the eval reports for one configuration.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub overall: Ranking,
    pub by_kind: BTreeMap<String, Ranking>,
    pub negatives: usize,
    /// Share of correct top-1 hits whose similarity beats every false hit.
    pub separation: f64,
    pub hook: Vec<HookRow>,
    pub floors: Vec<FloorRow>,
    pub latency_p50_ms: f64,
    pub latency_p95_ms: f64,
}

#[allow(clippy::cast_precision_loss)]
fn ratio(a: usize, b: usize) -> f64 {
    if b == 0 { 0.0 } else { a as f64 / b as f64 }
}

/// Ranking metrics over the positives in `outcomes`.
pub fn ranking<'a>(outcomes: impl IntoIterator<Item = &'a Outcome>) -> Ranking {
    let ranks: Vec<Option<usize>> = outcomes
        .into_iter()
        .filter(|o| o.expect.is_some())
        .map(Outcome::rank)
        .collect();
    let n = ranks.len();
    let within = |k: usize| ranks.iter().filter(|r| r.is_some_and(|r| r <= k)).count();
    #[allow(clippy::cast_precision_loss)]
    let mrr: f64 = ranks
        .iter()
        .filter_map(|r| r.filter(|&r| r <= 10))
        .map(|r| 1.0 / r as f64)
        .sum();
    #[allow(clippy::cast_precision_loss)]
    Ranking {
        n,
        recall_at_1: ratio(within(1), n),
        recall_at_5: ratio(within(5), n),
        mrr_at_10: if n == 0 { 0.0 } else { mrr / n as f64 },
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx]
}

/// The full report.
pub fn report(outcomes: &[Outcome], hook: Vec<HookRow>) -> Report {
    let mut kinds: BTreeMap<String, Vec<&Outcome>> = BTreeMap::new();
    for o in outcomes.iter().filter(|o| o.expect.is_some()) {
        kinds.entry(o.kind.clone()).or_default().push(o);
    }
    let by_kind = kinds.into_iter().map(|(k, v)| (k, ranking(v))).collect();

    let worst_false = outcomes
        .iter()
        .filter(|o| o.false_top())
        .map(|o| o.top_similarity)
        .fold(f32::NEG_INFINITY, f32::max);
    let correct: Vec<&Outcome> = outcomes.iter().filter(|o| o.top_correct()).collect();
    let separated = correct
        .iter()
        .filter(|o| o.top_similarity > worst_false)
        .count();

    let positives = outcomes.iter().filter(|o| o.expect.is_some()).count();
    let mut latencies: Vec<f64> = outcomes.iter().map(|o| o.latency_ms).collect();
    latencies.sort_by(f64::total_cmp);
    Report {
        overall: ranking(outcomes),
        by_kind,
        negatives: outcomes.len() - positives,
        separation: ratio(separated, correct.len()),
        hook,
        floors: Vec::new(),
        latency_p50_ms: percentile(&latencies, 0.5),
        latency_p95_ms: percentile(&latencies, 0.95),
    }
}

/// One calibration row from the pointers a hook run emitted.
pub fn hook_row(threshold: Option<f32>, min_worked: i64, pointers: &[Pointer]) -> HookRow {
    let positives = pointers.iter().filter(|p| p.expect.is_some()).count();
    let pointed = pointers.iter().filter(|p| p.pointer.is_some()).count();
    let right = pointers
        .iter()
        .filter(|p| p.pointer.is_some() && p.pointer == p.expect)
        .count();
    HookRow {
        threshold,
        min_worked,
        coverage: ratio(right, positives),
        precision: ratio(right, pointed),
        false_pointers: pointed - right,
    }
}

/// One calibration row: the first `depth` results at or above `floor`.
pub fn floor_row(floor: f32, depth: usize, deep: &[Deep]) -> FloorRow {
    let outcomes: Vec<Outcome> = deep
        .iter()
        .map(|d| Outcome {
            kind: String::new(),
            expect: d.expect.clone(),
            ranked: d
                .hits
                .iter()
                .filter(|(_, similarity)| *similarity >= floor)
                .take(depth)
                .map(|(id, _)| id.clone())
                .collect(),
            top_similarity: 0.0,
            latency_ms: 0.0,
        })
        .collect();
    let r = ranking(&outcomes);
    let negatives: Vec<&Outcome> = outcomes.iter().filter(|o| o.expect.is_none()).collect();
    let empty = negatives.iter().filter(|o| o.ranked.is_empty()).count();
    let results = negatives.iter().map(|o| o.ranked.len()).sum();
    FloorRow {
        floor,
        recall_at_1: r.recall_at_1,
        recall_at_5: r.recall_at_5,
        mrr_at_10: r.mrr_at_10,
        empty_negatives: ratio(empty, negatives.len()),
        negative_results: ratio(results, negatives.len()),
    }
}

/// Print a report as plain tables.
pub fn print(report: &Report) {
    let row = |name: &str, r: &Ranking| {
        println!(
            "  {name:<14} n={:<4} r@1 {:.3}  r@5 {:.3}  MRR@10 {:.3}",
            r.n, r.recall_at_1, r.recall_at_5, r.mrr_at_10
        );
    };
    row("all", &report.overall);
    for (kind, r) in &report.by_kind {
        row(kind, r);
    }
    println!(
        "  negatives {}  separation {:.0}%  latency p50 {:.1} ms  p95 {:.1} ms",
        report.negatives,
        report.separation * 100.0,
        report.latency_p50_ms,
        report.latency_p95_ms
    );
    println!("  hook pointers (SearchMode::Hook at each hook_similarity t):");
    for h in &report.hook {
        let t = h
            .threshold
            .map_or_else(|| "exact".to_owned(), |t| format!("{t:.2}"));
        println!(
            "    t={t:<6} min_worked {}  coverage {:.3}  precision {:.3}  false {}",
            h.min_worked, h.coverage, h.precision, h.false_pointers
        );
    }
    if report.floors.is_empty() {
        return;
    }
    println!("  relevance floor (what each min_similarity t leaves):");
    for f in &report.floors {
        println!(
            "    t={:<6.2} r@1 {:.3}  r@5 {:.3}  MRR@10 {:.3}  negatives: {:.0}% empty, {:.1} results each",
            f.floor,
            f.recall_at_1,
            f.recall_at_5,
            f.mrr_at_10,
            f.empty_negatives * 100.0,
            f.negative_results
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(expect: Option<&str>, ranked: &[&str], sim: f32) -> Outcome {
        Outcome {
            kind: if expect.is_some() {
                "symptom"
            } else {
                "negative"
            }
            .into(),
            expect: expect.map(Into::into),
            ranked: ranked.iter().map(|s| (*s).to_owned()).collect(),
            top_similarity: sim,
            latency_ms: 1.0,
        }
    }

    #[test]
    fn recall_mrr_and_separation() {
        let runs = [
            o(Some("a"), &["a", "b"], 0.9),
            o(Some("b"), &["a", "b"], 0.7),
            o(Some("c"), &["x"], 0.5),
            o(None, &["a"], 0.6),
        ];
        let r = report(&runs, Vec::new());
        assert_eq!(r.overall.n, 3);
        assert!((r.overall.recall_at_1 - 1.0 / 3.0).abs() < 1e-9);
        assert!((r.overall.recall_at_5 - 2.0 / 3.0).abs() < 1e-9);
        assert!((r.overall.mrr_at_10 - 0.5).abs() < 1e-9);
        // The only correct top-1 (0.9) beats every false hit (max 0.7).
        assert!((r.separation - 1.0).abs() < 1e-9);
    }

    #[test]
    fn hook_rows_count_what_the_hook_pointed_to() {
        let p = |expect: Option<&str>, pointer: Option<&str>| Pointer {
            expect: expect.map(Into::into),
            pointer: pointer.map(Into::into),
        };
        let row = hook_row(
            Some(0.9),
            0,
            &[
                p(Some("a"), Some("a")),
                p(Some("b"), Some("a")),
                p(Some("c"), None),
                p(None, Some("a")),
                p(None, None),
            ],
        );
        assert!((row.coverage - 1.0 / 3.0).abs() < 1e-9);
        assert!((row.precision - 1.0 / 3.0).abs() < 1e-9);
        assert_eq!(row.false_pointers, 2);
    }

    #[test]
    fn floor_rows_count_what_negatives_still_get() {
        let d = |expect: Option<&str>, hits: &[(&str, f32)]| Deep {
            expect: expect.map(Into::into),
            hits: hits.iter().map(|(id, s)| ((*id).to_owned(), *s)).collect(),
        };
        let row = floor_row(
            0.5,
            3,
            &[
                d(Some("a"), &[("x", 0.4), ("a", 0.5)]),
                d(Some("b"), &[("b", 0.49)]),
                d(None, &[("a", 0.6), ("b", 0.4), ("c", f32::INFINITY)]),
                d(None, &[("a", 0.1)]),
            ],
        );
        assert!((row.recall_at_1 - 0.5).abs() < 1e-9);
        assert!((row.recall_at_5 - 0.5).abs() < 1e-9);
        assert!((row.empty_negatives - 0.5).abs() < 1e-9);
        assert!((row.negative_results - 1.0).abs() < 1e-9);
    }
}
