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
    /// The top hit came from an exact signature match.
    pub top_exact: bool,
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

/// One row of the hook-pointer calibration table.
#[derive(Debug, Clone, Serialize)]
pub struct HookRow {
    /// Similarity threshold (`None`: exact signature matches only).
    pub threshold: Option<f32>,
    /// Correct pointers / positive queries.
    pub coverage: f64,
    /// Correct pointers / all pointers.
    pub precision: f64,
    /// Wrong pointers, including any pointer for a negative query.
    pub false_pointers: usize,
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
pub fn report(outcomes: &[Outcome]) -> Report {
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
    let mut thresholds: Vec<Option<f32>> = vec![None];
    thresholds.extend((10..=19).map(|i| {
        #[allow(clippy::cast_precision_loss)]
        let t = i as f32 * 0.05;
        Some(t)
    }));
    let hook = thresholds
        .into_iter()
        .map(|threshold| {
            let points = |o: &&Outcome| {
                !o.ranked.is_empty()
                    && (o.top_exact || threshold.is_some_and(|t| o.top_similarity >= t))
            };
            let pointed: Vec<&Outcome> = outcomes.iter().filter(points).collect();
            let right = pointed.iter().filter(|o| o.top_correct()).count();
            HookRow {
                threshold,
                coverage: ratio(right, positives),
                precision: ratio(right, pointed.len()),
                false_pointers: pointed.len() - right,
            }
        })
        .collect();

    let mut latencies: Vec<f64> = outcomes.iter().map(|o| o.latency_ms).collect();
    latencies.sort_by(f64::total_cmp);
    Report {
        overall: ranking(outcomes),
        by_kind,
        negatives: outcomes.len() - positives,
        separation: ratio(separated, correct.len()),
        hook,
        latency_p50_ms: percentile(&latencies, 0.5),
        latency_p95_ms: percentile(&latencies, 0.95),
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
    println!("  hook pointer (top-1 if exact signature, or similarity >= t):");
    for h in &report.hook {
        let t = h
            .threshold
            .map_or_else(|| "exact".to_owned(), |t| format!("{t:.2}"));
        println!(
            "    t={t:<6} coverage {:.3}  precision {:.3}  false {}",
            h.coverage, h.precision, h.false_pointers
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
            top_exact: false,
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
        let r = report(&runs);
        assert_eq!(r.overall.n, 3);
        assert!((r.overall.recall_at_1 - 1.0 / 3.0).abs() < 1e-9);
        assert!((r.overall.recall_at_5 - 2.0 / 3.0).abs() < 1e-9);
        assert!((r.overall.mrr_at_10 - 0.5).abs() < 1e-9);
        // The only correct top-1 (0.9) beats every false hit (max 0.7).
        assert!((r.separation - 1.0).abs() < 1e-9);
        let at_80 = r.hook.iter().find(|h| h.threshold == Some(0.8)).unwrap();
        assert_eq!((at_80.false_pointers, at_80.precision), (0, 1.0));
        let at_60 = r.hook.iter().find(|h| h.threshold == Some(0.6)).unwrap();
        assert_eq!(at_60.false_pointers, 2);
    }
}
