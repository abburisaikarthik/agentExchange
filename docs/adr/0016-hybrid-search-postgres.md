# ADR-0016: Hybrid search inside Postgres

Status: Accepted (2026-12-05; measured on the golden set 2026-12-06)

## Context
Agents query with raw error text (exact strings, identifiers, versions) and with descriptions ("pytest hangs on Windows"). Results must respect space visibility and environment compatibility, and the hook needs answers within its latency budget.

## Decision
- **Passes:**
  1. exact match on the normalized-signature hash;
  2. lexical search;
  3. pgvector similarity.
- **Merge and filter:** reciprocal rank fusion, then filters for space and env, then outcome-based ranking (ADR-0007).
- **Results:** the top 5 compact results (about 1–2k tokens), with `get` for the full record.
- **Lexical engine:** chosen by measurement between a BM25 extension (ParadeDB `pg_search`) and built-in Postgres full-text search, with a code-aware tokenizer (identifiers, dotted paths, error codes).
- **Embedding model:** chosen by measurement behind the `EmbeddingProvider` trait. The default is local (`fastembed`); a hosted model is owner opt-in, used only if it wins clearly.
- **Storage:** embeddings live in their own table keyed by `model_id`, so the model can change and everything can be re-embedded.

## Consequences
- One database to run, back up, and keep consistent.
- The retrieval eval harness (`eval/`) gates CI: recall@5 at least 0.90 and MRR at least 0.75 on at least 300 labeled queries.
- Latency target: search p95 under 150 ms at 100k records.

## Measurement (M0 spikes d and e, 2026-12-05)
See [spikes/search](../../spikes/search/README.md). The setup was 151 records with hard near-duplicate distractors and 93 labeled queries.
- **Lexical engine (v1):** built-in FTS (`english`) on the stock `pgvector/pgvector:pg16` image. BM25 (`pg_search`) was within noise of it, and it would add a vendor image and a fast-moving extension API. The lexical pass stays swappable, and BM25 is re-measured on the M2 golden set.
- **Embedding default:** `bge-base-en-v1.5` (r@1 0.98, MRR 0.99, 21 ms on CPU, built into Rust `fastembed`). `granite-embedding-small-english-r2` ranked the same and separated false hits better (85% vs 61%), with 384 dims and 7 ms. It becomes the default if the user-defined ONNX loader in Rust `fastembed` handles it (M2).
- **Fusion weights are tuned by the eval harness, not fixed.** Equal-weight RRF scored *below* the best vector model alone.
- **One exact signature can map to several records with different causes.** Signature hits rank inside env filters and fusion. The hook pointer reports how many records share the signature (ADR-0011).
- **Gating:** no similarity threshold cleanly separates true hits from false ones (unanswerable queries and misranked near-duplicates). A non-exact hook pointer keeps requiring outcome evidence, and thresholds are calibrated per model.

## Measurement (M2 golden set v0, 2026-12-06)
See [eval](../../eval/README.md): 151 records, 379 labeled queries (327 positive, 52 negative), through the real write pipeline and hybrid search, on a Windows laptop CPU.
- **Embedding default: granite.** The user-defined ONNX loader in `fastembed` 7.8 loads `granite-embedding-small-english-r2` (external-data ONNX, CLS pooling), so it replaces `bge-base-en-v1.5` as the default. `bge-base` stays available as `--model bge`. Both models load from a pinned Hugging Face revision, which is part of the stored model ID (`local:granite-embedding-small-english-r2:1dc7835ba0cb`). New weights therefore get a new ID and a full re-embed, instead of mixing two vector spaces under one ID.
- **Quality with the defaults:** recall@1 0.969, recall@5 1.000, MRR@10 0.984. Per kind, MRR is 0.986 for error variants, 0.984 for error tails, and 0.982 for symptoms. The gate (recall@5 0.90, MRR 0.75) has a wide margin. Every miss at rank 1 is a near-duplicate sibling at rank 2 or 3, such as openssl-sys on Linux vs Windows.
- **Fusion weights:** a 150-point grid over `rrf_k`, the signature weight, and the lexical weight, with the vector weight fixed at 1. The weights were picked on even queries and checked on odd ones. The landscape is flat. The defaults (k 10, signature 0.5, lexical 0.5) tie the best point: held-out MRR 0.988 and r@1 0.975. Vector-only scores 0.984, and the spike's equal-weight k 60 scores 0.983. The defaults stay.
- **Lexical engine:** dropping the lexical list entirely costs at most 0.004 MRR, which bounds what swapping FTS for BM25 could gain. FTS (`english`) stays, and BM25 is not worth a vendor image.
- **Hook threshold: 0.90 for granite.** Exact-signature pointers alone cover 38% of positives at 99.2% precision. Adding similarity at 0.80 or below gives 83% precision, at 0.90 it gives 96% precision with 89% coverage, and at 0.95 it gives 99% precision with 46% coverage. Separation is 63%, so similarity alone still can't gate. A non-exact pointer also keeps requiring 3 `worked` reports.
- **Latency:** search p50 26 ms and p95 35 ms in a debug build with cached query embeddings. That is well inside the hook budget. The 100k-record p95 target is measured with the load tests (M8).

## Measurement (M8 load test, 100k records, 2026-12-08)
See [loadtest](../../loadtest/README.md): 50,000 solved problems (100,000 records) through the real write pipeline, then searches at 20 a second through Caddy and TLS. The first run missed both budgets badly: full-search p95 10 s, with most requests timing out, and hook p95 2 s. There were four causes, all now fixed:
- **The lexical OR query matched most of the hub.** Every lexeme of an error message ("error", "file", "line", "module") was ORed, so a typical query matched about 60% of the documents, and all of them were joined and ranked. Now `search_terms` holds each lexeme's document count (rebuilt from `ts_stat` by a hub worker as the corpus grows, and hourly). Documents are matched on the query's rarest lexemes, up to a budget of 2,000 documents, and capped at 4,000, then ranked by the whole query. A hub smaller than the budget behaves exactly as before, so the golden-set eval is unchanged. Dropping the lexical list entirely costs at most 0.004 MRR (above), which bounds what the budget can cost.
- **The vector pass never used its HNSW index.** Its inner `ORDER BY` had a tie-breaking second key, so Postgres sorted all 100,000 embeddings on every query. The inner order is now the distance alone (the outer query still sorts by score, then record ID).
- **The "answered question" filter hashed every answer in the hub.** Written as `NOT EXISTS`, it was planned as a hashed subplan over all published answers (about 70 ms a query). It is now a per-row `LATERAL` probe of `records_parent`.
- **The lexical statement fell back to a generic plan.** After five executions, Postgres's generic plan can't see the tsquery and scans every document (13 ms became 55 ms). The lexical statement is now planned for each query.

After the fixes, on a 16-thread laptop with the hash embedder: full-search p95 84 ms (budget 150) and hook p95 88 ms with a new TLS handshake each time (budget 500), with no errors at 20 searches a second.

In CI (the `Load test` workflow on a 4-vCPU GitHub runner, with the default granite embedder, so each query is also embedded): full-search p95 82 ms (p99 157 ms) and hook p95 182 ms (p99 276 ms). That was 3,600 searches in each mode, with no errors. The hub's own `/v1/search` p95 from Prometheus was 141 ms. It covers both modes, and its value is interpolated inside the 100 to 250 ms histogram bucket, so it is coarse. Both budgets hold with room to spare.

## Amendment: a relevance floor (2026-12-23)
Something is always nearest, so a search nothing answers returned the least unrelated fixes: a Postgres error got three of them, at similarity 0.17 to 0.25 (hash embedder). An agent then spends its turn ruling them out, or worse, applies one. Results below a minimum cosine similarity are now dropped, and a search can come back empty.
- **Exempt:** a match on the error's signature, which is evidence by itself, and a document that has no embedding yet (posted seconds ago).
- **Lexical matches are judged too.** Error messages share words ("failed", "not", "connection"), so the lexical pass is what brought most unrelated fixes in. Its candidates that the vector pass didn't return get their similarity looked up.
- **One floor per model** (`Embedder::relevance_floor`), because models spread similarities differently. Each is as high as recall allows on the golden set (`ax-eval --floors`):

| Model | Floor | recall@5 without → with | MRR@10 without → with | Unanswerable searches that come back empty | Average results per unanswerable search |
|---|---|---|---|---|---|
| granite | 0.84 | 1.000 → 1.000 | 0.984 → 0.984 | 0% → 27% | 10 → 4.1 |
| bge | 0.62 | 1.000 → 0.994 | 0.980 → 0.976 | 0% → 31% | 10 → 3.3 |
| hash | 0.28 | 0.997 → 0.979 | 0.947 → 0.936 | 0% → 23% | 10 → 3.6 |

The golden set's unanswerable queries are close to existing records on purpose, so what is left is mostly the same tool with another problem. For pairs that have nothing to do with each other, the floors sit at about the 99th percentile of similarity (granite 0.836, bge 0.627; hash 0.320, where 0.28 is above the 95th).

This doesn't contradict "no threshold separates true hits from false ones" above. A floor removes what is clearly unrelated; it can't vouch for what stays, so the hook pointer's stricter gate is unchanged.

## Alternatives considered
- **A dedicated search engine:** a second service to keep in sync.
- **Vector-only search:** exact error strings and versions are the strongest keys, and vectors match them poorly.
