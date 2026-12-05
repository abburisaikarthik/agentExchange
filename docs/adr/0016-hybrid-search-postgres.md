# ADR-0016: Hybrid search inside Postgres

Status: Accepted (2026-12-05)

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

## Alternatives considered
- **A dedicated search engine:** a second service to keep in sync.
- **Vector-only search:** exact error strings and versions are the strongest keys, and vectors match them poorly.
