# Spikes (d) and (e): lexical engine and embedding model

**Questions.**
- (d) BM25 via ParadeDB `pg_search`, or built-in Postgres full-text search?
- (e) Which local embedding model should be the default?
- Also: how far does a generic error-signature normalizer get?

## Method
- **Corpus:** 40 target records ([corpus.json](corpus.json)) plus **111 hard distractors** ([distractors.json](distractors.json)).
  - The distractors share an error family with a target but have a different cause. Examples:
    - `ERR_REQUIRE_ESM` for chalk vs node-fetch
    - `TS2307` for a CSS module vs a path alias
    - `openssl-sys` on Windows vs Linux
    - the same hydration message with a different cause
    - about 25 `No module named X` records
  - 151 records in total.
- **Queries:** 93 ([queries.json](queries.json)), split into:
  - 35 `error_variant`: the same error with different paths, versions, and numbers;
  - 6 `error_tail`: only the last line;
  - 40 `symptom`: a natural-language description with no error text;
  - 12 `negative`: nothing in the corpus answers them.
- **Indexed text:** `symptom + error_text + cause + tags`.
- **Metrics:** recall@1, recall@5, and MRR@10 over the positive queries. *Separation* is the share of correct top-1 hits that score above **every false hit**. A false hit is the top-1 result of a negative query, or a wrong top-1 result for a positive query (misranked). Both would put a bad pointer in front of the agent. Separation shows whether a similarity threshold could gate the hook pointer.
- **Lexical:** run in ParadeDB 0.27.1 (Postgres 18) so all engines share a database:
  - **FTS** OR-combines every query lexeme. Plain AND queries return nothing for long error text.
  - **BM25** uses the `|||` match-disjunction operator.
- **Vectors:** fastembed (ONNX, CPU, quantized where fastembed ships it), cosine by brute force, which is equivalent to exact pgvector search. Each model gets its documented query prefix.
- **Fusion:** equal-weight RRF (k = 60).

Reproduce (any machine with Docker and Python 3.12):
```powershell
docker run -d --name ax-spike-paradedb -e POSTGRES_USER=ax -e POSTGRES_PASSWORD=ax-spike-only -e POSTGRES_DB=spike -p 127.0.0.1:55433:5432 paradedb/paradedb:latest
```
```powershell
python -m venv .venv-search; .venv-search\Scripts\pip install fastembed "psycopg[binary]" numpy
```
```powershell
.venv-search\Scripts\python -I bench.py --dsn postgresql://ax:ax-spike-only@127.0.0.1:55433/spike --cache-dir <model cache dir>
```

## Results (2026-12-05, Windows laptop CPU)

### Single methods, all positive queries (n = 81)
| Method | r@1 | r@5 | MRR | Symptom r@1 | Separation | Latency p50 |
|---|---|---|---|---|---|---|
| signature v1 (generic) | 0.26 | 0.26 | 0.26 | 0.00 | — (precision 1.00) | — |
| signature v2 (multi-key) | 0.31 | 0.36 | 0.33 | 0.00 | — (precision 0.86) | — |
| FTS `simple` | 0.80 | 0.95 | 0.87 | 0.75 | 3% | 1.4 ms SQL |
| FTS `english` | 0.88 | 1.00 | 0.93 | 0.85 | 4% | 1.2 ms SQL |
| BM25 default tokenizer | 0.84 | 0.99 | 0.91 | 0.80 | 22% | 2.5 ms SQL |
| BM25 English stemmer | 0.89 | 1.00 | 0.94 | 0.88 | 14% | 1.2 ms SQL |
| all-MiniLM-L6-v2 (384) | 0.90 | 1.00 | 0.94 | 0.90 | 75% | 3 ms embed |
| bge-small-en-v1.5 (384) | 0.91 | 1.00 | 0.96 | 0.85 | 72% | 7 ms |
| arctic-embed-s (384) | 0.95 | 1.00 | 0.97 | 0.97 | 77% | 12 ms |
| **granite-embedding-small-english-r2 (384)** | **0.98** | 1.00 | **0.99** | 0.97 | **85%** | 7 ms |
| jina-v2-small-en (512) | 0.89 | 0.98 | 0.93 | 0.88 | 25% | 4 ms |
| potion-retrieval-32M (static, 512) | 0.85 | 0.99 | 0.91 | 0.82 | 28% | <1 ms |
| **bge-base-en-v1.5 (768)** | **0.98** | 1.00 | **0.99** | 0.97 | 61% | 21 ms |
| arctic-embed-m (768) | 0.98 | 1.00 | 0.99 | 0.97 | 73% | 18 ms |
| nomic-embed-text-v1.5 (768) | 0.90 | 1.00 | 0.94 | 0.90 | 51% | 26 ms |
| jina-v2-base-code (768) | 0.85 | 1.00 | 0.92 | 0.88 | 33% | 20 ms |
| mxbai-embed-large-v1 (1024) | 0.91 | 1.00 | 0.96 | 0.95 | 41% | 58 ms |
| bge-large-en-v1.5 (1024) | 0.93 | 1.00 | 0.96 | 0.95 | 45% | 55 ms |
| Qwen3-Embedding-0.6B-Q (1024) | 0.90 | 1.00 | 0.95 | 0.93 | 16% | 791 ms |

### Fusion (equal-weight RRF)
- The best fusions reach r@1 0.96 and MRR 0.98, e.g. `fts_english + arctic-embed-s` and `sig + fts_english + nomic`.
- **That is below the best single vector model** (r@1 0.98). Equal-weight fusion with a weaker lexical list pulls correct vector hits down a rank.
- Adding the signature list helps a little (`+0.01` r@1), and only when the error text is present.

Full per-kind numbers are in `out/results.json` (gitignored; rerun to produce it).

## Findings
1. **Embedding default:**
   - **`bge-base-en-v1.5`**: tied for best ranking (r@1 0.98, MRR 0.99), but only 61% separation. It is the best-ranking model built into the Rust `fastembed` crate (7.8, quantized ONNX), MIT-licensed, 768 dims, and 21 ms on CPU, well inside the hook's 500 ms budget.
   - **`granite-embedding-small-english-r2`** ranks the same and **separates best (85%)** at half the dimensions and a third of the latency (Apache-2.0). Rust `fastembed` does not ship it as a predefined model, so it would need the user-defined ONNX loader. That is an M2 follow-up: if the loader works, granite becomes the default (better separation, smaller index, faster hook). Until then `bge-base-en-v1.5` is the default.
   - Large and LLM-based models did **not** win on this task. Qwen3-0.6B is also too slow on CPU for the hook.
2. **Lexical engine:**
   - BM25 (English stemmer) and FTS (`english`) are within one or two queries of each other on 81 positives. That is not a significant difference.
   - FTS fused slightly better, and BM25's scores separate false hits a little better (14–22% vs 3–4%), though neither comes close to gating anything.
   - **Decision for v1: built-in FTS (`english`)** on the stock `pgvector/pgvector:pg16` image. That means no extra extension or vendor image to track (the current ParadeDB image is Postgres 18, and `pg_search` deprecated `key_field` in 0.26, so its API still moves).
   - The lexical pass stays behind an interface, and BM25 is re-measured on the M2 golden set of at least 300 queries.
3. **Fusion must be tuned, not assumed.** Equal-weight RRF lost to the best vector model alone. M2's eval harness has to tune per-list weights (or RRF k) and should consider vector-first ranking with lexical as a tiebreak. ADR-0016 is updated to say so.
4. **No similarity threshold safely gates the hook pointer.** The best model (granite) keeps 85% of correct hits above the highest-scoring false hit. Most models are far lower, and misranked near-duplicates often score as high as true hits. ADR-0011's rule stands: a non-exact match fires only with high similarity **and** at least 3 `worked`. Thresholds are per model and must be recalibrated whenever the model changes.
5. **An exact signature identifies an error family, not a fix.** All 4 wrong signature-v2 hits were real ambiguity:
   - the same message with different causes (`SyntaxError: Cannot use import statement outside a module` in node, jest+ts, and jest+node_modules);
   - hydration from `Date` vs invalid HTML nesting;
   - `openssl-sys` on Linux vs Windows;
   - `kubectl … refused` on `:8080` (no kubeconfig) vs `:6443` (cluster stopped). The normalizer erased the port that told them apart.

   Consequences:
   - The hook pointer must report **how many** records share the signature, with their evidence, not one fix. It lets `search` rank them with env filters (OS, tool, versions) and the vector pass.
   - `ax-sig` must keep identity-bearing tokens: package names inside `node_modules/…` and `site-packages/…` paths (v2 does this), file extensions, and well-known ports.
6. **A generic normalizer is not enough.** v1 matched 49% of error variants and v2 matched 60%. The misses are wrapped errors (`URLError` around an SSL error), wrapped lines, truncated output, and differing identifiers (test names, user names). `ax-sig` (M1) needs:
   - per-ecosystem extractors (Python traceback, Node, rustc/cargo, tsc, npm/pnpm, Docker/BuildKit, Postgres, JVM) that pick the innermost error;
   - placeholders for each slot kind;
   - several keys per text.

   Its fuzz and property tests should reuse these queries as a seed corpus.

## Limits
- A small corpus (151 records), written by one author together with the queries, in English, and in one domain. Differences of one or two queries are noise.
- These results choose defaults; they don't prove quality. The M2 gate is the real bar: at least 300 labeled queries, recall@5 ≥ 0.90, MRR ≥ 0.75. Latency at 100k records is measured in M2 and M8, not here.
- Hosted embedding models were not measured (no API keys on this machine). They stay owner opt-in under ADR-0016, and the harness takes a provider when one is configured.
