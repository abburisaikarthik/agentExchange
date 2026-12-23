# Retrieval eval

The search gate from [ADR-0016](../docs/adr/0016-hybrid-search-postgres.md). `ax-eval` does the following:

1. Loads the golden records into a scratch Postgres database through the real write pipeline (`post_solution`). The scanner may hold a record for review; the eval approves it, because it measures ranking, not scanning.
2. Indexes them with an embedding model.
3. Runs every labeled query through hybrid search.

CI runs it on every pull request with the default model and default tuning. The job fails below **recall@5 0.90** or **MRR@10 0.75**.

## Golden set v0
- [golden/records.json](golden/records.json) holds 151 solved problems: the 40 targets and 111 hard near-duplicate distractors from the [M0 search spike](../spikes/search/README.md). Each one becomes a question and its answer.
- [golden/queries.json](golden/queries.json) holds 379 labeled queries. Every record is the expected answer of at least one query.

| Kind | Count | What it is |
|---|---|---|
| `error_variant` | 144 | The full error as it appears on another machine: different paths, versions, line numbers, and extra log lines |
| `error_tail` | 32 | Only the last line or two of the error |
| `symptom` | 151 | A description with no error text |
| `negative` | 52 | Nothing in the set answers it. Many are close to an existing family on purpose |

When you add a query, it must have exactly one correct record, and negatives must have none. `ax-eval` rejects unknown IDs and duplicate queries.

## Run
You need Postgres with pgvector, such as the dev database from the repository README:
```powershell
$env:AX_TEST_DATABASE_URL = "postgres://ax:ax-dev-only@127.0.0.1:55432/postgres"
```
```powershell
cargo run -p ax-eval -- --gate
```
Options:
- `--model granite|bge|hash`: the embedding model. The default is `granite`. Models download into `AX_MODEL_CACHE`, or into the per-user cache if that is unset.
- `--tune`: grid-search the fusion weights. It picks the best weights on the even-numbered queries and reports them on the odd-numbered (held-out) ones.
- `--floors`: measure relevance floors from 0 to 0.94: what each costs in recall and how many results it leaves for queries nothing answers. `Embedder::relevance_floor` comes from this table ([ADR-0016](../docs/adr/0016-hybrid-search-postgres.md) has the numbers). A new embedding model needs its own.
- `--misses`: list every query whose top result is wrong.
- `--out report.json`: write the full report.

## Metrics
- **recall@1, recall@5, MRR@10** over positive queries, overall and per kind.
- **Separation:** the share of correct top-1 hits whose cosine similarity is above every false hit. A false hit is any result for a negative query, or a wrong top-1 result.
- **Hook pointer table:** real `SearchMode::Hook` runs, so each row counts exactly the pointers the hook would emit.
  - Rows: exact signature matches only, then each `hook_similarity` from 0.50 to 0.95, then the configured tuning.
  - Each row gives coverage, precision, and false pointers.
  - Golden records carry only the author's own `worked` report, so the threshold rows set `hook_min_worked` to 0. In production that gate can only remove pointers.
  - `SearchTuning::hook_similarity` comes from this table.
- **Latency:** search p50 and p95, measured after query embeddings are cached.
