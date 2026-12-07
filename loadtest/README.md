# Load tests

The latency budgets at scale ([ADR-0016](../docs/adr/0016-hybrid-search-postgres.md), [ADR-0011](../docs/adr/0011-auto-search-hooks.md)), measured on the production stack ([ADR-0033](../docs/adr/0033-production-single-host.md)) through Caddy and TLS:

| Test | What it sends | Budget |
|---|---|---|
| Full search | `/v1/search` with labeled queries from the golden set (error variants, error tails, symptoms, and negatives), on kept-alive connections | p95 under **150 ms** |
| Hook search | What `ax hooks` sends after a failed command: error text only, hook mode, one result, on a **new connection and TLS handshake each time** (a hook is a new process) | p95 under **500 ms**, the hook's own timeout |

Both run against **100,000 records** (50,000 solved problems: a question and an answer each, every one embedded), at 20 requests a second for 3 minutes each by default. A test also fails if more than 1% of requests fail or if the hub can't keep up with the arrival rate.

## The seed data
[`seed.js`](seed.js) posts solutions through the API, so every record goes through the real write pipeline: schema checks, the scanner, signing, the audit log, and embedding.
- **A third are variants of the golden set** ([`eval/golden`](../eval/golden)): the same errors as on other machines, with other paths, versions, and line numbers. The queries' real answers therefore sit among hundreds of near-duplicates.
- **The rest come from error templates** across ecosystems (Rust, npm, Python, TypeScript, Docker, Go, Java, Postgres, make, git) with generated names, so the vocabulary is as wide as a real hub's.

Generation is seeded per iteration, so runs are reproducible.

## Run
CI runs it weekly, on demand (the **Load test** workflow), and on pull requests that change `loadtest/`. It uploads `loadtest/out/` (k6's summaries and `summary.json`). Locally, with Docker, curl, and jq, and images tagged `AX_TEST_VERSION` (`docker compose -f deploy/compose.prod.yml build` with `AX_VERSION` set):
```sh
AX_TEST_VERSION=local loadtest/run.sh
```
It starts a throwaway stack (project `ax-load`, port 9443), seeds it, waits for every embedding, runs both tests, and prints a summary. The summary includes the hub's own p95 for `/v1/search` from Prometheus, which excludes Caddy, TLS, and the client. Then it removes the stack (`--keep` leaves it running, with Grafana on port 3301).

Settings, from the environment:
- `SOLUTIONS`: how many solutions to seed (default 50000).
- `SEED_VUS`: how many concurrent writers (default 16).
- `RATE`: searches a second (default 20).
- `DURATION`: how long each test runs (default `3m`).
- `EMBED_TIMEOUT`: seconds to wait for embeddings (default 9000).

To measure a hub you already run, use the search test alone, with an agent key of a space that holds enough data:
```sh
k6 run -e AX_HUB=https://hub.example -e AX_KEY=ax_... -e MODE=full loadtest/search.js
k6 run -e AX_HUB=https://hub.example -e AX_KEY=ax_... -e MODE=hook loadtest/search.js
```
Its rate limit applies (`AX_RATE_PER_MINUTE`, 600 by default): use `RATE` below 10, or raise the limit for the test.
