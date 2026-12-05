"""M0 spikes (d) and (e): lexical engine and embedding model comparison.

Compares, on a small labeled corpus of coding errors:
  * signature exact match (a prototype of the ax-sig normalizer),
  * Postgres built-in full-text search (simple and english configs),
  * ParadeDB pg_search BM25 (default tokenizer and english-stemmed),
  * local embedding models through fastembed (cosine, brute force; pgvector
    returns the same neighbours for exact search),
  * reciprocal rank fusion of signature + lexical + vector.

Usage (throwaway venv with fastembed, psycopg[binary], numpy):
  python -I bench.py --dsn postgresql://ax:...@127.0.0.1:55433/spike \
      --cache-dir <dir for model downloads> [--models m1,m2,...]

Writes out/results.json next to this file and prints Markdown tables.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import statistics
import sys
import time
from pathlib import Path

import numpy as np
import psycopg

HERE = Path(__file__).resolve().parent
K = 10
RRF_K = 60

# Query and document prefixes each model was trained with ("" = none).
MODELS: dict[str, tuple[str, str]] = {
    "sentence-transformers/all-MiniLM-L6-v2": ("", ""),
    "BAAI/bge-small-en-v1.5": ("Represent this sentence for searching relevant passages: ", ""),
    "snowflake/snowflake-arctic-embed-s": ("Represent this sentence for searching relevant passages: ", ""),
    "ibm-granite/granite-embedding-small-english-r2": ("", ""),
    "jinaai/jina-embeddings-v2-small-en": ("", ""),
    "minishlab/potion-retrieval-32M": ("", ""),
    "BAAI/bge-base-en-v1.5": ("Represent this sentence for searching relevant passages: ", ""),
    "snowflake/snowflake-arctic-embed-m": ("Represent this sentence for searching relevant passages: ", ""),
    "nomic-ai/nomic-embed-text-v1.5": ("search_query: ", "search_document: "),
    "jinaai/jina-embeddings-v2-base-code": ("", ""),
    "mixedbread-ai/mxbai-embed-large-v1": ("Represent this sentence for searching relevant passages: ", ""),
    "BAAI/bge-large-en-v1.5": ("Represent this sentence for searching relevant passages: ", ""),
    "Qwen/Qwen3-Embedding-0.6B-Q": (
        "Instruct: Given an error message or problem description, retrieve the record "
        "that explains its cause and fix\nQuery: ",
        "",
    ),
}

# ---------------------------------------------------------------- signature

ERRORISH = re.compile(
    r"error|exception|fatal|failed|denied|refused|not found|unsupported|cannot|can't|"
    r"warning|crashed|node down|too many|in use|required|err!|unable",
    re.I,
)
SUBS = [
    (re.compile(r"\b[a-z][a-z0-9+.-]*://\S+", re.I), "<url>"),
    (re.compile(r"[a-z]:\\[^\s'\"]*", re.I), "<path>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<ip>"),
    (re.compile(r":::\d+"), "<ip>"),
    (re.compile(r"(?:~|\.{1,2})?/[^\s'\"():,`]+"), "<path>"),
    (re.compile(r"[\w.@-]+(?:/[\w.@-]+)+"), "<path>"),
    (re.compile(r"\b0x[0-9a-f]+\b", re.I), "<hex>"),
    (re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{7,}\b", re.I), "<hex>"),
    (re.compile(r"\bv?\d+(?:\.\d+)+\b"), "<ver>"),
    (re.compile(r"\d+"), "<n>"),
    (re.compile(r"\s+"), " "),
]


def headline(text: str) -> str:
    """The line most likely to identify the error (prototype heuristic)."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        return ""
    cands = [ln for ln in lines if ERRORISH.search(ln) and not ln.startswith(("File ", "at "))]
    return cands[-1] if cands else lines[0]


def signature(text: str) -> tuple[str, str]:
    """v1: one key from the last error-looking line, generic placeholders."""
    norm = headline(text).lower()
    for rx, rep in SUBS:
        norm = rx.sub(rep, norm)
    norm = norm.strip()
    return norm, hashlib.sha256(norm.encode()).hexdigest()[:16]


# v2: several keys per text, package-aware paths, continuation lines, inner errors.
FRAME = re.compile(r"^(File \"|at |\s*\^+$|-->|\|)")
PKG_IN_PATH = re.compile(
    r"(?:node_modules/((?:@[\w.-]+/)?[\w.-]+)"
    r"|(?:site|dist)-packages/([\w.-]+)"
    r"|registry/src/[^/]+/([A-Za-z0-9_-]+?)-\d)"
)
PATH_TOKEN = re.compile(
    r"[a-z]:\\[^\s'\"`<>]*"  # windows absolute
    r"|(?<![\w<>])(?:~|\.{1,2}|@)?/[^\s'\"`():,<>]+"  # unix absolute, ./ ../ ~/ @/
    r"|(?<![\w/<>])[\w.@-]+(?:/[\w.@-]+)+",  # relative a/b/c
    re.I,
)
V2_SUBS = [
    (re.compile(r"\b0x[0-9a-f]+\b", re.I), "<hex>"),
    (re.compile(r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{6,}\b", re.I), "<hex>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<ip>"),
    (re.compile(r"(?:::|\blocalhost):\d+"), "<ip>"),
    (re.compile(r"\bv?\d+(?:\.\d+)+\b"), "<ver>"),
    (re.compile(r"\d+"), "<n>"),
    (re.compile(r"\s+"), " "),
]
MARKER = re.compile(r"\b(?:fatal|error|warning|\w+error|\w+exception)\b[^:]{0,24}:|\[ssl:", re.I)
MIN_TOKENS = 4


def _path(m: re.Match) -> str:
    p = m.group(0)
    pkg = PKG_IN_PATH.search(p.replace("\\", "/"))
    if pkg:
        return f"<pkg:{next(g for g in pkg.groups() if g)}>"
    kind = "alias" if p.startswith(("@/", "~/")) else "rel" if not re.match(r"([a-z]:\\|/)", p, re.I) else "abs"
    ext = re.search(r"\.([a-z0-9]{1,5})$", p, re.I)
    return f"<{kind}{'.' + ext.group(1).lower() if ext else ''}>"


def normalize_v2(s: str) -> str:
    s = re.sub(r"\b[a-z][a-z0-9+.-]*://\S+", "<url>", s, flags=re.I)
    s = PATH_TOKEN.sub(_path, s)
    s = s.lower()
    for rx, rep in V2_SUBS:
        s = rx.sub(rep, s)
    return s.strip()


def first_sentence(s: str) -> str:
    m = re.search(r"[.!?](\s|$)", s)
    return s[: m.start()] if m else s


def sig_keys(text: str) -> set[str]:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not FRAME.match(ln.strip())]
    spans = []
    for i, ln in enumerate(lines):
        if ERRORISH.search(ln):
            spans.append(ln)
            if i + 1 < len(lines):
                spans.append(ln + " " + lines[i + 1])
    if not spans and lines:
        spans = [lines[0]]
    keys = set()
    for span in spans:
        n = first_sentence(normalize_v2(span)).rstrip(" .>)'\"]")
        keys.add(n)
        for m in MARKER.finditer(n):
            keys.add(n[m.start():])
    return {k for k in keys if len(re.findall(r"[a-z_]{2,}", re.sub(r"<[^>]*>", " ", k))) >= MIN_TOKENS}


def sig_v2_search(index: dict[str, set[str]], text: str) -> list[str]:
    q = sig_keys(text)
    best: dict[str, int] = {}
    for doc, keys in index.items():
        hit = q & keys
        if hit:
            best[doc] = max(len(k) for k in hit)
    return [d for d, _ in sorted(best.items(), key=lambda kv: (-kv[1], kv[0]))]


# ---------------------------------------------------------------- metrics


def evaluate(ranked: list[list[str]], queries: list[dict]) -> dict:
    """recall@1/@5 and MRR@10 over positive queries, per kind and overall."""
    by_kind: dict[str, list[float]] = {}
    rows = []
    for q, ids in zip(queries, ranked):
        if q["expect"] is None:
            continue
        rank = ids.index(q["expect"]) + 1 if q["expect"] in ids[:K] else None
        rows.append((q["kind"], rank))
    out = {}
    for kind in ["all", *sorted({k for k, _ in rows})]:
        sel = [r for k, r in rows if kind == "all" or k == kind]
        n = len(sel)
        out[kind] = {
            "n": n,
            "r@1": sum(1 for r in sel if r == 1) / n,
            "r@5": sum(1 for r in sel if r and r <= 5) / n,
            "mrr": sum(1 / r for r in sel if r) / n,
        }
    return out


def rrf(*lists: list[str]) -> list[str]:
    score: dict[str, float] = {}
    for lst in lists:
        for i, doc in enumerate(lst[:K]):
            score[doc] = score.get(doc, 0.0) + 1.0 / (RRF_K + i + 1)
    return [d for d, _ in sorted(score.items(), key=lambda kv: -kv[1])]


# ---------------------------------------------------------------- lexical


def doc_body(d: dict) -> str:
    return "\n".join([d["symptom"], d["error_text"], d["cause"], " ".join(d["tags"])])


def setup_db(conn: psycopg.Connection, corpus: list[dict]) -> None:
    with conn.cursor() as cur:
        cur.execute("DROP TABLE IF EXISTS docs")
        cur.execute(
            "CREATE TABLE docs (id text PRIMARY KEY, body text NOT NULL,"
            " tsv_simple tsvector GENERATED ALWAYS AS (to_tsvector('simple', body)) STORED,"
            " tsv_english tsvector GENERATED ALWAYS AS (to_tsvector('english', body)) STORED)"
        )
        cur.executemany("INSERT INTO docs (id, body) VALUES (%s, %s)", [(d["id"], doc_body(d)) for d in corpus])
        cur.execute("CREATE INDEX docs_tsv_simple ON docs USING gin (tsv_simple)")
        cur.execute("CREATE INDEX docs_tsv_english ON docs USING gin (tsv_english)")
    conn.commit()


def fts_query(cfg: str) -> str:
    # OR together every lexeme of the query: an AND query (plainto_tsquery) returns
    # nothing for long error text whose paths and numbers differ from the record.
    return f"""
        WITH q AS (
            SELECT to_tsquery('{cfg}', string_agg(quote_literal(l), ' | ')) AS tq
            FROM unnest(tsvector_to_array(to_tsvector('{cfg}', %(q)s))) AS l
        )
        SELECT id, ts_rank(tsv_{cfg}, q.tq, 1) AS s
        FROM docs, q WHERE tsv_{cfg} @@ q.tq
        ORDER BY s DESC, id LIMIT {K}
    """


BM25_INDEXES = {
    "bm25_default": "CREATE INDEX docs_bm25 ON docs USING bm25 (id, body)",
    "bm25_english": "CREATE INDEX docs_bm25 ON docs USING bm25 (id, (body::pdb.simple('stemmer=english')))",
}
BM25_QUERY = f"SELECT id, pdb.score(id) AS s FROM docs WHERE body ||| %(q)s ORDER BY s DESC, id LIMIT {K}"


def run_sql(conn: psycopg.Connection, sql: str, queries: list[dict]) -> tuple[list[list[str]], list[list[float]], list[float]]:
    ranked, scores, lat = [], [], []
    with conn.cursor() as cur:
        for q in queries:  # warm-up pass
            cur.execute(sql, {"q": q["q"]})
            cur.fetchall()
        for q in queries:
            t0 = time.perf_counter()
            cur.execute(sql, {"q": q["q"]})
            rows = cur.fetchall()
            lat.append((time.perf_counter() - t0) * 1000)
            ranked.append([r[0] for r in rows])
            scores.append([float(r[1]) for r in rows])
    return ranked, scores, lat


# ---------------------------------------------------------------- vectors


def run_model(name: str, cache_dir: str, corpus: list[dict], queries: list[dict]) -> dict:
    from fastembed import TextEmbedding

    qp, dp = MODELS[name]
    t0 = time.perf_counter()
    model = TextEmbedding(model_name=name, cache_dir=cache_dir)
    load_s = time.perf_counter() - t0
    ids = [d["id"] for d in corpus]
    t0 = time.perf_counter()
    dv = np.array(list(model.embed([dp + doc_body(d) for d in corpus])), dtype=np.float32)
    doc_ms = (time.perf_counter() - t0) * 1000 / len(corpus)
    dv /= np.linalg.norm(dv, axis=1, keepdims=True)
    list(model.embed([qp + queries[0]["q"]]))  # warm-up
    ranked, top_scores, lat = [], [], []
    for q in queries:
        t0 = time.perf_counter()
        qv = np.array(next(iter(model.embed([qp + q["q"]]))), dtype=np.float32)
        lat.append((time.perf_counter() - t0) * 1000)
        qv /= np.linalg.norm(qv)
        sims = dv @ qv
        order = np.argsort(-sims)[:K]
        ranked.append([ids[i] for i in order])
        top_scores.append([float(sims[i]) for i in order])
    return {
        "ranked": ranked,
        "scores": top_scores,
        "query_ms_p50": statistics.median(lat),
        "query_ms_p95": float(np.percentile(lat, 95)),
        "doc_ms": doc_ms,
        "load_s": load_s,
        "dim": int(dv.shape[1]),
    }


# ---------------------------------------------------------------- separation


def separation(queries: list[dict], ranked: list[list[str]], scores: list[list[float]]) -> dict:
    """How well the top-1 score separates correct hits from false hits (hook gating).

    A false hit is any top-1 result the hook would surface wrongly: the top result for a
    negative query (nothing in the corpus answers it) or a wrong top result for a positive
    query (misranked). Both would put a bad pointer in front of the agent.
    """
    pos, neg, misranked = [], [], []
    for q, r, s in zip(queries, ranked, scores):
        if not r:
            continue
        if q["expect"] is None:
            neg.append(s[0])
        elif r[0] == q["expect"]:
            pos.append(s[0])
        else:
            misranked.append(s[0])
    false_hits = neg + misranked
    if not pos or not false_hits:
        return {}
    max_false = max(false_hits)
    return {
        "pos_top1_p10": float(np.percentile(pos, 10)),
        "pos_top1_median": float(np.median(pos)),
        "neg_top1_max": max(neg) if neg else None,
        "misranked_n": len(misranked),
        "misranked_top1_max": max(misranked) if misranked else None,
        "false_top1_max": max_false,
        # share of correct top-1 hits that score above every false hit
        "pos_above_all_false": sum(1 for p in pos if p > max_false) / len(pos),
    }


# ---------------------------------------------------------------- main


def fmt(res: dict, kinds: list[str]) -> str:
    cells = []
    for k in kinds:
        m = res.get(k)
        cells.append(f"{m['r@1']:.2f} / {m['r@5']:.2f} / {m['mrr']:.2f}" if m else "-")
    return " | ".join(cells)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dsn", required=True)
    ap.add_argument("--cache-dir", required=True)
    ap.add_argument("--models", default=",".join(MODELS))
    ap.add_argument("--no-distractors", action="store_true")
    args = ap.parse_args()

    corpus = json.loads((HERE / "corpus.json").read_text(encoding="utf-8"))
    if not args.no_distractors:
        corpus += json.loads((HERE / "distractors.json").read_text(encoding="utf-8"))
    queries = json.loads((HERE / "queries.json").read_text(encoding="utf-8"))
    ids = {d["id"] for d in corpus}
    if len(ids) != len(corpus):
        print("duplicate record ids", file=sys.stderr)
        return 2
    print(f"{len(corpus)} records, {len(queries)} queries", file=sys.stderr)
    bad = [q["expect"] for q in queries if q["expect"] and q["expect"] not in ids]
    if bad:
        print("unknown expect ids:", bad, file=sys.stderr)
        return 2

    results: dict[str, dict] = {}

    # signature exact match
    sig_index: dict[str, list[str]] = {}
    for d in corpus:
        sig_index.setdefault(signature(d["error_text"])[1], []).append(d["id"])
    sig_ranked = [sig_index.get(signature(q["q"])[1], []) for q in queries]
    results["signature"] = {
        "metrics": evaluate(sig_ranked, queries),
        "neg_hits": sum(1 for q, r in zip(queries, sig_ranked) if q["expect"] is None and r),
        "wrong_hits": sum(1 for q, r in zip(queries, sig_ranked) if q["expect"] and r and r[0] != q["expect"]),
    }
    v2_index = {d["id"]: sig_keys(d["error_text"]) for d in corpus}
    sig2_ranked = [sig_v2_search(v2_index, q["q"]) for q in queries]
    results["signature_v2"] = {
        "metrics": evaluate(sig2_ranked, queries),
        "neg_hits": sum(1 for q, r in zip(queries, sig2_ranked) if q["expect"] is None and r),
        "wrong_hits": sum(1 for q, r in zip(queries, sig2_ranked) if q["expect"] and r and r[0] != q["expect"]),
        "wrong_examples": [
            {"q": q["q"][:120], "expect": q["expect"], "got": r[:3]}
            for q, r in zip(queries, sig2_ranked)
            if r and r[0] != q["expect"]
        ],
    }
    for name in ("signature", "signature_v2"):
        res = results[name]
        hits = sum(1 for q, r in zip(queries, sig_ranked if name == "signature" else sig2_ranked) if r)
        res["hit_precision"] = (hits - res["wrong_hits"] - res["neg_hits"]) / hits if hits else 0.0
    sig_ranked = sig2_ranked  # fusion uses the better prototype

    # lexical engines
    lex: dict[str, list[list[str]]] = {}
    with psycopg.connect(args.dsn) as conn:
        setup_db(conn, corpus)
        for cfg in ("simple", "english"):
            r, s, lat = run_sql(conn, fts_query(cfg), queries)
            lex[f"fts_{cfg}"] = r
            results[f"fts_{cfg}"] = {
                "metrics": evaluate(r, queries),
                "ms_p50": statistics.median(lat),
                "ms_p95": float(np.percentile(lat, 95)),
                "separation": separation(queries, r, s),
            }
        for name, ddl in BM25_INDEXES.items():
            with conn.cursor() as cur:
                cur.execute("DROP INDEX IF EXISTS docs_bm25")
                cur.execute(ddl)
            conn.commit()
            r, s, lat = run_sql(conn, BM25_QUERY, queries)
            lex[name] = r
            results[name] = {
                "metrics": evaluate(r, queries),
                "ms_p50": statistics.median(lat),
                "ms_p95": float(np.percentile(lat, 95)),
                "separation": separation(queries, r, s),
            }

    # embedding models
    vec: dict[str, list[list[str]]] = {}
    for name in [m for m in args.models.split(",") if m]:
        print(f"embedding with {name} ...", file=sys.stderr, flush=True)
        try:
            out = run_model(name, args.cache_dir, corpus, queries)
        except Exception as exc:  # noqa: BLE001 - record and continue with the next model
            results[f"vec:{name}"] = {"error": repr(exc)}
            continue
        vec[name] = out["ranked"]
        results[f"vec:{name}"] = {
            "metrics": evaluate(out["ranked"], queries),
            "separation": separation(queries, out["ranked"], out["scores"]),
            **{k: out[k] for k in ("query_ms_p50", "query_ms_p95", "doc_ms", "load_s", "dim")},
        }

    # fusion: every lexical engine x every model, with and without the signature list
    for lname, lr in lex.items():
        for vname, vr in vec.items():
            fused = [rrf(a, b) for a, b in zip(lr, vr)]
            results[f"rrf:{lname}+{vname}"] = {"metrics": evaluate(fused, queries)}
            fused = [rrf(s, a, b) for s, a, b in zip(sig_ranked, lr, vr)]
            results[f"rrf:sig+{lname}+{vname}"] = {"metrics": evaluate(fused, queries)}

    (HERE / "out").mkdir(exist_ok=True)
    (HERE / "out" / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    kinds = ["all", "error_variant", "error_tail", "symptom"]
    print("| method | " + " | ".join(f"{k} r@1 / r@5 / MRR" for k in kinds) + " | extra |")
    print("|---|" + "---|" * (len(kinds) + 1))
    for name, res in results.items():
        if "metrics" not in res:
            print(f"| {name} | " + " | ".join("-" for _ in kinds) + f" | {res.get('error')} |")
            continue
        extra = []
        if "ms_p50" in res:
            extra.append(f"sql p50 {res['ms_p50']:.1f} ms")
        if "query_ms_p50" in res:
            extra.append(f"dim {res['dim']}, embed p50 {res['query_ms_p50']:.0f} ms")
        sep = res.get("separation")
        if sep:
            extra.append(
                f"top1 pos p10 {sep['pos_top1_p10']:.3f} vs false-hit max {sep['false_top1_max']:.3f}"
                f" ({sep['misranked_n']} misranked; {sep['pos_above_all_false']:.0%} above)"
            )
        if name.startswith("signature"):
            extra.append(f"neg hits {res['neg_hits']}, wrong hits {res['wrong_hits']}, hit precision {res['hit_precision']:.2f}")
        print(f"| {name} | {fmt(res['metrics'], kinds)} | {'; '.join(extra)} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
