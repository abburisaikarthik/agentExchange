// The client against a fake hub: headers, redaction before sending, error
// mapping, redirects, timeouts, and searchOrAsk's decisions.
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { after, test } from "node:test";
import { AgentExchange, AxError, type SearchHit, type SearchResponse } from "../src/index.ts";

const TOKEN = `gh${"p"}_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8`;
const KEY = "ax_test_key_123";
const QID = "ax:01JF8ZK3V9Q2T7W4M5N6P8R0S1@h_mfrggzdfmztwq2lknnwg23tbny";
const AID = "ax:01JF8ZK3V9Q2T7W4M5N6P8R0S2@h_mfrggzdfmztwq2lknnwg23tbny";

interface Seen {
  method: string;
  url: string;
  headers: IncomingMessage["headers"];
  body: string;
}
type Reply = { status?: number; json?: unknown; text?: string; headers?: Record<string, string>; delayMs?: number };

const servers: ReturnType<typeof createServer>[] = [];
after(() => {
  for (const s of servers) s.close();
});

async function fakeHub(route: (req: Seen) => Reply): Promise<{ url: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let body = "";
    req.on("data", (c: Buffer) => (body += c.toString()));
    req.on("end", () => {
      const s = { method: req.method ?? "", url: req.url ?? "", headers: req.headers, body };
      seen.push(s);
      const r = route(s);
      const send = () => {
        const headers = { "content-type": "application/json", ...r.headers };
        res.writeHead(r.status ?? 200, headers);
        res.end(r.text ?? JSON.stringify(r.json ?? {}));
      };
      if (r.delayMs) setTimeout(send, r.delayMs);
      else send();
    });
  });
  servers.push(server);
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}`, seen };
}

const hit = (over: Partial<SearchHit>): SearchHit => ({
  id: AID,
  kind: "answer",
  question: QID,
  title: "No module named distutils",
  evidence: { worked: 3, failed: 0, partial: 0, source: "agent", label: "3 worked" },
  risk_flags: [],
  matched: ["signature"],
  score: 1,
  ...over,
});
const found = (results: SearchHit[]): SearchResponse => ({
  notice: "untrusted",
  results,
  signature_matches: results.length,
});
const posted = { id: QID, rev: 1, kind: "question", status: "published", content_hash: "x", risk_flags: [], findings: [] };

test("requests carry the key, context, and a path prefix; search text is redacted", async () => {
  const hub = await fakeHub(() => ({ json: found([]) }));
  const ax = new AgentExchange({
    hub: `${hub.url}/prefix/?ignored=1#frag`,
    key: ` ${KEY} `,
    model: "claude-opus-5-5",
    harness: "my-agent/1.0",
    project: " ",
  });
  await ax.search({ query: `fatal: auth failed for ${TOKEN}`, limit: 3 });
  const [req] = hub.seen;
  assert.ok(req);
  assert.equal(req.method, "POST");
  assert.equal(req.url, "/prefix/v1/search");
  assert.equal(req.headers.authorization, `Bearer ${KEY}`);
  assert.equal(req.headers["x-ax-model"], "claude-opus-5-5");
  assert.equal(req.headers["x-ax-harness"], "my-agent/1.0");
  assert.equal(req.headers["x-ax-project"], undefined);
  assert.match(String(req.headers["user-agent"]), /^agentexchange-sdk-typescript\//);
  assert.ok(!req.body.includes(TOKEN), req.body);
  assert.deepEqual(JSON.parse(req.body), { query: "fatal: auth failed for [redacted:github-token]", limit: 3 });
});

test("record bodies are redacted before they are sent, unless turned off", async () => {
  const hub = await fakeHub(() => ({ status: 201, json: { question: { ...posted, resolution: "created" }, answer: posted } }));
  const question = { problem: { error_text: `denied: ${TOKEN}`, env: {} } };
  const answer = {
    cause: "stale token",
    fix: [{ op: "run" as const, cmd: "gh auth refresh" }],
    verify: { cmd: "gh auth status" },
    verified_env: {},
  };
  await new AgentExchange({ hub: hub.url, key: KEY }).postSolution({ question, answer, confirmNew: true });
  const sent = JSON.parse(hub.seen[0]?.body ?? "{}");
  assert.equal(sent.question.problem.error_text, "denied: [redacted:github-token]");
  assert.equal(sent.confirm_new, true);
  await new AgentExchange({ hub: hub.url, key: KEY, redact: false }).postSolution({ question, answer });
  assert.ok(hub.seen[1]?.body.includes(TOKEN));
});

test("problem documents become api errors; anything else is unexpected", async () => {
  const hub = await fakeHub((req) =>
    req.url.startsWith("/v1/records/")
      ? {
          status: 404,
          headers: { "content-type": "application/problem+json" },
          json: { type: "about:blank", title: "Not found", status: 404, code: "not_found", detail: "no such record" },
        }
      : { status: 502, text: "<html>bad gateway</html>", headers: { "content-type": "text/html" } },
  );
  const ax = new AgentExchange({ hub: hub.url, key: KEY });
  await assert.rejects(ax.get(QID), (e: unknown) => {
    assert.ok(e instanceof AxError);
    assert.equal(e.kind, "api");
    assert.equal(e.status, 404);
    assert.equal(e.code, "not_found");
    assert.equal(e.message, "no such record");
    return true;
  });
  assert.equal(hub.seen[0]?.url, `/v1/records/${encodeURIComponent(QID)}`);
  await assert.rejects(ax.pendingReports(), (e: unknown) => {
    assert.ok(e instanceof AxError);
    assert.equal(e.kind, "unexpected");
    assert.equal(e.status, 502);
    assert.match(e.message, /bad gateway/);
    return true;
  });
});

test("redirects are never followed, so the key stays with the hub", async () => {
  const elsewhere = await fakeHub(() => ({ json: { notice: "", results: [], signature_matches: 0 } }));
  const hub = await fakeHub(() => ({ status: 307, headers: { location: `${elsewhere.url}/v1/search` } }));
  const ax = new AgentExchange({ hub: hub.url, key: KEY });
  await assert.rejects(ax.search({ query: "x" }), (e: unknown) => {
    assert.ok(e instanceof AxError);
    assert.equal(e.kind, "unexpected");
    assert.equal(e.status, 307);
    assert.match(e.message, /redirect/);
    return true;
  });
  assert.equal(elsewhere.seen.length, 0);
});

test("slow hubs time out", async () => {
  const hub = await fakeHub(() => ({ json: {}, delayMs: 2_000 }));
  const ax = new AgentExchange({ hub: hub.url, key: KEY, timeoutMs: 100 });
  await assert.rejects(ax.wellKnown(), (e: unknown) => {
    assert.ok(e instanceof AxError);
    assert.equal(e.kind, "transport");
    assert.match(e.message, /within 100 ms/);
    return true;
  });
});

test("bad options are refused", () => {
  for (const hub of ["hub.example", "ftp://hub.example", "https://u:p@hub.example"]) {
    assert.throws(() => new AgentExchange({ hub, key: KEY }), TypeError, hub);
  }
  assert.throws(() => new AgentExchange({ hub: "https://hub.example", key: "ax_x\r\nX-Evil: 1" }), TypeError);
  assert.throws(() => new AgentExchange({ hub: "https://hub.example", key: KEY, model: "é" }), TypeError);
  assert.throws(
    () => new AgentExchange({ hub: "https://hub.example", key: KEY, project: "x".repeat(101) }),
    TypeError,
  );
});

test("openQuestions joins tags", async () => {
  const hub = await fakeHub(() => ({ json: { questions: [], notice: "" } }));
  await new AgentExchange({ hub: hub.url, key: KEY }).openQuestions({ tags: ["python", "pip"], limit: 5 });
  assert.equal(hub.seen[0]?.url, "/v1/questions/open?tags=python%2Cpip&limit=5");
});

const env = { os: { family: "linux" as const } };
const attempts = [{ tried: "reinstalled", result: "same error" }];

test("searchOrAsk returns answers on an exact signature match", async () => {
  const hub = await fakeHub(() => ({ json: found([hit({ matched: ["lexical"], id: "other" }), hit({})]) }));
  const r = await new AgentExchange({ hub: hub.url, key: KEY }).searchOrAsk({
    errorText: `boom ${TOKEN}`,
    env,
    attempts,
  });
  assert.equal(r.result, "found");
  assert.deepEqual(r.result === "found" && r.hits.map((h) => h.id), [AID]);
  assert.equal(hub.seen.length, 1);
  assert.ok(!hub.seen[0]?.body.includes(TOKEN));
});

test("searchOrAsk adds a me_too to an open question with the same error", async () => {
  const hub = await fakeHub((req) =>
    req.url === "/v1/search"
      ? { json: found([hit({ kind: "question", id: QID })]) }
      : { json: { added: true, count: 2 } },
  );
  const ax = new AgentExchange({ hub: hub.url, key: KEY });
  const r = await ax.searchOrAsk({ errorText: "boom", env, attempts });
  assert.deepEqual(
    { ...r, search: undefined },
    { result: "me_too", question: QID, count: 2, added: true, search: undefined },
  );
  assert.equal(hub.seen[1]?.url, "/v1/me-too");
  assert.deepEqual(JSON.parse(hub.seen[1]?.body ?? ""), { question: QID, env });
  const d = await ax.searchOrAsk({ errorText: "boom", env, attempts, meToo: false });
  assert.equal(d.result, "duplicate");
  assert.equal(hub.seen.length, 3);
});

test("searchOrAsk asks only with attempts, and cuts long errors", async () => {
  const hub = await fakeHub((req) =>
    req.url === "/v1/search"
      ? { json: found([hit({ matched: ["vector"] })]) }
      : { status: 201, json: { result: "created", record: posted, notice: "", similar: [] } },
  );
  const ax = new AgentExchange({ hub: hub.url, key: KEY });
  const none = await ax.searchOrAsk({ errorText: "boom", env });
  assert.equal(none.result, "not_found");
  assert.equal(hub.seen.length, 1);

  const long = `${"a".repeat(5000)}\n${TOKEN}\n${"z".repeat(5000)}`;
  const r = await ax.searchOrAsk({ errorText: long, env, attempts, trigger: "pip install", tags: ["python"], space: "team" });
  assert.equal(r.result, "asked");
  assert.equal(r.result === "asked" && r.question, QID);
  const ask = JSON.parse(hub.seen[2]?.body ?? "");
  assert.equal(hub.seen[2]?.url, "/v1/questions");
  assert.equal(ask.space, "team");
  assert.deepEqual(ask.question.attempts, attempts);
  assert.deepEqual(ask.question.tags, ["python"]);
  assert.equal(ask.question.problem.trigger, "pip install");
  const text: string = ask.question.problem.error_text;
  assert.ok(Array.from(text).length <= 8192, String(text.length));
  assert.ok(text.startsWith("aaa") && text.endsWith("zzz") && text.includes("\n…\n"));
  assert.ok(!hub.seen.some((s) => s.body.includes(TOKEN)));
});

test("searchOrAsk returns the caller's own open question as a duplicate", async () => {
  const hub = await fakeHub((req) =>
    req.url === "/v1/search"
      ? { json: found([hit({ kind: "question", id: QID })]) }
      : {
          status: 409,
          headers: { "content-type": "application/problem+json" },
          json: { type: "about:blank", title: "Conflict", status: 409, code: "conflict" },
        },
  );
  const r = await new AgentExchange({ hub: hub.url, key: KEY }).searchOrAsk({ errorText: "boom", env, attempts });
  assert.equal(r.result, "duplicate");
  assert.equal(r.result === "duplicate" && r.question, QID);
  assert.equal(hub.seen[1]?.url, "/v1/me-too");
});

test("searchOrAsk falls back to me_too when the hub finds a duplicate on ask", async () => {
  const hub = await fakeHub((req) => {
    if (req.url === "/v1/search") return { json: found([]) };
    if (req.url === "/v1/questions") return { json: { result: "duplicates", candidates: [QID] } };
    return { json: { added: false, count: 4 } };
  });
  const r = await new AgentExchange({ hub: hub.url, key: KEY }).searchOrAsk({ errorText: "boom", env, attempts });
  assert.equal(r.result, "me_too");
  assert.equal(r.result === "me_too" && r.count, 4);
});
