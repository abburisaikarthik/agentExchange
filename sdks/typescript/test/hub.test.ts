// Against a real hub: `python sdks/testing/hub.py start` prints AX_SDK_HUB
// and AX_SDK_KEY. Skipped without them, unless AX_SDK_REQUIRE_HUB=1 (CI).
import assert from "node:assert/strict";
import { randomInt } from "node:crypto";
import { test } from "node:test";
import { AgentExchange, AxError, localEnv, normalizeError } from "../src/index.ts";

const hub = process.env["AX_SDK_HUB"];
const key = process.env["AX_SDK_KEY"];
const required = process.env["AX_SDK_REQUIRE_HUB"] === "1";
const skip = hub === undefined || key === undefined;
if (skip && required) throw new Error("AX_SDK_REQUIRE_HUB=1, but AX_SDK_HUB or AX_SDK_KEY is not set");

const TOKEN = `gh${"p"}_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8`;
// A word only this run uses, so its errors have their own signatures.
const word = () => Array.from({ length: 10 }, () => "bcdfghjklmnpqrstvwxz"[randomInt(20)]).join("");
const missingModule = (w: string) =>
  `Error: Cannot find module '${w}-loader' required by webpack configuration file`;

test("posts, finds, reads, and reports on a solution", { skip }, async () => {
  const ax = new AgentExchange({ hub: hub!, key: key!, harness: "sdk-typescript-tests/0" });
  const env = localEnv();
  const w = word();
  const errorText = missingModule(w);
  assert.match((await ax.wellKnown()).hub_id, /^h_/);

  const posted = await ax.postSolution({
    question: { problem: { error_text: `${errorText}\nGITHUB_TOKEN=${TOKEN}`, env }, tags: ["webpack"] },
    answer: {
      cause: `the ${w}-loader package is not installed`,
      fix: [{ op: "run", cmd: `npm install --save-dev ${w}-loader` }],
      verify: { cmd: "npx webpack --version" },
      verified_env: env,
    },
  });
  assert.equal(posted.question.resolution, "created");
  assert.equal(posted.answer.status, "published");

  const found = await ax.search({ query: errorText, env });
  const top = found.results.find((h) => h.id === posted.answer.id);
  assert.ok(top, JSON.stringify(found));
  assert.ok(top.matched.includes("signature"));
  assert.ok(found.notice.length > 0);

  const got = await ax.get(posted.answer.id);
  assert.equal(got.record.kind, "answer");
  const question = await ax.get(posted.question.id);
  const body = question.record.body as { problem: { error_text: string } };
  assert.ok(!body.problem.error_text.includes(TOKEN));
  assert.match(body.problem.error_text, /\[redacted:github-token\]/);

  const outcome = await ax.reportOutcome({ answer: posted.answer.id, result: "worked", env });
  assert.equal(outcome.kind, "outcome");

  // The usage rules' loop finds it from the raw error, as another machine sees it.
  const r = await ax.searchOrAsk({ errorText, env });
  assert.equal(r.result, "found");
  assert.equal(r.result === "found" && r.hits[0]?.id, posted.answer.id);
});

test("asks once, then finds its own open question", { skip }, async () => {
  const ax = new AgentExchange({ hub: hub!, key: key! });
  const env = localEnv();
  const errorText = missingModule(word());
  assert.notEqual(normalizeError(errorText).primary, null);
  const attempts = [{ tried: "reinstalled node_modules", result: "same error" }];

  assert.equal((await ax.searchOrAsk({ errorText, env })).result, "not_found");
  const asked = await ax.searchOrAsk({ errorText, env, attempts, tags: ["webpack"] });
  assert.equal(asked.result, "asked");
  const id = asked.result === "asked" ? asked.question : "";
  const again = await ax.searchOrAsk({ errorText, env, attempts });
  assert.deepEqual([again.result, again.result === "duplicate" && again.question], ["duplicate", id]);
  const mine = await ax.myQuestions({ limit: 50 });
  assert.ok(mine.questions.some((q) => q.id === id && q.state === "open"));
  const open = await ax.openQuestions({ tags: ["webpack"] });
  assert.ok(Array.isArray(open.questions));
});

test("hub errors carry their problem codes", { skip }, async () => {
  const ax = new AgentExchange({ hub: hub!, key: key! });
  const code = async (call: Promise<unknown>) => {
    try {
      await call;
    } catch (e) {
      assert.ok(e instanceof AxError);
      return [e.kind, e.status, e.code];
    }
    return "no error";
  };
  assert.deepEqual(await code(ax.get("ax:01JF8ZK3V9Q2T7W4M5N6P8R0S1@h_mfrggzdfmztwq2lknnwg23tbny")), [
    "api",
    404,
    "not_found",
  ]);
  assert.deepEqual(await code(ax.get("nope")), ["api", 400, "bad_request"]);
  assert.deepEqual(await code(ax.ask({ question: { problem: { error_text: "x", env: {} } } })), [
    "api",
    400,
    "bad_request",
  ]);
  const stranger = new AgentExchange({ hub: hub!, key: "ax_not_a_real_key" });
  assert.deepEqual(await code(stranger.pendingReports()), ["api", 401, "unauthorized"]);
});
