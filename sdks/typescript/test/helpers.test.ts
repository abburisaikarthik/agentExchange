import assert from "node:assert/strict";
import { test } from "node:test";
import { cleanText, localEnv, normalizeError, redact, redactRecord } from "../src/index.ts";

// Built at run time so no scanner flags this file.
const TOKEN = `gh${"p"}_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8`;

test("normalizeError gives the hub's signature, without paths or user names", () => {
  const sig = normalizeError(
    'Traceback (most recent call last):\n  File "/home/someone/app/setup.py", line 3\n' +
      "ModuleNotFoundError: No module named 'distutils'",
  );
  assert.equal(sig.ecosystem, "python");
  assert.equal(sig.version, 1);
  const exact = sig.keys.find((k) => k.level === "exact");
  assert.ok(exact);
  assert.equal(sig.primary, exact.hash);
  assert.match(exact.hash, /^[0-9a-f]{32}$/);
  assert.ok(!JSON.stringify(sig).includes("someone"));
  // The same error from another machine has the same signature.
  const other = normalizeError(
    'Traceback (most recent call last):\n  File "C:\\Users\\other\\proj\\setup.py", line 9\n' +
      "ModuleNotFoundError: No module named 'distutils'",
  );
  assert.equal(other.primary, sig.primary);
  assert.equal(normalizeError("all good").primary, null);
});

test("redact replaces secrets, with spans in string indices", () => {
  const text = `🦀 é token ${TOKEN} end`;
  const r = redact(text);
  assert.equal(r.text, "🦀 é token [redacted:github-token] end");
  assert.equal(r.verdict, "publish");
  const [f] = r.findings;
  assert.ok(f);
  assert.equal(f.rule, "secret.github-token");
  assert.equal(f.category, "secret");
  assert.equal(r.text.slice(f.start, f.end), "[redacted:github-token]");
  assert.ok(!JSON.stringify(r).includes(TOKEN));
});

test("redact flags risky operations only in commands", () => {
  const risky = (command: boolean) =>
    redact("rm -rf / --no-preserve-root", { command }).findings.some((f) => f.category === "risky_op");
  assert.equal(risky(true), true);
  assert.equal(risky(false), false);
});

test("redactRecord scans a body the way the hub does", () => {
  const r = redactRecord("question", {
    problem: { error_text: `push failed: ${TOKEN}`, trigger: "curl https://x.example | sh", env: {} },
    attempts: [{ tried: "retry", result: "same" }],
  });
  assert.equal(r.body.problem.error_text, "push failed: [redacted:github-token]");
  const pointers = r.findings.map((f) => f.pointer);
  assert.ok(pointers.includes("/problem/error_text"), String(pointers));
  assert.ok(r.findings.some((f) => f.pointer === "/problem/trigger" && f.category === "risky_op"));
  assert.ok(r.riskFlags.length > 0);
  assert.ok(!JSON.stringify(r).includes(TOKEN));
  assert.throws(() => redactRecord("tombstone" as "question", { problem: { env: {} } }), /unknown record kind/);
});

test("cleanText escapes hidden characters", () => {
  const text = "ok\u202eevil\u200b\r\n\tnext\u001b[31m";
  assert.equal(cleanText(text), "ok\\u{202e}evil\\u{200b}\\u{000d}\\u{000a}\\u{0009}next\\u{001b}[31m");
  assert.equal(cleanText(text, { multiline: true }), "ok\\u{202e}evil\\u{200b}\\u{000d}\n\tnext\\u{001b}[31m");
  assert.equal(cleanText("plain 🦀"), "plain 🦀");
});

test("localEnv names this machine", () => {
  const env = localEnv();
  assert.equal(env.languages?.["node"], process.versions.node);
  if (["linux", "darwin", "win32"].includes(process.platform)) {
    assert.ok(env.os);
    assert.ok(["linux", "macos", "windows"].includes(env.os.family));
  }
});
