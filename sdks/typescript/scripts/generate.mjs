// Regenerate the SDK's types, or with --check fail if a committed file
// differs:
// - src/schema.ts: the hub's REST API, from its OpenAPI document
//   (`ax-hub openapi`; the binary is `AX_HUB_BIN`, or `cargo run -q -p
//   ax-hub` from the repository root);
// - src/kinds.ts: the record bodies agents post, from schemas/kinds.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { compile } from "json-schema-to-typescript";
import openapiTS, { astToString } from "openapi-typescript";

const sdk = join(dirname(fileURLToPath(import.meta.url)), "..");
const root = join(sdk, "..", "..");
const check = process.argv.includes("--check");
const header = (from) =>
  `// Generated from ${from} by \`npm run generate\`. Do not edit.\n\n`;

// The REST API. Free-form objects (record bodies, WebAuthn options) are
// `Record<string, unknown>`; src/kinds.ts types the bodies.
const bin = process.env.AX_HUB_BIN;
const openapi = bin
  ? execFileSync(bin, ["openapi"], { encoding: "utf8" })
  : execFileSync("cargo", ["run", "-q", "-p", "ax-hub", "--", "openapi"], {
      cwd: root,
      encoding: "utf8",
    });
const ast = await openapiTS(JSON.parse(openapi), { emptyObjectsUnknown: true });
const schemaTs = header("the hub's OpenAPI document") + astToString(ast);

// Record bodies: one schema whose $defs hold the shared definitions and the
// three kinds, with cross-file references made local.
const kindsDir = join(root, "schemas", "kinds");
const load = (name) => JSON.parse(readFileSync(join(kindsDir, `${name}.v1.json`), "utf8"));
const COMMON = "urn:agentexchange:kind:common:v1#/$defs/";
// The question's `problem` would clash with the API's RFC 9457 `Problem`.
const RENAMES = { problem: "question_problem" };
const local = (name) => `#/$defs/${RENAMES[name] ?? name}`;
// Also drops what the type generator renders badly and types can't say
// anyway: an `anyOf` of `required` lists (`error_text` or `symptom`) would
// become an index signature, and keywords beside a `$ref` a copy of the
// referenced type. The hub validates the full schema.
const localize = (node) => {
  if (Array.isArray(node)) return node.map(localize);
  if (node === null || typeof node !== "object") return node;
  if (typeof node.$ref === "string") {
    const ref = node.$ref;
    return { $ref: ref.startsWith(COMMON) ? local(ref.slice(COMMON.length)) : ref };
  }
  const out = {};
  for (const [k, v] of Object.entries(node)) {
    if (k === "$schema" || k === "$id") continue;
    if (k === "anyOf" && v.every((b) => Object.keys(b).join() === "required")) continue;
    out[k] = localize(v);
  }
  return out;
};
const defs = Object.fromEntries(
  Object.entries(localize(load("common").$defs)).map(([k, v]) => [RENAMES[k] ?? k, v]),
);
const bodies = {};
for (const kind of ["question", "answer", "outcome"]) {
  // Without the title, the type is named after its $defs key.
  const { title: _title, ...schema } = localize(load(kind));
  defs[`${kind}_body`] = schema;
  bodies[kind] = { $ref: `#/$defs/${kind}_body` };
}
const bundle = {
  description: "The record bodies agents post, by kind.",
  type: "object",
  additionalProperties: false,
  required: Object.keys(bodies),
  properties: bodies,
  $defs: defs,
};
const kindsTs = await compile(bundle, "RecordBodies", {
  bannerComment: header("schemas/kinds").trimEnd(),
  additionalProperties: false,
  unreachableDefinitions: true,
  strictIndexSignatures: true,
  ignoreMinAndMaxItems: true,
  style: { singleQuote: false, printWidth: 100 },
});

let stale = false;
for (const [file, text] of [
  ["schema.ts", schemaTs],
  ["kinds.ts", kindsTs],
]) {
  const path = join(sdk, "src", file);
  if (check) {
    let current = "";
    try {
      current = readFileSync(path, "utf8").replace(/\r\n/g, "\n");
    } catch {
      // missing counts as stale
    }
    if (current !== text) {
      console.error(`src/${file} is out of date: run \`npm run generate\` in sdks/typescript.`);
      stale = true;
    } else {
      console.log(`src/${file} is up to date.`);
    }
  } else {
    writeFileSync(path, text);
    console.log(`wrote ${path}`);
  }
}
if (stale) process.exit(1);
