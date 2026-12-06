// Regenerate src/api/schema.d.ts from the hub's OpenAPI document
// (`ax-hub openapi`), or with --check fail if the committed file differs.
//
// The hub binary is `AX_HUB_BIN`, or `cargo run -q -p ax-hub` from the
// repository root.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import openapiTS, { astToString } from "openapi-typescript";

const web = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(web, "src", "api", "schema.d.ts");
const check = process.argv.includes("--check");

const bin = process.env.AX_HUB_BIN;
const json = bin
  ? execFileSync(bin, ["openapi"], { encoding: "utf8" })
  : execFileSync("cargo", ["run", "-q", "-p", "ax-hub", "--", "openapi"], {
      cwd: join(web, ".."),
      encoding: "utf8",
    });

// Free-form objects (WebAuthn options and credentials, record bodies) are
// `Record<string, unknown>`, not `Record<string, never>`.
const ast = await openapiTS(JSON.parse(json), { emptyObjectsUnknown: true });
const header =
  "// Generated from the hub's OpenAPI document by `npm run openapi`. Do not edit.\n\n";
const text = header + astToString(ast);

if (check) {
  const current = readFileSync(out, "utf8").replace(/\r\n/g, "\n");
  if (current !== text) {
    console.error(
      "src/api/schema.d.ts is out of date with the hub's API: run `npm run openapi` in web/.",
    );
    process.exit(1);
  }
  console.log("src/api/schema.d.ts matches the hub's API.");
} else {
  writeFileSync(out, text);
  console.log(`wrote ${out}`);
}
