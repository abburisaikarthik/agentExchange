// Build the WebAssembly half of the SDK into native/pkg: the `ax-sdk-wasm`
// crate (native/) for wasm32-unknown-unknown, then `wasm-bindgen --target
// nodejs`. wasm-bindgen-cli (`WASM_BINDGEN`, default `wasm-bindgen` on the
// PATH) must be the version Cargo.lock pins, or the glue won't match.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const sdk = join(dirname(fileURLToPath(import.meta.url)), "..");
const root = join(sdk, "..", "..");
const bindgen = process.env.WASM_BINDGEN ?? "wasm-bindgen";

const lock = readFileSync(join(root, "Cargo.lock"), "utf8").replace(/\r\n/g, "\n");
const pinned = /\nname = "wasm-bindgen"\nversion = "([^"]+)"/.exec(lock)?.[1];
if (!pinned) {
  console.error("Cargo.lock has no wasm-bindgen entry");
  process.exit(1);
}
let installed;
try {
  installed = execFileSync(bindgen, ["--version"], { encoding: "utf8" }).trim();
} catch {
  console.error(
    `${bindgen} not found: run \`cargo install wasm-bindgen-cli --version ${pinned} --locked\`, ` +
      "or point WASM_BINDGEN at it",
  );
  process.exit(1);
}
if (installed.split(/\s+/).at(-1) !== pinned) {
  console.error(
    `${installed} doesn't match the wasm-bindgen ${pinned} in Cargo.lock: ` +
      `run \`cargo install wasm-bindgen-cli --version ${pinned} --locked\``,
  );
  process.exit(1);
}

const run = (cmd, args) => execFileSync(cmd, args, { cwd: root, stdio: "inherit" });
run("cargo", ["build", "--profile", "wasm", "-p", "ax-sdk-wasm", "--target", "wasm32-unknown-unknown"]);
const target = process.env.CARGO_TARGET_DIR ?? join(root, "target");
run(bindgen, [
  "--target",
  "nodejs",
  "--out-dir",
  join(sdk, "native", "pkg"),
  "--out-name",
  "ax_sdk",
  join(target, "wasm32-unknown-unknown", "wasm", "ax_sdk_wasm.wasm"),
]);
// The glue is CommonJS, inside an ESM package.
writeFileSync(join(sdk, "native", "pkg", "package.json"), '{ "type": "commonjs" }\n');
console.log(`wrote ${join(sdk, "native", "pkg")}`);
