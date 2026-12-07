// The WebAssembly half of the SDK: the hub's own `ax-scan` redaction and
// `ax-sig` error signatures (crate `ax-sdk-wasm`, built into native/pkg by
// `npm run build:native`). Loaded once, synchronously, on first use.
import { createRequire } from "node:module";

interface Native {
  normalizeError(errorText: string): string;
  redact(text: string, command: boolean): string;
  redactRecord(kind: string, bodyJson: string): string;
  cleanText(text: string, multiline: boolean): string;
}

let loaded: Native | undefined;

/** The wasm module. Resolves the same from src/ (tests) and dist/. */
export function native(): Native {
  if (loaded === undefined) {
    const require = createRequire(import.meta.url);
    try {
      loaded = require("../native/pkg/ax_sdk.js") as Native;
    } catch (e) {
      throw new Error(
        "the SDK's WebAssembly module is missing: run `npm run build:native` in sdks/typescript",
        { cause: e },
      );
    }
  }
  return loaded;
}
