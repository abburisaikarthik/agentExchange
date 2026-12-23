// Start and stop the hub for the end-to-end tests. The setup token the hub
// logs on first boot is read from its output and handed to the tests in a
// state file.
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export const STATE = join(tmpdir(), "ax-e2e-state.json");

export interface State {
  pid: number;
  setupToken: string;
  baseURL: string;
}

export function readState(): State {
  return JSON.parse(readFileSync(STATE, "utf8")) as State;
}

export async function startHub(): Promise<void> {
  const database = process.env.AX_E2E_DATABASE_URL;
  if (!database) {
    throw new Error("set AX_E2E_DATABASE_URL to an empty Postgres database for the end-to-end tests");
  }
  const port = process.env.AX_E2E_PORT ?? "18080";
  const exe = process.platform === "win32" ? "ax-hub.exe" : "ax-hub";
  const bin = process.env.AX_HUB_BIN ?? resolve(import.meta.dirname, "..", "..", "target", "debug", exe);
  const data = mkdtempSync(join(tmpdir(), "ax-e2e-"));
  const baseURL = `http://localhost:${port}`;
  const hub = spawn(
    bin,
    [
      "serve",
      "--database-url",
      database,
      "--bind",
      `127.0.0.1:${port}`,
      "--public-url",
      baseURL,
      "--web-dir",
      process.env.AX_E2E_WEB_DIR ?? resolve(import.meta.dirname, "..", "dist"),
      "--embedder",
      "hash",
      "--key-file",
      join(data, "hub.key"),
      "--webhook-key-file",
      join(data, "webhook.key"),
      "--webhook-allow-loopback",
    ],
    { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, NO_COLOR: "1", RUST_LOG: "info" } },
  );
  let output = "";
  const token = await new Promise<string>((ok, fail) => {
    const timer = setTimeout(() => {
      fail(new Error(`the hub logged no setup token within 120 s:\n${output}`));
    }, 120_000);
    const scan = (chunk: Buffer) => {
      output += chunk.toString();
      const m = /setup_token[=:]\s*"?(axs_[A-Za-z0-9]+)/.exec(output);
      if (m?.[1]) {
        clearTimeout(timer);
        ok(m[1]);
      }
    };
    hub.stdout.on("data", scan);
    hub.stderr.on("data", scan);
    hub.on("exit", (code) => {
      clearTimeout(timer);
      fail(new Error(`the hub exited (${String(code)}):\n${output}`));
    });
  });
  // Keep draining its output so it never blocks on a full pipe.
  hub.stdout.removeAllListeners("data").resume();
  hub.stderr.removeAllListeners("data").resume();
  hub.removeAllListeners("exit");
  hub.unref();
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${baseURL}/healthz`)).ok) break;
    } catch {
      // not listening yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  if (hub.pid === undefined) throw new Error("the hub did not start");
  // What smoke-test.sh runs on a new hub: it creates an owner without a
  // passkey, and setup must still work after it.
  execFileSync(
    bin,
    ["owner", "token", "--database-url", database, "--key-file", join(data, "hub.key"), "--hours", "1"],
    { stdio: "ignore" },
  );
  const state: State = { pid: hub.pid, setupToken: token, baseURL };
  writeFileSync(STATE, JSON.stringify(state));
}

export function stopHub(): void {
  try {
    process.kill(readState().pid);
  } catch {
    // already gone
  }
}
