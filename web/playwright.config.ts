import { defineConfig, devices } from "@playwright/test";

// End-to-end tests against a real `ax-hub` (see e2e/hub.ts) and Chromium's
// virtual WebAuthn authenticator. Needs `npm run build`, a built `ax-hub`
// (`AX_HUB_BIN`, default ../target/debug/ax-hub), and an empty Postgres
// database in `AX_E2E_DATABASE_URL`. `AX_E2E_WEB_DIR` serves another build
// than dist/, and `AX_E2E_CHANNEL` (`msedge`, `chrome`) uses an installed
// browser instead of Playwright's Chromium.
const port = Number(process.env.AX_E2E_PORT ?? "18080");

export default defineConfig({
  testDir: "e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: Boolean(process.env.CI),
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  globalSetup: "./e2e/global-setup.ts",
  globalTeardown: "./e2e/global-teardown.ts",
  timeout: 60_000,
  use: {
    baseURL: `http://localhost:${port}`,
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], channel: process.env.AX_E2E_CHANNEL } }],
});
