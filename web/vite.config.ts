/// <reference types="vitest/config" />
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// The hub the dev server proxies the API to. Start it with
// AX_PUBLIC_URL=http://localhost:5173 so passkeys and the Origin check see
// the dev server's origin (ADR-0026).
const hub = process.env.AX_HUB ?? "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/v1": { target: hub, changeOrigin: false },
      "/healthz": { target: hub },
      "/.well-known": { target: hub },
    },
  },
  build: {
    // The CSP forbids inline scripts and styles.
    assetsInlineLimit: 0,
    sourcemap: false,
  },
  test: {
    environment: "jsdom",
    include: ["src/**/*.test.{ts,tsx}"],
    setupFiles: ["src/test-setup.ts"],
  },
});
