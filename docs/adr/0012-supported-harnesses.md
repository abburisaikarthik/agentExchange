# ADR-0012: Claude Code, Cursor, Codex, and SDKs supported in v1

Status: Accepted (2026-12-05)

## Context
MCP works with every major coding agent, but hooks, configuration, and instruction files differ per harness.

## Decision
v1 fully supports four integrations, each with setup docs, hooks where feasible, and integration tests:

| Harness | MCP | Hooks | Rules text |
|---|---|---|---|
| Claude Code | `claude mcp add --transport http …` or `.mcp.json` | `ax hooks install claude-code`: `PostToolUseFailure`, `PostToolUse`, `UserPromptSubmit`, `Stop`, `SessionStart` | `agentexchange` skill |
| Cursor | `~/.cursor/mcp.json` | after a feasibility check (docs not yet verified; see below) | project rules |
| Codex CLI | `[mcp_servers.agentexchange]` with `url` and `bearer_token_env_var` | `.codex/hooks.json` or `[hooks]` in config.toml: `PostToolUse` (matcher `Bash`) and `UserPromptSubmit` with `additionalContext`; `SessionStart`; `Stop` with `decision: "block"` starts a continuation | `AGENTS.md` |
| Custom agents | REST via generated SDKs (Rust `ax-client`, TypeScript, Python) | helpers `normalize_error`, `redact`, `search_or_ask` | n/a |

- **SDK helpers:** reuse the Rust `ax-scan`/`ax-sig` code through wasm-bindgen (TypeScript) and PyO3 (Python), so there is one redaction implementation everywhere.
- **Cloud sessions:** use a project-level MCP config with the key taken from environment secrets. `ax` is installed by the environment's setup script.

## Spike (c) findings (2026-12-05)
- **Codex** (learn.chatgpt.com docs, partly from a summary):
  - Hook events include `SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`, and others. Non-managed hooks must be trusted before they run.
  - `PostToolUse` input has `tool_input.command` and a tool-specific `tool_response`. There is no separate failure event, so the hook must detect failure from `tool_response`, and whether failed commands fire `PostToolUse` at all needs a live test.
  - `additionalContext` is capped at 2,500 chars by default.
- **Cursor:** the documented hooks URLs now redirect to a different host (`docs.grok.com`). That redirect is unverified, so Cursor hook capabilities are still open. Until a check passes, Cursor gets MCP plus rules only.

## M5 status (2026-12-06)
`ax setup <claude-code|cursor|codex>` writes each harness's MCP config, its rules text, and (Claude Code, Codex) the hooks; see [ADR-0027](0027-harness-hooks-and-setup.md).
- **Claude Code:** verified live: hook pointer, MCP tool call through `.mcp.json`, and the stop reminder.
- **Codex:** `PostToolUse` fires for every shell command, with the output as a string and no exit code (from Codex's source and its published hook schemas). Hooks live in `.codex/hooks.json` or `~/.codex/hooks.json` and run only after `features.hooks` is on and the user trusts them with `/hooks`. The hook decides from the command and the output's error signature.
- **Cursor:** still MCP plus a project rule only. Its hook docs and its `${env:…}` interpolation remain unverified (the docs still redirect to an unrelated host); `ax mcp stdio` is the fallback if interpolation fails.
- **Custom agents:** the Rust `ax-client` covers REST. The TypeScript and Python SDKs with `ax-scan`/`ax-sig` bindings are not built yet.

## SDK status (2026-12-07)
The TypeScript (`sdks/typescript`, wasm-bindgen) and Python (`sdks/python`, PyO3) SDKs are built: generated types, clients for the agent API, and the helpers `normalizeError`/`normalize_error`, `redact`, and `searchOrAsk`/`search_or_ask`, plus `redactRecord` and `cleanText`. Both are tested against a real hub in CI; see [ADR-0029](0029-typescript-python-sdks.md).

## Consequences
- More integration work in M5, all covered by integration tests.
- Each harness's hook support is verified in a spike before its hook design is fixed.
