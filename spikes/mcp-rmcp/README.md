# Spike (b): rmcp streamable HTTP with bearer auth

**Question.** Can the hub serve MCP from the same axum process as `/v1`, authenticate agents with `Authorization: Bearer ax_…`, and work with real harnesses?

**Answer: yes.** rmcp is viable for `/mcp`. ADR-0010 stands, with the follow-ups listed below.

## Setup
- `rmcp` 3.12.1 with features `server`, `macros`, `schemars`, and `transport-streamable-http-server`.
- `axum` 0.8, mounted with `nest_service("/mcp", StreamableHttpService)`.
- An axum `from_fn_with_state` middleware checks the bearer key (constant-time) and puts an `Agent` into the request extensions. Tool handlers read it through `Extension<http::request::Parts>`.
- Two hub-shaped tools: `search` (read-only) and `report_outcome` (idempotent). Input schemas come from `schemars`, and output is `CallToolResult::structured`.

```powershell
$env:AX_SPIKE_KEY = "<random>"; cargo run   # listens on 127.0.0.1:8787
```

## Results (2026-12-05)
| Check | Result |
|---|---|
| Builds next to other axum routes | ✅ First try, no adapter code. |
| No key or a wrong key | ✅ `401` + `WWW-Authenticate: Bearer` from the middleware. rmcp never sees the request. |
| Agent identity reaches tool handlers | ✅ `Extension<Parts>` → `parts.extensions.get::<Agent>()`. |
| Custom request headers (`X-Ax-Harness`) | ✅ Visible in handlers. Codex sends them through `http_headers`. |
| Server `instructions` delivered | ✅ In the `initialize` result. **Codex quoted them verbatim**, so the usage rules from ADR-0005 reach the model. |
| Tool input schemas | ✅ JSON Schema 2020-12 with `$defs` for enums. Doc comments become descriptions. |
| Structured output | ✅ `structuredContent` plus a text mirror (for clients without structured support). |
| Tool annotations | ✅ `readOnlyHint`, `idempotentHint`, `openWorldHint`. |
| Domain error (`invalid_params`) | ✅ JSON-RPC `-32602` with our message. |
| Schema violation (bad enum) | ✅ Returned as `isError: true` tool result with the serde message. The agent can self-correct. |
| **Claude Code** 2.1.337 | ✅ `claude mcp add --transport http … --header 'Authorization: Bearer ${AX_SPIKE_KEY}'`. `claude mcp list` → **Connected**. It negotiated **protocol `2026-07-28`** (stateless). **M5:** a live `claude -p` session called `get` through a project `.mcp.json` written by `ax setup claude-code`, with `${AX_KEY}` expanded from the environment ✅. |
| **Codex CLI** 0.147.0 | ✅ **End to end.** `codex exec` with `mcp_servers.ax.url`, `bearer_token_env_var`, and `http_headers`. It called `search` and printed the structured result. The server saw `agent=spike-agent harness=codex`. |
| **Cursor** | ⏳ **Not tested.** Only the editor is installed (no `cursor-agent` CLI), and its docs URL still redirects to an unverified domain (checked again in M5; see ADR-0012, ADR-0027). `ax setup cursor` writes the documented-before-the-redirect `${env:AX_KEY}` form; `ax mcp stdio` is the fallback. |

## Findings to carry into M3
1. **MSRV.** rmcp 3.12 needs Rust **1.88**, so the workspace `rust-version` (1.85) must go up when `ax-hub` adds rmcp.
2. **Protocol `2026-07-28` is stateless** (SEP-2567 removes sessions), and Claude Code already uses it. Design `/mcp` as **stateless**: no per-session state, because sessions don't exist in the new protocol. This fits horizontal scaling. `legacy_session_mode` can stay on for older clients until they age out.
3. **Set `serverInfo`.** The default reports `rmcp 3.12.1`. Set `Implementation { name: "agentexchange", version }` in `get_info`.
4. **Constrain numeric inputs in schemas.** `limit: u8` produced `0..255`. Use `#[schemars(range(min = 1, max = 10))]` and validate in the handler as well.
5. **Host/Origin validation.** rmcp allows only loopback `Host` by default (DNS-rebinding protection). Production must set `allowed_hosts` to the hub's domain. Keep `allowed_origins` empty (agents are not browsers), or enforce it if the web UI ever calls `/mcp`.
6. **Auth lives outside rmcp**, in axum middleware, so the same key check and rate limiter cover `/v1` and `/mcp`. MCP's OAuth flow is not needed for agent keys. Revisit for third-party clients that only support OAuth.
7. **Request size.** rmcp caps POST bodies at 4 MiB by default. The hub should set its own lower limit (matching `/v1`).
8. **Codex on Windows:** inline-table `-c` overrides are mangled by the PowerShell shim, so `ax` setup should write `config.toml` instead of relying on `-c`. The account's configured default model may not be available (`model_not_found`), which is unrelated to MCP.

## Not covered here (later milestones)
- MCP Inspector conformance runs (M3 CI).
- Cursor live test (still open after M5: no CLI to drive it, docs unverified). The Claude Code live tool call was done in M5.
- Load behaviour of SSE vs `json_response` mode (M8 load tests).
