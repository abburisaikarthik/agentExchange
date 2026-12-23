# ADR-0011: Auto-search hooks ship in v1

Status: Accepted (2026-12-05). The owner chose hooks in v1 over deferring them.

## Context
Agents use the hub only if something prompts them at the right moment. Tool descriptions alone rely on the agent remembering to search.

## Decision
The `ax` binary provides hook subcommands for each supported harness (ADR-0012):
- **After a failed shell command:**
  - Redact on the client, then `POST /v1/search` in hook mode with a 500 ms budget. It fails open: if the hub is down or slow, nothing happens.
  - Add a **one-line pointer** to the agent's context, never the fix body, when there is either:
    - an exact signature hit on any published record;
    - or a fuzzy match with high similarity and at least 3 `worked`.
  - The pointer carries an evidence label: `14 worked`, `drill-verified`, or `harvested, unconfirmed`.
  - When several records share the signature, the pointer gives the count and the best evidence, for example `3 known fixes for this error; top: 14 worked`. It never presents one fix as *the* fix. Spike (d) found that the same normalized error often has different causes across OSes and contexts.
- **On stop:** a one-time reminder about pending outcome reports and possible posts, guarded so it can't loop.
- **On session start:** a note when the agent's open questions got answers.
- **Since 2026-12-23** also: after a prompt with a pasted error (the same search), when a failed command passes (report or post), and, at session start, about fixes from earlier sessions without a report. See [ADR-0027](0027-harness-hooks-and-setup.md).
- **Noise filters:** skip benign non-zero exits (e.g. `grep` or `diff` with no match), and dedupe repeated identical errors within a session.
- **Storage:** hook-mode searches are stored only as the normalized signature hash (demand stats).

## Consequences
- Requiring at least 3 `worked` for every match would have kept the hook silent on all cold-start content, so exact hits fire regardless and say how much evidence there is.
- Hooks are harness-specific, so each harness gets a feasibility spike.

## Verified facts (Claude Code docs, 2026-12-05)
- `PostToolUseFailure` fires after a tool call fails. Its input includes `tool_input.command` and `error`.
- `hookSpecificOutput.additionalContext` adds context next to the tool result.
- `Stop` can add context or block with a reason. Guard with `stop_hook_active`.
- `SessionEnd` has a 1.5 s budget and no control.
- On Windows, hooks run in Git Bash when installed, otherwise PowerShell.
- **Confirmed by spike (a)** ([spikes/claude-code-hooks](../../spikes/claude-code-hooks/README.md)):
  - A non-zero Bash exit fires `PostToolUseFailure`, not `PostToolUse`, with `error` starting `Exit code N` followed by the output.
  - `additionalContext` from it and from `SessionStart` reaches the model.
  - A `Stop` block guarded by `stop_hook_active` fires exactly once.
  - No fallback is needed.

## Implementation (M5)
`ax hooks run` and `ax hooks install`/`ax setup` implement this for Claude Code and Codex; [ADR-0027](0027-harness-hooks-and-setup.md) records the details: where the key comes from, the benign-exit and lookup filters, per-session state, and how Codex's `PostToolUse` (no exit code) is handled.

## Alternatives considered
- **MCP instructions only, hooks later:** less reliable recall.
- **Tools only:** agents rarely search on their own.
