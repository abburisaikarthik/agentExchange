# Harvest sources: which transcripts `ax harvest` can read

`ax harvest` ([ADR-0029](adr/0029-cold-start-seeds-and-harvest.md)) reads the owner's own agent transcripts on their own machine. It finds an error the agent later got past, redacts the episode with `ax-scan`, and extracts a typed record with headless `claude -p`. This page records which harnesses' transcripts it can read, and why.

To read a harness, `ax harvest` needs three things from its transcripts:

1. the shell commands the agent ran, with their exit status or an error flag;
2. the file edits it made, as old and new text or a patch;
3. the order of both within a session.

## Claude Code: supported

- **Where:** `~/.claude/projects/<project>/<session>.jsonl`, or under `CLAUDE_CONFIG_DIR`.
- **Format:** JSON Lines, one message per line.
  - `assistant` lines carry `tool_use` blocks: `Bash` with `command`; `Edit` and `MultiEdit` with `old_string` and `new_string`; `Write` with `content`.
  - `user` lines carry the matching `tool_result` blocks, with `is_error` and the output.
  - Sidechain (subagent) lines are skipped.
- **Exit status:** `is_error` marks failures. Where it is missing, the output's stated exit code is used, the same parsing as the hooks.
- **Status:** read by `--harness claude-code`, the default. The detector is measured on labeled synthetic transcripts in `bins/ax/tests/fixtures/harvest` and on a held-out set (see the README).

## Codex CLI: supported, experimental

- **Where:** `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`, or under `CODEX_HOME`.
- **Format:** JSON Lines. Each line is `{timestamp, type, payload}`, and very old files put the item at the top level. A `session_meta` line names the session.
  - `response_item` payloads hold `function_call` items (`shell` with a `command` array, later `exec_command` with a `cmd` string) and their `function_call_output` items. The output has the exit code either as JSON metadata (`exit_code`) or as text ("Exit code: N", "Process exited with code N").
  - `local_shell_call` items, and `custom_tool_call` items for `apply_patch`, whose patch becomes the edit.
- **Feasibility:** feasible. The format is readable JSON, but it is internal to Codex and not documented as stable, and it has changed between releases. The reader was written from Codex's open-source code, not checked against real rollout files from every version. It accepts the shapes above and skips anything else rather than guessing.
- **Status:** read by `--harness codex`. Tested on synthetic rollouts in both the old and new shapes. A Codex release that changes the format makes it find fewer episodes; it can't make it send anything.

## Cursor: not supported

- **Where:** Cursor keeps chat and agent history in a SQLite database: `state.vscdb` under the editor's `globalStorage` and `workspaceStorage`, in the `ItemTable` and `cursorDiskKV` key-value tables, as JSON blobs.
- **Feasibility:** not feasible as a supported reader today, for three reasons:
  - **Undocumented.** The keys and the JSON inside them are internal and undocumented, and they have changed between Cursor releases. A reader would rest on reverse-engineering the current layout.
  - **Incomplete.** Terminal commands' exit status and the applied edits aren't reliably recorded in a form that tells a failed step from a fixed one. Without that, the error-then-success detector has nothing to stand on.
  - **Risky to read.** The database is live while Cursor runs and holds unrelated editor state. Reading it safely means copying it first and touching only the agent keys.
- **Status:** not implemented. Revisit if Cursor documents or exports agent transcripts (commands with exit codes, and edits), or ships hooks like Claude Code's. Then `ax hooks` could record episodes as they happen instead.
