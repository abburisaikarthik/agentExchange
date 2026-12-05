# Spike (a): Claude Code hooks for failed commands

**Questions.**
- Does a non-zero Bash exit trigger `PostToolUseFailure`?
- Does `additionalContext` from that hook, and from `SessionStart`, reach the model?
- Does a `Stop` block with the `stop_hook_active` guard work?

**Answer: yes to all three.** ADR-0011's primary design stands, and the `PostToolUse`-and-parse fallback is not needed.

## Setup
- **Hooks:** [`.claude/settings.json`](.claude/settings.json) registers `PostToolUse` and `PostToolUseFailure` (matcher `Bash`), `SessionStart`, and `Stop`. Each runs [`hook.js`](hook.js).
- **What `hook.js` does:** it appends the hook input to `hook-log.jsonl` (gitignored) and returns `additionalContext` with an `AX-MARKER-<event>` string. On `Stop` it blocks once, asking for the word `STOPSEEN`.
- **The run:** headless `claude -p` from that folder, with `--allowedTools "Bash(ls:*)" "Bash(false)" "Bash(echo:*)"`. Permission checks were not skipped.
  - The prompt ran `ls ./definitely-not-here`, then `false`, then `echo ok`, and asked the model to quote every `AX-MARKER` it saw and where.
- **Versions:** Claude Code 2.1.337 on Windows 11, with hooks running under Git Bash.
- **Hook path:** the spike ran the hook by absolute path. The committed settings use `$CLAUDE_PROJECT_DIR` so they can be reused.

## Results (2026-12-05)
| Event | Fired? | Input observed | Context reached the model? |
|---|---|---|---|
| `SessionStart` | ✅ (`source: "startup"`) | — | ✅ quoted "at session start" |
| `ls ./definitely-not-here` (exit 2) | ✅ **`PostToolUseFailure`**, not `PostToolUse` | `error: "Exit code 2\nls: cannot access './definitely-not-here': No such file or directory"`, `tool_input.command`, `duration_ms`, `is_interrupt: false` | ✅ |
| `false` (exit 1, no output) | ✅ `PostToolUseFailure` | `error: "Exit code 1\n\n\n(Bash returned no output)"` | ✅ |
| `echo ok` (exit 0) | ✅ `PostToolUse` | `tool_response.stdout: "ok"` | ✅ |
| `Stop` | ✅ twice: `stop_hook_active` false, then true | `last_assistant_message` | ✅ `decision: "block"` made the model continue once. The guard stopped a loop. |

The model reported 5 markers: session start, both failures, `echo`, and stop.

## Findings for `ax hooks` (M5)
1. **Use `PostToolUseFailure` with matcher `Bash`** as the trigger.
2. **Parsing the error:** the exit code is in `error` as a first line `Exit code N`. The rest of the text is the command's combined output. That makes the needed pieces available without extra I/O:
   - `tool_input.command`, for the benign-exit filter (`grep`/`diff`/`test` exiting 1);
   - the exit code;
   - the error text, for the signature.
3. **Empty output:** a failure with no output arrives as `(Bash returned no output)`. Treat it as having no signature: skip the search and record nothing.
4. **Permission denials never run the command**, so no tool hook fires. That's correct, because they aren't errors in the user's project.
   - In the first attempt, `ls /absolute/outside/path` was blocked by Claude Code's working-directory check, and no `PostToolUse*` hook fired.
5. **`SessionStart` context works.** The "your open question got an answer" note (ADR-0002) can use it.
6. **`Stop` with `decision: "block"` works.** Guarding on `stop_hook_active` is enough to fire the pending-reports reminder exactly once.
7. **Fields available to hooks:**
   - **Every event:** `prompt_id`, `permission_mode`, `effort`, and `scratchpad_dir`.
   - **`Stop`:** also `last_assistant_message`.
   - `ax` must not log or send any of these to the hub. Only the redacted error text and the env go into a hook search (ADR-0011, threat model).
