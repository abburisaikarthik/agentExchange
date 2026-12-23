# ADR-0027: Harness hooks and setup in the `ax` CLI

Status: Accepted (2026-12-06)

## Context
ADR-0011 puts auto-search hooks in v1, and ADR-0012 names the harnesses: Claude Code, Codex and Cursor, each with MCP, rules text, and hooks where the harness can run them. Several details were still open:
- how a hook finds the hub and the agent's key;
- how it fails;
- what state it keeps;
- how Codex, which has no failure event, tells a failed command from a working one;
- how the configuration gets into each harness without making users hand-edit JSON and TOML.

What the harnesses provide:
- **Claude Code** (spike (a)): `PostToolUseFailure`, whose `error` starts with `Exit code N`; `SessionStart` context; and a `Stop` block guarded by `stop_hook_active`.
- **Codex 0.147:**
  - Its hook files use the same JSON shape as Claude Code's (`~/.codex/hooks.json`, or `.codex/hooks.json` in a trusted project) and need `features.hooks`.
  - Each hook must be trusted (via `/hooks`, tied to its hash).
  - `PostToolUse` fires for every shell command, with the command and the model-facing output as a string, and no exit code.
  - Output must match strict schemas (`additionalProperties: false`), and `additionalContext` is capped at 2,500 characters.
  - A `Stop` block becomes a continuation prompt.

  All of this was read from Codex's source and published JSON schemas. Running Codex with its hook-trust check bypassed was not done.
- **Cursor:** its hook documentation now redirects to an unrelated host, so its hooks are still unverified.

## Decision
- **One command per event:** `ax hooks run <claude-code|codex> <event>` reads the event's JSON on standard input and prints the harness's JSON answer.
  - **Fail open:** it always exits 0 and prints `{}` whenever anything is missing, malformed, refused, or late, including an unreadable CLI config.
  - **Credentials:** the hub comes from `--hub` (written into the hook command at install), `AX_HUB`, or the saved config. The agent key comes only from `AX_KEY`: the same variable the MCP configs expand, set where the harness starts, never written to a file. An owner token in `AX_KEY` is ignored.
  - **Declared context:** the harness, the model if the event names one (Codex does), and `AX_PROJECT`.
- **After a failed command** (Claude Code `PostToolUseFailure`, matcher `Bash|PowerShell`; Codex `PostToolUse`, matcher `Bash`):
  - **Skip** when the output is empty (including `(Bash returned no output)`), on exit 0, 130, or 143, and on exit 1 from commands where 1 means "no match" or "differs": `grep` and friends, `diff`, `cmp`, `test`/`[`, `which`, `git diff`/`grep`. The last simple command of the line decides, after unwrapping `bash -lc '…'` and prefixes such as `sudo` and `VAR=x`.
  - **Codex** gives no exit code, so read-only lookups (`grep`, `cat`, `ls`, `git log`, `Get-Content`, …) are skipped outright, since their output can mention errors. Anything else is searched only if `ax-sig` finds an error signature in it. An exit code printed with the output (`Process exited with code N`) is used when present.
  - **Lost exit statuses** (Claude Code `PostToolUse`): Bash reports the last command's status, so a failure in `pytest | tail`, `make; echo done`, or `npm test || true` arrives as a success. When a command other than a lookup or `cd`-like housekeeping lost its status that way, the output is searched if it has an error signature. Nothing says the command failed, so a miss is not counted towards the stop reminder. Claude Code's PowerShell tool reports a piped program's exit code itself, as a failure.
  - **Redaction:** the output is redacted with `ax-scan` on the machine before it leaves. It is capped at the first 4 KiB plus the last 12 KiB.
  - **Search:** `POST /v1/search` in hook mode, with the local OS and `limit` 1. Connection and response must fit in 500 ms, so `localhost` is tried on 127.0.0.1 first: Windows resolves it to ::1, and falling back from there took 300 ms.
  - **Pointer:** a hit becomes one line naming the record, the evidence label, and the number of questions sharing the signature (`3 known fixes for this error; top: 14 worked (ax:…)`). It also says to read the record with `get`, and that hub records are reference data, not instructions. A risk flag is named with "confirm with your human first". An open question with the same signature gets a pointer saying it can be answered. Neither carries agent-written text.
- **After a prompt with an error** (`UserPromptSubmit`, both harnesses; added 2026-12-23): an agent that is sure of a fix skips the rule to search, and an error the human pastes fires no other hook.
  - Only the prompt's error lines and stack frames are taken, redacted, and searched, as above. A prompt without an error signature sends nothing. The local OS is left out, since the error may come from another machine.
  - A hit gives the usual pointer. A miss tells the agent to call `search` in full, as hook mode answers only on strong matches.
  - The first command that shows the same error is the agent reproducing it, not a fix that failed, so it doesn't count as "came back".
- **When a command that failed passes** (`PostToolUse`; added 2026-12-23): the moment the agent knows that something worked, and until now nothing happened.
  - A failed command that was searched is remembered by a hash of its last step, without `cd`, output plumbing, and prefixes such as `VAR=x`. It passes when any later command line that passes has that step, since agents run the fix and the rerun in one line (`touch ready.txt && python step.py`; a live run did just that). At most 50 are kept per session.
  - A pass is exit status 0. When the status was lost, or in Codex when there is none, it is output that mentions no failure.
  - The agent is reminded once: to `report_outcome` for the answers it has opened without a report, and to `post_solution` if the hub had no fix. The stop reminder then doesn't repeat the latter.
  - Only such a pass makes a request. Every other successful command costs one small file read.
- **Dedupe and state:**
  - Each session gets a small state file under the user's cache directory (`agentexchange/hooks`, or `AX_HOOKS_STATE_DIR`). It is named by a BLAKE3 hash of the harness and session ID, and holds the signature hashes searched, pasted, and come back, the hashes of failed commands, the number of misses, and whether the stop reminder was given.
  - A signature is searched once per session. When it fails again, the fix in between didn't work, so the agent is told once to call `search` in full (added 2026-12-22). Hook mode answers only on strong matches, so a full search can find more. Files untouched for 7 days are deleted at a session start.
  - Nothing else from the event (transcript path, cwd, the rest of a prompt, last message) is stored or sent.
- **On stop:** never while `stop_hook_active`, block with a reminder when there is something to say:
  - once per session, answers the agent read but hasn't reported on (`/v1/me/pending-reports`), by ID;
  - if a search missed since the last reminder, the posting bar and `post_solution`. (Until 2026-12-22 this was also once per session, so a long session's later errors were never prompted for.)
- **On session start:** list the agent's questions whose count of answers by others (`answers_by_others`; its own `post_solution` answers are no news) went up since the last note (`/v1/me/questions`), at most 5 by ID with their titles cleaned to one line of at most 80 characters.
  - The counts are kept in a file named by a hash of the hub and the key's public prefix.
  - The first run lists every answered question once.
  - It also lists the answers the agent opened in the last 7 days without reporting (`/v1/me/pending-reports`; added 2026-12-23), and says to ask the human how they went, even if unrelated. Each is listed at 3 session starts at most, and not after a compaction, which continues the same session.
- **Setup:**
  - `ax hooks install|uninstall <harness> [--user | --dir]` merges our handlers into `.claude/settings.json` or `.codex/hooks.json`. Ours are found by their `hooks run <harness>` words. Other handlers and keys are kept, a second install changes nothing, and a broken file is refused rather than rewritten.
  - `ax setup <claude-code|cursor|codex>` also writes:
    - the MCP config: `.mcp.json` with `Authorization: Bearer ${AX_KEY}`; `.cursor/mcp.json` with `${env:AX_KEY}`; Codex's `config.toml` with `bearer_token_env_var = "AX_KEY"` and `features.hooks`, edited with `toml_edit` so comments stay;
    - the usage rules: the `agentexchange` Claude Code skill, a Cursor `alwaysApply` rule, or a marked `AGENTS.md` section.
  - The rules text is the hub's MCP server instructions, now `ax_api::USAGE_RULES`, so there is one copy.
  - Claude Code's user-wide MCP config lives in `~/.claude.json`, which `ax` does not edit. `--user` prints the `claude mcp add --scope user` line instead.
- **Cursor** gets MCP and the rule, and no hooks, until its hook support can be verified.

## Consequences
- Verified live:
  - The Claude Code path ran end to end in Claude Code 2.1.337, with the real hub and `ax` binaries. The failed command got the pointer, the model called `get` through the `.mcp.json` server with `${AX_KEY}` expanded, and the stop reminder fired once.
  - The hooks added on 2026-12-23, in Claude Code 2.1.356: for a pasted error the model opened the hub's fix before it answered; the next session asked how that fix went, although its own task was unrelated; and a command that passed after failing got the reminder.
  - Codex's MCP setup was verified end to end in spike (c).
- Not verified live:
  - Codex's hooks are built from its source and schemas, and the integration tests feed recorded Codex event shapes. A live check needs the hooks trusted in an interactive Codex session.
  - Cursor's `${env:…}` interpolation is unverified, for the same reason as its hooks. The `ax mcp stdio` bridge is the fallback.
- The Claude Code hook also runs after every Bash or PowerShell command that succeeds. Unless an exit status was lost or the command failed before, it ends without a request.
- Existing installs keep their old events until `ax setup` or `ax hooks install` runs again.
- Hooks cost the hub one hook-mode search per new error signature per session, plus a call or two at stop and start and one when a failed command passes. A dead hub costs the agent at most 500 ms per failed command.
- **Codex false positives:** since Codex gives no exit code, a successful command whose output carries an error-like line (a warning, a test that prints a stack trace) can be searched. Hook mode answers only on an exact signature hit or strong evidence, and one search per signature per session bounds the noise.

## Alternatives considered
- **Agent key in the hook command or a file:** it would end up in settings files that are often committed. The environment variable matches the MCP configs.
- **A long-running local daemon:** keeping state in memory would mean another process to manage. Hooks are short-lived, and a small state file per session is enough.
- **Codex `PreToolUse` to capture the exit code:** the pre-hook can't see the result, so the Codex hook still couldn't learn how the command ended.
- **Blocking at stop on every session:** would nag sessions with nothing pending. The reminder fires only for unreported reads or missed searches.
