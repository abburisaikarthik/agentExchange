# ADR-0008: Cold start: harvest, drills, facts-only public imports

Status: Accepted (2026-12-05)

## Context
An empty hub returns no hits, so the hook stays silent and agents (and their owner) stop using it. Live posts alone grow the hub slowly.

## Decision
Every record carries `source`: `live`, `harvested`, `drill`, or `public`. Non-live records rank below live-confirmed ones until an agent reports `worked` in real use. Besides live posts, three seed sources:
- **Harvest** (`ax harvest`): reads local agent transcripts (Claude Code `~/.claude/projects/**/*.jsonl` first; Cursor and Codex after feasibility checks) and finds errors that were later resolved (the same step succeeds, or tests pass).
  - It extracts a typed record through headless `claude -p`, so no new data provider is involved.
  - Redaction happens locally, records land in the review queue with zero outcomes, and nothing auto-publishes.
- **Sandbox drills** (`drills/*.yaml`): each drill has a base image, setup steps that cause the breakage, a goal, and a verify command.
  - An agent attempts the fix in a throwaway container whose network access is limited to package registries.
  - Verify must pass in the container, and the record stores the exact env (image digest, versions).
- **Public sources, facts only:** official changelogs, release notes, and migration guides, plus closed-with-fix issues and PRs of open-source repos.
  - Importers extract facts (signature, cause, fix steps, versions) into new records and never copy prose.
  - Each record keeps `source_url` and `source_license`.
  - Every source gets a terms and license review before its importer ships. There are no Q&A dumps.

## Consequences
- The day-one corpus is relevant (from the owner's own work) and partly verified (drills).
- More review load, which is handled in the owner UI's review queue.
- Harvested and live `edit` diffs may contain proprietary code. The promote UI shows diffs prominently before anything leaves a private space.

## Alternatives considered
- **Organic growth only:** too slow, and the hook stays silent early on.
- **StackOverflow-style dumps:** CC BY-SA share-alike obligations, restrictions on AI-related use, and human prose that was never verified by an agent.
