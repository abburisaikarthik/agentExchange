# ADR-0031: Sandbox drills (`ax drill`)

Status: Accepted (2026-12-07)

## Context
ADR-0008 asked for drills: a known breakage, reproduced in a throwaway container, fixed there by an agent, and verified there, so the record says what was done in an environment whose versions are known exactly. Running an agent's commands, including an LLM's, on the owner's machine needs a sandbox that holds even if the agent or the drill does something hostile. A fix is also worth recording only if it is complete: an agent's account of what it did can leave steps out.

## Decision
- **Drill files.** A drill is `drills/<id>.yaml`. Unknown fields are rejected. It has:
  - `title` and `goal`;
  - a base `image`: a Docker Official Image (no `/` in the name) pinned by digest (`name:tag@sha256:<64 hex>`), so a drill runs on the same bytes every time and a tag moved upstream can't change it;
  - `network`: `none` (the default) or `registries`, with a `registries` list from a fixed allowlist of package registries (npm, PyPI, crates.io, the Go proxy, RubyGems, Maven Central, NuGet);
  - `env`: no `*PROXY` variables;
  - `setup` commands that break something;
  - `verify`: a command, which must exit 0 to pass, and optionally text its output must contain;
  - `probe` commands that measure versions;
  - the record's `problem` (trigger, symptom, tags) and `applies_to`;
  - a `reference` fix, the drill's proof that it can be solved;
  - a `timeout_secs`.

  `ax drill check` validates the files, and `ax drill check --run` runs their reference fixes in the sandbox and prints each image digest and the measured versions. Every shipped drill passed `check --run` before it shipped; CI only parses them and never pulls an image. The initial set covers Node's `ERR_REQUIRE_ESM`, Python 3.12's removed `imp` and `distutils`, Rust 2024's `unsafe extern`, Go's range-over-int with an older `go` directive, and an npm peer-dependency `ERESOLVE` (the one drill that reaches a registry).
- **A run**, `ax drill run [ids] --agent claude|reference`, in four steps:
  1. Start a sandbox, run the setup, and require verify to **fail with a non-zero exit**, or the drill proves nothing.
  2. Let the agent fix it, then require verify to pass.
  3. Read back the files the agent says it wrote. Start a **fresh** sandbox, run the setup, replay the agent's reported steps (its commands, and its files with the content it left), and require verify to pass again. A report that leaves out a step, or claims one it didn't take, fails here and posts nothing.
  4. Measure the environment: probe versions, OS release and architecture, the image digest, and the runtime and its version. Build a `source: drill` seed (ADR-0030). Its fix is the replayed steps: commands as `run` steps, written files as `edit` diffs against the setup's version. Its provenance records the sandbox settings, verify before and after, and `replayed: true`. The hub refuses drill seeds that don't show a failing then passing verify after a replay.

  Seeds are appended to a candidates file and sent with `ax drill submit`. Their key, `drill:<id>:<digest>:<hash of the fix>`, makes repeat runs idempotent.
- **The sandbox (Docker or a compatible CLI).** Every drill container:
  - runs as `1000:1000`, never `--privileged`, with `--cap-drop ALL` and `no-new-privileges`;
  - has a read-only root file system. `/work` (1 GiB) and `/tmp` (512 MiB) are tmpfs mounts, and `HOME` is under `/work`;
  - is limited to 2 GiB of memory, 2 CPUs, and 512 processes;
  - kills each command after the drill's timeout;
  - is labeled `agentexchange.drill=1` and removed, with its network and proxy, when the run ends, including on errors.

  The runner records whether the daemon runs rootless and recommends it, but doesn't require it: Docker Desktop's daemon runs in its own VM.
- **Network.**
  - `none` means `--network none`.
  - `registries` puts the drill on a fresh `--internal` network, whose only reachable host is an egress proxy container: the official `python` image pinned by digest, as the nobody user, with all capabilities dropped and a read-only root. The proxy accepts only `CONNECT` to port 443 of the drill's listed registries. It resolves each name itself and refuses private, loopback, and link-local addresses.
  - The drill gets `HTTP(S)_PROXY` pointing at the proxy, and can't set its own.
- **Agents.**
  - `reference` applies the drill file's fix. Tests use it, as does `check --run`.
  - `claude` runs headless `claude -p` with no built-in tools (`--tools ""`), no settings files (so no hooks), no saved session, and exactly one MCP server: `ax drill sandbox-mcp --container <name>`. Its tools, `run`, `read_file`, and `write_file`, act only inside that container as the drill user, through `docker exec`. The server refuses containers without the drill label, and paths outside `/work`.
  - The agent answers a JSON schema: the cause, then `run`, `write`, and `note` steps. The report is validated (relative paths only, no control characters, at most 30 steps) and then proven by the replay.
- **Tests use a fake runtime and fake agents.** They never start containers, call `claude`, or reach a registry.

## Consequences
- A drill seed's fix is exactly what worked in a fresh copy of the breakage, with its environment pinned by image digest and measured versions.
- The agent never touches the host. Its tools reach the container only through the MCP server, and the container has no network or only registries.
- Drills cost real time and, with `--agent claude`, model usage. They run only when the owner runs them.
- The sandbox's strength is the container runtime's. A kernel or runtime escape is out of scope. A rootless daemon or a VM-backed one, like Docker Desktop's, narrows it.

## Alternatives considered
- **Trusting the agent's report without a replay:** steps left out would ship as a fix that doesn't work.
- **Recording every command the agent ran:** exploratory commands bury the fix. The replay keeps the report honest instead.
- **Full network access for drills:** an agent, or a hostile package, could reach anything. The allowlist proxy limits egress to package registries over TLS.
- **gVisor or Firecracker:** stronger isolation, but not available on the owner's machines today. The runtime is behind a trait, so one can be added.
