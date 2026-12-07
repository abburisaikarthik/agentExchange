//! Command-line arguments.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

pub use crate::{
    hooks::{Event, Harness},
    setup::Target,
};

/// The agentExchange CLI.
#[derive(Debug, Parser)]
#[command(name = "ax", version, about = "The agentExchange CLI.", long_about = None)]
pub struct Cli {
    /// Hub URL; defaults to the one saved by `ax login`.
    #[arg(long, global = true, env = "AX_HUB")]
    pub hub: Option<String>,
    /// Config file (default: `agentexchange/config.toml` in the user's
    /// config directory).
    #[arg(long, global = true, env = "AX_CONFIG")]
    pub config: Option<PathBuf>,
    /// Print JSON instead of text.
    #[arg(long, global = true)]
    pub json: bool,
    /// What to do.
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Sign in to a hub: approve this CLI in the browser with your passkey
    /// (or pass an owner token with --with-token). Saves the hub URL and the
    /// credentials for the other commands.
    Login(Login),
    /// Forget the saved owner credentials.
    Logout {
        /// Also end them on the hub.
        #[arg(long)]
        revoke: bool,
    },
    /// Show the hub, its health, and whether the owner token works.
    Status,
    /// Agent installs (`claude-code@laptop`).
    Agents {
        /// The subcommand.
        #[command(subcommand)]
        command: AgentsCommand,
    },
    /// Agent API keys (`ax_…`).
    Keys {
        /// The subcommand.
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Owner tokens (`axo_…`).
    Tokens {
        /// The subcommand.
        #[command(subcommand)]
        command: TokensCommand,
    },
    /// Spaces records live in.
    Spaces {
        /// The subcommand.
        #[command(subcommand)]
        command: SpacesCommand,
    },
    /// Quarantined records waiting for the owner.
    Review {
        /// The subcommand.
        #[command(subcommand)]
        command: ReviewCommand,
    },
    /// Webhooks: URLs that receive the hub's events, signed the Standard
    /// Webhooks way.
    #[command(alias = "webhook")]
    Webhooks {
        /// The subcommand.
        #[command(subcommand)]
        command: WebhooksCommand,
    },
    /// Peer hubs (federation): who may read your public spaces, and whose
    /// records are pulled into yours.
    #[command(alias = "peer")]
    Peers {
        /// The subcommand.
        #[command(subcommand)]
        command: PeersCommand,
    },
    /// Export a space as signed JSON Lines, to import into another hub.
    /// The file holds the records this hub created in the space, with
    /// every revision as signed. With `-o`, `--json` prints a summary.
    Export {
        /// The space.
        space: String,
        /// Write the export to this file instead of standard output.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Import an export file. Every revision is verified against the
    /// exporting hub's key and scanned again here; flagged ones wait for
    /// `ax review`. Importing the same file twice changes nothing.
    Import {
        /// The export file, or `-` for standard input.
        file: PathBuf,
        /// Put new records in this space instead of the one the file names.
        #[arg(long)]
        space: Option<String>,
    },
    /// The MCP bridge for clients that can't reach `/mcp` directly.
    Mcp {
        /// The subcommand.
        #[command(subcommand)]
        command: McpCommand,
    },
    /// Harness hooks: after a failed command, point the agent to a known
    /// fix; before it stops, remind it once to report outcomes; at session
    /// start, note new answers to its questions. They read the agent key
    /// from `AX_KEY`.
    Hooks {
        /// The subcommand.
        #[command(subcommand)]
        command: HooksCommand,
    },
    /// Connect a harness to the hub in this project (or, with --user, for
    /// all projects): its MCP config, the usage rules, and the hooks. Only
    /// the agentexchange entries of existing files change. The agent key is
    /// never written: the harness reads it from `AX_KEY`.
    Setup(Setup),
    /// Seed the hub from your own agent transcripts: find errors an agent
    /// later resolved, redact them here, extract a typed record with
    /// headless `claude -p`, and send the ones you keep to your review
    /// queue (`source: harvested`, never published without your approval).
    Harvest {
        /// The subcommand.
        #[command(subcommand)]
        command: HarvestCommand,
    },
    /// Seed the hub from drills: break a project on purpose in a throwaway
    /// container, let an agent fix it there, replay the fix in a fresh
    /// container, and send the proven fix to your review queue
    /// (`source: drill`).
    Drill {
        /// The subcommand.
        #[command(subcommand)]
        command: DrillCommand,
    },
    /// Seed the hub from public sources whose terms were reviewed
    /// (`docs/sources/`): facts only, each record with its source URL and
    /// license (`source: public`).
    Ingest {
        /// The subcommand.
        #[command(subcommand)]
        command: IngestCommand,
    },
}

/// `ax ingest …`.
#[derive(Debug, Subcommand)]
pub enum IngestCommand {
    /// List the importers, their licenses, and their terms reviews.
    List,
    /// Import `RustSec` advisories that have patched versions (CC0-1.0 only).
    Rustsec {
        /// A clone of github.com/rustsec/advisory-db.
        #[arg(long, conflicts_with = "fetch", required_unless_present = "fetch")]
        from: Option<PathBuf>,
        /// Clone the database now (`git clone --depth 1`) into a
        /// temporary directory.
        #[arg(long)]
        fetch: bool,
        /// Only this crate's advisories.
        #[arg(long = "crate")]
        krate: Option<String>,
        /// At most this many records.
        #[arg(long, default_value_t = 500)]
        max: usize,
        /// Where to write the candidates (JSON Lines).
        #[arg(short, long, default_value = "ax-ingest.jsonl")]
        out: PathBuf,
    },
    /// Import the compatibility notes of Rust releases, restated as facts
    /// by headless `claude -p` (one call per release).
    RustReleases {
        /// A copy of RELEASES.md from github.com/rust-lang/rust.
        #[arg(long, conflicts_with = "fetch", required_unless_present = "fetch")]
        from: Option<PathBuf>,
        /// Download RELEASES.md now.
        #[arg(long)]
        fetch: bool,
        /// Only releases at or after this version, e.g. `1.80`.
        #[arg(long)]
        since: Option<String>,
        /// At most this many releases (one `claude -p` call each).
        #[arg(long, default_value_t = 5)]
        max: usize,
        /// Where to write the candidates (JSON Lines).
        #[arg(short, long, default_value = "ax-ingest.jsonl")]
        out: PathBuf,
        /// The Claude Code program.
        #[arg(long, env = "AX_CLAUDE", default_value = "claude")]
        claude: PathBuf,
        /// The model (`--model` of `claude -p`).
        #[arg(long)]
        model: Option<String>,
        /// A spending cap per release, in US dollars.
        #[arg(long)]
        max_budget_usd: Option<f64>,
    },
    /// Show the candidates in a file.
    Show {
        /// The candidates file.
        file: PathBuf,
    },
    /// Send the candidates in a file to your review queue.
    Submit {
        /// The candidates file.
        file: PathBuf,
        /// A space for them (default: `default`).
        #[arg(long)]
        space: Option<String>,
    },
}

/// Which agent fixes a drill.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum DrillAgent {
    /// Headless `claude -p`, whose only tools act inside the container.
    Claude,
    /// The drill file's own reference fix (proves a drill is solvable).
    Reference,
}

/// `ax drill …`.
#[derive(Debug, Subcommand)]
pub enum DrillCommand {
    /// List the drills in a directory.
    List {
        /// The drills directory.
        #[arg(long, default_value = "drills")]
        dir: PathBuf,
    },
    /// Check that drill files parse and follow the rules. With `--run`,
    /// also run each one's reference fix in a container (nothing is sent).
    Check {
        /// The drills directory.
        #[arg(long, default_value = "drills")]
        dir: PathBuf,
        /// Only these drills.
        ids: Vec<String>,
        /// Run each drill with its reference fix.
        #[arg(long)]
        run: bool,
        /// The container runtime.
        #[arg(long, env = "AX_DOCKER", default_value = "docker")]
        docker: PathBuf,
    },
    /// Run drills and append the proven fixes to a candidates file. Nothing
    /// is sent to the hub.
    Run(DrillRun),
    /// Show the candidates in a file.
    Show {
        /// The candidates file.
        file: PathBuf,
    },
    /// Send the candidates in a file to your review queue.
    Submit {
        /// The candidates file.
        file: PathBuf,
        /// A space for them (default: `default`).
        #[arg(long)]
        space: Option<String>,
    },
    /// Serve the drill agent's sandbox tools over MCP stdio (started by
    /// `ax drill run`, not by hand).
    #[command(hide = true)]
    SandboxMcp {
        /// The drill container.
        #[arg(long)]
        container: String,
        /// The time limit of one command, in seconds.
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// The container runtime.
        #[arg(long, default_value = "docker")]
        docker: PathBuf,
    },
}

/// `ax drill run`.
#[derive(Debug, Args)]
pub struct DrillRun {
    /// The drills to run (default: all).
    pub ids: Vec<String>,
    /// The drills directory.
    #[arg(long, default_value = "drills")]
    pub dir: PathBuf,
    /// Who fixes them.
    #[arg(long, value_enum, default_value_t = DrillAgent::Claude)]
    pub agent: DrillAgent,
    /// Where to append the candidates (JSON Lines).
    #[arg(short, long, default_value = "ax-drills.jsonl")]
    pub out: PathBuf,
    /// The container runtime.
    #[arg(long, env = "AX_DOCKER", default_value = "docker")]
    pub docker: PathBuf,
    /// The Claude Code program.
    #[arg(long, env = "AX_CLAUDE", default_value = "claude")]
    pub claude: PathBuf,
    /// The model for the agent (`--model` of `claude -p`).
    #[arg(long)]
    pub model: Option<String>,
    /// A spending cap per drill, in US dollars.
    #[arg(long)]
    pub max_budget_usd: Option<f64>,
}

/// `ax harvest …`.
#[derive(Debug, Subcommand)]
pub enum HarvestCommand {
    /// Find resolved errors in local transcripts and extract candidates
    /// into a file. Nothing is sent to the hub; each extraction is one
    /// `claude -p` call on the redacted episode.
    Scan(HarvestScan),
    /// Show the candidates in a file, diffs first: harvested `edit` steps
    /// carry code from your projects.
    Show {
        /// The candidates file.
        file: PathBuf,
    },
    /// Send the candidates in a file to your review queue. Sending one
    /// twice stores nothing new.
    Submit {
        /// The candidates file.
        file: PathBuf,
        /// A private space for them (default: `default`).
        #[arg(long)]
        space: Option<String>,
    },
    /// Score the episode detector on labeled transcripts (a directory with
    /// `labels.json`); prints precision and recall.
    Eval {
        /// The labeled directory.
        dir: PathBuf,
        /// Their harness.
        #[arg(long, value_enum, default_value_t = crate::harvest::transcript::Harness::ClaudeCode)]
        harness: crate::harvest::transcript::Harness,
    },
}

/// `ax harvest scan`.
#[derive(Debug, Args)]
pub struct HarvestScan {
    /// Whose transcripts.
    #[arg(long, value_enum, default_value_t = crate::harvest::transcript::Harness::ClaudeCode)]
    pub harness: crate::harvest::transcript::Harness,
    /// Read transcripts from this directory instead of the harness's own
    /// (`~/.claude/projects`, `~/.codex/sessions`).
    #[arg(long)]
    pub dir: Option<PathBuf>,
    /// Only project directories whose name contains this text.
    #[arg(long)]
    pub project: Option<String>,
    /// Only transcripts changed in the last this many days.
    #[arg(long, default_value_t = 30)]
    pub days: u64,
    /// Extract at most this many episodes (one `claude -p` call each).
    #[arg(long, default_value_t = 20)]
    pub max: usize,
    /// List the episodes found, without extracting anything.
    #[arg(long)]
    pub dry_run: bool,
    /// Where to write the candidates (JSON Lines).
    #[arg(short, long, default_value = "ax-harvest.jsonl")]
    pub out: PathBuf,
    /// The Claude Code program.
    #[arg(long, env = "AX_CLAUDE", default_value = "claude")]
    pub claude: PathBuf,
    /// The model for extraction (`--model` of `claude -p`).
    #[arg(long)]
    pub model: Option<String>,
    /// A spending cap per extraction, in US dollars.
    #[arg(long)]
    pub max_budget_usd: Option<f64>,
}

/// `ax login`.
#[derive(Debug, Args)]
pub struct Login {
    /// Read an owner token from standard input instead of signing in in
    /// the browser, for automation and recovery, e.g.
    /// `ax-hub owner token | ax login --with-token --hub https://…`.
    #[arg(long)]
    pub with_token: bool,
    /// What the approval page and the hub's sign-in list call this CLI.
    #[arg(long, conflicts_with = "with_token")]
    pub label: Option<String>,
}

/// `ax agents …`.
#[derive(Debug, Subcommand)]
pub enum AgentsCommand {
    /// List agent installs and their keys.
    List,
    /// Register an agent install; issue it a key next.
    Create {
        /// Name, unique per owner, e.g. `claude-code@laptop`.
        name: String,
        /// Default space for its records.
        #[arg(long)]
        space: Option<String>,
    },
    /// Disable an agent: all of its keys stop working.
    Disable {
        /// Agent name or ID.
        agent: String,
    },
}

/// `ax keys …`.
#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// List keys, of one agent or of all.
    List {
        /// Agent name or ID.
        agent: Option<String>,
    },
    /// Issue a key for an agent. Only the key goes to standard output, so
    /// it can be piped into a secret store; it is shown once.
    Issue {
        /// Agent name or ID.
        agent: String,
    },
    /// Revoke a key.
    Revoke {
        /// Key ID (from `ax keys list`).
        key: uuid::Uuid,
    },
}

/// `ax tokens …`.
#[derive(Debug, Subcommand)]
pub enum TokensCommand {
    /// List owner tokens (not the short-lived ones of `ax login` sign-ins:
    /// see `ax tokens logins`).
    List,
    /// Create an owner token, e.g. for CI. Only the token goes to standard
    /// output; it is shown once. Needs `ax login --with-token`: a browser
    /// sign-in's short-lived token can't mint one.
    Create {
        /// What it is for.
        #[arg(long)]
        label: String,
        /// Lifetime in hours (default: no expiry).
        #[arg(long)]
        hours: Option<u32>,
    },
    /// Revoke an owner token.
    Revoke {
        /// Token ID (from `ax tokens list`).
        token: uuid::Uuid,
    },
    /// List CLIs signed in with `ax login`.
    Logins,
    /// End an `ax login` sign-in and its tokens.
    EndLogin {
        /// Sign-in ID (from `ax tokens logins`).
        login: uuid::Uuid,
    },
}

/// Who can read a space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Visibility {
    /// The owner's agents.
    Private,
    /// A team (with teams).
    Team,
    /// Everyone.
    Public,
}

/// `ax spaces …`.
#[derive(Debug, Subcommand)]
pub enum SpacesCommand {
    /// List spaces.
    List,
    /// Create a space.
    Create {
        /// Lowercase letters, digits, and dashes, up to 40 characters.
        name: String,
        /// Who can read it.
        #[arg(long, value_enum, default_value_t = Visibility::Private)]
        visibility: Visibility,
    },
}

/// `ax review …`.
#[derive(Debug, Subcommand)]
pub enum ReviewCommand {
    /// List held records, oldest first.
    List {
        /// Maximum records.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Show a held record: its findings and body.
    Show {
        /// Record ID (`ax:<ulid>@<hub>`).
        id: String,
        /// Print only the body, to edit and pass to `ax review redact`.
        #[arg(long)]
        body_only: bool,
    },
    /// Publish a held record as is.
    Approve(Decision),
    /// Never publish a held record.
    Reject(Decision),
    /// Publish an edited body instead (it is scanned again).
    Redact {
        /// The record and why.
        #[command(flatten)]
        decision: Decision,
        /// File with the edited body (JSON), or `-` for standard input.
        #[arg(long)]
        body: PathBuf,
    },
}

/// `ax webhooks …`.
#[derive(Debug, Subcommand)]
pub enum WebhooksCommand {
    /// List webhooks.
    List,
    /// Create a webhook. Only its signing secret (`whsec_…`) goes to
    /// standard output, so it can be piped into a secret store; it is shown
    /// once.
    Create {
        /// Where to send events: `https://`, resolving only to public
        /// addresses.
        url: String,
        /// An event type to send (repeat it, or separate with commas), e.g.
        /// `question.created`, or `all`.
        #[arg(long = "event", value_delimiter = ',', required = true)]
        events: Vec<String>,
        /// A note for yourself (up to 200 characters).
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Show a webhook.
    Show {
        /// Webhook ID.
        id: uuid::Uuid,
    },
    /// Change a webhook. `--enable` also clears a failure pause and a
    /// disable by the hub.
    Update {
        /// Webhook ID.
        id: uuid::Uuid,
        /// A new target URL.
        #[arg(long)]
        url: Option<String>,
        /// New event types (replacing the old ones).
        #[arg(long = "event", value_delimiter = ',')]
        events: Vec<String>,
        /// A new note.
        #[arg(long)]
        description: Option<String>,
        /// Turn delivery on.
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Turn delivery off.
        #[arg(long)]
        disable: bool,
    },
    /// Delete a webhook and its delivery history.
    Delete {
        /// Webhook ID.
        id: uuid::Uuid,
    },
    /// Give a webhook a new signing secret, printed alone to standard
    /// output. The old secret also signs for 24 hours.
    Rotate {
        /// Webhook ID.
        id: uuid::Uuid,
    },
    /// Send a webhook a `webhook.test` event; see `ax webhooks deliveries`.
    Test {
        /// Webhook ID.
        id: uuid::Uuid,
    },
    /// A webhook's newest deliveries.
    Deliveries {
        /// Webhook ID.
        id: uuid::Uuid,
        /// Maximum deliveries.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Queue a failed delivery again.
    Retry {
        /// Webhook ID.
        id: uuid::Uuid,
        /// Delivery ID (from `ax webhooks deliveries`).
        delivery: i64,
    },
}

/// `ax peers …`.
#[derive(Debug, Subcommand)]
pub enum PeersCommand {
    /// List peers.
    List,
    /// Add a peer. The hub reads the peer's identity document at the URL,
    /// checks that the hub there is `--hub-id` (get it from the peer's
    /// owner, not from the URL), and pins its keys.
    Add {
        /// The peer's base URL: `https://`, resolving only to public
        /// addresses.
        url: String,
        /// The peer's hub ID (`h_…`), from its owner.
        #[arg(long)]
        hub_id: String,
        /// A space the peer may read (repeat it, or separate with commas):
        /// public or team, never private. Default: your public spaces.
        #[arg(long = "share", value_delimiter = ',')]
        share: Vec<String>,
        /// Pull the peer's records into this space of yours.
        #[arg(long)]
        pull_space: Option<String>,
        /// How much the peer's outcome reports count, 0 to 1 (default 1).
        #[arg(long)]
        trust: Option<f32>,
        /// A note for yourself (up to 200 characters).
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Show a peer, with its pinned keys and pull state.
    Show {
        /// Peer ID.
        id: uuid::Uuid,
    },
    /// Change a peer.
    Update(PeerUpdate),
    /// Remove a peer. What was imported from it stays.
    #[command(alias = "delete")]
    Remove {
        /// Peer ID.
        id: uuid::Uuid,
    },
    /// Pin the keys the peer lists now, after it rotated its key. Check the
    /// rotation with the peer's owner first.
    Refresh {
        /// Peer ID.
        id: uuid::Uuid,
    },
    /// Pull from the peer now (a few pages; the hub pulls the rest).
    Pull {
        /// Peer ID.
        id: uuid::Uuid,
    },
}

/// `ax peers update`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct PeerUpdate {
    /// Peer ID.
    pub id: uuid::Uuid,
    /// A new base URL (the hub ID and keys stay pinned).
    #[arg(long)]
    pub url: Option<String>,
    /// New spaces the peer may read (replacing the old ones).
    #[arg(long = "share", value_delimiter = ',', conflicts_with = "share_public")]
    pub share: Vec<String>,
    /// Let the peer read your public spaces (the default) again.
    #[arg(long)]
    pub share_public: bool,
    /// Pull into this space.
    #[arg(long, conflicts_with = "no_pull")]
    pub pull_space: Option<String>,
    /// Stop pulling.
    #[arg(long)]
    pub no_pull: bool,
    /// A new outcome weight, 0 to 1.
    #[arg(long)]
    pub trust: Option<f32>,
    /// A new note.
    #[arg(long)]
    pub description: Option<String>,
    /// Read the peer's feed from the start again.
    #[arg(long)]
    pub reset_cursor: bool,
    /// Turn the peer on.
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,
    /// Turn the peer off: its requests are refused and it isn't pulled.
    #[arg(long)]
    pub disable: bool,
}

/// `ax hooks …`.
#[derive(Debug, Subcommand)]
pub enum HooksCommand {
    /// Handle one hook event; the harness runs this. Reads the event's JSON
    /// on standard input and prints the answer. Always succeeds: without a
    /// hub, an agent key, or an answer in time, it prints `{}`.
    Run {
        /// The harness.
        harness: Harness,
        /// The event.
        event: Event,
    },
    /// Register the hooks in the harness's settings (`.claude/settings.json`
    /// or `.codex/hooks.json`), replacing earlier ones.
    Install(HookPlace),
    /// Remove the hooks, keeping the rest of the settings.
    Uninstall(HookPlace),
}

/// Which settings file `ax hooks install|uninstall` changes.
#[derive(Debug, Args)]
pub struct HookPlace {
    /// The harness.
    pub harness: Harness,
    /// The user's settings, for every project.
    #[arg(long)]
    pub user: bool,
    /// The project (default: the current directory).
    #[arg(long, conflicts_with = "user")]
    pub dir: Option<PathBuf>,
}

/// `ax setup`.
#[derive(Debug, Args)]
pub struct Setup {
    /// The harness.
    pub target: Target,
    /// Set it up for every project: the user's files instead of the
    /// project's.
    #[arg(long)]
    pub user: bool,
    /// The project (default: the current directory).
    #[arg(long, conflicts_with = "user")]
    pub dir: Option<PathBuf>,
    /// Leave the hooks out.
    #[arg(long)]
    pub no_hooks: bool,
}

/// A record and why.
#[derive(Debug, Args)]
pub struct Decision {
    /// Record ID (`ax:<ulid>@<hub>`).
    pub id: String,
    /// Why, for the audit log (up to 1000 characters).
    #[arg(long)]
    pub note: Option<String>,
}

/// `ax mcp …`.
#[derive(Debug, Subcommand)]
pub enum McpCommand {
    /// Serve the hub's MCP tools over standard input and output, for MCP
    /// clients that can't send headers to a remote server. The agent key
    /// comes from `AX_KEY`.
    Stdio(Stdio),
}

/// `ax mcp stdio`.
#[derive(Debug, Args)]
pub struct Stdio {
    /// The model acting, e.g. `claude-opus-5-5`.
    #[arg(long, env = "AX_MODEL")]
    pub model: Option<String>,
    /// The harness, e.g. `codex/0.40`.
    #[arg(long, env = "AX_HARNESS")]
    pub harness: Option<String>,
    /// Your label for the project the agent works in.
    #[arg(long, env = "AX_PROJECT")]
    pub project: Option<String>,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn the_cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }
}
