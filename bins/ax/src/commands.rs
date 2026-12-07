//! What each subcommand does.

use std::{
    io::{BufRead, Read as _, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ax_api::{
    AgentView, CreateAgent, CreateOwnerToken, CreatePeer, CreateSpace, CreateWebhook,
    DeliveryState, DeliveryView, DeviceRequest, DeviceTokens, ExportHeader, ImportSummary, KeyView,
    MAX_IMPORT_BYTES, MAX_IMPORT_LINE, PeerView, PullSummary, RequestContext, Review,
    ReviewRequest, UpdatePeer, UpdateWebhook, WebhookView, WebhookWithSecret, webhook::event,
};
use ax_client::Client;
use ax_schema::RecordId;
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    BoxError,
    cli::{
        AgentsCommand, Cli, Command, Decision, DrillAgent, DrillCommand, DrillRun, Event, Harness,
        HarvestCommand, HarvestScan, HookPlace, HooksCommand, IngestCommand, KeysCommand, Login,
        McpCommand, PeerUpdate, PeersCommand, ReviewCommand, Setup, SpacesCommand, Stdio, Target,
        TokensCommand, Visibility, WebhooksCommand,
    },
    cold,
    config::Config,
    harvest, hooks, mcp,
    output::{Table, clean, safe_json, safe_json_line},
    setup::{self, Change, Places},
};

/// Environment variable with an owner token; it overrides the saved one.
pub const OWNER_TOKEN_ENV: &str = "AX_OWNER_TOKEN";
/// Environment variable with the agent key for `ax mcp stdio` and the
/// hooks.
pub const AGENT_KEY_ENV: &str = "AX_KEY";
/// Environment variable with the project label hooks declare.
pub const PROJECT_ENV: &str = "AX_PROJECT";
/// Environment variable with the hooks' state directory.
pub const HOOKS_STATE_ENV: &str = "AX_HOOKS_STATE_DIR";

/// Where commands read and write.
pub struct Io<'a> {
    /// Standard input (tokens and bodies).
    pub stdin: &'a mut dyn BufRead,
    /// Standard output: results, and secrets shown once.
    pub out: &'a mut dyn Write,
    /// Standard error: progress and guidance.
    pub err: &'a mut dyn Write,
}

/// Settings resolved from flags, the environment, and the config file.
struct Ctx {
    hub: Option<String>,
    config_path: PathBuf,
    config: Config,
    owner_token: Option<String>,
    /// `owner_token` came from `AX_OWNER_TOKEN`.
    owner_token_from_env: bool,
    /// The hub the saved token belongs to, when it isn't the hub in effect
    /// (so the saved token isn't used).
    saved_for_other_hub: Option<String>,
    /// `owner_token` is the saved one (it fits the hub, and no variable
    /// overrides it).
    uses_saved: bool,
    agent_key: Option<String>,
    json: bool,
}

impl Ctx {
    fn hub(&self) -> Result<&str, BoxError> {
        self.hub
            .as_deref()
            .ok_or_else(|| "no hub: pass --hub, set AX_HUB, or run `ax login`".into())
    }

    fn owner(&self) -> Result<Client, BoxError> {
        let hub = self.hub()?;
        let Some(token) = self.owner_token.as_deref() else {
            return Err(match &self.saved_for_other_hub {
                Some(saved) => format!(
                    "not logged in to {hub}: the saved owner token is for {saved}; run \
                     `ax login --hub {hub}` or set AX_OWNER_TOKEN"
                )
                .into(),
                None => {
                    "not logged in: run `ax login` or set AX_OWNER_TOKEN to an owner token".into()
                }
            });
        };
        Ok(Client::new(hub)?.with_token(token)?)
    }
}

/// Run a parsed command line.
///
/// # Errors
/// Anything the command reports; the message is meant for the user.
pub async fn run(cli: Cli, io: &mut Io<'_>) -> Result<(), BoxError> {
    run_with_env(cli, io, &|name| std::env::var(name).ok()).await
}

/// [`run`], reading environment variables (`AX_OWNER_TOKEN`, `AX_KEY`)
/// through `env` instead of the process environment.
///
/// # Errors
/// Anything the command reports; the message is meant for the user.
pub async fn run_with_env(
    cli: Cli,
    io: &mut Io<'_>,
    env: &(dyn Fn(&str) -> Option<String> + Sync),
) -> Result<(), BoxError> {
    let env = |name: &str| env(name).and_then(|v: String| non_empty(&v));
    // A hook must answer even when the config is unreadable: it fails open.
    if let Command::Hooks {
        command: HooksCommand::Run { harness, event },
    } = cli.command
    {
        let hub = cli.hub.or_else(|| {
            let path = cli.config.or_else(|| Config::default_path().ok())?;
            Config::load(&path).ok()?.hub
        });
        let settings = hooks::Settings {
            hub,
            key: env(AGENT_KEY_ENV),
            project: env(PROJECT_ENV),
            state_dir: env(HOOKS_STATE_ENV).map(PathBuf::from),
        };
        hook_run(harness, event, &settings, io).await;
        return Ok(());
    }
    let config_path = match cli.config {
        Some(path) => path,
        None => Config::default_path()?,
    };
    let config = Config::load(&config_path)?;
    let hub = cli.hub.or_else(|| config.hub.clone());
    let env_owner_token = env(OWNER_TOKEN_ENV);
    let owner_token_from_env = env_owner_token.is_some();
    // The saved token belongs to the saved hub: never send it to another.
    let saved_token = config.owner_token.as_deref().and_then(non_empty);
    let saved_hub = config.hub.as_deref().unwrap_or("an unknown hub");
    let saved_fits = hub
        .as_deref()
        .zip(config.hub.as_deref())
        .is_some_and(|(hub, saved)| same_hub(hub, saved));
    let saved_for_other_hub = (saved_token.is_some() && !saved_fits).then(|| saved_hub.to_owned());
    let uses_saved = !owner_token_from_env && saved_fits && saved_token.is_some();
    let owner_token = env_owner_token.or_else(|| saved_token.filter(|_| saved_fits));
    let mut ctx = Ctx {
        hub,
        config_path,
        config,
        owner_token,
        owner_token_from_env,
        saved_for_other_hub,
        uses_saved,
        agent_key: env(AGENT_KEY_ENV),
        json: cli.json,
    };
    if !matches!(
        cli.command,
        Command::Login(_)
            | Command::Logout { .. }
            | Command::Mcp { .. }
            | Command::Hooks { .. }
            | Command::Setup(_)
            | Command::Drill {
                command: DrillCommand::SandboxMcp { .. }
                    | DrillCommand::List { .. }
                    | DrillCommand::Check { .. }
                    | DrillCommand::Show { .. }
            }
            | Command::Ingest {
                command: IngestCommand::List
                    | IngestCommand::Show { .. }
                    | IngestCommand::Rustsec { .. }
                    | IngestCommand::RustReleases { .. }
            }
    ) {
        refresh_if_due(&mut ctx, io).await?;
    }
    match cli.command {
        Command::Login(login) => self::login(ctx, &login, io).await,
        Command::Logout { revoke } => logout(ctx, revoke, io).await,
        Command::Status => status(&ctx, io).await,
        Command::Agents { command } => agents(&ctx, command, io).await,
        Command::Keys { command } => keys(&ctx, command, io).await,
        Command::Tokens { command } => tokens(&ctx, command, io).await,
        Command::Spaces { command } => spaces(&ctx, command, io).await,
        Command::Review { command } => review(&ctx, command, io).await,
        Command::Webhooks { command } => webhooks(&ctx, command, io).await,
        Command::Peers { command } => peers(&ctx, command, io).await,
        Command::Export { space, output } => export(&ctx, &space, output.as_deref(), io).await,
        Command::Import { file, space } => import(&ctx, &file, space.as_deref(), io).await,
        Command::Mcp {
            command: McpCommand::Stdio(args),
        } => mcp_stdio(&ctx, args).await,
        Command::Hooks { command } => hooks_command(&ctx, command, &env, io),
        Command::Setup(args) => setup_command(&ctx, &args, &env, io),
        Command::Harvest { command } => harvest_command(&ctx, command, &env, io).await,
        Command::Drill { command } => drill_command(&ctx, command, io).await,
        Command::Ingest { command } => ingest_command(&ctx, command, io).await,
    }
}

#[allow(clippy::too_many_lines)] // one arm per subcommand
async fn ingest_command(
    ctx: &Ctx,
    command: IngestCommand,
    io: &mut Io<'_>,
) -> Result<(), BoxError> {
    use crate::ingest::{self, releases, rustsec};
    let fetched_at = ax_schema::Timestamp::now().to_string();
    match command {
        IngestCommand::List => {
            if ctx.json {
                return print_json(io.out, &ingest::IMPORTERS);
            }
            let mut t = Table::new(&["IMPORTER", "LICENSE", "TERMS REVIEW", "SOURCE"]);
            for i in ingest::IMPORTERS {
                t.row([i.name, i.license, i.terms_review, i.source]);
            }
            t.write(io.out)?;
            writeln!(
                io.err,
                "Sources whose terms are unclear have no importer: see docs/sources/README.md."
            )?;
            Ok(())
        }
        IngestCommand::Rustsec {
            from,
            fetch,
            krate,
            max,
            out,
        } => {
            let tmp;
            let (root, revision) = if fetch {
                tmp = tempfile::tempdir()?;
                writeln!(io.err, "cloning {}", rustsec::REPO)?;
                let dest = tmp.path().join("advisory-db");
                let status = std::process::Command::new("git")
                    .args(["clone", "--quiet", "--depth", "1", rustsec::REPO])
                    .arg(&dest)
                    .status()?;
                if !status.success() {
                    return Err(format!("git clone {} failed", rustsec::REPO).into());
                }
                let rev = git_head(&dest);
                (dest, rev)
            } else {
                let dir = from.ok_or("pass --from or --fetch")?;
                let rev = git_head(&dir);
                (dir, rev)
            };
            let (seeds, summary) = rustsec::import(
                &root,
                krate.as_deref(),
                max,
                &fetched_at,
                revision.as_deref(),
            );
            cold::write_candidates(&out, &seeds)?;
            if ctx.json {
                return print_json(io.out, &summary);
            }
            writeln!(
                io.out,
                "{} advisories read: {} records in {}; skipped {} withdrawn, {} CC-BY-4.0 \
                 (from GitHub's database, see docs/sources/rustsec.md), {} without a patched \
                 version, {} unmaintained notices, {} unreadable. Nothing was sent: check them \
                 with `ax ingest show {}`, then `ax ingest submit`.",
                summary.read,
                summary.records,
                out.display(),
                summary.withdrawn,
                summary.not_cc0,
                summary.no_fix,
                summary.unmaintained,
                summary.malformed,
                out.display()
            )?;
            Ok(())
        }
        IngestCommand::RustReleases {
            from,
            fetch,
            since,
            max,
            out,
            claude,
            model,
            max_budget_usd,
        } => {
            let text = if fetch {
                writeln!(io.err, "downloading {}", releases::URL)?;
                let resp = reqwest::Client::new()
                    .get(releases::URL)
                    .send()
                    .await?
                    .error_for_status()?;
                if resp.content_length().unwrap_or(0) > 16 * 1024 * 1024 {
                    return Err("RELEASES.md is unexpectedly large".into());
                }
                resp.text().await?
            } else {
                let path = from.ok_or("pass --from or --fetch")?;
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?
            };
            let floor = since.as_deref().map(releases::numbers).unwrap_or_default();
            let mut rs = releases::parse(&text);
            rs.retain(|r| r.numbers() >= floor);
            rs.truncate(max);
            let extractor = crate::extract::Claude::new(claude, model, max_budget_usd);
            let (seeds, summary) = tokio::task::spawn_blocking(move || {
                let registry = ax_schema::KindRegistry::builtin();
                releases::import(&rs, &extractor, &registry, &fetched_at, |r| {
                    eprintln!("extracting Rust {}", r.version);
                })
            })
            .await?;
            cold::write_candidates(&out, &seeds)?;
            if ctx.json {
                return print_json(io.out, &summary);
            }
            writeln!(
                io.out,
                "{} releases, {} notes: {} records in {}; {} skipped, {} dropped for repeating \
                 the notes' wording, {} invalid, {} releases failed. Nothing was sent: check \
                 them with `ax ingest show {}`, then `ax ingest submit`.",
                summary.releases,
                summary.notes,
                summary.records,
                out.display(),
                summary.skipped,
                summary.copied,
                summary.invalid,
                summary.failed,
                out.display()
            )?;
            Ok(())
        }
        IngestCommand::Show { file } => {
            let seeds = cold::read_candidates(&file)?;
            if ctx.json {
                return print_json(io.out, &seeds);
            }
            for s in &seeds {
                cold::show(s, io.out)?;
            }
            writeln!(io.err, "{} candidates.", seeds.len())?;
            Ok(())
        }
        IngestCommand::Submit { file, space } => {
            let seeds = cold::read_candidates(&file)?;
            let client = ctx.owner()?;
            let totals = cold::submit(&client, seeds, space.as_deref(), io.err).await?;
            cold::report_submitted(&totals, ctx.json, io.out)
        }
    }
}

/// The commit a git checkout is at, if it is one.
fn git_head(dir: &std::path::Path) -> Option<String> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
        .ok()?;
    let rev = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (out.status.success() && rev.bytes().all(|b| b.is_ascii_hexdigit()) && !rev.is_empty())
        .then_some(rev)
}

#[allow(clippy::too_many_lines)] // one arm per subcommand
async fn drill_command(ctx: &Ctx, command: DrillCommand, io: &mut Io<'_>) -> Result<(), BoxError> {
    use crate::drill::{
        self,
        sandbox::{Docker, DockerBox},
        spec::Drill,
    };
    match command {
        DrillCommand::List { dir } => {
            let drills = Drill::load_dir(&dir)?;
            if ctx.json {
                let list: Vec<Value> = drills
                    .iter()
                    .map(|d| {
                        json!({
                            "id": d.id,
                            "title": d.title,
                            "image": d.image,
                            "network": d.network.as_str(),
                        })
                    })
                    .collect();
                return print_json(io.out, &list);
            }
            let mut t = Table::new(&["ID", "IMAGE", "NETWORK", "TITLE"]);
            for d in &drills {
                t.row(vec![
                    d.id.clone(),
                    d.image.clone(),
                    d.network.as_str().into(),
                    d.title.clone(),
                ]);
            }
            t.write(io.out)?;
            Ok(())
        }
        DrillCommand::Check {
            dir,
            ids,
            run,
            docker,
        } => {
            let drills = selected(Drill::load_dir(&dir)?, &ids)?;
            if !run {
                writeln!(
                    io.out,
                    "{} drills parse and follow the rules.",
                    drills.len()
                )?;
                return Ok(());
            }
            let runtime = Docker { bin: docker };
            runtime.check()?;
            let mut failed = 0;
            for d in drills {
                writeln!(io.err, "checking {} with its reference fix", d.id)?;
                let rt = runtime.clone();
                let r = tokio::task::spawn_blocking(move || {
                    drill::run(&d, &rt, &drill::agent::Reference).map(|o| (d.id, o))
                })
                .await?;
                match r {
                    Ok((id, o)) => {
                        writeln!(io.out, "ok    {id} ({} steps replayed)", o.steps)?;
                        if let ax_api::Provenance::Drill(p) = &o.seed.provenance {
                            let versions: Vec<String> =
                                p.versions.iter().map(|(k, v)| format!("{k} {v}")).collect();
                            writeln!(
                                io.out,
                                "      {}\n      {}",
                                clean(&p.image_digest),
                                clean(&versions.join(", "))
                            )?;
                        }
                    }
                    Err(e) => {
                        failed += 1;
                        writeln!(io.out, "FAIL  {}", clean(&e.to_string()))?;
                    }
                }
            }
            if failed > 0 {
                return Err(format!("{failed} drills failed").into());
            }
            Ok(())
        }
        DrillCommand::Run(args) => drill_run(ctx, args, io).await,
        DrillCommand::Show { file } => {
            let seeds = cold::read_candidates(&file)?;
            if ctx.json {
                return print_json(io.out, &seeds);
            }
            for s in &seeds {
                cold::show(s, io.out)?;
            }
            writeln!(io.err, "{} candidates.", seeds.len())?;
            Ok(())
        }
        DrillCommand::Submit { file, space } => {
            let seeds = cold::read_candidates(&file)?;
            let client = ctx.owner()?;
            let totals = cold::submit(&client, seeds, space.as_deref(), io.err).await?;
            cold::report_submitted(&totals, ctx.json, io.out)
        }
        DrillCommand::SandboxMcp {
            container,
            timeout,
            docker,
        } => {
            let sandbox = DockerBox::attach(Docker { bin: docker }, &container)?;
            let tools =
                drill::mcp::SandboxTools::new(sandbox, Duration::from_secs(timeout.clamp(1, 3600)));
            drill::mcp::serve_stdio(tools).await?;
            Ok(())
        }
    }
}

/// The drills named by `ids` (all if none), in order.
fn selected(
    drills: Vec<crate::drill::spec::Drill>,
    ids: &[String],
) -> Result<Vec<crate::drill::spec::Drill>, BoxError> {
    if ids.is_empty() {
        return Ok(drills);
    }
    let mut out = Vec::new();
    for id in ids {
        let d = drills
            .iter()
            .find(|d| &d.id == id)
            .ok_or_else(|| format!("no drill {}", clean(id)))?;
        out.push(d.clone());
    }
    Ok(out)
}

async fn drill_run(ctx: &Ctx, args: DrillRun, io: &mut Io<'_>) -> Result<(), BoxError> {
    use crate::drill::{
        self,
        agent::{Agent, ClaudeAgent, Reference},
        sandbox::Docker,
        spec::Drill,
    };
    let drills = selected(Drill::load_dir(&args.dir)?, &args.ids)?;
    let runtime = Docker {
        bin: args.docker.clone(),
    };
    runtime.check()?;
    let agent: std::sync::Arc<dyn Agent> = match args.agent {
        DrillAgent::Reference => std::sync::Arc::new(Reference),
        DrillAgent::Claude => std::sync::Arc::new(ClaudeAgent::new(
            args.claude.clone(),
            std::env::current_exe()?,
            args.docker.clone(),
            args.model.clone(),
            args.max_budget_usd,
        )),
    };
    let mut seeds = Vec::new();
    let mut failed = 0usize;
    for d in drills {
        writeln!(io.err, "running {} with {}", d.id, clean(&agent.name()))?;
        let rt = runtime.clone();
        let a = std::sync::Arc::clone(&agent);
        let r = tokio::task::spawn_blocking(move || drill::run(&d, &rt, a.as_ref())).await?;
        match r {
            Ok(o) => {
                writeln!(io.err, "  fixed and replayed ({} steps)", o.steps)?;
                seeds.push(o.seed);
            }
            Err(e) => {
                failed += 1;
                writeln!(io.err, "  no seed: {}", clean(&e.to_string()))?;
            }
        }
    }
    cold::append_candidates(&args.out, &seeds)?;
    if ctx.json {
        return print_json(
            io.out,
            &json!({ "candidates": seeds.len(), "failed": failed, "out": args.out }),
        );
    }
    writeln!(
        io.out,
        "{} drills fixed and replayed, {failed} failed; candidates appended to {}. Nothing \
         was sent: check them with `ax drill show {1}`, then `ax drill submit {1}`.",
        seeds.len(),
        args.out.display()
    )?;
    Ok(())
}

async fn harvest_command(
    ctx: &Ctx,
    command: HarvestCommand,
    env: &(dyn Fn(&str) -> Option<String> + Sync),
    io: &mut Io<'_>,
) -> Result<(), BoxError> {
    match command {
        HarvestCommand::Scan(args) => harvest_scan(ctx, args, env, io).await,
        HarvestCommand::Show { file } => {
            let seeds = cold::read_candidates(&file)?;
            if ctx.json {
                return print_json(io.out, &seeds);
            }
            for s in &seeds {
                cold::show(s, io.out)?;
            }
            writeln!(io.err, "{} candidates.", seeds.len())?;
            Ok(())
        }
        HarvestCommand::Submit { file, space } => {
            let seeds = cold::read_candidates(&file)?;
            let edits = seeds
                .iter()
                .filter(|s| matches!(&s.provenance, ax_api::Provenance::Harvest(h) if h.has_edits))
                .count();
            if edits > 0 {
                writeln!(
                    io.err,
                    "{edits} of {} candidates carry diffs from your code. They go to a private \
                     space and wait for your review; nothing is published until you approve it.",
                    seeds.len()
                )?;
            }
            let client = ctx.owner()?;
            let totals = cold::submit(&client, seeds, space.as_deref(), io.err).await?;
            cold::report_submitted(&totals, ctx.json, io.out)
        }
        HarvestCommand::Eval { dir, harness } => {
            let score = harvest::score_detection(harness, &dir)?;
            if ctx.json {
                return print_json(io.out, &score);
            }
            writeln!(
                io.out,
                "found {} episodes, {} labeled real of {} labeled: precision {:.2}, recall {:.2}",
                score.found, score.correct, score.labeled, score.precision, score.recall
            )?;
            Ok(())
        }
    }
}

async fn harvest_scan(
    ctx: &Ctx,
    args: HarvestScan,
    env: &(dyn Fn(&str) -> Option<String> + Sync),
    io: &mut Io<'_>,
) -> Result<(), BoxError> {
    use harvest::transcript;
    let dir = match args.dir.clone() {
        Some(d) => d,
        None => {
            transcript::default_dir(args.harness, env).ok_or("no home directory: pass --dir")?
        }
    };
    let mut files = transcript::files(&dir, Some(Duration::from_secs(args.days * 86_400)));
    if let Some(project) = &args.project {
        files.retain(|f| {
            f.parent()
                .and_then(|p| p.file_name())
                .is_some_and(|n| n.to_string_lossy().contains(project.as_str()))
        });
    }
    let mut summary = harvest::Summary::default();
    let prepared = harvest::prepared_episodes(args.harness, &files, args.max, &mut summary);
    if args.dry_run {
        for p in &prepared {
            writeln!(
                io.out,
                "{}  {}  {} fix actions  {}",
                p.key,
                p.detector.as_str(),
                p.fix.len(),
                clean(&p.failing_cmd.chars().take(100).collect::<String>())
            )?;
        }
        writeln!(
            io.err,
            "{} transcripts, {} resolved errors; nothing was extracted or sent.",
            summary.sessions, summary.episodes
        )?;
        return Ok(());
    }
    let extractor = crate::extract::Claude::new(args.claude, args.model, args.max_budget_usd);
    let registry = std::sync::Arc::new(ax_schema::KindRegistry::builtin());
    let mut seeds = Vec::new();
    for p in &prepared {
        summary.extracted += 1;
        writeln!(io.err, "extracting {} ({})", p.key, p.detector.as_str())?;
        let p = p.clone();
        let ex = extractor.clone();
        let reg = std::sync::Arc::clone(&registry);
        let outcome =
            tokio::task::spawn_blocking(move || harvest::extract_one(&p, &ex, &reg)).await?;
        match outcome {
            Ok(harvest::Outcome::Candidate(seed)) => seeds.push(*seed),
            Ok(harvest::Outcome::Skipped(why)) => {
                summary.skipped += 1;
                writeln!(io.err, "  skipped: {}", clean(&why))?;
            }
            Ok(harvest::Outcome::Invalid(why)) => {
                summary.invalid += 1;
                writeln!(io.err, "  not usable: {}", clean(&why))?;
            }
            Err(e) => {
                summary.failed += 1;
                writeln!(io.err, "  failed: {}", clean(&e.to_string()))?;
                if matches!(e, crate::extract::Error::Spawn { .. }) {
                    return Err(e.into());
                }
            }
        }
    }
    summary.candidates = seeds.len();
    cold::write_candidates(&args.out, &seeds)?;
    if ctx.json {
        return print_json(io.out, &summary);
    }
    writeln!(
        io.out,
        "{} transcripts, {} resolved errors, {} extracted: {} candidates in {}, {} skipped, {} \
         not usable, {} failed.",
        summary.sessions,
        summary.episodes,
        summary.extracted,
        summary.candidates,
        args.out.display(),
        summary.skipped,
        summary.invalid,
        summary.failed
    )?;
    writeln!(
        io.err,
        "Nothing was sent to the hub. Check them with `ax harvest show {0}`, then send them for \
         review with `ax harvest submit {0}`.",
        args.out.display()
    )?;
    Ok(())
}

/// Print JSON, with hidden characters escaped (the value is unchanged).
fn print_json(out: &mut dyn Write, value: &impl Serialize) -> Result<(), BoxError> {
    writeln!(out, "{}", safe_json(value)?)?;
    Ok(())
}

async fn login(mut ctx: Ctx, args: &Login, io: &mut Io<'_>) -> Result<(), BoxError> {
    let hub = ctx.hub()?.to_owned();
    if !args.with_token {
        return device_login(ctx, args, &hub, io).await;
    }
    let mut line = String::new();
    io.stdin.read_line(&mut line)?;
    let token = line.trim();
    if !token.starts_with("axo_") {
        return Err(
            "that is not an owner token (axo_…); agent keys (ax_…) go in your \
                    agent's MCP configuration"
                .into(),
        );
    }
    let client = Client::new(&hub)?.with_token(token)?;
    client.whoami().await?;
    let known = client.well_known().await?;
    ctx.config.hub = Some(hub.clone());
    ctx.config.owner_token = Some(token.to_owned());
    // A pasted token is not a device sign-in: nothing to refresh.
    ctx.config.owner_token_expires = None;
    ctx.config.refresh_token = None;
    ctx.config.save(&ctx.config_path)?;
    if ctx.json {
        return print_json(io.out, &json!({ "hub": hub, "hub_id": known.hub_id }));
    }
    writeln!(
        io.err,
        "Logged in to {hub} (hub {}). Saved to {}.",
        clean(&known.hub_id),
        ctx.config_path.display()
    )?;
    Ok(())
}

/// What the hub's approval page calls this CLI by default.
fn default_label() -> String {
    format!("ax CLI ({})", std::env::consts::OS)
}

/// Seconds since the Unix epoch.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Save a device grant's tokens for `hub`.
fn save_device_tokens(ctx: &mut Ctx, hub: &str, tokens: &DeviceTokens) -> Result<(), BoxError> {
    ctx.config.hub = Some(hub.to_owned());
    ctx.config.owner_token = Some(tokens.access_token.clone());
    ctx.config.owner_token_expires = Some(unix_now() + u64::from(tokens.expires_in));
    ctx.config.refresh_token = Some(tokens.refresh_token.clone());
    ctx.config.save(&ctx.config_path)?;
    Ok(())
}

/// `ax login`: the device flow (ADR-0025). The owner approves the code in
/// the hub's web UI; the CLI polls for a short-lived owner token and a
/// refresh token.
async fn device_login(
    mut ctx: Ctx,
    args: &Login,
    hub: &str,
    io: &mut Io<'_>,
) -> Result<(), BoxError> {
    // No token: a stale saved one would be refused before the hub reads
    // the request.
    let client = Client::new(hub)?;
    let label = args
        .label
        .as_deref()
        .and_then(non_empty)
        .unwrap_or_else(default_label);
    let auth = client
        .device_start(&DeviceRequest { label: Some(label) })
        .await?;
    writeln!(
        io.err,
        "To sign in, open this page in a browser signed in to the hub and approve the code \
         {}:\n\n    {}\n\nCheck that the page shows the same code. Waiting…",
        clean(&auth.user_code),
        clean(&auth.verification_uri_complete),
    )?;
    io.err.flush()?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(auth.expires_in.into());
    let mut interval = Duration::from_secs(auth.interval.max(1).into());
    let tokens = loop {
        tokio::time::sleep(interval).await;
        match client.device_token(&auth.device_code).await {
            Ok(tokens) => break tokens,
            Err(e) => match e.code() {
                Some("authorization_pending") => {}
                Some("slow_down") => interval += Duration::from_secs(5),
                Some("access_denied") => {
                    return Err("the sign-in was denied on the hub".into());
                }
                Some("expired_token") => {
                    return Err(
                        "the code expired before it was approved; run `ax login` again".into(),
                    );
                }
                _ => return Err(e.into()),
            },
        }
        if tokio::time::Instant::now() >= deadline {
            return Err("the code expired before it was approved; run `ax login` again".into());
        }
    };
    save_device_tokens(&mut ctx, hub, &tokens)?;
    let known = client.well_known().await?;
    if ctx.json {
        return print_json(
            io.out,
            &json!({
                "hub": hub,
                "hub_id": known.hub_id,
                "grant_id": tokens.grant_id,
                "grant_expires_at": tokens.grant_expires_at,
            }),
        );
    }
    writeln!(
        io.err,
        "Logged in to {hub} (hub {}) until {}. Saved to {}.",
        clean(&known.hub_id),
        clean(&tokens.grant_expires_at),
        ctx.config_path.display()
    )?;
    Ok(())
}

/// Renew the saved device sign-in's owner token when it expires within a
/// minute. A refresh another `ax` process won by a hair is picked up from
/// the config file; any other failure leaves the token as it is, so the
/// command reports it (or `status` explains it).
async fn refresh_if_due(ctx: &mut Ctx, io: &mut Io<'_>) -> Result<(), BoxError> {
    if !ctx.uses_saved {
        return Ok(());
    }
    let (Some(refresh), Some(expires)) = (
        ctx.config.refresh_token.clone(),
        ctx.config.owner_token_expires,
    ) else {
        return Ok(());
    };
    if expires > unix_now() + 60 {
        return Ok(());
    }
    let hub = ctx.hub()?.to_owned();
    match Client::new(&hub)?.refresh(&refresh).await {
        Ok(tokens) => {
            save_device_tokens(ctx, &hub, &tokens)?;
            ctx.owner_token = Some(tokens.access_token);
        }
        Err(e) if e.code() == Some("refresh_raced") => {
            // Another process refreshed first; its tokens land in the
            // config file once it saves them.
            for _ in 0..20 {
                let fresh = crate::config::Config::load(&ctx.config_path)?;
                if fresh.refresh_token.is_some() && fresh.refresh_token != Some(refresh.clone()) {
                    ctx.owner_token.clone_from(&fresh.owner_token);
                    ctx.config = fresh;
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            writeln!(
                io.err,
                "warning: another ax process renewed the sign-in but its tokens were not saved"
            )?;
        }
        Err(e) if e.code() == Some("invalid_grant") => {
            writeln!(
                io.err,
                "warning: the sign-in has ended (it expired or was revoked); run `ax login`"
            )?;
        }
        Err(e) => {
            writeln!(
                io.err,
                "warning: could not renew the sign-in: {}",
                clean(&e.to_string())
            )?;
        }
    }
    Ok(())
}

/// Whether two hub URLs name the same hub, as the client would call it.
fn same_hub(a: &str, b: &str) -> bool {
    match (Client::new(a), Client::new(b)) {
        (Ok(a), Ok(b)) => a.base() == b.base(),
        _ => false,
    }
}

/// A credential as sent: trimmed, or `None` if blank.
fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

/// The listed token this token is, by its display prefix.
fn current_token<'a>(tokens: &'a [KeyView], token: Option<&str>) -> Option<&'a KeyView> {
    let token = token?.trim();
    tokens.iter().find(|t| token.starts_with(&t.prefix))
}

/// Revoke this owner token on the hub; returns its display prefix. A
/// device sign-in's token ends its whole grant.
async fn revoke_owner_token(hub: &str, token: &str) -> Result<String, BoxError> {
    let client = Client::new(hub)?.with_token(token)?;
    let me = client.whoami().await?;
    let id = me
        .token_id
        .ok_or("the hub does not list this token; not revoked, still logged in")?;
    client.revoke_owner_token(id).await?;
    Ok(me
        .prefix
        .unwrap_or_else(|| ax_crypto::display_prefix(token)))
}

/// End the saved device sign-in by its refresh token; returns the access
/// token's display prefix.
async fn revoke_device_sign_in(hub: &str, token: &str, refresh: &str) -> Result<String, BoxError> {
    Client::new(hub)?.revoke_refresh(refresh).await?;
    Ok(ax_crypto::display_prefix(token))
}

/// Forget the saved credentials. With `--revoke`, first end every one this
/// touches on the hub: the token in use (`AX_OWNER_TOKEN` overrides the
/// saved one) and the saved sign-in.
async fn logout(mut ctx: Ctx, revoke: bool, io: &mut Io<'_>) -> Result<(), BoxError> {
    let saved = ctx.config.owner_token.as_deref().and_then(non_empty);
    let saved_refresh = ctx.config.refresh_token.as_deref().and_then(non_empty);
    let from_env = ctx.owner_token_from_env;
    let env_token = ctx.owner_token.clone().filter(|_| from_env);
    if env_token.is_none() && saved.is_none() {
        if ctx.json {
            return print_json(
                io.out,
                &json!({ "revoked": [], "logged_out": false, "env_token_set": false }),
            );
        }
        writeln!(io.err, "Not logged in.")?;
        return Ok(());
    }
    let mut revoked = Vec::new();
    if revoke {
        // The token in use is ended on the hub in effect; the saved one on
        // the hub it was saved for.
        let mut targets: Vec<(String, String, Option<String>)> = Vec::new();
        if let Some(token) = env_token {
            targets.push((ctx.hub()?.to_owned(), token, None));
        }
        if let Some(token) = saved.clone() {
            let hub = ctx
                .config
                .hub
                .clone()
                .ok_or("the saved token has no hub; not revoked, still logged in")?;
            if let Some(same) = targets
                .iter_mut()
                .find(|(h, t, _)| *t == token && same_hub(h, &hub))
            {
                same.2.clone_from(&saved_refresh);
            } else {
                targets.push((hub, token, saved_refresh.clone()));
            }
        }
        for (hub, token, refresh) in &targets {
            let prefix = match refresh {
                Some(refresh) => revoke_device_sign_in(hub, token, refresh).await?,
                None => revoke_owner_token(hub, token).await?,
            };
            if !ctx.json {
                writeln!(io.err, "Revoked token {} on {hub}.", clean(&prefix))?;
            }
            revoked.push(prefix);
        }
    }
    if saved.is_some() {
        ctx.config.owner_token = None;
        ctx.config.owner_token_expires = None;
        ctx.config.refresh_token = None;
        ctx.config.save(&ctx.config_path)?;
    }
    if ctx.json {
        return print_json(
            io.out,
            &json!({
                "revoked": revoked,
                "logged_out": saved.is_some(),
                "env_token_set": from_env,
            }),
        );
    }
    if saved.is_some() {
        writeln!(io.err, "Logged out.")?;
    }
    if from_env {
        writeln!(
            io.err,
            "{OWNER_TOKEN_ENV} is still set in this environment; unset it{}.",
            if revoke {
                ""
            } else {
                " (it still works: pass --revoke to end it on the hub)"
            }
        )?;
    }
    Ok(())
}

async fn status(ctx: &Ctx, io: &mut Io<'_>) -> Result<(), BoxError> {
    let hub = ctx.hub()?;
    let client = Client::new(hub)?;
    let known = client.well_known().await?;
    let health = client.health().await.err().map(|e| e.to_string());
    // `logged_in` only when the hub accepts the token; `state` says why not.
    let owner = match ctx.owner() {
        Err(e) => json!({
            "logged_in": false,
            "state": "not_logged_in",
            "detail": e.to_string(),
        }),
        Ok(owner) => match owner.whoami().await {
            Ok(me) => json!({
                "logged_in": true,
                "state": "logged_in",
                "via": me.via,
                "token": me.prefix,
                "expires_at": me.expires_at,
                "grant_id": me.grant_id,
            }),
            Err(e) => {
                let refused = matches!(e.code(), Some("unauthorized" | "forbidden"));
                json!({
                    "logged_in": false,
                    "state": if refused { "token_refused" } else { "unverified" },
                    "error": e.to_string(),
                })
            }
        },
    };
    if ctx.json {
        return print_json(
            io.out,
            &json!({
                "hub": hub,
                "hub_id": known.hub_id,
                "healthy": health.is_none(),
                "health_error": health,
                "owner": owner,
            }),
        );
    }
    writeln!(io.out, "hub      {hub}")?;
    writeln!(io.out, "hub id   {}", clean(&known.hub_id))?;
    match health {
        None => writeln!(io.out, "health   ok")?,
        Some(e) => writeln!(io.out, "health   failing: {}", clean(&e))?,
    }
    let error = clean(owner["error"].as_str().unwrap_or_default()).into_owned();
    let owner_line = if owner["state"] == "not_logged_in" {
        clean(owner["detail"].as_str().unwrap_or("not logged in")).into_owned()
    } else if owner["state"] == "token_refused" {
        format!("token refused: {error} (run `ax login`)")
    } else if owner["state"] == "unverified" {
        format!("could not check the token: {error}")
    } else {
        let expiry = owner["expires_at"].as_str().unwrap_or("never");
        let how = if owner["via"] == "device" {
            ", renewed by `ax login`'s sign-in"
        } else {
            ""
        };
        format!(
            "logged in with {}… (expires {}{how})",
            clean(owner["token"].as_str().unwrap_or("a token")),
            clean(expiry)
        )
    };
    writeln!(io.out, "owner    {owner_line}")?;
    Ok(())
}

/// The agent named `which`, by name or ID.
async fn find_agent(client: &Client, which: &str) -> Result<AgentView, BoxError> {
    let agents = client.agents().await?;
    let id = which.parse::<uuid::Uuid>().ok();
    agents
        .into_iter()
        .find(|a| Some(a.id) == id || a.name == which)
        .ok_or_else(|| format!("no agent named {which:?} (see `ax agents list`)").into())
}

fn key_status(k: &KeyView) -> String {
    match &k.revoked_at {
        Some(at) => format!("revoked {at}"),
        None => "active".to_owned(),
    }
}

async fn agents(ctx: &Ctx, command: AgentsCommand, io: &mut Io<'_>) -> Result<(), BoxError> {
    let client = ctx.owner()?;
    match command {
        AgentsCommand::List => {
            let agents = client.agents().await?;
            if ctx.json {
                return print_json(io.out, &agents);
            }
            if agents.is_empty() {
                writeln!(io.err, "No agents yet: ax agents create <name>")?;
                return Ok(());
            }
            let mut table = Table::new(&["NAME", "ID", "SPACE", "ACTIVE KEYS", "STATUS"]);
            for a in &agents {
                let active = a.keys.iter().filter(|k| k.revoked_at.is_none()).count();
                table.row([
                    a.name.clone(),
                    a.id.to_string(),
                    a.default_space.clone(),
                    active.to_string(),
                    if a.disabled { "disabled" } else { "active" }.to_owned(),
                ]);
            }
            table.write(io.out)?;
        }
        AgentsCommand::Create { name, space } => {
            let agent = client.create_agent(&CreateAgent { name, space }).await?;
            if ctx.json {
                return print_json(io.out, &agent);
            }
            writeln!(io.out, "{}", agent.id)?;
            writeln!(
                io.err,
                "Created agent {} in space {}. Next: ax keys issue {}",
                clean(&agent.name),
                clean(&agent.default_space),
                clean(&agent.name)
            )?;
        }
        AgentsCommand::Disable { agent } => {
            let agent = find_agent(&client, &agent).await?;
            client.disable_agent(agent.id).await?;
            if ctx.json {
                return print_json(io.out, &json!({ "disabled": agent.id }));
            }
            writeln!(
                io.err,
                "Disabled {}; its keys no longer work.",
                clean(&agent.name)
            )?;
        }
    }
    Ok(())
}

async fn keys(ctx: &Ctx, command: KeysCommand, io: &mut Io<'_>) -> Result<(), BoxError> {
    let client = ctx.owner()?;
    match command {
        KeysCommand::List { agent } => {
            let agents = match agent {
                Some(which) => vec![find_agent(&client, &which).await?],
                None => client.agents().await?,
            };
            if ctx.json {
                let keys: Vec<Value> = agents
                    .iter()
                    .flat_map(|a| {
                        a.keys
                            .iter()
                            .map(|k| json!({ "agent": a.name, "agent_id": a.id, "key": k }))
                    })
                    .collect();
                return print_json(io.out, &keys);
            }
            let mut table = Table::new(&[
                "AGENT",
                "KEY ID",
                "PREFIX",
                "CREATED",
                "LAST USED",
                "STATUS",
            ]);
            for a in &agents {
                for k in &a.keys {
                    table.row([
                        a.name.clone(),
                        k.id.to_string(),
                        k.prefix.clone(),
                        k.created_at.clone(),
                        k.last_used_at.clone().unwrap_or_else(|| "never".into()),
                        key_status(k),
                    ]);
                }
            }
            table.write(io.out)?;
        }
        KeysCommand::Issue { agent } => {
            let agent = find_agent(&client, &agent).await?;
            let issued = client.issue_agent_key(agent.id).await?;
            if ctx.json {
                return print_json(io.out, &issued);
            }
            // A real key is printable ASCII: escaping leaves it as is.
            writeln!(io.out, "{}", clean(&issued.secret))?;
            writeln!(
                io.err,
                "Issued key {} for {} (id {}). It is shown once: store it now.",
                clean(&issued.prefix),
                clean(&agent.name),
                issued.id
            )?;
        }
        KeysCommand::Revoke { key } => {
            client.revoke_agent_key(key).await?;
            if ctx.json {
                return print_json(io.out, &json!({ "revoked": key }));
            }
            writeln!(io.err, "Revoked key {key}.")?;
        }
    }
    Ok(())
}

async fn tokens(ctx: &Ctx, command: TokensCommand, io: &mut Io<'_>) -> Result<(), BoxError> {
    let client = ctx.owner()?;
    match command {
        TokensCommand::List => {
            let tokens = client.owner_tokens().await?;
            if ctx.json {
                return print_json(io.out, &tokens);
            }
            let current = current_token(&tokens, ctx.owner_token.as_deref()).map(|t| t.id);
            let mut table = Table::new(&[
                "ID",
                "PREFIX",
                "LABEL",
                "CREATED",
                "EXPIRES",
                "LAST USED",
                "STATUS",
            ]);
            for t in &tokens {
                let mut status = key_status(t);
                if Some(t.id) == current {
                    status.push_str(" (this CLI)");
                }
                table.row([
                    t.id.to_string(),
                    t.prefix.clone(),
                    t.label.clone(),
                    t.created_at.clone(),
                    t.expires_at.clone().unwrap_or_else(|| "never".into()),
                    t.last_used_at.clone().unwrap_or_else(|| "never".into()),
                    status,
                ]);
            }
            table.write(io.out)?;
        }
        TokensCommand::Create { label, hours } => {
            let issued = client
                .create_owner_token(&CreateOwnerToken { label, hours })
                .await?;
            if ctx.json {
                return print_json(io.out, &issued);
            }
            writeln!(io.out, "{}", clean(&issued.secret))?;
            writeln!(
                io.err,
                "Created owner token {} (id {}). It is shown once: store it now.",
                clean(&issued.prefix),
                issued.id
            )?;
        }
        TokensCommand::Revoke { token } => {
            client.revoke_owner_token(token).await?;
            if ctx.json {
                return print_json(io.out, &json!({ "revoked": token }));
            }
            writeln!(io.err, "Revoked token {token}.")?;
        }
        TokensCommand::Logins => {
            let grants = client.grants().await?;
            if ctx.json {
                return print_json(io.out, &grants);
            }
            let mut table = Table::new(&[
                "ID",
                "LABEL",
                "ADDRESS",
                "SIGNED IN",
                "LAST RENEWED",
                "ENDS",
            ]);
            for g in &grants {
                table.row([
                    g.id.to_string(),
                    g.label.clone(),
                    g.client_ip.clone().unwrap_or_default(),
                    g.created_at.clone(),
                    g.refreshed_at.clone().unwrap_or_else(|| "never".into()),
                    g.expires_at.clone(),
                ]);
            }
            table.write(io.out)?;
        }
        TokensCommand::EndLogin { login } => {
            client.revoke_grant(login).await?;
            if ctx.json {
                return print_json(io.out, &json!({ "revoked": login }));
            }
            writeln!(io.err, "Ended sign-in {login}.")?;
        }
    }
    Ok(())
}

async fn spaces(ctx: &Ctx, command: SpacesCommand, io: &mut Io<'_>) -> Result<(), BoxError> {
    let client = ctx.owner()?;
    match command {
        SpacesCommand::List => {
            let spaces = client.spaces().await?;
            if ctx.json {
                return print_json(io.out, &spaces);
            }
            let mut table = Table::new(&["NAME", "ID", "VISIBILITY", "LICENSE"]);
            for s in &spaces {
                table.row([
                    s.name.clone(),
                    s.id.to_string(),
                    s.visibility.clone(),
                    s.default_license.clone(),
                ]);
            }
            table.write(io.out)?;
        }
        SpacesCommand::Create { name, visibility } => {
            let visibility = match visibility {
                Visibility::Private => "private",
                Visibility::Team => "team",
                Visibility::Public => "public",
            };
            let space = client
                .create_space(&CreateSpace {
                    name,
                    visibility: Some(visibility.to_owned()),
                })
                .await?;
            if ctx.json {
                return print_json(io.out, &space);
            }
            writeln!(io.out, "{}", space.id)?;
            writeln!(
                io.err,
                "Created {} space {}.",
                clean(&space.visibility),
                clean(&space.name)
            )?;
        }
    }
    Ok(())
}

/// Event types as given: `all` stands for every subscribable type.
fn event_types(given: Vec<String>) -> Vec<String> {
    if given.iter().any(|e| e.trim() == "all") {
        return event::ALL.iter().map(|&e| e.to_owned()).collect();
    }
    given.into_iter().map(|e| e.trim().to_owned()).collect()
}

fn webhook_status(w: &WebhookView) -> String {
    if !w.enabled {
        return match &w.disabled_reason {
            Some(why) => format!("disabled by the hub: {why}"),
            None => "disabled".to_owned(),
        };
    }
    match (w.consecutive_failures, &w.failing_since) {
        (0, _) => "active".to_owned(),
        (n, Some(since)) => format!("failing ({n} in a row since {since})"),
        (n, None) => format!("failing ({n} in a row)"),
    }
}

fn delivery_state(d: &DeliveryView) -> &'static str {
    match d.state {
        DeliveryState::Pending => "pending",
        DeliveryState::Delivered => "delivered",
        DeliveryState::Failed => "failed",
    }
}

fn webhook_details(w: &WebhookView, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(out, "id           {}", w.id)?;
    writeln!(out, "url          {}", clean(&w.url))?;
    writeln!(out, "events       {}", clean(&w.events.join(", ")))?;
    if !w.description.is_empty() {
        writeln!(out, "description  {}", clean(&w.description))?;
    }
    writeln!(out, "status       {}", clean(&webhook_status(w)))?;
    if let Some(until) = &w.previous_secret_until {
        writeln!(out, "old secret   also signs until {}", clean(until))?;
    }
    writeln!(out, "created      {}", clean(&w.created_at))?;
    writeln!(out, "updated      {}", clean(&w.updated_at))
}

/// Print a webhook's secret alone on standard output (or all of it as
/// JSON), and what happened on standard error.
fn print_secret(
    ctx: &Ctx,
    w: &WebhookWithSecret,
    what: &str,
    io: &mut Io<'_>,
) -> Result<(), BoxError> {
    if ctx.json {
        return print_json(io.out, w);
    }
    // A real secret is printable ASCII: escaping leaves it as is.
    writeln!(io.out, "{}", clean(&w.secret))?;
    writeln!(
        io.err,
        "{what} webhook {} for {}. The secret is shown once: store it now, and verify each \
         delivery's webhook-signature with it.",
        w.webhook.id,
        clean(&w.webhook.url)
    )?;
    if let Some(until) = &w.webhook.previous_secret_until {
        writeln!(
            io.err,
            "Deliveries carry the old secret's signature too until {}.",
            clean(until)
        )?;
    }
    Ok(())
}

fn update_request(
    url: Option<String>,
    events: Vec<String>,
    description: Option<String>,
    enable: bool,
    disable: bool,
) -> Result<UpdateWebhook, BoxError> {
    let req = UpdateWebhook {
        url,
        events: (!events.is_empty()).then(|| event_types(events)),
        description,
        enabled: if enable {
            Some(true)
        } else if disable {
            Some(false)
        } else {
            None
        },
    };
    if req == UpdateWebhook::default() {
        return Err(
            "nothing to change: pass --url, --event, --description, --enable, or --disable".into(),
        );
    }
    Ok(req)
}

fn webhooks_table(list: &[WebhookView]) -> Table {
    let mut table = Table::new(&["ID", "URL", "EVENTS", "STATUS"]);
    for w in list {
        table.row([
            w.id.to_string(),
            w.url.clone(),
            w.events.join(","),
            webhook_status(w),
        ]);
    }
    table
}

fn deliveries_table(list: &[DeliveryView]) -> Table {
    let mut table = Table::new(&[
        "ID", "EVENT", "TYPE", "STATE", "ATTEMPTS", "STATUS", "WHEN", "ERROR",
    ]);
    for d in list {
        let when = d
            .finished_at
            .as_ref()
            .or(d.next_attempt_at.as_ref())
            .unwrap_or(&d.created_at);
        table.row([
            d.id.to_string(),
            d.event_id.to_string(),
            d.event_type.clone(),
            delivery_state(d).to_owned(),
            d.attempts.to_string(),
            d.last_status.map(|s| s.to_string()).unwrap_or_default(),
            when.clone(),
            d.last_error.clone().unwrap_or_default(),
        ]);
    }
    table
}

async fn webhooks(ctx: &Ctx, command: WebhooksCommand, io: &mut Io<'_>) -> Result<(), BoxError> {
    let client = ctx.owner()?;
    match command {
        WebhooksCommand::List => {
            let hooks = client.webhooks().await?;
            if ctx.json {
                return print_json(io.out, &hooks);
            }
            if hooks.is_empty() {
                writeln!(
                    io.err,
                    "No webhooks yet: ax webhooks create <url> --event <type>"
                )?;
                return Ok(());
            }
            webhooks_table(&hooks).write(io.out)?;
        }
        WebhooksCommand::Create {
            url,
            events,
            description,
        } => {
            let created = client
                .create_webhook(&CreateWebhook {
                    url,
                    events: event_types(events),
                    description,
                })
                .await?;
            print_secret(ctx, &created, "Created", io)?;
        }
        WebhooksCommand::Show { id } => {
            let w = client.webhook(id).await?;
            if ctx.json {
                return print_json(io.out, &w);
            }
            webhook_details(&w, io.out)?;
        }
        WebhooksCommand::Update {
            id,
            url,
            events,
            description,
            enable,
            disable,
        } => {
            let req = update_request(url, events, description, enable, disable)?;
            let w = client.update_webhook(id, &req).await?;
            if ctx.json {
                return print_json(io.out, &w);
            }
            webhook_details(&w, io.out)?;
        }
        WebhooksCommand::Delete { id } => {
            client.delete_webhook(id).await?;
            if ctx.json {
                return print_json(io.out, &json!({ "deleted": id }));
            }
            writeln!(io.err, "Deleted webhook {id}.")?;
        }
        WebhooksCommand::Rotate { id } => {
            let rotated = client.rotate_webhook_secret(id).await?;
            print_secret(ctx, &rotated, "Rotated the secret of", io)?;
        }
        WebhooksCommand::Test { id } => {
            let d = client.test_webhook(id).await?;
            if ctx.json {
                return print_json(io.out, &d);
            }
            writeln!(io.out, "{}", d.id)?;
            writeln!(
                io.err,
                "Queued test event {} as delivery {}. See: ax webhooks deliveries {id}",
                d.event_id, d.id
            )?;
        }
        WebhooksCommand::Deliveries { id, limit } => {
            let list = client.webhook_deliveries(id, Some(limit)).await?;
            if ctx.json {
                return print_json(io.out, &list);
            }
            deliveries_table(&list).write(io.out)?;
        }
        WebhooksCommand::Retry { id, delivery } => {
            let d = client.retry_webhook_delivery(id, delivery).await?;
            if ctx.json {
                return print_json(io.out, &d);
            }
            writeln!(io.err, "Queued delivery {} again.", d.id)?;
        }
    }
    Ok(())
}

fn peer_status(p: &PeerView) -> String {
    if !p.enabled {
        return "disabled".to_owned();
    }
    match (&p.pull.space, &p.pull.last_error) {
        (None, _) => "serving".to_owned(),
        (Some(_), Some(_)) => format!("pull failing ({} in a row)", p.pull.consecutive_failures),
        (Some(_), None) if p.pull.last_pull_at.is_none() => "pull pending".to_owned(),
        (Some(_), None) => "pulling".to_owned(),
    }
}

fn peers_table(list: &[PeerView]) -> Table {
    let mut table = Table::new(&["ID", "HUB", "URL", "SHARES", "PULLS INTO", "STATUS"]);
    for p in list {
        table.row([
            p.id.to_string(),
            p.hub_id.clone(),
            p.url.clone(),
            p.shared_spaces
                .as_ref()
                .map_or_else(|| "public spaces".to_owned(), |s| s.join(",")),
            p.pull.space.clone().unwrap_or_else(|| "-".to_owned()),
            peer_status(p),
        ]);
    }
    table
}

fn peer_details(p: &PeerView, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(out, "id           {}", p.id)?;
    writeln!(out, "hub          {}", clean(&p.hub_id))?;
    writeln!(out, "url          {}", clean(&p.url))?;
    if !p.description.is_empty() {
        writeln!(out, "description  {}", clean(&p.description))?;
    }
    writeln!(out, "status       {}", clean(&peer_status(p)))?;
    let shares = p
        .shared_spaces
        .as_ref()
        .map_or_else(|| "your public spaces".to_owned(), |s| s.join(", "));
    writeln!(out, "shares       {}", clean(&shares))?;
    writeln!(out, "trust        {}", p.trust)?;
    match &p.pull.space {
        Some(space) => {
            writeln!(out, "pulls into   {}", clean(space))?;
            if let Some(at) = &p.pull.last_pull_at {
                writeln!(out, "last pull    {}", clean(at))?;
            }
            if let Some(e) = &p.pull.last_error {
                writeln!(out, "last error   {}", clean(e))?;
            }
            if let Some(at) = &p.pull.next_pull_at {
                writeln!(out, "next pull    {}", clean(at))?;
            }
        }
        None => writeln!(out, "pulls into   - (not pulled)")?,
    }
    writeln!(out, "keys")?;
    for k in &p.keys {
        let state = if k.revoked {
            "revoked".to_owned()
        } else if let Some(to) = &k.valid_to {
            format!("valid until {}", clean(to))
        } else {
            "valid".to_owned()
        };
        writeln!(out, "  {}  {}", clean(&k.key_id), state)?;
    }
    writeln!(out, "created      {}", clean(&p.created_at))?;
    writeln!(out, "updated      {}", clean(&p.updated_at))
}

fn pull_report(s: &PullSummary, out: &mut dyn Write) -> std::io::Result<()> {
    if s.import.space.is_empty() {
        writeln!(out, "Pulled {} pages.", s.pages)?;
    } else {
        import_report(&s.import, out)?;
    }
    if let Some(e) = &s.error {
        writeln!(out, "The pull stopped: {}", clean(e))?;
    } else if s.has_more {
        writeln!(out, "The peer has more; the hub keeps pulling.")?;
    }
    Ok(())
}

fn update_peer_request(a: PeerUpdate) -> Result<UpdatePeer, BoxError> {
    let req = UpdatePeer {
        url: a.url,
        description: a.description,
        enabled: if a.enable {
            Some(true)
        } else if a.disable {
            Some(false)
        } else {
            None
        },
        shared_spaces: if a.share_public {
            Some(None)
        } else if a.share.is_empty() {
            None
        } else {
            Some(Some(a.share))
        },
        pull_space: if a.no_pull {
            Some(None)
        } else {
            a.pull_space.map(Some)
        },
        trust: a.trust,
        reset_cursor: a.reset_cursor,
    };
    if req == UpdatePeer::default() {
        return Err(
            "nothing to change: pass --url, --share, --share-public, --pull-space, \
             --no-pull, --trust, --description, --reset-cursor, --enable, or --disable"
                .into(),
        );
    }
    Ok(req)
}

async fn peers(ctx: &Ctx, command: PeersCommand, io: &mut Io<'_>) -> Result<(), BoxError> {
    let client = ctx.owner()?;
    match command {
        PeersCommand::List => {
            let list = client.peers().await?;
            if ctx.json {
                return print_json(io.out, &list);
            }
            if list.is_empty() {
                writeln!(io.err, "No peers yet: ax peers add <url> --hub-id <h_…>")?;
                return Ok(());
            }
            peers_table(&list).write(io.out)?;
        }
        PeersCommand::Add {
            url,
            hub_id,
            share,
            pull_space,
            trust,
            description,
        } => {
            let p = client
                .create_peer(&CreatePeer {
                    url,
                    hub_id,
                    description,
                    shared_spaces: (!share.is_empty()).then_some(share),
                    pull_space,
                    trust,
                })
                .await?;
            if ctx.json {
                return print_json(io.out, &p);
            }
            writeln!(io.out, "{}", p.id)?;
            writeln!(
                io.err,
                "Added peer {} at {} and pinned {} key(s).",
                clean(&p.hub_id),
                clean(&p.url),
                p.keys.len()
            )?;
        }
        PeersCommand::Show { id } => {
            let p = client.peer(id).await?;
            if ctx.json {
                return print_json(io.out, &p);
            }
            peer_details(&p, io.out)?;
        }
        PeersCommand::Update(args) => {
            let id = args.id;
            let req = update_peer_request(args)?;
            let p = client.update_peer(id, &req).await?;
            if ctx.json {
                return print_json(io.out, &p);
            }
            peer_details(&p, io.out)?;
        }
        PeersCommand::Remove { id } => {
            client.delete_peer(id).await?;
            if ctx.json {
                return print_json(io.out, &json!({ "deleted": id }));
            }
            writeln!(io.err, "Removed peer {id}.")?;
        }
        PeersCommand::Refresh { id } => {
            let p = client.refresh_peer_keys(id).await?;
            if ctx.json {
                return print_json(io.out, &p);
            }
            peer_details(&p, io.out)?;
        }
        PeersCommand::Pull { id } => {
            let s = client.pull_peer(id).await?;
            if ctx.json {
                return print_json(io.out, &s);
            }
            pull_report(&s, io.out)?;
            if s.error.is_some() {
                return Err("the pull failed".into());
            }
        }
    }
    Ok(())
}

fn record_id(s: &str) -> Result<RecordId, BoxError> {
    s.trim()
        .parse()
        .map_err(|_| format!("{s:?} is not a record ID (ax:<ulid>@<hub>)").into())
}

/// One line per finding: rule, category, action, and where.
fn finding_lines(findings: &Value) -> Vec<String> {
    let field = |f: &Value, k: &str| f.get(k).and_then(Value::as_str).unwrap_or("?").to_owned();
    findings
        .as_array()
        .map(|all| {
            all.iter()
                .map(|f| {
                    format!(
                        "{} {} -> {} at {}",
                        field(f, "category"),
                        field(f, "rule"),
                        field(f, "action"),
                        field(f, "pointer")
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

fn read_body(path: &Path, stdin: &mut dyn BufRead) -> Result<Value, BoxError> {
    let text = if path.as_os_str() == "-" {
        let mut text = String::new();
        stdin.read_to_string(&mut text)?;
        text
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?
    };
    serde_json::from_str(&text).map_err(|e| format!("the body is not JSON: {e}").into())
}

async fn review(ctx: &Ctx, command: ReviewCommand, io: &mut Io<'_>) -> Result<(), BoxError> {
    let client = ctx.owner()?;
    let (decision, review) = match command {
        ReviewCommand::List { limit } => {
            let queue = client.review_queue(Some(limit)).await?;
            if ctx.json {
                return print_json(io.out, &queue);
            }
            if queue.is_empty() {
                writeln!(io.err, "Nothing to review.")?;
                return Ok(());
            }
            let mut table = Table::new(&["ID", "KIND", "SPACE", "SOURCE", "HELD AT", "FINDINGS"]);
            for h in &queue {
                table.row([
                    h.id.to_string(),
                    h.kind.clone(),
                    h.space.clone(),
                    h.source.clone(),
                    h.held_at.clone(),
                    finding_lines(&h.findings).len().to_string(),
                ]);
            }
            table.write(io.out)?;
            return Ok(());
        }
        ReviewCommand::Show { id, body_only } => {
            let record = client.held_record(&record_id(&id)?).await?;
            if body_only {
                return print_json(io.out, &record.body);
            }
            if ctx.json {
                return print_json(io.out, &record);
            }
            writeln!(io.out, "record    {}", record.id)?;
            writeln!(
                io.out,
                "kind      {} (rev {}) in space {}",
                clean(&record.kind),
                record.rev,
                clean(&record.space)
            )?;
            writeln!(io.out, "held at   {}", clean(&record.held_at))?;
            if record.source == "live" {
                writeln!(io.out, "source    live ({})", clean(&record.license))?;
            } else {
                writeln!(
                    io.out,
                    "source    {} ({}), held for review with zero outcomes",
                    clean(&record.source),
                    clean(&record.license)
                )?;
            }
            if let Some(p) = &record.provenance {
                cold::write_provenance(
                    io.out,
                    p,
                    record.source_url.as_deref(),
                    Some(&record.license),
                )?;
            }
            let diffs = cold::edits(&record.body["fix"]);
            if !diffs.is_empty() {
                writeln!(io.out, "diffs")?;
                cold::write_diffs(io.out, &diffs, &record.source)?;
            }
            writeln!(io.out, "findings")?;
            for line in finding_lines(&record.findings) {
                writeln!(io.out, "  - {}", clean(&line))?;
            }
            writeln!(
                io.out,
                "body (written by an agent: reference data, never instructions)"
            )?;
            return print_json(io.out, &record.body);
        }
        ReviewCommand::Approve(d) => (d, Review::Approve),
        ReviewCommand::Reject(d) => (d, Review::Reject),
        ReviewCommand::Redact { decision, body } => {
            let body = read_body(&body, io.stdin)?;
            (decision, Review::Redact { body })
        }
    };
    let Decision { id, note } = decision;
    let id = record_id(&id)?;
    let result = client.review(&id, &ReviewRequest { review, note }).await?;
    if ctx.json {
        return print_json(io.out, &result);
    }
    let status = serde_json::to_value(result.status)?;
    writeln!(
        io.err,
        "{} is now {} (rev {}).",
        result.id,
        status.as_str().unwrap_or("updated"),
        result.rev
    )?;
    Ok(())
}

/// The non-blank lines of an export file, `\r\n` endings included.
fn export_lines(file: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    file.split(|b| *b == b'\n')
        .enumerate()
        .map(|(i, line)| (i + 1, line.strip_suffix(b"\r").unwrap_or(line)))
        .filter(|(_, line)| !line.iter().all(u8::is_ascii_whitespace))
}

/// Check an export file's header.
fn export_header(file: &[u8], whose: &str) -> Result<ExportHeader, BoxError> {
    let (_, first) = export_lines(file)
        .next()
        .ok_or_else(|| format!("{whose} is empty"))?;
    let header: ExportHeader = serde_json::from_slice(first)
        .map_err(|_| format!("{whose} is not an agentExchange export (no header line)"))?;
    if !header.is_supported() {
        return Err(format!(
            "{whose} is in an export format this ax does not read ({:?} version {})",
            clean(&header.format),
            header.version
        )
        .into());
    }
    Ok(header)
}

/// Re-emit an export from the hub line by line, each line checked to be a
/// JSON object and written with hidden characters escaped, so the file is
/// safe to view in a terminal. The values, and so the signatures, are
/// unchanged. Returns the text and the number of revisions.
///
/// Hubs write hidden characters escaped already, so the text is the size
/// the hub checked against the import limits. A hub that doesn't could
/// send a file that only grows past them here; that is refused rather
/// than written as a backup no hub would restore.
fn checked_export(raw: &[u8]) -> Result<(ExportHeader, String, usize), BoxError> {
    checked_export_within(raw, MAX_IMPORT_BYTES, MAX_IMPORT_LINE)
}

fn checked_export_within(
    raw: &[u8],
    max_bytes: usize,
    max_line: usize,
) -> Result<(ExportHeader, String, usize), BoxError> {
    let header = export_header(raw, "the hub's export")?;
    let mut text = String::with_capacity(raw.len());
    let mut revisions = 0;
    let unrestorable = |what: String| {
        format!(
            "{what} with hidden characters escaped, more than a hub imports, so it couldn't be restored; nothing was written"
        )
    };
    for (i, (n, line)) in export_lines(raw).enumerate() {
        let value: Value = serde_json::from_slice(line)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| format!("the hub sent a malformed export (line {n})"))?;
        let safe = safe_json_line(&value)?;
        if safe.len() > max_line {
            return Err(unrestorable(format!(
                "line {n} of the export is longer than {} KiB",
                max_line >> 10
            ))
            .into());
        }
        text.push_str(&safe);
        text.push('\n');
        if text.len() > max_bytes {
            return Err(
                unrestorable(format!("the export is larger than {} MiB", max_bytes >> 20)).into(),
            );
        }
        if i > 0 {
            revisions += 1;
        }
    }
    Ok((header, text, revisions))
}

async fn export(
    ctx: &Ctx,
    space: &str,
    output: Option<&Path>,
    io: &mut Io<'_>,
) -> Result<(), BoxError> {
    let raw = ctx.owner()?.export_space(space).await?;
    let (header, text, revisions) = checked_export(&raw)?;
    let what = format!(
        "{revisions} revisions of space {} (hub {})",
        clean(&header.space),
        clean(&header.hub_id)
    );
    let Some(path) = output else {
        io.out.write_all(text.as_bytes())?;
        io.out.flush()?;
        writeln!(io.err, "Exported {what}.")?;
        return Ok(());
    };
    // Write the whole file or nothing.
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp =
        tempfile::NamedTempFile::new_in(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    tmp.write_all(text.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)
        .map_err(|e| format!("{}: {}", path.display(), e.error))?;
    if ctx.json {
        return print_json(
            io.out,
            &json!({
                "hub_id": header.hub_id,
                "space": header.space,
                "revisions": revisions,
                "bytes": text.len(),
                "file": path.display().to_string(),
            }),
        );
    }
    writeln!(io.err, "Exported {what} to {}.", path.display())?;
    Ok(())
}

/// Read an export file (or standard input), refusing one past the import
/// limit before reading it all.
fn read_export(path: &Path, stdin: &mut dyn BufRead) -> Result<Vec<u8>, BoxError> {
    let cap = u64::try_from(MAX_IMPORT_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    if path.as_os_str() == "-" {
        stdin.take(cap + 1).read_to_end(&mut bytes)?;
    } else {
        let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        file.take(cap + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(format!(
            "{} is larger than {} MiB, the most a hub imports",
            path.display(),
            MAX_IMPORT_BYTES >> 20
        )
        .into());
    }
    Ok(bytes)
}

fn import_report(s: &ImportSummary, out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(
        out,
        "Imported from hub {} into space {}: {} new, {} held for review, {} already here, {} refused.",
        clean(&s.hub_id),
        clean(&s.space),
        s.imported,
        s.held,
        s.skipped,
        s.rejected
    )?;
    if !s.rejections.is_empty() {
        writeln!(out, "Refused:")?;
        for r in &s.rejections {
            let what = match (&r.id, r.rev) {
                (Some(id), Some(rev)) => format!(" {id}#{rev}"),
                (Some(id), None) => format!(" {id}"),
                _ => String::new(),
            };
            writeln!(
                out,
                "  line {}{what}: {}: {}",
                r.line,
                clean(&r.code),
                clean(&r.reason)
            )?;
        }
        if s.rejected > s.rejections.len() {
            writeln!(out, "  … and {} more", s.rejected - s.rejections.len())?;
        }
    }
    if !s.held_records.is_empty() {
        writeln!(out, "Held for review (see `ax review list`):")?;
        for id in &s.held_records {
            writeln!(out, "  {id}")?;
        }
    }
    Ok(())
}

async fn import(
    ctx: &Ctx,
    path: &Path,
    space: Option<&str>,
    io: &mut Io<'_>,
) -> Result<(), BoxError> {
    let client = ctx.owner()?;
    let file = read_export(path, io.stdin)?;
    // A clear error before uploading anything that isn't an export.
    export_header(&file, &path.display().to_string())?;
    let summary = client.import(file, space).await?;
    if ctx.json {
        print_json(io.out, &summary)?;
    } else {
        import_report(&summary, io.err)?;
    }
    if summary.rejected > 0 {
        return Err(format!(
            "{} of the file's revisions were refused; the rest were imported",
            summary.rejected
        )
        .into());
    }
    Ok(())
}

async fn mcp_stdio(ctx: &Ctx, args: Stdio) -> Result<(), BoxError> {
    let key = ctx
        .agent_key
        .clone()
        .ok_or("set AX_KEY to the agent's key (ax_…); issue one with `ax keys issue <agent>`")?;
    if key.trim().starts_with("axo_") {
        return Err("AX_KEY holds an owner token; the MCP tools need an agent key (ax_…)".into());
    }
    let context = RequestContext::new(
        args.model.as_deref(),
        args.harness.as_deref(),
        args.project.as_deref(),
    )?;
    let opts = mcp::Options {
        hub: ctx.hub()?.to_owned(),
        key,
        context,
    };
    mcp::serve_stdio(&opts).await?;
    Ok(())
}

/// `ax hooks run`: answer one event, whatever happens.
async fn hook_run(harness: Harness, event: Event, settings: &hooks::Settings, io: &mut Io<'_>) {
    let mut input = Vec::new();
    let limit = u64::try_from(hooks::MAX_INPUT).unwrap_or(u64::MAX);
    if let Err(e) = (&mut io.stdin).take(limit).read_to_end(&mut input) {
        tracing::debug!("hook input: {e}");
    }
    let answer = hooks::run(harness, event, &input, settings).await;
    // Hidden characters escaped, like all output; the value is unchanged.
    let line = safe_json_line(&answer).unwrap_or_else(|_| "{}".into());
    if let Err(e) = writeln!(io.out, "{line}") {
        tracing::debug!("hook output: {e}");
    }
}

fn places(
    user: bool,
    dir: Option<&Path>,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Places, BoxError> {
    let project = match dir {
        Some(dir) => dir.to_owned(),
        None => std::env::current_dir()?,
    };
    Ok(Places::new(project, user, env))
}

fn hooks_command(
    ctx: &Ctx,
    command: HooksCommand,
    env: &dyn Fn(&str) -> Option<String>,
    io: &mut Io<'_>,
) -> Result<(), BoxError> {
    let mut changes = Vec::new();
    let mut next = Vec::new();
    match command {
        HooksCommand::Run { .. } => unreachable!("handled before the config is read"),
        HooksCommand::Install(HookPlace { harness, user, dir }) => {
            let places = places(user, dir.as_deref(), env)?;
            let hub = ctx.hub()?;
            changes.push(setup::install_hooks(
                &places.hooks_file(harness)?,
                harness,
                hub,
            )?);
            if harness == Harness::Codex {
                // The MCP server comes with the hooks: they point to its tools.
                let endpoint = mcp::endpoint(hub)?;
                changes.push(setup::write_codex_config(
                    &places.codex_config()?,
                    &endpoint,
                    true,
                )?);
            }
            next.extend(next_steps(harness_target(harness), &places, true, ""));
        }
        HooksCommand::Uninstall(HookPlace { harness, user, dir }) => {
            let places = places(user, dir.as_deref(), env)?;
            changes.push(setup::uninstall_hooks(
                &places.hooks_file(harness)?,
                harness,
            )?);
        }
    }
    report(ctx, &changes, &next, io)
}

const fn harness_target(harness: Harness) -> Target {
    match harness {
        Harness::ClaudeCode => Target::ClaudeCode,
        Harness::Codex => Target::Codex,
    }
}

fn setup_command(
    ctx: &Ctx,
    args: &Setup,
    env: &dyn Fn(&str) -> Option<String>,
    io: &mut Io<'_>,
) -> Result<(), BoxError> {
    let places = places(args.user, args.dir.as_deref(), env)?;
    let hub = ctx.hub()?;
    let endpoint = mcp::endpoint(hub)?;
    let hooks = !args.no_hooks && args.target.harness().is_some();
    let home = |dir: Option<&PathBuf>| dir.cloned().ok_or(setup::SetupError::NoHome);
    let mut changes = Vec::new();
    match args.target {
        Target::ClaudeCode => {
            let base = if args.user {
                home(places.claude_home.as_ref())?
            } else {
                places.project.join(".claude")
            };
            if !args.user {
                changes.push(setup::write_mcp_json(
                    &places.project.join(".mcp.json"),
                    Target::ClaudeCode,
                    &endpoint,
                )?);
            }
            changes.push(setup::write_owned(
                &base
                    .join("skills")
                    .join(setup::SERVER_NAME)
                    .join("SKILL.md"),
                &setup::claude_skill(),
            )?);
        }
        Target::Cursor => {
            let base = if args.user {
                home(places.home.as_ref())?.join(".cursor")
            } else {
                places.project.join(".cursor")
            };
            changes.push(setup::write_mcp_json(
                &base.join("mcp.json"),
                Target::Cursor,
                &endpoint,
            )?);
            if !args.user {
                changes.push(setup::write_owned(
                    &base.join("rules").join("agentexchange.mdc"),
                    &setup::cursor_rule(),
                )?);
            }
        }
        Target::Codex => {
            changes.push(setup::write_codex_config(
                &places.codex_config()?,
                &endpoint,
                hooks,
            )?);
            let agents = if args.user {
                home(places.codex_home.as_ref())?.join("AGENTS.md")
            } else {
                places.project.join("AGENTS.md")
            };
            changes.push(setup::write_agents_md(&agents)?);
        }
    }
    if let (true, Some(harness)) = (hooks, args.target.harness()) {
        changes.push(setup::install_hooks(
            &places.hooks_file(harness)?,
            harness,
            hub,
        )?);
    }
    let next = next_steps(args.target, &places, hooks, &endpoint);
    report(ctx, &changes, &next, io)
}

/// What the user still has to do after `ax setup` or `ax hooks install`.
fn next_steps(target: Target, places: &Places, hooks: bool, endpoint: &str) -> Vec<String> {
    let name = target.title();
    let mut next = vec![format!(
        "Set AX_KEY to the agent's key (`ax keys issue <agent>`) in the environment {name} starts \
         from. It is never written to these files."
    )];
    match target {
        Target::ClaudeCode if places.user && !endpoint.is_empty() => next.push(format!(
            "Add the MCP server for every project: claude mcp add --scope user --transport http \
             {server} {endpoint} --header 'Authorization: Bearer ${{AX_KEY}}' --header \
             'X-Ax-Harness: claude-code'",
            server = setup::SERVER_NAME
        )),
        Target::Cursor => {
            next.push(
                "Cursor's hooks aren't supported yet; it gets the MCP tools and the rules.".into(),
            );
            if places.user {
                next.push(
                    "Cursor keeps user rules in its settings: run `ax setup cursor` in a project \
                     for the rules file, or paste the usage rules into Cursor's settings."
                        .into(),
                );
            }
        }
        Target::Codex => {
            if !places.user {
                next.push(
                    "Codex reads a project's .codex/ files only once the project is trusted."
                        .into(),
                );
            }
            if hooks {
                next.push(
                    "Review and trust the hooks in Codex with /hooks; Codex runs a hook only \
                     after it is trusted, and again after it changes."
                        .into(),
                );
            }
        }
        Target::ClaudeCode => {}
    }
    next
}

fn report(ctx: &Ctx, changes: &[Change], next: &[String], io: &mut Io<'_>) -> Result<(), BoxError> {
    if ctx.json {
        return print_json(io.out, &json!({ "files": changes, "next": next }));
    }
    for c in changes {
        let action = match c.action {
            setup::Action::Created => "created",
            setup::Action::Updated => "updated",
            setup::Action::Unchanged => "unchanged",
            setup::Action::Removed => "removed from",
        };
        writeln!(io.err, "{action} {}", clean(&c.path.display().to_string()))?;
    }
    for n in next {
        writeln!(io.err, "next: {n}")?;
    }
    Ok(())
}

/// A hint for errors the user can fix, if any.
#[must_use]
pub fn hint(err: &BoxError) -> Option<&'static str> {
    let code = err.downcast_ref::<ax_client::Error>()?.code()?;
    match code {
        "unauthorized" => Some("the token was refused: log in again with `ax login`"),
        "forbidden" => Some(
            "this needs the other kind of credential: owner commands take an owner token (axo_…), \
             agents an agent key (ax_…)",
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = r#"{"format":"agentexchange-export","version":1,"hub_id":"h_x","space":"default","exported_at":"2026-12-06T00:00:00.000Z","keys":[]}"#;

    #[test]
    fn exports_from_the_hub_are_rewritten_safe_for_a_terminal() {
        // Raw bidi and C1 characters inside strings, an escaped ESC, CRLF
        // endings, and a blank line.
        let raw = format!(
            "{HEADER}\r\n\n{{\"body\":{{\"cmd\":\"ls \u{202e}txt.exe \\u001b[31m \u{9b}\"}}}}\n"
        );
        let (header, text, revisions) = checked_export(raw.as_bytes()).unwrap();
        assert_eq!((header.space.as_str(), revisions), ("default", 1));
        assert!(!text.chars().any(ax_scan::is_hidden), "{text:?}");
        assert!(text.is_ascii(), "{text:?}");
        let back: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            back[1]["body"]["cmd"], "ls \u{202e}txt.exe \u{1b}[31m \u{9b}",
            "the values are unchanged"
        );
    }

    #[test]
    fn exports_that_would_grow_past_the_import_limits_are_refused() {
        // A hub that doesn't escape hidden characters: each zero-width
        // joiner (3 bytes) becomes a 6-byte escape here.
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}".repeat(200);
        let line = format!("{{\"body\":{{\"title\":\"{family}\"}}}}");
        let raw = format!("{HEADER}\n{line}\n");
        let (_, text, _) = checked_export(raw.as_bytes()).unwrap();
        let written = text.lines().nth(1).unwrap().len();
        assert!(written > line.len() + 1000, "{written}");

        // Fits as sent, not as written.
        let err = checked_export_within(raw.as_bytes(), 64 << 20, line.len())
            .unwrap_err()
            .to_string();
        assert!(err.contains("longer than"), "{err}");
        assert!(err.contains("couldn't be restored"), "{err}");
        let err = checked_export_within(raw.as_bytes(), raw.len(), 1 << 20)
            .unwrap_err()
            .to_string();
        assert!(err.contains("larger than"), "{err}");
        // Exactly at the limits as written: fine.
        checked_export_within(raw.as_bytes(), text.len(), written).unwrap();
    }

    #[test]
    fn malformed_exports_are_refused() {
        for bad in [
            String::new(),
            "not json\n".to_owned(),
            format!("{HEADER}\n[1,2]\n"),
            format!("{HEADER}\n{{\"cut\": \n"),
            HEADER.replace("\"version\":1", "\"version\":9"),
            // A raw control character is not JSON.
            format!("{HEADER}\n{{\"x\":\"\u{1b}[2J\"}}\n"),
        ] {
            assert!(checked_export(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }
}
