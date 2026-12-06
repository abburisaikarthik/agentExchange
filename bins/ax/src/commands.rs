//! What each subcommand does.

use std::{
    io::{BufRead, Write},
    path::{Path, PathBuf},
};

use ax_api::{AgentView, CreateAgent, CreateSpace, KeyView, RequestContext, Review, ReviewRequest};
use ax_client::Client;
use ax_schema::RecordId;
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    BoxError,
    cli::{
        AgentsCommand, Cli, Command, Decision, KeysCommand, Login, McpCommand, ReviewCommand,
        SpacesCommand, Stdio, TokensCommand, Visibility,
    },
    config::Config,
    mcp,
    output::{Table, clean, safe_json},
};

/// Environment variable with an owner token; it overrides the saved one.
pub const OWNER_TOKEN_ENV: &str = "AX_OWNER_TOKEN";
/// Environment variable with the agent key for `ax mcp stdio`.
pub const AGENT_KEY_ENV: &str = "AX_KEY";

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
                     `ax login --with-token --hub {hub}` or set AX_OWNER_TOKEN"
                )
                .into(),
                None => "not logged in: run `ax login --with-token` or set AX_OWNER_TOKEN \
                         to an owner token"
                    .into(),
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
    let env = |name| env(name).and_then(|v: String| non_empty(&v));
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
    let owner_token = env_owner_token.or_else(|| saved_token.filter(|_| saved_fits));
    let ctx = Ctx {
        hub,
        config_path,
        config,
        owner_token,
        owner_token_from_env,
        saved_for_other_hub,
        agent_key: env(AGENT_KEY_ENV),
        json: cli.json,
    };
    match cli.command {
        Command::Login(login) => self::login(ctx, &login, io).await,
        Command::Logout { revoke } => logout(ctx, revoke, io).await,
        Command::Status => status(&ctx, io).await,
        Command::Agents { command } => agents(&ctx, command, io).await,
        Command::Keys { command } => keys(&ctx, command, io).await,
        Command::Tokens { command } => tokens(&ctx, command, io).await,
        Command::Spaces { command } => spaces(&ctx, command, io).await,
        Command::Review { command } => review(&ctx, command, io).await,
        Command::Mcp {
            command: McpCommand::Stdio(args),
        } => mcp_stdio(&ctx, args).await,
    }
}

/// Print JSON, with hidden characters escaped (the value is unchanged).
fn print_json(out: &mut dyn Write, value: &impl Serialize) -> Result<(), BoxError> {
    writeln!(out, "{}", safe_json(value)?)?;
    Ok(())
}

async fn login(mut ctx: Ctx, args: &Login, io: &mut Io<'_>) -> Result<(), BoxError> {
    if !args.with_token {
        return Err(
            "pass --with-token and an owner token on standard input, e.g. \
                    `ax-hub owner token | ax login --with-token --hub https://…` \
                    (browser sign-in arrives with the web UI)"
                .into(),
        );
    }
    let hub = ctx.hub()?.to_owned();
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
    client.owner_tokens().await?;
    let known = client.well_known().await?;
    ctx.config.hub = Some(hub.clone());
    ctx.config.owner_token = Some(token.to_owned());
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

/// Revoke this owner token on the hub; returns its display prefix.
async fn revoke_owner_token(hub: &str, token: &str) -> Result<String, BoxError> {
    let client = Client::new(hub)?.with_token(token)?;
    let tokens = client.owner_tokens().await?;
    let current = current_token(&tokens, Some(token))
        .ok_or("the hub does not list this token; not revoked, still logged in")?;
    client.revoke_owner_token(current.id).await?;
    Ok(current.prefix.clone())
}

/// Forget the saved token. With `--revoke`, first end every token this
/// touches on the hub: the one in use (`AX_OWNER_TOKEN` overrides the saved
/// one) and the saved one.
async fn logout(mut ctx: Ctx, revoke: bool, io: &mut Io<'_>) -> Result<(), BoxError> {
    let saved = ctx.config.owner_token.as_deref().and_then(non_empty);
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
        let mut targets = Vec::new();
        if let Some(token) = env_token {
            targets.push((ctx.hub()?.to_owned(), token));
        }
        if let Some(token) = saved.clone() {
            let hub = ctx
                .config
                .hub
                .clone()
                .ok_or("the saved token has no hub; not revoked, still logged in")?;
            if !targets
                .iter()
                .any(|(h, t)| *t == token && same_hub(h, &hub))
            {
                targets.push((hub, token));
            }
        }
        for (hub, token) in &targets {
            let prefix = revoke_owner_token(hub, token).await?;
            if !ctx.json {
                writeln!(io.err, "Revoked token {} on {hub}.", clean(&prefix))?;
            }
            revoked.push(prefix);
        }
    }
    if saved.is_some() {
        ctx.config.owner_token = None;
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
        Ok(owner) => match owner.owner_tokens().await {
            Ok(tokens) => {
                let current = current_token(&tokens, ctx.owner_token.as_deref());
                json!({
                    "logged_in": true,
                    "state": "logged_in",
                    "token": current.map(|t| &t.prefix),
                    "expires_at": current.and_then(|t| t.expires_at.as_ref()),
                })
            }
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
        format!("token refused: {error} (ax login --with-token)")
    } else if owner["state"] == "unverified" {
        format!("could not check the token: {error}")
    } else {
        let expiry = owner["expires_at"].as_str().unwrap_or("never");
        format!(
            "logged in with {}… (expires {})",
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
        TokensCommand::Revoke { token } => {
            client.revoke_owner_token(token).await?;
            if ctx.json {
                return print_json(io.out, &json!({ "revoked": token }));
            }
            writeln!(io.err, "Revoked token {token}.")?;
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
            let mut table = Table::new(&["ID", "KIND", "SPACE", "HELD AT", "FINDINGS"]);
            for h in &queue {
                table.row([
                    h.id.to_string(),
                    h.kind.clone(),
                    h.space.clone(),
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

/// A hint for errors the user can fix, if any.
#[must_use]
pub fn hint(err: &BoxError) -> Option<&'static str> {
    let code = err.downcast_ref::<ax_client::Error>()?.code()?;
    match code {
        "unauthorized" => Some("the token was refused: log in again with `ax login --with-token`"),
        "forbidden" => Some(
            "this needs the other kind of credential: owner commands take an owner token (axo_…), \
             agents an agent key (ax_…)",
        ),
        _ => None,
    }
}
