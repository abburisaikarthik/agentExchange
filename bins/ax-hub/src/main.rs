//! The agentExchange hub server.
//!
//! - `ax-hub serve`: run the hub (migrations, bootstrap, the embedding,
//!   webhook, and federation workers, `/v1`, and `/fed/v1`).
//! - `ax-hub owner token`: mint an owner token on the hub host, for the
//!   CLI or for recovery.

use std::{
    io::{IsTerminal as _, Write as _},
    net::SocketAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use ax_core::{Hub, OutboundTargets, WebhookTargets};
use ax_crypto::SigningKey;
use ax_embed::{Embedder, HashEmbedder, LocalEmbedder, LocalModel};
use ax_fed::{Federation, PullTiming, Url};
use ax_store::Store;
use clap::{ArgAction, Args, Parser, Subcommand, builder::BoolishValueParser};
use data_encoding::HEXLOWER;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// How often the embedding worker sweeps without a signal.
const INDEX_SWEEP: Duration = Duration::from_secs(60);

#[derive(Debug, Parser)]
#[command(name = "ax-hub", version, about = "The agentExchange hub server.")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the hub.
    Serve(Box<Serve>),
    /// Owner administration on the hub host.
    Owner {
        #[command(subcommand)]
        command: OwnerCommand,
    },
}

#[derive(Debug, Subcommand)]
enum OwnerCommand {
    /// Mint an owner token (`axo_…`) for the hub's owner. The token is
    /// printed once; the hub keeps only its hash.
    Token {
        #[command(flatten)]
        common: Common,
        /// What the token is for (shown in token listings).
        #[arg(long, default_value = "cli")]
        label: String,
        /// Lifetime in hours; no expiry if omitted.
        #[arg(long)]
        hours: Option<u32>,
    },
}

#[derive(Debug, Args)]
struct Common {
    /// Postgres URL.
    #[arg(long, env = "AX_DATABASE_URL", hide_env_values = true)]
    database_url: String,
    /// The hub's Ed25519 signing key (hex seed). Created on first boot.
    #[arg(long, env = "AX_KEY_FILE", default_value = "ax-data/hub.key")]
    key_file: PathBuf,
}

#[derive(Debug, Args)]
struct Serve {
    #[command(flatten)]
    common: Common,
    /// Address to listen on.
    #[arg(long, env = "AX_BIND", default_value = "127.0.0.1:8080")]
    bind: SocketAddr,
    /// Embedding model for search: `granite` (default), `bge`, or `hash`
    /// (no model download; for development and tests).
    #[arg(long, env = "AX_EMBEDDER", default_value = "granite")]
    embedder: String,
    /// Model cache directory (defaults to the per-user cache).
    #[arg(long, env = "AX_MODEL_CACHE")]
    model_cache: Option<PathBuf>,
    /// Display name of the owner created on first boot.
    #[arg(long, env = "AX_OWNER_NAME", default_value = "owner")]
    owner_name: String,
    /// Sustained requests per minute per agent key or owner token.
    #[arg(long, env = "AX_RATE_PER_MINUTE", default_value = "600")]
    rate_per_minute: NonZeroU32,
    /// Burst size per agent key or owner token.
    #[arg(long, env = "AX_RATE_BURST", default_value = "60")]
    rate_burst: NonZeroU32,
    /// Host names `/mcp` accepts in the `Host` header (comma-separated):
    /// the hub's public names in production.
    #[arg(
        long,
        env = "AX_ALLOWED_HOSTS",
        value_delimiter = ',',
        default_value = "localhost,127.0.0.1,::1"
    )]
    allowed_hosts: Vec<String>,
    /// The key webhook secrets are derived from (hex). Created on first
    /// boot; back it up with the signing key. Changing it changes every
    /// webhook's secret.
    #[arg(
        long,
        env = "AX_WEBHOOK_KEY_FILE",
        default_value = "ax-data/webhook.key"
    )]
    webhook_key_file: PathBuf,
    /// Let webhooks use plain http:// and loopback addresses, for
    /// development and tests only. Other private addresses stay refused.
    #[arg(long, env = "AX_WEBHOOK_ALLOW_LOOPBACK", action = ArgAction::SetTrue, value_parser = BoolishValueParser::new())]
    webhook_allow_loopback: bool,
    /// The hub's public base URL (like `https://hub.example`), which peer
    /// hubs sign their requests to. Set it when the hub is behind TLS or a
    /// proxy; without it, peers must reach the hub at `http://<Host>`.
    #[arg(long, env = "AX_PUBLIC_URL")]
    public_url: Option<Url>,
    /// Let peer URLs use plain http:// and loopback addresses, for
    /// development and tests only. Other private addresses stay refused.
    #[arg(long, env = "AX_PEER_ALLOW_LOOPBACK", action = ArgAction::SetTrue, value_parser = BoolishValueParser::new())]
    peer_allow_loopback: bool,
    /// Sustained /fed/v1 requests per minute per peer hub.
    #[arg(long, env = "AX_PEER_RATE_PER_MINUTE", default_value = "120")]
    peer_rate_per_minute: NonZeroU32,
    /// Burst size per peer hub.
    #[arg(long, env = "AX_PEER_RATE_BURST", default_value = "30")]
    peer_rate_burst: NonZeroU32,
    /// Seconds between pulls of a peer whose feed was read to the end.
    #[arg(long, env = "AX_PULL_INTERVAL", default_value = "300")]
    pull_interval: u64,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=info".into()),
        )
        .with_writer(std::io::stderr)
        // No colour codes in container logs and files.
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    match Cli::parse().command {
        Command::Serve(args) => serve(*args).await,
        Command::Owner {
            command:
                OwnerCommand::Token {
                    common,
                    label,
                    hours,
                },
        } => owner_token(common, &label, hours).await,
    }
}

/// Load the signing key, creating it (mode 0600 on Unix) if absent.
fn load_or_create_key(path: &Path) -> Result<SigningKey, BoxError> {
    let seed = load_or_create_secret(path, "the hub signing key")?;
    Ok(SigningKey::from_secret_bytes(&seed))
}

/// Load a 32-byte secret kept as hex in `path`, creating it (mode 0600 on
/// Unix) if absent.
fn load_or_create_secret(path: &Path, what: &str) -> Result<Zeroizing<[u8; 32]>, BoxError> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let bytes = Zeroizing::new(
                HEXLOWER
                    .decode(text.trim().as_bytes())
                    .map_err(|e| format!("{}: not a hex key: {e}", path.display()))?,
            );
            let seed: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| format!("{}: a key is 32 bytes", path.display()))?;
            Ok(Zeroizing::new(seed))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)?;
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(seed.as_mut_slice())?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut file = opts.open(path)?;
            let hex = Zeroizing::new(HEXLOWER.encode(seed.as_slice()));
            file.write_all(hex.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            tracing::info!(path = %path.display(), "created {what}; back it up");
            Ok(seed)
        }
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

async fn open(common: &Common) -> Result<(Store, SigningKey), BoxError> {
    let store = Store::connect(&common.database_url).await?;
    store.migrate().await?;
    let key = load_or_create_key(&common.key_file)?;
    Ok((store, key))
}

async fn load_embedder(name: &str, cache: Option<PathBuf>) -> Result<Arc<dyn Embedder>, BoxError> {
    if name == "hash" {
        tracing::warn!("using the hashing embedder: search quality is for development only");
        return Ok(Arc::new(HashEmbedder::new(256)));
    }
    let model = LocalModel::parse(name).ok_or_else(|| format!("unknown embedder {name:?}"))?;
    let cache = cache.unwrap_or_else(ax_embed::default_cache_dir);
    tracing::info!(model = model.id(), cache = %cache.display(), "loading the embedding model");
    let embedder =
        tokio::task::spawn_blocking(move || LocalEmbedder::load(model, &cache)).await??;
    Ok(Arc::new(embedder))
}

async fn serve(args: Serve) -> Result<(), BoxError> {
    let (store, key) = open(&args.common).await?;
    let embedder = load_embedder(&args.embedder, args.model_cache).await?;
    let webhook_key = load_or_create_secret(&args.webhook_key_file, "the webhook key")?;
    let targets = if args.webhook_allow_loopback {
        tracing::warn!("webhooks may use http:// and loopback addresses: for development only");
        WebhookTargets::AllowLoopback
    } else {
        WebhookTargets::Public
    };
    if let Some(u) = &args.public_url
        && (!matches!(u.scheme(), "http" | "https") || u.host().is_none())
    {
        return Err(format!("--public-url {u}: give an http(s) base URL").into());
    }
    let peer_targets = if args.peer_allow_loopback {
        tracing::warn!("peers may use http:// and loopback addresses: for development only");
        OutboundTargets::AllowLoopback
    } else {
        OutboundTargets::Public
    };
    let timing = PullTiming {
        interval: Duration::from_secs(args.pull_interval.max(1)),
        ..PullTiming::default()
    };
    let mut hub = Hub::new(store, key)
        .with_embedder(embedder)
        .with_webhook_key(*webhook_key)
        .with_webhook_targets(targets);
    hub.bootstrap().await?;
    let (owner, created) = hub.ensure_owner(&args.owner_name).await?;
    if created {
        let token = hub.issue_owner_token(owner.id, "first-boot", None).await?;
        // Shown once, like the setup token of ADR-0014. Revoke it once the
        // owner has minted their own.
        eprintln!(
            "\nFirst boot: created owner {:?}.\nOwner token (shown once, store it now):\n\n    {}\n",
            owner.display_name, token.secret
        );
    }
    let hub = Arc::new(hub);
    tracing::info!(hub_id = %hub.hub_id(), "hub ready");

    let shutdown = CancellationToken::new();
    let indexer = {
        let hub = Arc::clone(&hub);
        let stop = shutdown.clone();
        tokio::spawn(async move { hub.run_indexer(INDEX_SWEEP, stop.cancelled()).await })
    };
    let webhooks = {
        let hub = Arc::clone(&hub);
        let stop = shutdown.clone();
        tokio::spawn(async move { hub.run_webhooks(stop.cancelled()).await })
    };
    let fed = Arc::new(Federation::new(Arc::clone(&hub), peer_targets, timing)?);
    let puller = {
        let fed = Arc::clone(&fed);
        let stop = shutdown.clone();
        tokio::spawn(async move { fed.run(stop.cancelled()).await })
    };
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening");
    let stop = shutdown.clone();
    let options = ax_hub::Options {
        rate: ax_hub::RateLimit {
            per_minute: args.rate_per_minute,
            burst: args.rate_burst,
        },
        allowed_hosts: args.allowed_hosts,
        bulk: ax_hub::BulkLimits::default(),
        federation: ax_hub::FedOptions {
            public_url: args.public_url,
            rate: ax_hub::RateLimit {
                per_minute: args.peer_rate_per_minute,
                burst: args.peer_rate_burst,
            },
            targets: peer_targets,
            timing,
        },
    };
    axum::serve(listener, ax_hub::app_with_federation(hub, fed, options))
        .with_graceful_shutdown(async move {
            wait_for_signal().await;
            stop.cancel();
        })
        .await?;
    shutdown.cancel();
    indexer.await?;
    webhooks.await?;
    puller.await?;
    Ok(())
}

async fn wait_for_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
    tracing::info!("shutting down");
}

async fn owner_token(common: Common, label: &str, hours: Option<u32>) -> Result<(), BoxError> {
    let (store, key) = open(&common).await?;
    let hub = Hub::new(store, key);
    let (owner, _) = hub.ensure_owner("owner").await?;
    let lifetime = hours.map(|h| time::Duration::hours(i64::from(h)));
    let token = hub.issue_owner_token(owner.id, label, lifetime).await?;
    // The token alone on stdout, so it can be piped into a secret store.
    println!("{}", token.secret);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_flags_take_the_usual_spellings() {
        let serve = |args: &[&str]| match Cli::try_parse_from(
            ["ax-hub", "serve", "--database-url", "postgres://x"]
                .iter()
                .chain(args),
        )
        .unwrap()
        .command
        {
            Command::Serve(s) => s,
            Command::Owner { .. } => unreachable!(),
        };
        assert!(!serve(&[]).peer_allow_loopback);
        let s = serve(&["--peer-allow-loopback", "--webhook-allow-loopback"]);
        assert!(s.peer_allow_loopback && s.webhook_allow_loopback);
    }
}
