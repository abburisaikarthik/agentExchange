//! The agentExchange hub server.
//!
//! - `ax-hub serve`: run the hub (migrations, bootstrap, the embedding,
//!   webhook, and federation workers, `/v1`, `/fed/v1`, and the web UI).
//!   Until an owner has a passkey it logs a one-time setup token for `/setup`.
//! - `ax-hub owner token`: mint an owner token on the hub host, for
//!   automation or recovery.
//! - `ax-hub owner recover`: a one-time token to register a new passkey
//!   for the owner at `/setup`, when every passkey and recovery code is
//!   lost (or on a hub set up before passkeys).
//! - `ax-hub openapi`: print the OpenAPI document (for the web UI's
//!   generated client).
//! - `ax-hub healthcheck`: exit 0 if the hub on this host answers
//!   `/healthz` (the container healthcheck; the image has no curl).
//! - `ax-hub audit verify`: recompute the audit log's hash chain and print
//!   its length and head (backups and restore drills record and compare
//!   it).
//! - `ax-hub models fetch`: download and check an embedding model into a
//!   cache directory, so an image can ship it.
//! - `ax-hub migrate`: apply migrations and create the search index as
//!   the database owner, and set up the role the hub runs as (ADR-0035).
//! - `ax-hub integrity verify`: re-verify the audit chain and every stored
//!   revision's hash and signature (ADR-0035); `serve` runs it daily.

use std::{
    io::{IsTerminal as _, Write as _},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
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
use opentelemetry::{KeyValue, trace::TracerProvider as _};
use opentelemetry_sdk::{Resource, metrics::SdkMeterProvider, trace::SdkTracerProvider};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::{layer::SubscriberExt as _, util::SubscriberInitExt as _};
use zeroize::Zeroizing;

/// How often the embedding worker sweeps without a signal.
const INDEX_SWEEP: Duration = Duration::from_secs(60);
/// How often the term-statistics worker counts the search documents.
const TERM_STATS_CHECK: Duration = Duration::from_secs(60);
/// How often the hub's state gauges are read, when telemetry is on.
const STATE_GAUGES: Duration = Duration::from_secs(30);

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
    /// Print the `/v1` OpenAPI document.
    Openapi,
    /// Exit 0 if the hub listening on this host answers `/healthz` within
    /// 5 seconds (it checks the database too). For container healthchecks.
    Healthcheck {
        /// The hub's listening address; an unspecified address
        /// (`0.0.0.0`, `::`) is checked on loopback.
        #[arg(long, env = "AX_BIND", default_value = "127.0.0.1:8080")]
        bind: SocketAddr,
    },
    /// The audit log.
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Embedding models.
    Models {
        #[command(subcommand)]
        command: ModelsCommand,
    },
    /// Apply pending migrations and create the search index for the
    /// embedding model, as the database owner; with `--app-role`, also
    /// create or update the role the hub runs as and grant it what it
    /// needs (ADR-0035). Idempotent: run it before every start of a new
    /// version. Prints `{"migrations": N, "app_role": ...}`.
    Migrate(Migrate),
    /// The stored history's integrity (ADR-0035).
    Integrity {
        #[command(subcommand)]
        command: IntegrityCommand,
    },
}

#[derive(Debug, Args)]
struct Migrate {
    #[command(flatten)]
    database: Database,
    /// The embedding model the hub will run (`granite`, `bge`, or
    /// `hash`): its search index is created here, as the owner.
    #[arg(long, env = "AX_EMBEDDER", default_value = "granite")]
    embedder: String,
    /// The role the hub connects as: created if missing, given exactly the
    /// hub's privileges, and its password set from `--app-password-file`.
    #[arg(long, env = "AX_DB_APP_ROLE", requires = "app_password_file")]
    app_role: Option<String>,
    /// A file holding the application role's password.
    #[arg(long, env = "AX_DB_APP_PASSWORD_FILE")]
    app_password_file: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum IntegrityCommand {
    /// Recompute the audit log's hash chain, and every stored revision's
    /// content hash and signature against the keys this hub holds and the
    /// revision chains. Prints the report as JSON; fails if anything
    /// doesn't verify. Read-only: it runs no migrations.
    Verify {
        #[command(flatten)]
        database: Database,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Recompute every hash in the audit log's chain and print
    /// `{"entries": N, "head": "<hex>"}`. Fails, naming the first bad
    /// entry, if the chain is broken. Read-only: it runs no migrations.
    Verify {
        #[command(flatten)]
        database: Database,
    },
}

#[derive(Debug, Subcommand)]
enum ModelsCommand {
    /// Download an embedding model at its pinned revision into the cache
    /// and check that it loads. `serve` then finds it there without
    /// network access.
    Fetch {
        /// The model: `granite` or `bge`.
        #[arg(long, env = "AX_EMBEDDER", default_value = "granite")]
        embedder: String,
        /// The cache directory (defaults to the per-user cache).
        #[arg(long, env = "AX_MODEL_CACHE")]
        model_cache: Option<PathBuf>,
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
    /// Print a one-time enrollment link (30 minutes) that registers a new
    /// passkey for the owner and replaces the recovery codes. Signs out
    /// every browser. For an owner who lost every passkey and recovery
    /// code, or a hub set up before passkeys.
    Recover {
        #[command(flatten)]
        common: Common,
        /// The hub's public URL, for the printed link.
        #[arg(long, env = "AX_PUBLIC_URL")]
        public_url: Option<String>,
    },
}

#[derive(Debug, Args)]
struct Database {
    /// Postgres URL. To keep the password out of the environment, leave it
    /// out of the URL and use `--database-password-file`.
    #[arg(long, env = "AX_DATABASE_URL", hide_env_values = true)]
    database_url: String,
    /// A file holding the database password (a container secret, say). It
    /// replaces any password in the URL; one trailing newline is ignored.
    #[arg(long, env = "AX_DATABASE_PASSWORD_FILE")]
    database_password_file: Option<PathBuf>,
}

impl Database {
    async fn connect(&self) -> Result<Store, BoxError> {
        let password = self
            .database_password_file
            .as_deref()
            .map(read_password_file)
            .transpose()?;
        Ok(Store::connect_with_password(
            &self.database_url,
            password.as_deref().map(String::as_str),
        )
        .await?)
    }
}

/// A password from `path`, without one trailing newline (`\n` or
/// `\r\n`), which editors and `echo` add.
fn read_password_file(path: &Path) -> Result<Zeroizing<String>, BoxError> {
    let mut text = Zeroizing::new(
        std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?,
    );
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    if text.is_empty() {
        return Err(format!("{}: the password file is empty", path.display()).into());
    }
    Ok(text)
}

#[derive(Debug, Args)]
struct Common {
    #[command(flatten)]
    database: Database,
    /// The hub's Ed25519 signing key (hex seed). Created on first boot
    /// unless `--create-keys false`.
    #[arg(long, env = "AX_KEY_FILE", default_value = "ax-data/hub.key")]
    key_file: PathBuf,
    /// Create the signing key (and for `serve` the webhook key) when its
    /// file is missing. Set it to false once the keys exist, as the
    /// production Compose file does, so a missing or unmounted key file
    /// stops the hub instead of giving it a new identity.
    #[arg(
        long,
        env = "AX_CREATE_KEYS",
        default_value_t = true,
        action = ArgAction::Set,
        value_parser = BoolishValueParser::new()
    )]
    create_keys: bool,
    /// Apply pending migrations at start. Set it to false where the hub's
    /// database role may not change the schema (the production Compose
    /// file runs `ax-hub migrate` first, ADR-0035): the hub then only
    /// checks that the schema is current.
    #[arg(
        long,
        env = "AX_MIGRATE",
        default_value_t = true,
        action = ArgAction::Set,
        value_parser = BoolishValueParser::new()
    )]
    migrate: bool,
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
    /// The URL browsers and peer hubs reach the hub at (an origin, no
    /// path): its host is the passkey relying-party ID, state-changing
    /// browser requests must come from it, and peers sign their requests to
    /// it. Defaults to `http://localhost:<port of --bind>` for browsers;
    /// without it, peers must reach the hub at `http://<Host>`. Set it
    /// behind TLS or a proxy.
    #[arg(long, env = "AX_PUBLIC_URL")]
    public_url: Option<String>,
    /// The built web UI (`web/dist`). Without it the hub serves the API
    /// only.
    #[arg(long, env = "AX_WEB_DIR")]
    web_dir: Option<PathBuf>,
    /// A header that a trusted reverse proxy sets to the client's address
    /// (e.g. `X-Forwarded-For`; its rightmost value is used). Without it
    /// the TCP peer is the client. Set it only behind such a proxy.
    #[arg(long, env = "AX_CLIENT_IP_HEADER")]
    client_ip_header: Option<axum::http::HeaderName>,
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
    /// Hours between integrity checks of the stored history; 0 turns them
    /// off.
    #[arg(long, env = "AX_INTEGRITY_INTERVAL", default_value = "24")]
    integrity_interval: u64,
    /// Seconds after start before the first integrity check.
    #[arg(long, env = "AX_INTEGRITY_DELAY", default_value = "600")]
    integrity_delay: u64,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The OTLP exporters (ADR-0034): on for `serve` when
/// `OTEL_EXPORTER_OTLP_ENDPOINT` is set. The SDK reads the other standard
/// `OTEL_*` variables (sampler, export interval, headers) itself.
struct Telemetry {
    traces: SdkTracerProvider,
    metrics: SdkMeterProvider,
}

impl Telemetry {
    fn init() -> Result<Option<Self>, BoxError> {
        if std::env::var_os("OTEL_EXPORTER_OTLP_ENDPOINT").is_none_or(|v| v.is_empty()) {
            return Ok(None);
        }
        let resource = Resource::builder()
            .with_service_name("ax-hub")
            .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
            .build();
        let traces = SdkTracerProvider::builder()
            .with_batch_exporter(
                opentelemetry_otlp::SpanExporter::builder()
                    .with_http()
                    .build()?,
            )
            .with_resource(resource.clone())
            .build();
        let metrics = SdkMeterProvider::builder()
            .with_periodic_exporter(
                opentelemetry_otlp::MetricExporter::builder()
                    .with_http()
                    .build()?,
            )
            .with_resource(resource)
            .build();
        opentelemetry::global::set_meter_provider(metrics.clone());
        Ok(Some(Self { traces, metrics }))
    }

    /// Export what is buffered, then stop.
    fn shutdown(self) {
        if let Err(e) = self.traces.shutdown() {
            tracing::warn!(error = %e, "could not flush traces");
        }
        if let Err(e) = self.metrics.shutdown() {
            tracing::warn!(error = %e, "could not flush metrics");
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let cli = Cli::parse();
    let telemetry = match cli.command {
        Command::Serve(_) => Telemetry::init()?,
        _ => None,
    };
    let otel = telemetry
        .as_ref()
        .map(|t| tracing_opentelemetry::layer().with_tracer(t.traces.tracer("ax-hub")));
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=info".into()),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                // No colour codes in container logs and files.
                .with_ansi(std::io::stderr().is_terminal()),
        )
        .with(otel)
        .init();
    let on = telemetry.is_some();
    let result = run(cli.command, on).await;
    if let Some(t) = telemetry {
        t.shutdown();
    }
    result
}

async fn run(command: Command, telemetry: bool) -> Result<(), BoxError> {
    match command {
        Command::Serve(args) => serve(*args, telemetry).await,
        Command::Owner {
            command:
                OwnerCommand::Token {
                    common,
                    label,
                    hours,
                },
        } => owner_token(common, &label, hours).await,
        Command::Owner {
            command: OwnerCommand::Recover { common, public_url },
        } => owner_recover(common, public_url.as_deref()).await,
        Command::Openapi => {
            let doc = <ax_hub::api::ApiDoc as utoipa::OpenApi>::openapi();
            println!("{}", doc.to_pretty_json()?);
            Ok(())
        }
        Command::Healthcheck { bind } => healthcheck(bind).await,
        Command::Audit {
            command: AuditCommand::Verify { database },
        } => audit_verify(&database).await,
        Command::Migrate(args) => migrate(&args).await,
        Command::Integrity {
            command: IntegrityCommand::Verify { database },
        } => integrity_verify(&database).await,
        Command::Models {
            command:
                ModelsCommand::Fetch {
                    embedder,
                    model_cache,
                },
        } => {
            if embedder == "hash" {
                return Err("the hashing embedder has no model to fetch".into());
            }
            load_embedder(&embedder, model_cache).await?;
            Ok(())
        }
    }
}

/// Ask the hub listening at `bind` for `/healthz` over plain HTTP/1.1.
async fn healthcheck(bind: SocketAddr) -> Result<(), BoxError> {
    let mut addr = bind;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            Ipv4Addr::LOCALHOST.into()
        } else {
            Ipv6Addr::LOCALHOST.into()
        });
    }
    let check = async {
        let mut stream = tokio::net::TcpStream::connect(addr).await?;
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut head = Vec::with_capacity(256);
        stream.take(4096).read_to_end(&mut head).await?;
        Ok::<_, std::io::Error>(head)
    };
    let response = tokio::time::timeout(Duration::from_secs(5), check)
        .await
        .map_err(|_| format!("{addr}: no answer within 5 seconds"))?
        .map_err(|e| format!("{addr}: {e}"))?;
    let status = response.split(|&b| b == b'\r').next().unwrap_or_default();
    if status.starts_with(b"HTTP/1.1 200 ") {
        Ok(())
    } else {
        Err(format!("{addr}: unhealthy: {}", String::from_utf8_lossy(status)).into())
    }
}

/// Verify the audit chain and print its length and head as JSON.
async fn audit_verify(database: &Database) -> Result<(), BoxError> {
    let store = database.connect().await?;
    let mut conn = store.acquire().await?;
    let (entries, head) = ax_store::audit::verify(&mut conn).await?;
    println!(
        "{}",
        serde_json::json!({ "entries": entries, "head": HEXLOWER.encode(&head) })
    );
    Ok(())
}

/// Load the signing key, creating it (mode 0600 on Unix) if absent and
/// `create` is set.
fn load_or_create_key(path: &Path, create: bool) -> Result<SigningKey, BoxError> {
    let seed = load_or_create_secret(path, "the hub signing key", create)?;
    Ok(SigningKey::from_secret_bytes(&seed))
}

/// Load a 32-byte secret kept as hex in `path`, creating it (mode 0600 on
/// Unix) if absent and `create` is set.
fn load_or_create_secret(
    path: &Path,
    what: &str,
    create: bool,
) -> Result<Zeroizing<[u8; 32]>, BoxError> {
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
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !create => Err(format!(
            "{}: {what} is missing and key creation is off (--create-keys false); \
             mount the key file, or restore it from the backup of the hub's keys",
            path.display()
        )
        .into()),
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
    // The key first: a missing key must not leave a migrated database
    // behind for a hub that can't start.
    let key = load_or_create_key(&common.key_file, common.create_keys)?;
    let store = common.database.connect().await?;
    if common.migrate {
        store.migrate().await?;
    } else {
        store.check_migrated().await?;
    }
    Ok((store, key))
}

/// `ax-hub migrate` (ADR-0035).
async fn migrate(args: &Migrate) -> Result<(), BoxError> {
    // Check everything before touching the database.
    let (model_id, dims) = embedder_index(&args.embedder)?;
    let app = match (&args.app_role, &args.app_password_file) {
        (Some(role), Some(file)) => {
            ax_store::roles::check_role_name(role)?;
            Some((role.as_str(), read_password_file(file)?))
        }
        _ => None,
    };
    let store = args.database.connect().await?;
    let before = applied_migrations(&store).await?;
    store.migrate().await?;
    let applied = applied_migrations(&store).await? - before;
    let mut conn = store.acquire().await?;
    ax_store::search::ensure_vector_index(&mut conn, &model_id, dims).await?;
    if let Some((role, password)) = &app {
        ax_store::roles::ensure_app_role(&mut conn, role, password).await?;
    }
    tracing::info!(
        applied,
        app_role = app.as_ref().map(|(r, _)| *r),
        "the database is migrated"
    );
    println!(
        "{}",
        serde_json::json!({ "migrations": applied, "app_role": app.as_ref().map(|(r, _)| *r) })
    );
    Ok(())
}

/// Applied migrations, or 0 on a database without the migrations table.
async fn applied_migrations(store: &Store) -> Result<i64, BoxError> {
    let mut conn = store.acquire().await?;
    let exists: bool =
        ax_store::sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    if !exists {
        return Ok(0);
    }
    Ok(
        ax_store::sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success")
            .fetch_one(&mut *conn)
            .await?,
    )
}

/// The search index an embedder needs, without loading the model.
fn embedder_index(name: &str) -> Result<(String, usize), BoxError> {
    if name == "hash" {
        let e = HashEmbedder::new(256);
        return Ok((e.model_id().to_owned(), e.dims()));
    }
    let model = LocalModel::parse(name).ok_or_else(|| format!("unknown embedder {name:?}"))?;
    Ok((model.id().to_owned(), model.dims()))
}

/// `ax-hub integrity verify` (ADR-0035).
async fn integrity_verify(database: &Database) -> Result<(), BoxError> {
    let store = database.connect().await?;
    let report = ax_core::integrity::verify(&store).await?;
    println!("{}", serde_json::to_string(&report)?);
    if report.ok {
        Ok(())
    } else {
        Err("the stored history does not verify (see the report above)".into())
    }
}

/// Check the stored history every `every`, the first time after `first`;
/// log the result and record it as metrics.
async fn run_integrity(
    store: Store,
    metrics: ax_hub::telemetry::Metrics,
    first: Duration,
    every: Duration,
    stop: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(stop);
    let mut wait = first;
    loop {
        tokio::select! {
            () = &mut stop => return,
            () = tokio::time::sleep(wait) => {}
        }
        wait = every;
        match ax_core::integrity::verify(&store).await {
            Ok(r) if r.ok => {
                metrics.record_integrity(&r);
                tracing::info!(
                    audit_entries = r.audit_entries,
                    revisions = r.revisions,
                    unverifiable = r.unverifiable,
                    seconds = r.seconds,
                    "integrity check passed"
                );
            }
            Ok(r) => {
                metrics.record_integrity(&r);
                tracing::error!(
                    audit_error = r.audit_error.as_deref(),
                    failed = r.failed,
                    failures = %serde_json::to_string(&r.failures).unwrap_or_default(),
                    "integrity check FAILED: the stored history was changed outside the hub \
                     (ax-hub integrity verify prints the report)"
                );
            }
            Err(e) => tracing::warn!(error = %e, "could not run the integrity check"),
        }
    }
}

/// Log the audit log's stored head, so log archives keep a record of it
/// that later edits to the database can't change (threat model:
/// tampering).
async fn log_audit_head(store: &Store) -> Result<(), BoxError> {
    let mut conn = store.acquire().await?;
    if let Some((seq, head)) = ax_store::audit::head(&mut conn).await? {
        tracing::info!(
            audit_entries = seq,
            audit_head = %HEXLOWER.encode(&head),
            "audit log head"
        );
    } else {
        tracing::info!("the audit log is empty");
    }
    Ok(())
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

/// Federation settings from the command line (ADR-0028).
fn federation_options(args: &Serve) -> Result<ax_hub::FedOptions, BoxError> {
    // Peers sign their requests to the public URL; without one, to
    // `http://<Host>`.
    let public_url = args
        .public_url
        .as_deref()
        .map(Url::parse)
        .transpose()
        .map_err(|e| format!("--public-url: {e}"))?;
    let targets = if args.peer_allow_loopback {
        tracing::warn!("peers may use http:// and loopback addresses: for development only");
        OutboundTargets::AllowLoopback
    } else {
        OutboundTargets::Public
    };
    Ok(ax_hub::FedOptions {
        public_url,
        rate: ax_hub::RateLimit {
            per_minute: args.peer_rate_per_minute,
            burst: args.peer_rate_burst,
        },
        targets,
        timing: PullTiming {
            interval: Duration::from_secs(args.pull_interval.max(1)),
            ..PullTiming::default()
        },
    })
}

async fn serve(args: Serve, telemetry: bool) -> Result<(), BoxError> {
    let public_url = args
        .public_url
        .clone()
        .unwrap_or_else(|| format!("http://localhost:{}", args.bind.port()));
    if let Some(dir) = &args.web_dir {
        ax_hub::web::WebUi::new(dir)?;
    }
    let federation = federation_options(&args)?;
    // Both keys before the database: a missing one stops the hub at once.
    let webhook_key = load_or_create_secret(
        &args.webhook_key_file,
        "the webhook key",
        args.common.create_keys,
    )?;
    let (store, key) = open(&args.common).await?;
    log_audit_head(&store).await?;
    let embedder = load_embedder(&args.embedder, args.model_cache).await?;
    let targets = if args.webhook_allow_loopback {
        tracing::warn!("webhooks may use http:// and loopback addresses: for development only");
        WebhookTargets::AllowLoopback
    } else {
        WebhookTargets::Public
    };
    let gauge_store = store.clone();
    let mut hub = Hub::new(store, key)
        .with_embedder(embedder)
        .with_webhook_key(*webhook_key)
        .with_webhook_targets(targets)
        .with_public_url(&public_url)?;
    hub.bootstrap().await?;
    if let Some(token) = hub.issue_setup_token().await? {
        // ADR-0025: only in the server's logs, single use, 30 minutes, and
        // only while no owner has a passkey. Restart the hub for a new one.
        tracing::warn!(
            setup_url = %hub.auth_settings().page("/setup"),
            setup_token = %token.as_str(),
            "no owner has a passkey yet: open the setup page and enter this one-time setup token \
             (valid 30 minutes; restart the hub for a new one)"
        );
    }
    let hub = Arc::new(hub);
    tracing::info!(hub_id = %hub.hub_id(), public_url = %public_url, "hub ready");

    let shutdown = CancellationToken::new();
    let metrics = ax_hub::telemetry::Metrics::global();
    let fed = Arc::new(Federation::new(
        Arc::clone(&hub),
        federation.targets,
        federation.timing,
    )?);
    let mut workers = spawn_workers(
        &hub,
        &fed,
        telemetry.then(|| (gauge_store.clone(), metrics.clone())),
        &shutdown,
    );
    if args.integrity_interval > 0 {
        let every = Duration::from_secs(args.integrity_interval.saturating_mul(3600));
        let first = Duration::from_secs(args.integrity_delay);
        let (m, stop) = (metrics.clone(), shutdown.clone());
        workers.push(tokio::spawn(async move {
            run_integrity(gauge_store, m, first, every, stop.cancelled()).await;
        }));
    }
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
        client_ip_header: args.client_ip_header,
        web_dir: args.web_dir,
        federation,
        metrics,
        ..ax_hub::Options::default()
    };
    let app = ax_hub::app_with_federation(hub, fed, options)
        .into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            wait_for_signal().await;
            stop.cancel();
        })
        .await?;
    shutdown.cancel();
    for worker in workers {
        worker.await?;
    }
    Ok(())
}

/// The embedding, term-statistics, webhook, and pull workers, and the state gauges when
/// `gauges` is given; all stop on `shutdown`.
fn spawn_workers(
    hub: &Arc<Hub>,
    fed: &Arc<Federation>,
    gauges: Option<(Store, ax_hub::telemetry::Metrics)>,
    shutdown: &CancellationToken,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut workers = Vec::new();
    let (h, stop) = (Arc::clone(hub), shutdown.clone());
    workers.push(tokio::spawn(async move {
        h.run_indexer(INDEX_SWEEP, stop.cancelled()).await;
    }));
    let (h, stop) = (Arc::clone(hub), shutdown.clone());
    workers.push(tokio::spawn(async move {
        h.run_term_stats(TERM_STATS_CHECK, stop.cancelled()).await;
    }));
    let (h, stop) = (Arc::clone(hub), shutdown.clone());
    workers.push(tokio::spawn(async move {
        h.run_webhooks(stop.cancelled()).await;
    }));
    let (f, stop) = (Arc::clone(fed), shutdown.clone());
    workers.push(tokio::spawn(async move { f.run(stop.cancelled()).await }));
    if let Some((store, metrics)) = gauges {
        let (h, stop) = (Arc::clone(hub), shutdown.clone());
        workers.push(tokio::spawn(async move {
            ax_hub::telemetry::run_state_gauges(h, store, metrics, STATE_GAUGES, stop.cancelled())
                .await;
        }));
    }
    workers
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

async fn owner_recover(common: Common, public_url: Option<&str>) -> Result<(), BoxError> {
    let (store, key) = open(&common).await?;
    let mut hub = Hub::new(store, key);
    if let Some(url) = public_url {
        hub = hub.with_public_url(url)?;
    }
    let (owner, _) = hub.ensure_owner("owner").await?;
    let token = hub.issue_recovery_enrollment(owner.id).await?;
    eprintln!(
        "Open {} and enter this one-time token (valid 30 minutes). It registers a new \
         passkey, replaces the recovery codes, and signs out every browser.",
        hub.auth_settings().page("/setup")
    );
    // The token alone on stdout.
    println!("{}", token.as_str());
    Ok(())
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
            _ => unreachable!(),
        };
        assert!(!serve(&[]).peer_allow_loopback);
        let s = serve(&["--peer-allow-loopback", "--webhook-allow-loopback"]);
        assert!(s.peer_allow_loopback && s.webhook_allow_loopback);
        assert!(serve(&[]).common.create_keys);
        assert!(!serve(&["--create-keys", "false"]).common.create_keys);
        assert!(!serve(&["--create-keys", "0"]).common.create_keys);
    }

    #[test]
    fn password_files_lose_one_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let read = |text: &str| {
            let path = dir.path().join("pw");
            std::fs::write(&path, text).unwrap();
            read_password_file(&path).map(|p| p.as_str().to_owned())
        };
        assert_eq!(read("s3cret").unwrap(), "s3cret");
        assert_eq!(read("s3cret\n").unwrap(), "s3cret");
        assert_eq!(read("s3cret\r\n").unwrap(), "s3cret");
        assert_eq!(read(" s3cret \n\n").unwrap(), " s3cret \n");
        assert!(read("\n").is_err());
        assert!(read_password_file(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn missing_keys_are_created_only_when_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys").join("hub.key");
        let err = load_or_create_key(&path, false).unwrap_err();
        assert!(err.to_string().contains("key creation is off"), "{err}");
        assert!(!path.exists());
        let created = load_or_create_key(&path, true).unwrap();
        let loaded = load_or_create_key(&path, false).unwrap();
        assert_eq!(created.key_id(), loaded.key_id());
    }

    /// A one-shot HTTP server answering with `status_line`.
    async fn serve_once(status_line: &'static str) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"GET /healthz HTTP/1.1\r\n"));
            let body = format!("{status_line}\r\nContent-Length: 2\r\n\r\nok");
            stream.write_all(body.as_bytes()).await.unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn healthcheck_passes_only_on_200() {
        assert!(
            healthcheck(serve_once("HTTP/1.1 200 OK").await)
                .await
                .is_ok()
        );
        let err = healthcheck(serve_once("HTTP/1.1 500 Internal Server Error").await)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unhealthy"), "{err}");
        // Nothing listening.
        let free = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        assert!(healthcheck(free).await.is_err());
    }
}
