//! Postgres storage for agentExchange: migrations and typed repositories.
//!
//! Repository functions take `&mut PgConnection` so a caller can compose
//! several of them inside one transaction (`Store::begin`). The write
//! pipeline in `ax-core` relies on this: the record, its revision, the
//! signature index, quarantine, the outbox event, and the audit entry all
//! commit together or not at all.

pub mod audit;
pub mod federation;
pub mod identity;
pub mod kinds;
pub mod outbox;
pub mod owner_auth;
pub mod quarantine;
pub mod records;
pub mod roles;
pub mod search;
pub mod seeds;
pub mod signals;
pub mod stats;
#[cfg(feature = "testing")]
pub mod testing;
pub mod webhooks;

use sqlx::{
    PgPool, Postgres, Transaction,
    migrate::Migrator,
    postgres::{PgConnectOptions, PgPoolOptions},
};

pub use sqlx;

/// The embedded migrations (`crates/ax-store/migrations`).
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// A storage error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// A database error not covered by a more specific variant.
    #[error(transparent)]
    Db(sqlx::Error),
    /// Migrations failed.
    #[error(transparent)]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// The requested row does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// A uniqueness or foreign-key constraint was violated.
    #[error("conflict on {constraint}")]
    Conflict {
        /// The violated constraint.
        constraint: String,
    },
    /// Stored data failed an integrity check (bad hash chain, malformed
    /// envelope, unexpected value).
    #[error("corrupt data: {0}")]
    Corrupt(String),
    /// The database schema isn't the one this build expects: migrations
    /// are pending, or the database is newer than this build.
    #[error("{0}")]
    Schema(String),
}

impl From<sqlx::Error> for StoreError {
    fn from(e: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &e
            && (db.is_unique_violation() || db.is_foreign_key_violation())
        {
            return Self::Conflict {
                constraint: db.constraint().unwrap_or("unknown").to_owned(),
            };
        }
        Self::Db(e)
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(e: serde_json::Error) -> Self {
        Self::Corrupt(e.to_string())
    }
}

/// Shorthand result type.
pub type Result<T, E = StoreError> = std::result::Result<T, E>;

/// An open transaction.
pub type Tx = Transaction<'static, Postgres>;

/// A connection pool plus the operations that need the pool itself.
#[derive(Debug, Clone)]
pub struct Store {
    pool: PgPool,
}

impl Store {
    /// Connect to `url` with a default pool size.
    ///
    /// # Errors
    /// The URL is invalid or the database is unreachable.
    pub async fn connect(url: &str) -> Result<Self> {
        Self::connect_with_password(url, None).await
    }

    /// Connect to `url`, with `password` (when given) in place of any
    /// password in the URL, so the password can come from a secret file
    /// rather than the URL in the environment.
    ///
    /// # Errors
    /// The URL is invalid or the database is unreachable.
    pub async fn connect_with_password(url: &str, password: Option<&str>) -> Result<Self> {
        let mut opts: PgConnectOptions = url.parse()?;
        if let Some(password) = password {
            opts = opts.password(password);
        }
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .connect_with(opts)
            .await?;
        Ok(Self { pool })
    }

    /// Wrap an existing pool.
    #[must_use]
    pub const fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The underlying pool.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Apply pending migrations.
    ///
    /// # Errors
    /// A migration failed or an applied migration was changed.
    pub async fn migrate(&self) -> Result<()> {
        MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    /// Check, without changing anything, that every migration this build
    /// embeds has been applied, unchanged, and none it doesn't know: for a
    /// hub that runs without the right to migrate (ADR-0035).
    ///
    /// # Errors
    /// [`StoreError::Schema`] naming what differs, or database errors.
    pub async fn check_migrated(&self) -> Result<()> {
        let applied: Vec<(i64, Vec<u8>, bool)> = match sqlx::query_as(
            "SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version",
        )
        .fetch_all(&self.pool)
        .await
        {
            Ok(rows) => rows,
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42P01") => {
                return Err(StoreError::Schema(
                    "the database has no schema yet: run `ax-hub migrate` first".into(),
                ));
            }
            Err(e) => return Err(e.into()),
        };
        let pending: Vec<i64> = MIGRATOR
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
            .filter(|m| !applied.iter().any(|(v, _, ok)| *v == m.version && *ok))
            .map(|m| m.version)
            .collect();
        if !pending.is_empty() {
            return Err(StoreError::Schema(format!(
                "migrations {pending:?} are not applied: run `ax-hub migrate` first"
            )));
        }
        for (version, checksum, _) in &applied {
            match MIGRATOR.iter().find(|m| m.version == *version) {
                None => {
                    return Err(StoreError::Schema(format!(
                        "the database has migration {version}, which this build doesn't know:                          it was migrated by a newer hub"
                    )));
                }
                Some(m) if m.checksum.as_ref() != checksum.as_slice() => {
                    return Err(StoreError::Schema(format!(
                        "migration {version} was changed after it was applied"
                    )));
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// Start a transaction.
    ///
    /// # Errors
    /// No connection could be acquired.
    pub async fn begin(&self) -> Result<Tx> {
        Ok(self.pool.begin().await?)
    }

    /// Acquire a single connection (for reads outside a transaction).
    ///
    /// # Errors
    /// No connection could be acquired.
    pub async fn acquire(&self) -> Result<sqlx::pool::PoolConnection<Postgres>> {
        Ok(self.pool.acquire().await?)
    }
}

/// Map `RowNotFound` to [`StoreError::NotFound`] naming `what`.
pub(crate) fn not_found(what: impl Into<String>) -> impl FnOnce(sqlx::Error) -> StoreError {
    let what = what.into();
    move |e| match e {
        sqlx::Error::RowNotFound => StoreError::NotFound(what),
        e => e.into(),
    }
}
