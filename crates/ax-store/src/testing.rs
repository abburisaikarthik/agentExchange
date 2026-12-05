//! Throwaway databases for integration tests (feature `testing`).
//!
//! Set `AX_TEST_DATABASE_URL` to a server URL whose user may create
//! databases (for the dev compose stack:
//! `postgres://ax:ax-dev-only@127.0.0.1:55432/postgres`). Each [`TestDb`]
//! creates a uniquely named database, migrates it, and drops it on drop.
//! Without the variable, [`TestDb::new`] returns `None` and tests skip,
//! unless `AX_REQUIRE_DB` is set (CI), in which case it panics.

use sqlx::{
    Connection, Executor, PgConnection,
    postgres::{PgConnectOptions, PgPoolOptions},
};

use crate::Store;

/// A migrated, uniquely named database dropped when this value is dropped.
#[derive(Debug)]
pub struct TestDb {
    store: Store,
    admin: PgConnectOptions,
    name: String,
}

impl TestDb {
    /// Create and migrate a fresh database, or `None` if no test server is
    /// configured.
    ///
    /// # Panics
    /// The server is configured but unusable, or `AX_REQUIRE_DB` is set and
    /// no server is configured.
    pub async fn new() -> Option<Self> {
        let Ok(url) = std::env::var("AX_TEST_DATABASE_URL") else {
            assert!(
                std::env::var_os("AX_REQUIRE_DB").is_none(),
                "AX_REQUIRE_DB is set but AX_TEST_DATABASE_URL is not"
            );
            eprintln!("skipping: AX_TEST_DATABASE_URL not set");
            return None;
        };
        let admin: PgConnectOptions = url.parse().expect("AX_TEST_DATABASE_URL");
        let name = format!("ax_test_{}", uuid::Uuid::now_v7().simple());
        let mut conn = PgConnection::connect_with(&admin)
            .await
            .expect("connect to the test server");
        conn.execute(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .await
            .expect("create test database");
        conn.close().await.ok();
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(admin.clone().database(&name))
            .await
            .expect("connect to the test database");
        let store = Store::from_pool(pool);
        store.migrate().await.expect("migrate the test database");
        Some(Self { store, admin, name })
    }

    /// The store.
    #[must_use]
    pub const fn store(&self) -> &Store {
        &self.store
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        let admin = self.admin.clone();
        let name = self.name.clone();
        // Drop runs inside the test's runtime, which can't be blocked on, so
        // use a private runtime on its own thread. Pool connections being
        // returned need the test runtime, so don't wait for the pool to close:
        // `WITH (FORCE)` terminates them.
        let dropped = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            rt.block_on(async move {
                let mut conn = PgConnection::connect_with(&admin).await?;
                conn.execute(sqlx::AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
                )))
                .await?;
                conn.close().await
            })
        })
        .join();
        if !matches!(dropped, Ok(Ok(()))) {
            eprintln!("warning: could not drop test database {}", self.name);
        }
    }
}
