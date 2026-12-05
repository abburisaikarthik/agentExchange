//! The persisted kind registry (ADR-0017).

use ax_schema::{KindConfig, KindRegistry, KindSpec};
use serde_json::Value;
use sqlx::{PgConnection, Row};

use crate::{Result, StoreError};

/// Insert or refresh one kind version. A built-in kind's schema may change
/// between hub builds only if the change is compatible; the registry row
/// mirrors whatever the running build embeds.
///
/// # Errors
/// [`StoreError::Conflict`] if a non-built-in kind with the same name and
/// version exists with a different schema.
pub async fn upsert(conn: &mut PgConnection, spec: &KindSpec, builtin: bool) -> Result<()> {
    let config = serde_json::to_value(spec.config())?;
    let done = sqlx::query(
        "INSERT INTO kinds (name, version, schema, config, builtin)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (name, version) DO UPDATE
             SET schema = excluded.schema, config = excluded.config
             WHERE kinds.builtin AND excluded.builtin
                OR (kinds.schema = excluded.schema AND kinds.config = excluded.config)",
    )
    .bind(spec.name().as_str())
    .bind(i32::try_from(spec.version()).map_err(|e| StoreError::Corrupt(e.to_string()))?)
    .bind(spec.schema())
    .bind(&config)
    .bind(builtin)
    .execute(conn)
    .await?;
    if done.rows_affected() == 0 {
        return Err(StoreError::Conflict {
            constraint: format!("kinds {}.v{}", spec.name(), spec.version()),
        });
    }
    Ok(())
}

/// Upsert every kind in the built-in registry.
///
/// # Errors
/// See [`upsert`].
pub async fn sync_builtin(conn: &mut PgConnection, registry: &KindRegistry) -> Result<()> {
    for spec in registry.iter() {
        upsert(conn, spec, true).await?;
    }
    Ok(())
}

/// A stored kind row.
#[derive(Debug, Clone)]
pub struct StoredKind {
    /// Kind name.
    pub name: String,
    /// Kind version.
    pub version: u32,
    /// JSON Schema.
    pub schema: Value,
    /// Processing config.
    pub config: KindConfig,
    /// Whether it ships with the hub.
    pub builtin: bool,
}

/// Every stored kind, by name then version.
///
/// # Errors
/// Database errors, or a stored config this build cannot read.
pub async fn list(conn: &mut PgConnection) -> Result<Vec<StoredKind>> {
    let rows = sqlx::query(
        "SELECT name, version, schema, config, builtin FROM kinds ORDER BY name, version",
    )
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(StoredKind {
                name: r.try_get("name")?,
                version: u32::try_from(r.try_get::<i32, _>("version")?)
                    .map_err(|e| StoreError::Corrupt(e.to_string()))?,
                schema: r.try_get("schema")?,
                config: serde_json::from_value(r.try_get("config")?)?,
                builtin: r.try_get("builtin")?,
            })
        })
        .collect()
}
