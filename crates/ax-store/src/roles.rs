//! The database role a production hub runs as (ADR-0035).
//!
//! Migrations run as the database owner (in the production stack, the
//! bootstrap superuser over the local socket, `ax-hub migrate`). The hub
//! itself connects as an application role that owns nothing: it can read
//! and write rows, but not change the schema, disable the append-only
//! triggers, or update, delete or truncate signed revisions and the audit
//! log. A stolen hub password, or SQL injected through the hub, can then
//! add rows but not rewrite history.

use sqlx::{PgConnection, Row as _};

use crate::{Result, StoreError};

/// Tables the application role may only read and append to.
pub const APPEND_ONLY: &[&str] = &["revisions", "audit_log"];

/// Check that `role` is a plain lower-case identifier, so it can be quoted
/// safely and never names a reserved role (`pg_*`) or `public`.
///
/// # Errors
/// [`StoreError::Corrupt`] for anything else.
pub fn check_role_name(role: &str) -> Result<()> {
    let ok = (1..=63).contains(&role.len())
        && role.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !role.starts_with("pg_")
        && role != "public";
    if ok {
        Ok(())
    } else {
        Err(StoreError::Corrupt(format!(
            "bad role name {role:?}: use lower-case letters, digits and _"
        )))
    }
}

/// Create the application role `role` if it doesn't exist and set its
/// password, and give it exactly the privileges the hub needs on the
/// current database (see [`grant_app_role`]). Run as the database owner,
/// after migrations. Idempotent: every migration run re-applies it, so
/// tables added by new migrations get the same grants.
///
/// The role may log in, inherits nothing, and can't create roles,
/// databases or schema objects. An existing role is altered to match, so
/// a role created by hand with more rights is brought back down.
///
/// # Errors
/// A bad role name, a role that is a superuser or owns objects in this
/// database (it would bypass the grants), or database errors.
pub async fn ensure_app_role(conn: &mut PgConnection, role: &str, password: &str) -> Result<()> {
    check_role_name(role)?;
    if password.is_empty() {
        return Err(StoreError::Corrupt(format!("{role}: empty password")));
    }
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
            .bind(role)
            .fetch_one(&mut *conn)
            .await?;
    if exists {
        let current: Option<String> = sqlx::query_scalar("SELECT current_user::text")
            .fetch_optional(&mut *conn)
            .await?;
        if current.as_deref() == Some(role) {
            return Err(StoreError::Corrupt(format!(
                "connected as {role}: run migrations as the database owner, not the hub's role"
            )));
        }
        let owned: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner
             WHERE r.rolname = $1",
        )
        .bind(role)
        .fetch_one(&mut *conn)
        .await?;
        if owned > 0 {
            return Err(StoreError::Corrupt(format!(
                "{role} owns {owned} tables or other relations in this database; \
                 the hub's role must own nothing (reassign them to the database owner)"
            )));
        }
    }
    // The name was checked above; the password is passed as a parameter
    // to format(), which quotes it, so neither can inject SQL. The
    // statement isn't logged unless the server logs every statement.
    let verb = if exists { "ALTER" } else { "CREATE" };
    let sql: String = sqlx::query_scalar(
        "SELECT format('%s ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE \
         NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 64 PASSWORD %L', $1, $2, $3)",
    )
    .bind(verb)
    .bind(role)
    .bind(password)
    .fetch_one(&mut *conn)
    .await?;
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(&mut *conn)
        .await?;
    // A role granted membership of another role would get its rights.
    let memberships: Vec<String> = sqlx::query_scalar(
        "SELECT g.rolname::text FROM pg_auth_members m
         JOIN pg_roles g ON g.oid = m.roleid JOIN pg_roles u ON u.oid = m.member
         WHERE u.rolname = $1",
    )
    .bind(role)
    .fetch_all(&mut *conn)
    .await?;
    for group in memberships {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "REVOKE {} FROM {}",
            quote_ident(&group),
            quote_ident(role)
        )))
        .execute(&mut *conn)
        .await?;
    }
    grant_app_role(conn, role).await
}

/// Give `role` the hub's privileges on the current database's `public`
/// schema, and nothing more:
///
/// - connect to this database (no other role but the owner may: `PUBLIC`
///   loses `CONNECT` and `TEMPORARY`);
/// - `SELECT`, `INSERT`, `UPDATE` and `DELETE` on every table, except
///   [`APPEND_ONLY`] tables, which get `SELECT` and `INSERT` only;
/// - `SELECT` on the migrations table, so the hub can check the schema is
///   current;
/// - use of every sequence.
///
/// # Errors
/// A bad role name, or database errors.
pub async fn grant_app_role(conn: &mut PgConnection, role: &str) -> Result<()> {
    check_role_name(role)?;
    let db: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&mut *conn)
        .await?;
    let (db, r) = (quote_ident(&db), quote_ident(role));
    let statements = [
        format!("REVOKE ALL ON DATABASE {db} FROM PUBLIC"),
        format!("GRANT CONNECT ON DATABASE {db} TO {r}"),
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC".to_owned(),
        format!("GRANT USAGE ON SCHEMA public TO {r}"),
        format!("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {r}"),
        format!("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {r}"),
        format!(
            "REVOKE UPDATE, DELETE ON {} FROM {r}",
            APPEND_ONLY.join(", ")
        ),
        format!("REVOKE INSERT, UPDATE, DELETE ON _sqlx_migrations FROM {r}"),
        format!("REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM {r}"),
        format!("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {r}"),
    ];
    for sql in statements {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

/// What `role` may do to the tables of the current database, for checks:
/// `(table, privilege)` pairs, sorted.
///
/// # Errors
/// Database errors.
pub async fn table_privileges(
    conn: &mut PgConnection,
    role: &str,
) -> Result<Vec<(String, String)>> {
    let rows = sqlx::query(
        "SELECT c.relname::text AS t, p.privilege_type::text AS p
         FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'
         CROSS JOIN LATERAL aclexplode(c.relacl) p
         JOIN pg_roles r ON r.oid = p.grantee AND r.rolname = $1
         WHERE c.relkind IN ('r', 'p')
         ORDER BY 1, 2",
    )
    .bind(role)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|r| Ok((r.try_get("t")?, r.try_get("p")?)))
        .collect()
}

/// Double-quote an identifier, doubling any quotes inside it.
fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_names() {
        for ok in ["ax_hub", "hub", "_x", "a1"] {
            assert!(check_role_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "Ax",
            "1ax",
            "pg_monitor",
            "public",
            "ax-hub",
            "ax hub",
            "x\"y",
            &"a".repeat(64),
        ] {
            assert!(check_role_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn quoting() {
        assert_eq!(quote_ident("agentexchange"), "\"agentexchange\"");
        assert_eq!(quote_ident("a\"b"), "\"a\"\"b\"");
    }
}
