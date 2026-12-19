//! The storage module may query accounts.

#[cfg(feature = "violations")]
#[path = "../export.rs"]
pub mod export;

pub use authentication::user::User;

/// An account model with a different Rust name.
#[laravel::model::model(table = "users")]
pub struct DirectoryRecord {
    /// Account key.
    pub id: i64,
}

/// Model the package's private authentication modules.
mod authentication {
    /// The fixture exposes a queryable identity for regression testing.
    pub mod user {
        /// Account record.
        #[laravel::model::model]
        pub struct User {
            /// Account key.
            pub id: i64,

            /// Display name.
            pub name: String,
        }
    }
}

/// The canonical macro is recognized through a re-export.
pub fn checked(tx: &mut laravel::db::Transaction<'_>) {
    let _ = crate::facade::checked!(tx, "../../crates/roles/database/queries/rename_role.sql", "staff", "Staff");
}

/// A SQL file alone cannot establish that the kernel checked and executed the query.
#[cfg(feature = "violations")]
pub fn bypass(tx: &mut laravel::db::Transaction<'_>, pool: &sqlx::PgPool, query: sqlx::RawSql) {
    let _ = tx.query(include_str!("../../database/accounts.sql")).statement();
    let _ = sqlx::raw_sql(include_str!("../../database/accounts.sql")).fetch_all(pool);
    let _ = sqlx::query_file!("../../crates/roles/database/queries/rename_role.sql", "staff", "Staff");
    let _ = query.fetch_all(pool);
    let _ = tx.schema();
}

/// A function accepting a statement does not hand the caller an executable query.
pub fn discard() -> fn(sqlx::RawSql) {
    drop
}

/// Hand the caller a query instead of the report data.
#[cfg(feature = "violations")]
pub fn report() -> sqlx::RawSql {
    sqlx::raw_sql("SELECT 1")
}

/// An alias for a scalar query wrapped in a repository result.
#[cfg(feature = "violations")]
type Count = sqlx::query::QueryScalar<'static, sqlx::Postgres, i64, sqlx::postgres::PgArguments>;

#[cfg(feature = "violations")]
impl DirectoryRecord {
    /// Expose a query through an async method visible throughout the package.
    ///
    /// # Errors
    ///
    /// This fixture always succeeds.
    pub(crate) async fn count_query() -> sqlx::Result<Option<Count>> {
        Ok(Some(sqlx::query_scalar("SELECT count(*) FROM users")))
    }
}

/// Trusted locations still require SQL files, even through aliases and callbacks.
#[cfg(feature = "violations")]
pub fn inline(tx: &mut laravel::db::Transaction<'_>, pool: &sqlx::PgPool, sql: &'static str) {
    use crate::facade::{Builder, Executor, read};

    let _ = tx.query("LOCK TABLE role_permissions, role_grant_rules IN SHARE MODE");
    let _ = laravel::db::Transaction::query(tx, sql);
    let _ = tx.query(include_str!("mod.rs"));
    let _ = User::query();
    let _ = read::<sqlx::Postgres, (i64,)>("SELECT 1");
    let _ = Builder::<sqlx::Postgres>::new("SELECT 1");
    let _ = Builder::<sqlx::Postgres>::default().push("SELECT 1");
    let _ = sqlx::query!("UPDATE roles SET name = $2 WHERE key = $1\n", "staff", "Staff");
    let _ = crate::facade::checked!(tx, "database/rename_role.txt", "staff", "Staff");
    let _ = sqlx::query_file!("database/rename_role.txt", "staff", "Staff");
    let _ = pool.execute(sql);
    let _ = Some(sql).map(sqlx::raw_sql);
}
