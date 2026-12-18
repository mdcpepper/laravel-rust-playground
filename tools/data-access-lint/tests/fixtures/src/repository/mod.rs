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

/// Private helpers may return executable queries inside the repository.
mod statements {
    /// Expose a query to the enclosing repository only.
    pub(super) fn accounts() -> sqlx::RawSql {
        let build: fn(&'static str) -> sqlx::RawSql = sqlx::raw_sql;
        build("SELECT * FROM users")
    }
}

/// Keep a raw statement private.
fn accounts() -> sqlx::RawSql {
    statements::accounts()
}

/// Querying in a trusted module is allowed.
pub fn list(pool: &sqlx::PgPool) {
    let _ = User::query();
    let _ = laravel::db::table("users");
    let _ = accounts().fetch_all(pool);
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
