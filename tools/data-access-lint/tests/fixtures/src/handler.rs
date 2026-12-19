//! Direct and indirect database access alongside approved application code.

use crate::facade::*;

#[cfg(feature = "violations")]
use crate::repository::User as Account;

#[cfg(feature = "violations")]
use crate::repository::DirectoryRecord;

#[cfg(feature = "violations")]
use sqlx::{
    Postgres,
    postgres::PgArguments,
    query::{Query, QueryAs, QueryScalar},
};

/// Attempt unrestricted access through the model and a local transaction.
#[cfg(feature = "violations")]
pub fn export(mut person: crate::repository::User, ledger: &mut Transaction<'_>) {
    let _ = Account::query();
    let _ = Account::find_or_fail(1_i64);
    let _ = crate::repository::DirectoryRecord::all();
    let _ = reports::Report::all();
    let _ = person.update_values(laravel::db::values! { name: "New" });
    let _ = person.delete();
    let _ = ledger.query("SELECT * FROM users");

    if let Ok(backend) = default_connection() {
        let _ = backend.table("users");
    }
}

/// Fixture data stays outside the production build.
#[cfg(test)]
mod tests {
    /// A test-only fixture may write to storage.
    fn seed() {
        let _ = super::table("user_roles");
    }
}

/// Use a re-exported query builder and an executor under an unrelated name.
#[cfg(feature = "violations")]
pub fn grant(backend: &sqlx::PgPool, statement: &'static str, prepared: sqlx::postgres::PgStatement) {
    use sqlx::Statement;

    let _ = table("user_roles").delete();
    let _ = read::<sqlx::Postgres, (i64,)>("SELECT 1");
    let _ = sqlx::raw_sql("UPDATE users SET name = 'name'");
    let _ = Builder::<sqlx::Postgres>::new("DELETE FROM users");
    let _ = backend.execute(statement);
    let _ = Executor::fetch_many(backend, statement);
    let _ = prepared.query();
}

/// Indirect calls can erase the identity of a storage function.
///
/// # Errors
///
/// Propagates errors executing the queries.
#[cfg(feature = "violations")]
pub async fn indirect(pool: &sqlx::PgPool) -> sqlx::Result<()> {
    let build: fn(&'static str) -> sqlx::RawSql = sqlx::raw_sql;

    build("SELECT 1").execute(pool).await?;

    let query = Some("SELECT 1").map(sqlx::raw_sql);

    if let Some(query) = query {
        query.execute(pool).await?;
    }

    let _ = &Account::query;

    Ok(())
}

/// A model builder can start reads and writes without a visible constructor.
#[cfg(feature = "violations")]
pub fn use_builder(builder: laravel::db::Builder<crate::repository::DirectoryRecord>) {
    let _ = builder.increment(DirectoryRecord::id, 1);
    let _ = builder.decrement(DirectoryRecord::id, 1);
    let _ = builder.limit(10).paginate(5);
}

/// Run queries built elsewhere, including a query leaked by a repository.
///
/// # Errors
///
/// Propagates errors executing the queries.
#[cfg(feature = "violations")]
pub async fn consume(
    pool: &sqlx::PgPool,
    query: Query<'_, Postgres, PgArguments>,
    mapped: Query<'_, Postgres, PgArguments>,
    rows: QueryAs<'_, Postgres, (i64,), PgArguments>,
    scalar: QueryScalar<'_, Postgres, i64, PgArguments>,
) -> sqlx::Result<()> {
    crate::repository::report().fetch_all(pool).await?;

    let _ = crate::repository::DirectoryRecord::count_query().await?;

    query.bind(1_i64).execute(pool).await?;
    mapped.map(|_| ()).fetch_one(pool).await?;

    let _ = QueryAs::fetch(rows, pool);

    scalar.fetch_optional(pool).await?;

    Ok(())
}

/// Observe generated calls at the original invocation sites.
#[cfg(feature = "violations")]
pub fn expand(mut person: crate::repository::User, pool: &sqlx::PgPool) {
    use laravel::model::update as rename;
    use sqlx::query_file as run;

    /// An application macro can expand to a direct query.
    macro_rules! export {
        () => {
            sqlx::query::<sqlx::Postgres>("SELECT * FROM users")
        };
    }

    let _ = export!().bind(1_i64).fetch_all(pool);
    let _ = raw!("name");
    let _ = query!("DELETE FROM user_roles");
    let _ = rename!(person {
        name: "New".to_string()
    });
    let _ = run!("../../crates/roles/database/queries/rename_role.sql", "staff", "Staff").execute(pool);
}

/// The same type name as the account model, with no storage operations.
pub struct User;

impl User {
    /// A local selector.
    fn query() {}
}

/// Action methods can share their names with database operations.
pub struct Action;

impl Action {
    /// Orchestrate an action on the caller's transaction.
    fn execute(&self, _: &mut Transaction<'_>) {}

    /// Accept a search string.
    fn query(&self, _: &str) {}

    /// Reset the search.
    fn delete(&self) {}
}

/// An example that mentions `sqlx::query("SELECT * FROM users")`.
///
/// # Errors
///
/// Propagates transaction errors.
pub async fn list(user: Action, uri: laravel::axum::http::Uri) -> laravel::Result<()> {
    // User::query()
    let mut tx = begin().await?;

    user.execute(&mut tx);
    user.query("db::table(\"users\")");
    user.delete();

    User::query();

    let _ = &User::query;
    let _ = Some(&user).map(Action::delete);

    let _ = uri.query();

    tx.commit().await?;

    transaction(async |tx| {
        user.execute(tx);

        Ok(())
    })
    .await
}

/// Connection configuration also supplies SQL to the database.
#[cfg(feature = "violations")]
pub fn configure(config: laravel::config::database::ConnectionConfig) {
    let config = config.initialize("SET TIME ZONE 'UTC'");
    let _ = config.initialize(include_str!("../database/initialize.sql"));
}
