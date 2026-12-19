//! Independent PostgreSQL sessions use the database leased to the running test.

use laravel::{config::database::Source, db};
use sqlx::{ConnectOptions, postgres::PgConnectOptions};

/// Combines the configured credentials with the database name on the active connection.
///
/// # Errors
///
/// Returns an error if the connection has no URL or the leased database name cannot be read.
pub async fn database_url() -> laravel::Result<String> {
    let connection = db::default_connection()?;

    let Source::Url(url) = &connection.configuration().source else {
        return Err(laravel::Error::msg("Expected a URL for the PostgreSQL test database"));
    };

    let name = db::query!("SELECT current_database()")
        .scalar::<String>()
        .await?
        .ok_or_else(|| laravel::Error::msg("PostgreSQL returned no database name"))?;

    Ok(url
        .parse::<PgConnectOptions>()?
        .database(&name)
        .to_url_lossy()
        .to_string())
}
