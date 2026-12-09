//! PostgreSQL fixtures shared by tests that exercise independent application instances.

#[path = "../../../../tests/support/database_url.rs"]
mod connection;
pub(super) use connection::database_url;
use laravel::db;

/// Commits fixtures to the leased test database and returns its connection URL.
pub(super) async fn commit_fixtures() -> laravel::Result<String> {
    db::query!("COMMIT").statement().await?;

    database_url().await
}
