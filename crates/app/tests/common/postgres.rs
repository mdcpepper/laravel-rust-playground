//! PostgreSQL fixtures shared by tests that exercise independent application instances.

use laravel::db;

/// Commits fixtures to the leased test database and returns its connection URL.
pub async fn commit_fixtures() -> laravel::Result<String> {
    db::query!("COMMIT").statement().await?;

    test_postgres::database_url().await
}
