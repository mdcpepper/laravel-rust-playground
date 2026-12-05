//! PostgreSQL fixtures shared by tests that exercise independent application instances.

use laravel::db::{
    self,
    sqlx::{self, ConnectOptions, Postgres},
};

/// Commits fixtures to the leased test database and returns its connection URL.
pub(super) async fn commit_fixtures() -> laravel::Result<String> {
    let pool = db::default_connection()?.typed::<Postgres>()?.native_pool().await?;

    // Laravel rebuilds the leased database on its next use when a test commits its fixtures.
    let mut connection = pool.acquire().await?;

    sqlx::query("COMMIT").execute(&mut *connection).await?;

    connection.close().await?;

    Ok(pool.connect_options().to_url_lossy().to_string())
}
