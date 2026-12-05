//! Synchronization for concurrent operations on a leased PostgreSQL database.

use std::time::Duration;

use laravel::db::sqlx::{self, PgPool};

/// Waits for the expected number of sessions to block on the leased database.
///
/// # Errors
///
/// Returns a database error or a timeout if the sessions do not block within ten seconds.
pub(super) async fn wait_for_blocked_sessions(pool: &PgPool, expected: i64) -> laravel::Result<()> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting = sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0",
            )
            .fetch_one(pool)
            .await?;

            if waiting == expected {
                return Ok(());
            }

            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?
}
