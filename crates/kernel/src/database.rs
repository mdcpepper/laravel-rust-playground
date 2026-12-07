//! Running `SQLx` queries in a Laravel transaction.

use laravel::db::{AnyTransaction, Driver, Transaction, sqlx::Postgres};

/// The supplied transaction uses a different database driver.
#[derive(Debug, thiserror::Error)]
#[error("Expected a PostgreSQL transaction, got {0}")]
pub struct UnexpectedTransactionDriver(Driver);

/// Borrows the PostgreSQL transaction held by `tx`.
///
/// Pass its native connection to `SQLx` to share the caller's locks and
/// uncommitted writes. The borrow leaves commit and rollback to the caller.
///
/// ```no_run
/// use kernel::database::postgres_transaction;
/// use laravel::db::{AnyTransaction, sqlx};
///
/// async fn check(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
///     let pg = postgres_transaction(tx)?;
///     sqlx::query("SELECT 1").execute(&mut *pg.native().await?).await?;
///
///     Ok(())
/// }
/// ```
///
/// # Errors
///
/// Returns [`UnexpectedTransactionDriver`] with the actual driver if `tx`
/// belongs to another backend.
pub fn postgres_transaction<'tx, 'conn>(
    tx: &'tx mut AnyTransaction<'conn>,
) -> Result<&'tx mut Transaction<'conn, Postgres>, UnexpectedTransactionDriver> {
    match tx {
        AnyTransaction::Postgres(tx) => Ok(tx),
        other => Err(UnexpectedTransactionDriver(other.driver())),
    }
}
