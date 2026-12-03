//! Database support shared by the application services.

use laravel::db::{AnyTransaction, Driver, Transaction, sqlx::Postgres};

/// The supplied transaction uses a different database driver.
#[derive(Debug, thiserror::Error)]
#[error("Expected a PostgreSQL transaction, got {0}")]
pub struct UnexpectedTransactionDriver(Driver);

/// Borrows the PostgreSQL transaction for a checked query.
///
/// # Errors
///
/// Returns the actual driver if the transaction belongs to another backend.
pub fn postgres_transaction<'tx, 'conn>(
    tx: &'tx mut AnyTransaction<'conn>,
) -> Result<&'tx mut Transaction<'conn, Postgres>, UnexpectedTransactionDriver> {
    match tx {
        AnyTransaction::Postgres(tx) => Ok(tx),
        other => Err(UnexpectedTransactionDriver(other.driver())),
    }
}
