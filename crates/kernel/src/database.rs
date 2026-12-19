//! PostgreSQL transaction checks and constraint errors.

pub mod checked;

use laravel::db;

/// The supplied transaction uses a different database driver.
#[derive(Debug, thiserror::Error)]
#[error("Expected a PostgreSQL transaction, got {0}")]
pub struct UnexpectedTransactionDriver(db::Driver);

/// Borrows the caller's transaction after checking its database driver.
///
/// # Errors
///
/// Returns [`UnexpectedTransactionDriver`] if the transaction belongs to another backend.
pub fn postgres_transaction<'tx, 'conn>(
    tx: &'tx mut db::Transaction<'conn>,
) -> Result<&'tx mut db::Transaction<'conn>, UnexpectedTransactionDriver> {
    require_postgres(tx.driver())?;

    Ok(tx)
}

/// Rejects SQL dialects other than PostgreSQL.
fn require_postgres(driver: db::Driver) -> Result<(), UnexpectedTransactionDriver> {
    match driver {
        db::Driver::Postgres => Ok(()),
        other => Err(UnexpectedTransactionDriver(other)),
    }
}

/// Returns the violated constraint when PostgreSQL reports one.
pub fn constraint(error: &laravel::Error) -> Option<&str> {
    error
        .downcast_ref::<db::DatabaseError>()?
        .as_server_error()?
        .constraint
        .as_deref()
}

#[cfg(test)]
mod tests {
    use super::{db::Driver, require_postgres};

    /// Only PostgreSQL may run the repository SQL.
    #[test]
    fn rejects_other_transaction_drivers() {
        assert!(require_postgres(Driver::Postgres).is_ok());

        for driver in [Driver::Sqlite, Driver::MySql, Driver::MariaDb] {
            assert!(matches!(require_postgres(driver), Err(error) if error.0 == driver));
        }
    }
}
