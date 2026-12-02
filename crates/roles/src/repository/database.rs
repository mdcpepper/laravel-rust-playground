//! Checked PostgreSQL queries for account role assignments.

use laravel::db::{AnyTransaction, Transaction};

use crate::{Role, RoleGrantData};

use super::RolesRepository;

/// Reads and grants account roles in PostgreSQL.
#[derive(Debug)]
pub(super) struct DatabaseRolesRepository;

impl RolesRepository for DatabaseRolesRepository {
    async fn roles(&self, tx: &mut AnyTransaction<'_>, user_id: i64) -> laravel::Result<Vec<Role>> {
        let tx = postgres(tx)?;

        Ok(sqlx::query_file_scalar!("database/queries/user_roles.sql", user_id)
            .fetch_all(&mut *tx.native().await?)
            .await?)
    }

    async fn grant_role(
        &self,
        tx: &mut AnyTransaction<'_>,
        manager_id: i64,
        user_id: i64,
        role: Role,
    ) -> laravel::Result<RoleGrantData> {
        let tx = postgres(tx)?;

        let result = sqlx::query_file_as!(
            RoleGrantData,
            "database/queries/grant_role.sql",
            manager_id,
            user_id,
            role as Role
        )
        .fetch_optional(&mut *tx.native().await?)
        .await;

        match result {
            Ok(Some(grant)) => Ok(grant),
            Ok(None) => Err(laravel::abort(403)),
            Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => Err(laravel::abort(404)),
            Err(error) => Err(error.into()),
        }
    }
}

/// Borrows the PostgreSQL transaction used by the checked role queries.
///
/// # Errors
///
/// Returns an error if another database driver is configured.
fn postgres<'tx, 'conn>(
    tx: &'tx mut AnyTransaction<'conn>,
) -> laravel::Result<&'tx mut Transaction<'conn, sqlx::Postgres>> {
    match tx {
        AnyTransaction::Postgres(tx) => Ok(tx),
        _ => Err(laravel::Error::msg("This service requires a PostgreSQL transaction")),
    }
}
