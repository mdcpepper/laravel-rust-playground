//! Checked PostgreSQL queries for account role assignments.

use laravel::{
    db::{AnyTransaction, Transaction},
    str::Ulid,
};

use crate::{GrantRoles, Permit, Role, RoleGrantData};

/// Reads the roles assigned to the given account.
///
/// # Errors
///
/// Returns an error if the transaction is not PostgreSQL or the lookup fails.
pub(super) async fn roles(tx: &mut AnyTransaction<'_>, user_id: Ulid) -> laravel::Result<Vec<Role>> {
    let tx = postgres(tx)?;

    Ok(
        sqlx::query_file_scalar!("database/queries/user_roles.sql", user_id.to_string())
            .fetch_all(&mut *tx.native().await?)
            .await?,
    )
}

/// Inserts an assignment while the grantor holds the manager role.
///
/// # Errors
///
/// Returns 403 if the grantor lost the manager role, 404 if the recipient is missing,
/// or an error if the transaction or query fails.
pub(super) async fn grant_role(
    permit: &Permit<GrantRoles>,
    tx: &mut AnyTransaction<'_>,
    role: Role,
) -> laravel::Result<RoleGrantData> {
    let tx = postgres(tx)?;

    let result = sqlx::query_file_scalar!(
        "database/queries/grant_role.sql",
        permit.manager_id.to_string(),
        permit.recipient_id.to_string(),
        role as Role
    )
    .fetch_optional(&mut *tx.native().await?)
    .await;

    match result {
        Ok(Some(created)) => Ok(RoleGrantData {
            user_id: permit.recipient_id,
            role,
            created,
        }),
        Ok(None) => Err(laravel::abort(403)),
        Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => Err(laravel::abort(404)),
        Err(error) => Err(error.into()),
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
