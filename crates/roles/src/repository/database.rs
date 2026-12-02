//! Checked PostgreSQL queries for account role assignments.

use laravel::{
    auth::Authorizable,
    db::{AnyTransaction, Transaction},
    str::Ulid,
};

use crate::{AccountRoles, GrantRoles, Permit, Role, RoleGrantData, RolePolicy};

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

/// Rechecks the grant policy while the caller's transaction holds the grantor's role locks.
///
/// # Errors
///
/// Propagates a policy denial, returns 404 for a missing recipient, or returns a database error.
pub(super) async fn grant_role(
    permit: &Permit<GrantRoles>,
    tx: &mut AnyTransaction<'_>,
    role: Role,
) -> laravel::Result<RoleGrantData> {
    let tx = postgres(tx)?;
    let roles = sqlx::query_file_scalar!("database/queries/lock_user_roles.sql", permit.manager_id.to_string())
        .fetch_all(&mut *tx.native().await?)
        .await?;
    let actor = AccountRoles {
        id: permit.manager_id,
        roles,
    };
    actor.authorize(RolePolicy::grant, permit.recipient_id).await?;

    let result = sqlx::query_file!(
        "database/queries/grant_role.sql",
        permit.recipient_id.to_string(),
        role as Role
    )
    .execute(&mut *tx.native().await?)
    .await;

    match result {
        Ok(result) => Ok(RoleGrantData {
            user_id: permit.recipient_id,
            role,
            created: result.rows_affected() == 1,
        }),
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
