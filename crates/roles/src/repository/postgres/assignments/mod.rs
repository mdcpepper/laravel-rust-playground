//! Account eligibility and role assignments for direct grants, invitations and operator bootstrap.

use kernel::database::postgres_transaction;
use laravel::{
    db::{AnyTransaction, Transaction},
    str::Ulid,
};
use sqlx::{PgConnection, Postgres};

use super::definitions;
use crate::{ManageRoles, RoleKey, actions::BootstrapRoleRequest, data::RoleDefinition};

pub(super) mod grants;
pub(crate) mod invitations;
pub(super) mod revocation;

/// Creates and assigns a new operator-defined role to an eligible account in the caller's transaction.
///
/// # Errors
///
/// Returns an error for an ineligible account, an invalid or existing definition, or a failed assignment.
pub(super) async fn bootstrap_management(
    tx: &mut AnyTransaction<'_>,
    request: BootstrapRoleRequest,
) -> laravel::Result<RoleKey> {
    let tx = postgres_transaction(tx)?;

    let (account, key, name) = request.into_parts();

    if !lock_recipient(tx, account).await? {
        return Err(laravel::Error::msg(format!(
            "Account {account} does not exist or has a pending invitation."
        )));
    }

    let role = definitions::create(
        tx,
        RoleDefinition {
            key,
            name,
            permissions: vec![ManageRoles::PERMISSION.key().to_owned()],
            grantable_roles: vec![],
        },
    )
    .await?;

    let created = insert_assignments(&mut *tx.native().await?, account, &[&role.key]).await?;

    if !created {
        return Err(laravel::Error::msg("The new role could not be assigned."));
    }

    Ok(role.key)
}

/// Locks an account eligible for a direct grant or bootstrap assignment.
///
/// # Errors
///
/// Returns a storage error if the eligible-account view cannot be locked.
async fn lock_recipient(tx: &mut Transaction<'_, Postgres>, id: Ulid) -> laravel::Result<bool> {
    let recipient = sqlx::query_file_scalar!("database/queries/lock_grant_recipient.sql", id.to_string())
        .fetch_optional(&mut *tx.native().await?)
        .await?;

    Ok(recipient.is_some())
}

/// Inserts the roles in one statement, returning true if it created any assignments.
///
/// # Errors
///
/// Returns the database error if the insert fails.
async fn insert_assignments(connection: &mut PgConnection, recipient: Ulid, roles: &[&RoleKey]) -> sqlx::Result<bool> {
    let result = sqlx::query_file!(
        "database/queries/grant_roles.sql",
        recipient.to_string(),
        roles as &[&RoleKey]
    )
    .execute(connection)
    .await?;

    Ok(result.rows_affected() > 0)
}
