//! Account eligibility and role assignments for direct grants, invitations and operator bootstrap.

use laravel::{db::Transaction, str::Ulid};

use kernel::database::postgres_transaction;

use crate::{ManageRoles, RoleKey, actions::BootstrapRoleRequest, data::RoleDefinition};

use super::definitions;

pub(super) mod grants;
pub(crate) mod invitations;
pub(super) mod revocation;

/// Creates and assigns a new operator-defined role to an eligible account in the caller's transaction.
///
/// # Errors
///
/// Returns an error for an ineligible account, an invalid or existing definition, or a failed assignment.
pub(super) async fn bootstrap_management(
    tx: &mut Transaction<'_>,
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

    let created = insert_assignments(tx, account, &[&role.key]).await?;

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
async fn lock_recipient(tx: &mut Transaction<'_>, id: Ulid) -> laravel::Result<bool> {
    let recipient =
        kernel::query_file!(tx, "database/queries/lock_grant_recipient.sql", id.to_string(); scalar<i32>).await?;

    Ok(recipient.is_some())
}

/// Inserts the roles in one statement, returning true if it created any assignments.
///
/// # Errors
///
/// Returns the database error if the insert fails.
async fn insert_assignments(
    connection: &mut Transaction<'_>,
    recipient: Ulid,
    roles: &[&RoleKey],
) -> laravel::Result<bool> {
    let result = kernel::query_file!(
        connection,
        "database/queries/grant_roles.sql",
        recipient.to_string(),
        laravel::db::Json(roles)
    )
    .await?;

    Ok(result.rows_affected() > 0)
}
