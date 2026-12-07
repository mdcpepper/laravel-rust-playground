//! Account eligibility and assignment insertion shared by direct grants and operator bootstrap.

use kernel::database::postgres_transaction;
use laravel::{
    db::{AnyTransaction, Transaction},
    str::Ulid,
};
use sqlx::{PgConnection, Postgres};

use super::{DatabaseRolesRepository, definitions};
use crate::{ManageRoles, RoleKey, data::RoleDefinition};

pub(super) mod grants;
pub(crate) mod invitations;
pub(super) mod revocation;

impl DatabaseRolesRepository {
    /// Creates and assigns a new operator-defined role to an eligible account in the caller's transaction.
    ///
    /// # Errors
    ///
    /// Returns an error for an ineligible account, an invalid or existing definition, or a failed assignment.
    pub(crate) async fn bootstrap_management(
        &self,
        tx: &mut AnyTransaction<'_>,
        account: Ulid,
        key: RoleKey,
        name: String,
    ) -> laravel::Result<RoleKey> {
        let tx = postgres_transaction(tx)?;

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

        let created = insert_assignment(&mut *tx.native().await?, account, &role.key).await?;

        if !created {
            return Err(laravel::Error::msg("The new role could not be assigned."));
        }

        Ok(role.key)
    }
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

/// Inserts an assignment on the caller's transaction connection, returning true for a new row.
///
/// # Errors
///
/// Returns the database error if the insert fails.
async fn insert_assignment(connection: &mut PgConnection, recipient: Ulid, role: &RoleKey) -> sqlx::Result<bool> {
    let result = sqlx::query_file!("database/queries/grant_role.sql", recipient.to_string(), role.as_str())
        .execute(connection)
        .await?;

    Ok(result.rows_affected() == 1)
}
