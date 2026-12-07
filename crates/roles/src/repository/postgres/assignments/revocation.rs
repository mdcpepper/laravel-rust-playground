//! PostgreSQL account locks and assignment deletion for role revocation.

use sqlx::Postgres;

use laravel::{
    db::{AnyTransaction, Transaction},
    str::Ulid,
};

use kernel::database::postgres_transaction;

use crate::{Permit, RevokeRole, RoleKey};

use super::super::permissions;

/// The approved assignment and transaction holding both account locks and the management grant.
#[derive(Debug)]
pub struct LockedRevocation<'tx, 'conn, 'request> {
    /// Transaction holding the locks.
    tx: &'tx mut Transaction<'conn, Postgres>,

    /// Assignment selected by the authenticated request.
    target: &'request RevokeRole,
}

impl<'tx, 'conn, 'request> LockedRevocation<'tx, 'conn, 'request> {
    /// Locks both accounts in ID order before locking the actor's management grant.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority, 404 for a missing recipient, or a storage error.
    pub(crate) async fn lock(
        tx: &'tx mut AnyTransaction<'conn>,
        permit: &'request Permit<RevokeRole>,
    ) -> laravel::Result<Self> {
        let tx = postgres_transaction(tx)?;
        let target = permit.target()?;

        let recipient_exists = lock_accounts(tx, target.actor_id, target.recipient_id).await?;

        permissions::lock_permit(tx, permit).await?;

        if !recipient_exists {
            return Err(laravel::abort(404));
        }

        Ok(Self { tx, target })
    }

    /// Removes the approved assignment through the locked transaction.
    ///
    /// # Errors
    ///
    /// Returns 404 for a missing role or a storage error.
    pub(in crate::repository::postgres) async fn revoke(self) -> laravel::Result<()> {
        let Self { tx, target } = self;

        let exists = sqlx::query_file_scalar!("database/queries/find_role.sql", target.role.as_str())
            .fetch_optional(&mut *tx.native().await?)
            .await?;

        if exists.is_none() {
            return Err(laravel::abort(404));
        }

        sqlx::query_file!(
            "database/queries/revoke_role.sql",
            target.recipient_id.to_string(),
            target.role.as_str()
        )
        .execute(&mut *tx.native().await?)
        .await?;

        Ok(())
    }
}

/// Locks the actor and recipient in ID order and reports whether the recipient exists.
///
/// # Errors
///
/// Returns a storage error if the locks cannot be acquired.
async fn lock_accounts(tx: &mut Transaction<'_, Postgres>, actor: Ulid, recipient: Ulid) -> laravel::Result<bool> {
    let recipient_matches = sqlx::query_file_scalar!(
        "database/queries/lock_revocation_accounts.sql",
        actor.to_string(),
        recipient.to_string()
    )
    .fetch_all(&mut *tx.native().await?)
    .await?;

    Ok(recipient_matches.contains(&true))
}
