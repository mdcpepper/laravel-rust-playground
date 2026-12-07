//! PostgreSQL account locks and assignment deletion for role revocation.

use laravel::{db::Transaction, str::Ulid};
use sqlx::Postgres;

use super::super::permissions;
use crate::{Permit, RevokeRole, RoleKey};

/// Removes the approved assignment after locking both accounts in ID order and the actor's `roles.manage` grant.
///
/// # Errors
///
/// Returns 403 for lost authority, 404 for a missing account or role, or a storage error.
pub(in crate::repository::postgres) async fn revoke(
    tx: &mut Transaction<'_, Postgres>,
    permit: &Permit<RevokeRole>,
) -> laravel::Result<()> {
    let target = permit.target()?;

    let recipient_exists = lock_accounts(tx, target.actor_id, target.recipient_id).await?;

    permissions::lock_permit(tx, permit).await?;

    if !recipient_exists {
        return Err(laravel::abort(404));
    }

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
