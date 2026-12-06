//! PostgreSQL account locks and assignment deletion for role revocation.

use laravel::{db::Transaction, str::Ulid};
use sqlx::Postgres;

use crate::RoleKey;

/// Locks the manager and recipient in ID order and reports whether the recipient exists.
///
/// # Errors
///
/// Returns a storage error if the locks cannot be acquired.
pub(super) async fn lock_accounts(
    tx: &mut Transaction<'_, Postgres>,
    actor: Ulid,
    recipient: Ulid,
) -> laravel::Result<bool> {
    let recipient_matches = sqlx::query_file_scalar!(
        "database/queries/lock_revocation_accounts.sql",
        actor.to_string(),
        recipient.to_string()
    )
    .fetch_all(&mut *tx.native().await?)
    .await?;

    Ok(recipient_matches.contains(&true))
}

/// Deletes the live assignment if present after verifying the role exists.
///
/// # Errors
///
/// Returns 404 for a missing role or a storage error.
pub(super) async fn remove_assignment(
    tx: &mut Transaction<'_, Postgres>,
    recipient: Ulid,
    role: &RoleKey,
) -> laravel::Result<()> {
    let exists = sqlx::query_file_scalar!("database/queries/find_role.sql", role.as_str())
        .fetch_optional(&mut *tx.native().await?)
        .await?;

    if exists.is_none() {
        return Err(laravel::abort(404));
    }

    sqlx::query_file!("database/queries/revoke_role.sql", recipient.to_string(), role.as_str())
        .execute(&mut *tx.native().await?)
        .await?;

    Ok(())
}
