//! Effective permissions and row locks supporting protected writes.

use laravel::{db::Transaction, str::Ulid};
use sqlx::Postgres;

use crate::{Permission, PermissionCatalog, Permit, Policy};

/// Loads the union of permissions supplied by the account's assigned roles.
///
/// # Errors
///
/// Returns a storage error or an error decoding an undeclared permission.
pub(super) async fn for_account(tx: &mut Transaction<'_, Postgres>, user_id: Ulid) -> laravel::Result<Vec<Permission>> {
    let keys = sqlx::query_file_scalar!("database/queries/account_permissions.sql", user_id.to_string())
        .fetch_all(&mut *tx.native().await?)
        .await?;

    let config = laravel::config();
    let catalog = config.section::<PermissionCatalog>();

    keys.iter().map(|key| catalog.decode(key)).collect()
}

/// Locks one supporting assignment and permission mapping until this transaction ends.
///
/// # Errors
///
/// Returns a storage error if the grant cannot be checked.
pub(super) async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    actor_id: Ulid,
    permission: Permission,
) -> laravel::Result<bool> {
    let grant = sqlx::query_file_scalar!(
        "database/queries/lock_permission.sql",
        actor_id.to_string(),
        permission.key()
    )
    .fetch_optional(&mut *tx.native().await?)
    .await?;

    Ok(grant.is_some())
}

/// Locks the declared permission of the action before writing in the current transaction.
///
/// # Errors
///
/// Returns 403 for lost authority or a storage error.
pub(super) async fn lock_permit<P: Policy>(
    tx: &mut Transaction<'_, Postgres>,
    permit: &Permit<P>,
) -> laravel::Result<()> {
    if !lock(tx, permit.actor_id()?, P::PERMISSION).await? {
        return Err(laravel::abort(403));
    }

    Ok(())
}
