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
    let keys = account_keys(tx, user_id).await?;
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
    loop {
        let grant = sqlx::query_file_scalar!(
            "database/queries/lock_permission.sql",
            actor_id.to_string(),
            permission.key()
        )
        .fetch_optional(&mut *tx.native().await?)
        .await?;

        if grant.is_some() {
            return Ok(true);
        }
        // A replacement assignment can commit while the locking statement waits on the old one.
        if !account_keys(tx, actor_id)
            .await?
            .iter()
            .any(|key| key == permission.key())
        {
            return Ok(false);
        }
    }
}

/// Reads assigned permission keys in the current statement snapshot.
///
/// # Errors
///
/// Propagates a failed permission lookup.
async fn account_keys(tx: &mut Transaction<'_, Postgres>, actor: Ulid) -> laravel::Result<Vec<String>> {
    Ok(
        sqlx::query_file_scalar!("database/queries/account_permissions.sql", actor.to_string())
            .fetch_all(&mut *tx.native().await?)
            .await?,
    )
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
