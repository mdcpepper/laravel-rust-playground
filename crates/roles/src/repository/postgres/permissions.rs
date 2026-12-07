//! Effective permissions and row locks supporting protected writes.

use kernel::database::postgres_transaction;
use laravel::{
    db::{AnyTransaction, Transaction},
    str::Ulid,
};
use sqlx::Postgres;

use crate::{Permission, PermissionCatalog, PermissionRequirement, PermissionRule, Permit, Policy, permit};

impl Permission {
    /// Requires the account to hold this permission in the caller's transaction.
    ///
    /// Reads PostgreSQL even when the caller uses mock storage. The grant stays
    /// unlocked, so a read already in progress can finish after revocation.
    ///
    /// # Errors
    ///
    /// Returns 403 for a missing permission. Storage and catalog errors propagate.
    pub async fn require_in(self, tx: &mut AnyTransaction<'_>, actor_id: Ulid) -> laravel::Result<()> {
        PermissionRule::Key(self).require_in(tx, actor_id, None).await
    }

    /// Locks one supporting assignment and permission mapping until the caller's transaction ends.
    ///
    /// Returns `false` if the account has no such grant. Proceed with the
    /// protected write only on `true`, using the same transaction.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the grant cannot be locked.
    pub async fn lock_in(self, tx: &mut AnyTransaction<'_>, actor_id: Ulid) -> laravel::Result<bool> {
        lock(postgres_transaction(tx)?, actor_id, self).await
    }
}

impl PermissionRule {
    /// Checks the full rule against the permissions from one database statement.
    ///
    /// # Errors
    ///
    /// Returns 403 if the rule fails, or propagates storage and catalog errors.
    pub(crate) async fn require_in(
        self,
        tx: &mut AnyTransaction<'_>,
        actor: Ulid,
        scopes: Option<&[Permission]>,
    ) -> laravel::Result<()> {
        let mut held = for_account(postgres_transaction(tx)?, actor).await?;

        permit::restrict_to_scopes(&mut held, scopes);

        if self.supporting_keys(Some(&held)).is_none() {
            return Err(laravel::abort(403));
        }

        Ok(())
    }

    /// Checks and locks a branch's grants in one statement. Retries if a grant moves
    /// while locking or another branch can satisfy the rule.
    ///
    /// # Errors
    ///
    /// Returns 403 if the rule fails, or propagates storage and catalog errors.
    pub(crate) async fn require_locked(
        self,
        tx: &mut Transaction<'_, Postgres>,
        actor: Ulid,
        scopes: Option<&[Permission]>,
    ) -> laravel::Result<()> {
        let mut held = scopes.map(<[_]>::to_vec);

        loop {
            let branch = self
                .supporting_keys(held.as_deref())
                .ok_or_else(|| laravel::abort(403))?;

            if let (Self::Key(_), [key]) = (self, branch.as_slice()) {
                return if lock(tx, actor, *key).await? {
                    Ok(())
                } else {
                    Err(laravel::abort(403))
                };
            }

            let mut keys: Vec<_> = branch.iter().map(|key| key.key()).collect();

            keys.sort_unstable();
            keys.dedup();

            let result = sqlx::query_file!(
                "database/queries/lock_permissions.sql",
                actor.to_string(),
                &keys as &[&str],
            )
            .fetch_one(&mut *tx.native().await?)
            .await?;

            // A missed lock can reveal another branch or a grant that moved while the query waited.
            let mut current = decode_permissions(&result.permissions)?;

            permit::restrict_to_scopes(&mut current, scopes);

            held = Some(current);

            if result.locked {
                return Ok(());
            }
        }
    }
}

/// Loads the union of permissions supplied by the account's assigned roles.
///
/// # Errors
///
/// Returns a storage error or an error decoding an undeclared permission.
pub(super) async fn for_account(tx: &mut Transaction<'_, Postgres>, user_id: Ulid) -> laravel::Result<Vec<Permission>> {
    let keys = account_keys(tx, user_id).await?;

    decode_permissions(&keys)
}

/// Resolves every stored grant against the host's permission catalog.
///
/// # Errors
///
/// Returns an error if a stored key has no registered permission.
fn decode_permissions(keys: &[String]) -> laravel::Result<Vec<Permission>> {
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
    P::Requires::RULE
        .require_locked(tx, permit.actor_id()?, permit.scope.scopes())
        .await
}
