//! Stored role grants and transaction checks for protected operations.

use kernel::database::postgres_transaction;
use laravel::{db::Transaction, str::Ulid};

use crate::{
    Permission, PermissionCatalog, PermissionRule,
    permission_rule::locking::{Decision, LockKeys, LockResult},
};

impl PermissionRule {
    /// Checks the full rule against the permissions from one database statement.
    ///
    /// # Errors
    ///
    /// Returns 403 if the rule fails, or propagates storage and catalog errors.
    pub(crate) async fn require_in(
        self,
        tx: &mut Transaction<'_>,
        actor: Ulid,
        scopes: Option<&[Permission]>,
    ) -> laravel::Result<()> {
        let held = for_account(postgres_transaction(tx)?, actor).await?;

        if self.scoped_supporting_keys(held, scopes).is_none() {
            return Err(laravel::abort(403));
        }

        Ok(())
    }

    /// Locks a complete branch within the original credential's scopes.
    ///
    /// # Errors
    ///
    /// Returns 403 if the rule fails, or propagates storage and catalog errors.
    pub(crate) async fn require_locked(
        self,
        tx: &mut Transaction<'_>,
        actor: Ulid,
        scopes: Option<&[Permission]>,
    ) -> laravel::Result<()> {
        if !self.lock_for_actor(tx, actor, scopes).await? {
            return Err(laravel::abort(403));
        }

        Ok(())
    }

    /// Runs every attempt on the same transaction for the same authenticated account.
    ///
    /// # Errors
    ///
    /// Propagates storage and catalog errors from any attempt.
    async fn lock_for_actor(
        self,
        tx: &mut Transaction<'_>,
        actor: Ulid,
        scopes: Option<&[Permission]>,
    ) -> laravel::Result<bool> {
        let mut decision = Decision::select(self, scopes, None);

        loop {
            let request = match decision {
                Decision::Granted => return Ok(true),
                Decision::Denied => return Ok(false),
                Decision::Lock(request) => request,
            };

            let result = try_lock(tx, actor, request.keys()).await;

            decision = request.decide(result)?;
        }
    }
}

/// Loads the union of permissions supplied by the account's assigned roles.
///
/// # Errors
///
/// Returns a storage error or an error decoding an undeclared permission.
pub(super) async fn for_account(tx: &mut Transaction<'_>, user_id: Ulid) -> laravel::Result<Vec<Permission>> {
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

/// Rechecks the stored inviter's grant without a request credential during guest activation.
///
/// # Errors
///
/// Propagates storage and catalog errors.
pub(super) async fn lock(tx: &mut Transaction<'_>, actor_id: Ulid, permission: Permission) -> laravel::Result<bool> {
    PermissionRule::Key(permission).lock_for_actor(tx, actor_id, None).await
}

/// Supplies the PostgreSQL evidence consumed by the verified lock decision.
///
/// For each requested key a successful statement locks a `user_roles` row
/// belonging to `actor` and a `role_permissions` row for that same role and
/// key. Both statements take `FOR SHARE` locks on both rows. Competing
/// updates and deletes must wait until commit or rollback (including rollback
/// to a savepoint preceding the locks).
///
/// The batch query chooses one role per permission. Its locked row count
/// must equal the number of distinct requested keys. The accompanying
/// snapshot can predate a revocation that committed while the statement
/// waited. It can suggest a retry but cannot confirm any locks. The single-key
/// query reads a new snapshot only on a miss, in case the grant moved.
///
/// # Errors
///
/// Propagates statement and decoding errors, including a missing batch result.
async fn try_lock(tx: &mut Transaction<'_>, actor: Ulid, keys: &LockKeys) -> laravel::Result<LockResult> {
    match keys {
        LockKeys::One(key) => {
            let grant = kernel::query_file!(
                tx,
                "database/queries/lock_permission.sql",
                actor.to_string(),
                *key;
                scalar<i32>
            )
            .await?;

            let locked = grant.is_some();

            let permissions = if locked {
                Vec::new()
            } else {
                for_account(tx, actor).await?
            };

            Ok(LockResult { locked, permissions })
        }
        LockKeys::Branch(keys) => {
            let row = kernel::query_file!(
                tx,
                "database/queries/lock_permissions.sql",
                actor.to_string(),
                laravel::db::Json(keys.as_slice());
                select_one_as {
                    permissions: laravel::db::Json<Vec<String>> = "permissions!",
                    locked: bool = "locked!",
                }
            )
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected a row from lock_permissions"))?;

            Ok(LockResult {
                locked: row.locked,
                permissions: decode_permissions(&row.permissions.0)?,
            })
        }
    }
}

/// Reads assigned permission keys in the current statement snapshot.
///
/// # Errors
///
/// Propagates a failed permission lookup.
async fn account_keys(tx: &mut Transaction<'_>, actor: Ulid) -> laravel::Result<Vec<String>> {
    kernel::query_file!(tx, "database/queries/account_permissions.sql", actor.to_string(); select_as<String>).await
}

/// PostgreSQL grant locking and termination of the retry loop.
#[cfg(test)]
mod tests {
    use std::time::Duration;

    use laravel::{db, http::StatusCode, testing::prelude::*};

    use crate::{
        And, GrantRoles, ManageRoles, PermissionRequirement,
        testing::{management_account, roles_app},
    };

    use super::lock;

    /// Empty bearer scopes rule out even a held key before SQL. A session
    /// reaches the same failing statement and must receive its storage error.
    #[laravel::test(app = roles_app)]
    async fn empty_scopes_deny_and_lock_errors_propagate(_app: Application) -> laravel::Result<()> {
        let manager = management_account().await?;

        for rule in [ManageRoles::RULE, And::<ManageRoles, ManageRoles>::RULE] {
            let mut tx = db::begin().await?;

            tx.query("SET LOCAL search_path TO pg_catalog").statement().await?;

            let denied = rule.require_locked(&mut tx, manager.id, Some(&[])).await;
            assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

            let failed = rule.require_locked(&mut tx, manager.id, None).await;
            assert!(failed.is_err_and(|e| e.downcast_ref::<db::DatabaseError>().is_some()));

            tx.rollback().await?;
        }

        Ok(())
    }

    /// An unrelated grant must not keep the retry loop alive after a missed lock.
    #[laravel::test(app = roles_app)]
    async fn locking_a_missing_grant_stops_even_when_another_is_held(_app: Application) -> laravel::Result<()> {
        let manager = management_account().await?;
        let mut tx = db::begin().await?;

        assert!(lock(&mut tx, manager.id, ManageRoles::PERMISSION).await?);

        let missing = lock(&mut tx, manager.id, GrantRoles::PERMISSION);
        assert!(!tokio::time::timeout(Duration::from_secs(5), missing).await??);

        tx.rollback().await
    }
}
