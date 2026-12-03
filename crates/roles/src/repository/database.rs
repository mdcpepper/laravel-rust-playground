//! Checked PostgreSQL queries for account role assignments.

use kernel::database::postgres_transaction;
use laravel::{db::AnyTransaction, routing::Params, str::Ulid};

use crate::{GrantRoles, Permission, PermissionCatalog, Permit, RoleGrantData, RoleKey, UserPermissions};

/// Reads the distinct permissions supplied by the account's assignments.
///
/// # Errors
///
/// Propagates database and permission catalog errors.
pub(super) async fn permissions(tx: &mut AnyTransaction<'_>, user_id: Ulid) -> laravel::Result<Vec<Permission>> {
    let tx = postgres_transaction(tx)?;

    let keys = sqlx::query_file_scalar!("database/queries/account_permissions.sql", user_id.to_string())
        .fetch_all(&mut *tx.native().await?)
        .await?;

    let config = laravel::config();
    let catalog = config.section::<PermissionCatalog>();

    keys.iter().map(|key| catalog.decode(key)).collect()
}

/// A role grant for one recipient, holding the transaction that locked the actor's permission.
pub(super) struct LockedGrant<'tx, 'conn> {
    /// Transaction holding a supporting assignment and role-permission mapping.
    tx: &'tx mut AnyTransaction<'conn>,
    /// Recipient approved by the grant policy after the lock was acquired.
    recipient_id: Ulid,
}

impl<'tx, 'conn> LockedGrant<'tx, 'conn> {
    /// Locks a supporting permission and checks the actor's policy for this recipient.
    ///
    /// # Errors
    ///
    /// Propagates lookup errors, policy denials, and invalid recipient input.
    pub(super) async fn authorize(
        tx: &'tx mut AnyTransaction<'conn>,
        actor_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
    ) -> laravel::Result<Self> {
        loop {
            let pg = postgres_transaction(tx)?;

            let grant = sqlx::query_file_scalar!(
                "database/queries/lock_permission.sql",
                actor_id.to_string(),
                GrantRoles::PERMISSION.key()
            )
            .fetch_optional(&mut *pg.native().await?)
            .await?;

            let actor = UserPermissions {
                id: actor_id,
                permissions: permissions(tx, actor_id).await?,
            };

            // A concurrent transfer can move roles.grant to another assignment before we lock it.
            if grant.is_some() || !actor.has(GrantRoles::PERMISSION) {
                let permit = Permit::<GrantRoles>::issue(&actor, recipient).await?;
                return Ok(Self {
                    tx,
                    recipient_id: permit.recipient_id,
                });
            }
        }
    }

    /// Inserts the role for the approved recipient in the transaction that authorized it.
    ///
    /// # Errors
    ///
    /// Returns 422 for an unknown role or 404 for a missing recipient. Other database errors propagate.
    pub(super) async fn insert_role(self, role: RoleKey) -> laravel::Result<RoleGrantData> {
        let tx = postgres_transaction(self.tx)?;

        // PostgreSQL text cannot contain NUL, so such a key cannot exist in the catalog.
        let catalog_role = if role.as_str().contains('\0') {
            None
        } else {
            sqlx::query_file_scalar!("database/queries/find_grantable_role.sql", role.as_str())
                .fetch_optional(&mut *tx.native().await?)
                .await?
        };

        let Some(role) = catalog_role else {
            laravel::validation::invalid!(role => "The selected role is invalid.");
        };

        let result = sqlx::query_file!(
            "database/queries/grant_role.sql",
            self.recipient_id.to_string(),
            role.as_str()
        )
        .execute(&mut *tx.native().await?)
        .await;

        match result {
            Ok(result) => Ok(RoleGrantData {
                user_id: self.recipient_id,
                role,
                created: result.rows_affected() == 1,
            }),
            Err(sqlx::Error::Database(error)) if error.is_foreign_key_violation() => Err(laravel::abort(404)),
            Err(error) => Err(error.into()),
        }
    }
}

impl Permission {
    /// Checks whether the account currently has this permission in the supplied transaction.
    ///
    /// # Errors
    ///
    /// Returns 403 if the account lacks the permission. Lookup and catalog decoding errors propagate.
    pub async fn require_in(self, tx: &mut AnyTransaction<'_>, actor_id: Ulid) -> laravel::Result<()> {
        let permissions = permissions(tx, actor_id).await?;

        if permissions.contains(&self) {
            Ok(())
        } else {
            Err(laravel::abort(403))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A second matching implementation makes type inference fail if the function accepts these arguments.
    macro_rules! assert_cannot_call {
        ($function:expr, ($($argument:ty),+)) => {{
            trait RejectsArguments<Marker> {
                fn check(&self) {}
            }
            impl<F> RejectsArguments<()> for F {}
            impl<F, R> RejectsArguments<bool> for F where F: FnOnce($($argument),+) -> R {}
            $function.check();
        }};
    }

    /// Only the writer that holds the lock can insert, and it accepts just the role key.
    #[test]
    fn insert_requires_the_checked_transaction_and_recipient() {
        type Grant = LockedGrant<'static, 'static>;
        type Transaction = &'static mut AnyTransaction<'static>;

        fn accepts_checked_grant<F: Future<Output = laravel::Result<RoleGrantData>>>(
            _: impl FnOnce(Grant, RoleKey) -> F,
        ) {
        }

        let insert = Grant::insert_role;
        accepts_checked_grant(insert);
        assert_cannot_call!(insert, (&'static Permit<GrantRoles>, RoleKey));
        assert_cannot_call!(insert, (Grant, Transaction, RoleKey));
        assert_cannot_call!(insert, (Grant, Ulid, RoleKey));
    }
}
