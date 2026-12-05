//! Checked PostgreSQL queries for account role assignments.

#![cfg_attr(
    test,
    expect(clippy::unused_async_trait_impl, reason = "Mockall generates ready futures")
)]

use super::RolesRepository;

use kernel::database::postgres_transaction;
use laravel::{
    db::{AnyTransaction, Transaction},
    routing::Params,
    str::Ulid,
};
use sqlx::Postgres;

use crate::{GrantRoles, Permission, PermissionCatalog, Permit, RoleGrantData, RoleKey, UserPermissions};

/// Reads and grants roles in PostgreSQL.
#[derive(Debug, Default)]
pub struct DatabaseRolesRepository;

#[expect(
    clippy::elidable_lifetime_names,
    reason = "Mockall needs a named transaction lifetime"
)]
#[cfg_attr(test, mockall::automock)]
impl RolesRepository for DatabaseRolesRepository {
    async fn permissions<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        user_id: Ulid,
    ) -> laravel::Result<Vec<Permission>> {
        let tx = postgres_transaction(tx)?;
        let keys = sqlx::query_file_scalar!("database/queries/account_permissions.sql", user_id.to_string())
            .fetch_all(&mut *tx.native().await?)
            .await?;

        let config = laravel::config();
        let catalog = config.section::<PermissionCatalog>();

        keys.iter().map(|key| catalog.decode(key)).collect()
    }

    async fn lock_permission<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        actor_id: Ulid,
        permission: Permission,
    ) -> laravel::Result<bool> {
        let tx = postgres_transaction(tx)?;
        let grant = sqlx::query_file_scalar!(
            "database/queries/lock_permission.sql",
            actor_id.to_string(),
            permission.key()
        )
        .fetch_optional(&mut *tx.native().await?)
        .await?;

        Ok(grant.is_some())
    }

    async fn authorize_and_grant<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        actor_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
        role: laravel::Result<RoleKey>,
    ) -> laravel::Result<RoleGrantData> {
        let grant = self.authorize_grant(tx, actor_id, recipient).await?;

        grant.insert_role(role?).await
    }
}

impl DatabaseRolesRepository {
    /// Locks a supporting permission and checks the actor's policy for this recipient.
    ///
    /// # Errors
    ///
    /// Propagates lookup errors, policy denials, and invalid recipient input.
    async fn authorize_grant<'tx, 'conn>(
        &self,
        tx: &'tx mut AnyTransaction<'conn>,
        actor_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
    ) -> laravel::Result<LockedGrant<'tx, 'conn>> {
        loop {
            let granted = self.lock_permission(tx, actor_id, GrantRoles::PERMISSION).await?;

            let actor = UserPermissions {
                id: actor_id,
                permissions: self.permissions(tx, actor_id).await?,
            };

            // A concurrent transfer can move roles.grant to another assignment before we lock it.
            if granted || !actor.has(GrantRoles::PERMISSION) {
                let permit = Permit::<GrantRoles>::issue(&actor, recipient).await?;

                let tx = postgres_transaction(tx)?;

                let recipient = sqlx::query_file_scalar!(
                    "database/queries/lock_grant_recipient.sql",
                    permit.recipient_id.to_string()
                )
                .fetch_optional(&mut *tx.native().await?)
                .await?;

                if recipient.is_none() {
                    return Err(laravel::abort(404));
                }

                return Ok(LockedGrant {
                    tx,
                    recipient_id: permit.recipient_id,
                });
            }
        }
    }
}

/// A role grant for one recipient, holding the transaction that locked the actor's permission.
struct LockedGrant<'tx, 'conn> {
    /// Transaction holding a supporting assignment and role-permission mapping.
    tx: &'tx mut Transaction<'conn, Postgres>,

    /// Recipient approved by the grant policy after the lock was acquired.
    recipient_id: Ulid,
}

impl LockedGrant<'_, '_> {
    /// Inserts the role for the approved recipient in the transaction that authorized it.
    ///
    /// # Errors
    ///
    /// Returns 422 for an unknown role or 404 for a missing recipient. Other database errors propagate.
    async fn insert_role(self, role: RoleKey) -> laravel::Result<RoleGrantData> {
        // PostgreSQL text cannot contain NUL, so such a key cannot exist in the catalog.
        let catalog_role = if role.as_str().contains('\0') {
            None
        } else {
            sqlx::query_file_scalar!("database/queries/find_grantable_role.sql", role.as_str())
                .fetch_optional(&mut *self.tx.native().await?)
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
        .execute(&mut *self.tx.native().await?)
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
