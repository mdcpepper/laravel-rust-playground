//! Resolving account permissions and rechecking them in protected transactions.

use laravel::{
    db::{self, AnyTransaction},
    str::Ulid,
};

use super::Service;
use crate::{Permission, repository::RolesRepository};

impl<R: RolesRepository> Service<R> {
    /// Resolves the distinct permissions supplied by the account's current roles.
    ///
    /// # Errors
    ///
    /// Returns an error if a permission key is unknown or the database read fails.
    pub async fn permissions(&self, actor_id: Ulid) -> laravel::Result<Vec<Permission>> {
        db::transaction(async |tx| self.repository.permissions(tx, actor_id).await).await
    }

    /// Rechecks the permission in the transaction performing the protected read.
    ///
    /// # Errors
    ///
    /// Returns 403 for a missing permission, or a storage or catalog error.
    pub(crate) async fn require_permission_in(
        &self,
        tx: &mut AnyTransaction<'_>,
        actor_id: Ulid,
        permission: Permission,
    ) -> laravel::Result<()> {
        if self.repository.permissions(tx, actor_id).await?.contains(&permission) {
            Ok(())
        } else {
            Err(laravel::abort(403))
        }
    }

    /// Locks a supporting assignment and permission mapping for a protected write.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the lock cannot be checked.
    pub(crate) async fn lock_permission_in(
        &self,
        tx: &mut AnyTransaction<'_>,
        actor_id: Ulid,
        permission: Permission,
    ) -> laravel::Result<bool> {
        self.repository.lock_permission(tx, actor_id, permission).await
    }
}

/// Exercises permission resolution against the registered store and the caller's transaction.
#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, testing::prelude::*};

    use super::Service;
    use crate::{
        GrantRoles, RolesService,
        repository::MockRolesRepository,
        testing::{TestAccount, VIEW_REPORTS, allow_role_grants, mock_roles_app, roles_app},
    };

    /// A transactional permission check uses the repository registered for this service.
    #[laravel::test(app = mock_roles_app)]
    async fn transactional_permission_checks_use_the_registered_store(app: Application) -> laravel::Result<()> {
        let actor_id = TestAccount::new().id;

        let mut repository = MockRolesRepository::new();

        repository
            .expect_permissions()
            .withf(move |_, id| *id == actor_id)
            .once()
            .return_once(|_, _| Ok(vec![VIEW_REPORTS]));

        app.swap(Service { repository });

        let service = app.resolve::<Service<MockRolesRepository>>().await;

        let mut tx = db::begin().await?;

        service.require_permission_in(&mut tx, actor_id, VIEW_REPORTS).await
    }

    /// A permission check sees grants and revocations in the caller's uncommitted transaction.
    #[laravel::test(app = roles_app)]
    async fn transactional_permission_checks_use_the_callers_transaction(_app: Application) -> laravel::Result<()> {
        let mut tx = db::default_connection()?.outside_transaction().begin().await?;

        let account = tx
            .scope(async |_| {
                let account = TestAccount::persist().await?;

                allow_role_grants("coordinators").await?;

                db::table("user_roles")
                    .insert(db::values! { user_id: account.id, role: "coordinators" })
                    .await?;

                Ok(account)
            })
            .await?;

        let permission = GrantRoles::PERMISSION;
        permission.require_in(&mut tx, account.id).await?;

        tx.scope(async |_| {
            db::table("user_roles")
                .filter(db::col("user_id").eq(account.id))
                .delete()
                .await?;

            Ok(())
        })
        .await?;

        let denied = permission.require_in(&mut tx, account.id).await;

        assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

        tx.rollback().await
    }

    /// Each assigned role contributes its permissions once, and an unknown key fails the whole lookup.
    #[laravel::test(app = roles_app)]
    async fn resolves_permissions_across_assigned_roles(app: Application) -> laravel::Result<()> {
        let account = TestAccount::persist().await?;

        let service = app.resolve::<RolesService>().await;

        assert_eq!(service.permissions(account.id).await?, []);

        app.get("/api/permission-check")
            .acting_as(&account)
            .await
            .assert_forbidden();

        for role in ["operators", "auditors"] {
            db::table("roles").insert(db::values! { key: role, name: role }).await?;

            db::table("user_roles")
                .insert(db::values! { user_id: account.id, role: role })
                .await?;
        }

        db::table("permissions")
            .insert(db::values! { key: VIEW_REPORTS.key() })
            .await?;

        for (role, permission) in [("operators", GrantRoles::PERMISSION), ("auditors", VIEW_REPORTS)] {
            db::table("role_permissions")
                .insert(db::values! { role: role, permission: permission.key() })
                .await?;
        }

        assert_eq!(
            service.permissions(account.id).await?,
            [VIEW_REPORTS, GrantRoles::PERMISSION]
        );

        db::table("role_permissions")
            .insert(db::values! { role: "auditors", permission: "roles.grant" })
            .await?;

        assert_eq!(
            service.permissions(account.id).await?,
            [VIEW_REPORTS, GrantRoles::PERMISSION]
        );

        app.get("/api/permission-check").acting_as(&account).await.assert_ok();

        db::table("permissions")
            .insert(db::values! { key: "unrecognized" })
            .await?;

        db::table("role_permissions")
            .insert(db::values! { role: "operators", permission: "unrecognized" })
            .await?;

        app.get("/api/permission-check")
            .acting_as(&account)
            .await
            .assert_internal_server_error();

        Ok(())
    }
}
