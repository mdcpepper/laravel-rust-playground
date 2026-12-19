//! Reading stored grants before the issuer applies the credential's scopes.

use laravel::{db::Transaction, str::Ulid};

use crate::{
    Permission,
    repository::{DatabaseRolesRepository, RolesRepository},
};

/// Reads the permission keys supplied by an account’s assigned roles.
///
/// Only the permit module can execute the lookup. [`Actor::permissions`](super::Actor::permissions)
/// restricts the result to the verified credential before a policy sees it.
#[derive(Debug, Default)]
pub(crate) struct ResolvePermissionsAction<R = DatabaseRolesRepository> {
    /// Storage for this operation.
    pub(crate) repository: R,
}

impl<R: RolesRepository> ResolvePermissionsAction<R> {
    /// Resolves the distinct permissions supplied by the account's current roles.
    ///
    /// # Errors
    ///
    /// Returns an error if a permission key is unknown or the database read fails.
    pub(super) async fn execute(&self, tx: &mut Transaction<'_>, actor_id: Ulid) -> laravel::Result<Vec<Permission>> {
        self.repository.permissions(tx, actor_id).await
    }
}

/// Exercises permission resolution against the registered store and the caller's transaction.
#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, prelude::route, testing::prelude::*};

    use crate::{
        GrantRoles, ManageRoles,
        http::handlers::GrantableRoles,
        permit::Actor,
        repository::{DatabaseRoleCatalog, DatabaseRolesRepository, MockRolesRepository},
        testing::{TestAccount, VIEW_REPORTS, allow_role_grants, mock_roles_app, roles_app},
    };

    use super::ResolvePermissionsAction;

    /// A mocked request grant still requires a real grant in the protected transaction.
    #[laravel::test(app = mock_roles_app)]
    async fn mocked_request_permissions_still_require_a_database_grant(app: Application) -> laravel::Result<()> {
        let account = TestAccount::new();
        let actor_id = account.id;

        let mut repository = MockRolesRepository::new();

        repository
            .expect_permissions()
            .withf(move |_, id| *id == actor_id)
            .once()
            .return_once(|_, _| Ok(vec![ManageRoles::PERMISSION]));

        app.swap(ResolvePermissionsAction { repository });

        Actor::<_, MockRolesRepository>::in_request(account, async |actor| {
            let permit = actor.permit::<ManageRoles>(()).await?;
            let mut tx = db::begin().await?;

            let denied = Some(StatusCode::FORBIDDEN);

            assert_eq!(permit.require_in(&mut tx).await.err().map(|e| e.status()), denied);
            assert_eq!(permit.lock_in(&mut tx).await.err().map(|e| e.status()), denied);

            tx.rollback().await
        })
        .await
    }

    /// A permission check sees grants and revocations in the caller's uncommitted transaction.
    #[laravel::test(app = roles_app)]
    async fn transactional_permission_checks_use_the_callers_transaction(app: Application) -> laravel::Result<()> {
        let action = app.resolve::<ResolvePermissionsAction>().await;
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

        assert_eq!(action.execute(&mut tx, account.id).await?, [GrantRoles::PERMISSION]);

        tx.scope(async |_| {
            db::table("user_roles")
                .filter(db::col("user_id").eq(account.id))
                .delete()
                .await?;

            Ok(())
        })
        .await?;

        assert_eq!(action.execute(&mut tx, account.id).await?, []);

        tx.rollback().await
    }

    /// Each assigned role contributes its permissions once, and an unknown key fails the whole lookup.
    #[laravel::test(app = roles_app)]
    async fn resolves_permissions_across_assigned_roles(app: Application) -> laravel::Result<()> {
        let account = TestAccount::persist().await?;
        let grantable_roles =
            route!(GrantableRoles::index::<TestAccount, DatabaseRolesRepository, DatabaseRoleCatalog>)?;

        let action = app.resolve::<ResolvePermissionsAction>().await;
        let stored_permissions = || db::transaction(async |tx| action.execute(tx, account.id).await);

        assert_eq!(stored_permissions().await?, []);

        app.get(&grantable_roles).acting_as(&account).await.assert_forbidden();

        for role in ["operators", "auditors"] {
            db::table("roles").insert(db::values! { key: role, name: role }).await?;

            db::table("user_roles")
                .insert(db::values! { user_id: account.id, role: role })
                .await?;
        }

        assert_eq!(stored_permissions().await?, []);

        db::table("permissions")
            .insert(db::values! { key: VIEW_REPORTS.key() })
            .await?;

        for (role, permission) in [("operators", GrantRoles::PERMISSION), ("auditors", VIEW_REPORTS)] {
            db::table("role_permissions")
                .insert(db::values! { role: role, permission: permission.key() })
                .await?;
        }

        assert_eq!(stored_permissions().await?, [VIEW_REPORTS, GrantRoles::PERMISSION]);

        db::table("role_permissions")
            .insert(db::values! { role: "auditors", permission: "roles.grant" })
            .await?;

        assert_eq!(stored_permissions().await?, [VIEW_REPORTS, GrantRoles::PERMISSION]);

        app.get(&grantable_roles).acting_as(&account).await.assert_ok();

        db::table("permissions")
            .insert(db::values! { key: "unrecognized" })
            .await?;

        db::table("role_permissions")
            .insert(db::values! { role: "operators", permission: "unrecognized" })
            .await?;

        assert!(
            stored_permissions().await.is_err(),
            "an unknown key must fail the whole lookup"
        );

        app.get(&grantable_roles)
            .acting_as(&account)
            .await
            .assert_internal_server_error();

        Ok(())
    }
}
