//! Creates an unassigned role and its policy.

use crate::{
    ManageRoles, Permit, WritePermit,
    data::RoleDefinition,
    repository::{DatabaseRolesRepository, RolesRepository},
};
use laravel::db::AnyTransaction;

/// Creates an unassigned role and its policy.
#[derive(Debug, Default)]
pub(crate) struct CreateRoleAction<R = DatabaseRolesRepository> {
    /// Storage for this operation.
    pub(crate) repository: R,
}

impl<R: RolesRepository> CreateRoleAction<R> {
    /// Locks the actor's `roles.manage` grant and creates an unassigned role and
    /// its permission mappings in one transaction.
    ///
    /// # Errors
    ///
    /// Returns 403 when authority was lost, field errors or a storage error.
    pub(crate) async fn execute(
        &self,
        permit: &Permit<ManageRoles>,
        tx: &mut AnyTransaction<'_>,
        role: laravel::Result<RoleDefinition>,
    ) -> laravel::Result<RoleDefinition> {
        let write = WritePermit::lock(permit, tx).await?;

        self.repository.create(write, role).await
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, routing::Params, testing::prelude::*, validation::Sometimes::Present};

    use crate::{
        ActingUser, EditRole, GrantRoles, ManageRoles, ResolvePermissionsAction, RoleKey,
        actions::{CreateRoleAction, EditRoleAction},
        data::{RoleChanges, RoleDefinition},
        permit::RequestScope,
        repository::MockRolesRepository,
        testing::{TestAccount, management_account, roles_app},
    };

    /// A request lookup can be mocked, but the protected writer only sees a real locked grant.
    #[laravel::test(app = crate::testing::mock_roles_app)]
    async fn mocked_role_creation_requires_a_database_grant(app: Application) -> laravel::Result<()> {
        let actor = TestAccount::persist().await?;

        let mut repository = MockRolesRepository::new();

        repository
            .expect_permissions()
            .times(2)
            .returning(|_, _| Ok(vec![ManageRoles::PERMISSION]));

        app.swap(ResolvePermissionsAction { repository });

        let mut repository = MockRolesRepository::new();

        repository
            .expect_create()
            .once()
            .return_once(|_, _| Err(laravel::Error::msg("role storage unavailable")));

        app.swap(CreateRoleAction { repository });

        let role = json!({ "key": "operators", "name": "Operators", "permissions": [] });

        app.post("/api/roles")
            .acting_as(&actor)
            .json(role.clone())
            .await
            .assert_forbidden();

        db::table("user_roles")
            .insert(db::values! { user_id: actor.id, role: "reviewers" })
            .await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reviewers", permission: ManageRoles::PERMISSION.key() })
            .await?;

        app.post("/api/roles")
            .acting_as(&actor)
            .json(role)
            .await
            .assert_status(500)
            .assert_json_path("message", "role storage unavailable");

        app.assert_database_missing("roles", json!({ "key": "operators" }))
            .await;

        Ok(())
    }

    /// A failed edit rolls back a role created by another action in the same transaction.
    #[laravel::test(app = roles_app)]
    async fn a_failed_edit_rolls_back_role_creation(app: Application) -> laravel::Result<()> {
        RequestScope::run(async {
            let actor = ActingUser::new(management_account().await?)?;

            let key = RoleKey::new("support");

            let manage = actor.permit::<ManageRoles>(()).await?;
            let edit_permit = actor.permit::<EditRole>(Ok(Params(key.clone()))).await?;

            let create = app.resolve::<CreateRoleAction>().await;
            let edit = app.resolve::<EditRoleAction>().await;

            let role = RoleDefinition {
                key,
                name: "Support".into(),
                permissions: vec![],
                grantable_roles: vec![],
            };

            let invalid = RoleChanges {
                name: Present(String::new()),
                permissions: laravel::validation::Sometimes::Missing,
                grantable_roles: laravel::validation::Sometimes::Missing,
            };

            let result = db::transaction(async |tx| {
                create.execute(&manage, tx, Ok(role)).await?;
                edit.execute(&edit_permit, tx, Ok(invalid)).await
            })
            .await;

            assert_eq!(
                result.err().map(|error| error.status()),
                Some(StatusCode::UNPROCESSABLE_ENTITY)
            );

            app.assert_database_missing("roles", json!({"key": "support"})).await;

            Ok(())
        })
        .await
    }

    /// Losing management authority invalidates outstanding creation and edit permits.
    #[laravel::test(app = roles_app)]
    async fn stale_management_permits_cannot_create_or_edit_definitions(app: Application) -> laravel::Result<()> {
        RequestScope::run(async {
            let account = management_account().await?;
            let actor = ActingUser::new(account.clone())?;

            let create = actor.permit::<ManageRoles>(()).await?;
            let edit = actor.permit::<EditRole>(Ok(Params(RoleKey::new("reviewers")))).await?;

            app.patch("/api/roles/reviewers")
                .acting_as(&account)
                .json(json!({"name":"Review team","permissions":["roles.grant"]}))
                .await
                .assert_ok();

            let edit_role = app.resolve::<EditRoleAction>().await;
            let create_role = app.resolve::<CreateRoleAction>().await;

            let denied = db::transaction(async |tx| {
                edit_role
                    .execute(
                        &edit,
                        tx,
                        Ok(RoleChanges {
                            name: Present("Restored".into()),
                            grantable_roles: laravel::validation::Sometimes::Missing,
                            permissions: Present(vec!["roles.manage".into()]),
                        }),
                    )
                    .await
            })
            .await;

            assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

            let denied = db::transaction(async |tx| {
                create_role
                    .execute(
                        &create,
                        tx,
                        Ok(RoleDefinition {
                            key: RoleKey::new("other"),
                            name: "Other".into(),
                            grantable_roles: vec![],
                            permissions: vec![],
                        }),
                    )
                    .await
            })
            .await;

            assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

            app.assert_database_missing("roles", json!({"key":"other"})).await;

            app.assert_database_has("roles", json!({"key":"reviewers","name":"Review team"}))
                .await;

            app.assert_database_has("user_roles", json!({"user_id":account.id,"role":"reviewers"}))
                .await;

            let permissions = app.resolve::<ResolvePermissionsAction>().await;

            assert_eq!(
                db::transaction(async |tx| permissions.execute(tx, account.id).await).await?,
                [GrantRoles::PERMISSION]
            );

            Ok(())
        })
        .await
    }
}
