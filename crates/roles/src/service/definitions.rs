//! Reading, creating and editing runtime role definitions.

use laravel::db;

use crate::{
    EditRole, ManageRoles, Permit, ReadPermit, WritePermit,
    data::{RoleChanges, RoleDefinition},
    repository::{LockedRoleEdit, RolesRepository},
};

use super::Service;

impl<R: RolesRepository> Service<R> {
    /// Rechecks `roles.manage` in the read transaction and returns all role definitions.
    ///
    /// # Errors
    ///
    /// Returns 403 when authority was lost, or a catalog or storage error.
    pub(crate) async fn definitions(&self, permit: &Permit<ManageRoles>) -> laravel::Result<Vec<RoleDefinition>> {
        db::transaction(async |tx| {
            let read = ReadPermit::check(permit, tx).await?;

            self.repository.definitions(read).await
        })
        .await
    }

    /// Locks the actor's `roles.manage` grant and creates an unassigned role and
    /// its permission mappings in one transaction.
    ///
    /// # Errors
    ///
    /// Returns 403 when authority was lost, field errors or a storage error.
    pub(crate) async fn create_role(
        &self,
        permit: &Permit<ManageRoles>,
        role: laravel::Result<RoleDefinition>,
    ) -> laravel::Result<RoleDefinition> {
        db::transaction(async |tx| {
            let write = WritePermit::lock(permit, tx).await?;

            self.repository.create(write, role).await
        })
        .await
    }

    /// Updates only the supplied fields of the role approved by the permit.
    ///
    /// Locks the definition before locking the actor's `roles.manage` grant.
    /// An edit can remove the very mapping that authorized it. Existing
    /// assignments keep the role key and use the new permissions on the next check.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority or 404 for a missing target before reporting
    /// invalid changes. Storage errors roll back the entire edit.
    pub(crate) async fn edit_role(
        &self,
        permit: &Permit<EditRole>,
        changes: laravel::Result<RoleChanges>,
    ) -> laravel::Result<RoleDefinition> {
        db::transaction(async |tx| {
            let edit = LockedRoleEdit::lock(tx, permit).await?;

            self.repository.edit(edit, changes).await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, routing::Params, testing::prelude::*, validation::Sometimes::Present};

    use crate::{
        ActingUser, EditRole, GrantRoles, ManageRoles, RoleKey, RolesService,
        data::{RoleChanges, RoleDefinition},
        permit::RequestScope,
        repository::MockRolesRepository,
        service::Service,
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

        repository
            .expect_create()
            .once()
            .return_once(|_, _| Err(laravel::Error::msg("role storage unavailable")));

        app.swap(Service { repository });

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

            let service = app.resolve::<RolesService>().await;

            let denied = service
                .edit_role(
                    &edit,
                    Ok(RoleChanges {
                        name: Present("Restored".into()),
                        grantable_roles: laravel::validation::Sometimes::Missing,
                        permissions: Present(vec!["roles.manage".into()]),
                    }),
                )
                .await;

            assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

            let denied = service
                .create_role(
                    &create,
                    Ok(RoleDefinition {
                        key: RoleKey::new("other"),
                        name: "Other".into(),
                        grantable_roles: vec![],
                        permissions: vec![],
                    }),
                )
                .await;

            assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

            app.assert_database_missing("roles", json!({"key":"other"})).await;

            app.assert_database_has("roles", json!({"key":"reviewers","name":"Review team"}))
                .await;

            app.assert_database_has("user_roles", json!({"user_id":account.id,"role":"reviewers"}))
                .await;

            assert_eq!(service.permissions(account.id).await?, [GrantRoles::PERMISSION]);

            Ok(())
        })
        .await
    }
}
