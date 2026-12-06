//! Transactional authorization, role management and assignments.

use laravel::{
    auth::{Authenticatable, Authenticated},
    db::{self, AnyTransaction},
    routing::Params,
    str::Ulid,
    validation::Sometimes,
};

use super::{
    EditRole, GrantRoles, ManageRoles, Permission, PermissionCatalog, Permit, RoleGrantData, RoleKey,
    data::{RoleChanges, RoleDefinition},
    repository::{DatabaseRolesRepository, RolesRepository},
};

mod console;
mod revocation;

/// Manages role definitions, resolves account permissions and assigns roles in PostgreSQL.
///
/// # Bootstrap role management from the console
///
/// The host discovers `roles:bootstrap` as a console command for operator
/// recovery. The import below fails because the service module is private.
/// An application handler acting for a signed-in user should request a
/// [grant permit](Permit) and call `grant_role` on its injected service.
///
/// ```compile_fail,E0603
/// use roles::service::console::bootstrap;
/// ```
pub type RolesService = Service<DatabaseRolesRepository>;

/// Authorizes role management and assignments using the selected repository.
#[derive(Debug, Default)]
pub struct Service<R> {
    /// Storage for role definitions and assignments.
    pub(crate) repository: R,
}

impl<R: RolesRepository> Service<R> {
    /// Rechecks `roles.manage` in the read transaction and returns all role definitions.
    ///
    /// # Errors
    ///
    /// Returns 403 when authority was lost, or a catalog or storage error.
    pub(crate) async fn definitions(&self, permit: &Permit<ManageRoles>) -> laravel::Result<Vec<RoleDefinition>> {
        db::transaction(async |tx| {
            self.require_permission_in(tx, permit.actor_id, ManageRoles::PERMISSION)
                .await?;

            self.repository.definitions(tx).await
        })
        .await
    }

    /// Returns the authenticated actor's direct choices and their effective powers.
    ///
    /// # Errors
    ///
    /// Returns 403 without grant permission, or a permission decoding or storage error.
    pub(crate) async fn grantable_roles(&self, actor_id: Ulid) -> laravel::Result<Vec<RoleDefinition>> {
        db::transaction(async |tx| {
            self.require_permission_in(tx, actor_id, GrantRoles::PERMISSION).await?;

            self.repository.grantable_roles(tx, actor_id).await
        })
        .await
    }

    /// Locks the manager's current grant and creates an unassigned role and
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
            self.lock_manager(tx, permit.actor_id).await?;

            self.create_role_in(tx, role?).await
        })
        .await
    }

    /// Creates a new definition after the manager or trusted console has authorized the operation.
    ///
    /// # Errors
    ///
    /// Returns a field error for invalid details or a key collision. Storage errors propagate.
    async fn create_role_in(
        &self,
        tx: &mut AnyTransaction<'_>,
        mut role: RoleDefinition,
    ) -> laravel::Result<RoleDefinition> {
        if !role.key.is_valid() {
            laravel::validation::invalid!(key => "Use 1–255 ASCII letters, digits, dots, hyphens or underscores. Start with a letter or digit.");
        }

        RoleDefinition::validate_name(&role.name)?;
        role.permissions = laravel::config()
            .section::<PermissionCatalog>()
            .select(role.permissions)?;

        role.grantable_roles.sort_unstable();
        role.grantable_roles.dedup();
        self.repository.create(tx, &role).await?;

        Ok(role)
    }

    /// Updates only the supplied fields of the role approved by the permit.
    ///
    /// Locks the definition before locking the manager's current grant.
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
            // Managers can revoke their own grant, so take the edit lock before sharing the grant.
            let exists = self.repository.lock_role(tx, &permit.role).await?;

            self.lock_manager(tx, permit.actor_id).await?;

            if !exists {
                return Err(laravel::abort(404));
            }

            let mut changes = changes?;

            if let Sometimes::Present(name) = &changes.name {
                RoleDefinition::validate_name(name)?;
            }

            if let Sometimes::Present(keys) = changes.permissions {
                changes.permissions =
                    Sometimes::Present(laravel::config().section::<PermissionCatalog>().select(keys)?);
            }

            self.repository.edit(tx, &permit.role, changes).await
        })
        .await
    }

    /// Locks the assignment and mapping that authorize a policy change.
    ///
    /// # Errors
    ///
    /// Returns 403 if management authority was lost or a storage error.
    async fn lock_manager(&self, tx: &mut AnyTransaction<'_>, actor_id: Ulid) -> laravel::Result<()> {
        if !self.lock_permission_in(tx, actor_id, ManageRoles::PERMISSION).await? {
            return Err(laravel::abort(403));
        }

        Ok(())
    }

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

    /// Issues the signed-in account's permit and grants the requested role in one transaction.
    ///
    /// # Errors
    ///
    /// Propagates authorization, invalid input, missing recipient, and database errors.
    pub(crate) async fn grant_role_as<U: Authenticatable<Id = Ulid>>(
        &self,
        actor: &Authenticated<U>,
        recipient: laravel::Result<Params<Ulid>>,
        role: laravel::Result<RoleKey>,
    ) -> laravel::Result<RoleGrantData> {
        db::transaction(async |tx| {
            self.repository
                .authorize_and_grant(tx, actor.0.auth_id(), recipient, role)
                .await
        })
        .await
    }

    /// Assigns a role to the permit's recipient in the caller's transaction.
    ///
    /// Locks an actor assignment, its `roles.grant` mapping and its direct rule
    /// for the requested key. The recipient must still be eligible
    /// and the role must exist. A repeat grant succeeds with `created = false`.
    /// The caller controls commit or rollback.
    ///
    /// ```no_run
    /// # use laravel::{db::AnyTransaction, routing::Params, str::Ulid};
    /// # use roles::{ActingUser, GrantRoles, RoleKey, RolesService};
    /// # async fn grant<U: laravel::auth::Authenticatable<Id = Ulid>>(
    /// #     actor: &ActingUser<U>, recipient: Ulid, service: &RolesService, tx: &mut AnyTransaction<'_>,
    /// # ) -> laravel::Result<()> {
    /// let permit = actor.permit::<GrantRoles>(Ok(Params(recipient))).await?;
    /// service.grant_role(&permit, tx, RoleKey::new("auditor")).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Call the service from another crate
    ///
    /// Importing the HTTP handler fails because the roles crate keeps its
    /// routing code private. Use the service call in the [permit guide](Permit)
    /// when composing an operation in Rust. To exercise the handler in a test,
    /// send an authenticated request to `POST /api/users/{user}/roles`.
    ///
    /// ```compile_fail,E0603
    /// use roles::http::handlers::RoleGrants;
    /// ```
    ///
    /// `GrantRoles::PERMISSION` identifies the required key. Anyone can name
    /// that key. Passing `&Permission` here fails the parameter type check
    /// for `&Permit<GrantRoles>`. Request the permit with the actor and the
    /// recipient before passing it to the service.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{GrantRoles, RoleKey, RolesService};
    /// # async fn grant(service: &RolesService, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.grant_role(&GrantRoles::PERMISSION, tx, RoleKey::new("reviewers")).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A `UserPermissions` snapshot includes the actor and their keys. Even
    /// if it contains `roles.grant`, the self-grant rule still needs a
    /// recipient. Rust rejects the snapshot here because the service requires
    /// a permit carrying the recipient the policy approved.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{UserPermissions, RoleKey, RolesService};
    /// # async fn grant(service: &RolesService, permissions: &UserPermissions, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.grant_role(permissions, tx, RoleKey::new("auditor")).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns `403` for a policy denial, `404` for a missing or ineligible
    /// recipient or `422` for an unknown role key. Storage and catalog errors propagate.
    #[expect(
        rustdoc::private_doc_tests,
        reason = "The doctests use the public RolesService alias."
    )]
    pub async fn grant_role(
        &self,
        permit: &Permit<GrantRoles>,
        tx: &mut AnyTransaction<'_>,
        role: RoleKey,
    ) -> laravel::Result<RoleGrantData> {
        self.repository
            .authorize_and_grant(tx, permit.actor_id, Ok(Params(permit.recipient_id)), Ok(role))
            .await
    }
}

#[cfg(test)]
mod tests {
    use sqlx::{Connection, PgConnection, Postgres};

    use laravel::{db, http::StatusCode, routing::Params, testing::prelude::*};

    use crate::{
        ActingUser, EditRole, GrantRoles, ManageRoles, RevokeRole, RoleKey,
        data::RoleChanges,
        permit::Actor,
        repository::MockRolesRepository,
        testing::{TestAccount, VIEW_REPORTS, allow_role_grants, mock_roles_app, roles_app, roles_app_with_manager},
    };

    use super::{RolesService, Service};

    /// Losing management authority invalidates outstanding creation, edit and revocation permits.
    #[laravel::test(app = roles_app)]
    async fn stale_management_permits_cannot_change_policy_or_assignments(app: Application) -> laravel::Result<()> {
        use laravel::validation::Sometimes::Present;

        let manager = TestAccount::persist().await?;

        db::table("user_roles")
            .insert(db::values! { user_id: manager.id, role: "manager" })
            .await?;

        db::table("role_permissions")
            .insert(db::values! { role: "manager", permission: ManageRoles::PERMISSION.key() })
            .await?;

        let actor = ActingUser::new(manager.clone());

        let create = actor.permit::<ManageRoles>(()).await?;
        let edit = actor.permit::<EditRole>(Ok(Params(RoleKey::new("manager")))).await?;

        let revoke = actor
            .permit::<RevokeRole>(Ok(Params((manager.id.to_string(), RoleKey::new("manager")))))
            .await?;

        app.patch("/api/roles/manager")
            .acting_as(&manager)
            .json(json!({"name":"Former managers","permissions":["roles.grant"]}))
            .await
            .assert_ok();

        let service = app.resolve::<RolesService>().await;

        let denied = db::transaction(async |tx| service.revoke_role(&revoke, tx).await).await;
        assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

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
                Ok(crate::data::RoleDefinition {
                    key: RoleKey::new("other"),
                    name: "Other".into(),
                    grantable_roles: vec![],
                    permissions: vec![],
                }),
            )
            .await;

        assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

        app.assert_database_missing("roles", json!({"key":"other"})).await;

        app.assert_database_has("roles", json!({"key":"manager","name":"Former managers"}))
            .await;

        app.assert_database_has("user_roles", json!({"user_id":manager.id,"role":"manager"}))
            .await;

        assert_eq!(service.permissions(manager.id).await?, [GrantRoles::PERMISSION]);

        Ok(())
    }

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
                allow_role_grants("manager").await?;

                db::table("user_roles")
                    .insert(db::values! { user_id: account.id, role: "manager" })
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

    /// Direct permit issuance uses the registered permission lookup and enforces the recipient rule.
    #[laravel::test(app = mock_roles_app)]
    async fn grant_permits_require_current_permission_and_a_different_recipient(
        app: Application,
    ) -> laravel::Result<()> {
        let actor = Actor::<_, MockRolesRepository>::new(TestAccount::new());
        let actor_id = actor.user().id;

        let recipient = TestAccount::new().id;

        let mut repository = MockRolesRepository::new();

        repository
            .expect_permissions()
            .withf(move |_, id| *id == actor_id)
            .times(2)
            .returning(|_, _| Ok(vec![GrantRoles::PERMISSION]));

        repository
            .expect_permissions()
            .withf(move |_, id| *id == actor_id)
            .once()
            .returning(|_, _| Ok(vec![VIEW_REPORTS]));

        app.swap(Service { repository });

        let permit = actor.permit::<GrantRoles>(Ok(Params(recipient))).await?;

        assert_eq!((permit.actor_id, permit.recipient_id), (actor_id, recipient));

        for target in [actor_id, recipient] {
            let denied = actor.permit::<GrantRoles>(Ok(Params(target))).await;

            assert_eq!(denied.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));
        }

        Ok(())
    }

    /// Removing the manager role invalidates a previously issued grant permit for future writes.
    #[laravel::test(app = roles_app)]
    async fn a_revoked_manager_permit_cannot_grant_roles(app: Application) -> laravel::Result<()> {
        let manager = TestAccount::persist().await?;
        let target = TestAccount::persist().await?;

        allow_role_grants("manager").await?;

        db::table("role_grant_rules")
            .insert(db::values! {source: "manager", target: "manager"})
            .await?;

        let service = app.resolve::<RolesService>().await;

        for role in ["manager", "reviewers"] {
            db::table("user_roles")
                .insert(db::values! { user_id: manager.id, role: role })
                .await?;
        }

        let permit = ActingUser::new(manager.clone())
            .permit::<GrantRoles>(Ok(Params(target.id)))
            .await?;

        db::table("user_roles")
            .filter(db::col("user_id").eq(manager.id))
            .filter(db::col("role").eq("manager"))
            .delete()
            .await?;

        let result = db::transaction(async |tx| service.grant_role(&permit, tx, RoleKey::new("manager")).await).await;

        assert_eq!(result.err().map(|error| error.status()), Some(StatusCode::FORBIDDEN));

        app.assert_database_missing("user_roles", json!({ "user_id": target.id }))
            .await;

        Ok(())
    }

    /// Revoking a rule invalidates an issued permit unless another assigned role still authorizes the key.
    #[laravel::test(app = roles_app_with_manager)]
    async fn grants_recheck_remaining_roles_after_concurrent_revocation(app: Application) -> laravel::Result<()> {
        let delegate = TestAccount::persist().await?;
        let manager = TestAccount::persist().await?;
        let target = TestAccount::persist().await?;

        for (id, role) in [
            (delegate.id, "delegates"),
            (manager.id, "delegates"),
            (manager.id, "manager"),
        ] {
            db::table("user_roles")
                .insert(db::values! { user_id: id, role: role })
                .await?;
        }

        // Commit the revocation independently of Laravel's per-test rollback.
        let pool = db::default_connection()?.typed::<Postgres>()?.native_pool().await?;

        let mut writer = PgConnection::connect_with(&pool.connect_options()).await?;

        sqlx::query("INSERT INTO role_grant_rules (source, target) VALUES ('delegates', 'reviewers')")
            .execute(&mut writer)
            .await?;

        let delegate_permit = ActingUser::new(delegate)
            .permit::<GrantRoles>(Ok(Params(target.id)))
            .await?;

        let manager_permit = ActingUser::new(manager)
            .permit::<GrantRoles>(Ok(Params(target.id)))
            .await?;

        let service = app.resolve::<RolesService>().await;

        let mut grant = db::begin().await?;

        let removed = sqlx::query("DELETE FROM role_grant_rules WHERE source = 'delegates' AND target = 'reviewers'")
            .execute(&mut writer)
            .await?;

        assert_eq!(removed.rows_affected(), 1);

        let denied = service
            .grant_role(&delegate_permit, &mut grant, RoleKey::new("reviewers"))
            .await;

        assert_eq!(denied.err().map(|error| error.status()), Some(StatusCode::FORBIDDEN));

        grant
            .scope(async |_| {
                app.assert_database_missing("user_roles", json!({"user_id": target.id}))
                    .await;
                Ok(())
            })
            .await?;

        let assignment = service
            .grant_role(&manager_permit, &mut grant, RoleKey::new("reviewers"))
            .await?;

        assert!(assignment.created, "manager still supplies roles.grant");
        assert_eq!(assignment.user_id, target.id);

        grant.rollback().await
    }

    /// A manager assignment cannot keep a grant permit valid after its permission mapping is removed.
    #[laravel::test(app = roles_app)]
    async fn revoking_roles_grant_invalidates_an_existing_permit(app: Application) -> laravel::Result<()> {
        let actor = TestAccount::persist().await?;
        let target = TestAccount::persist().await?;

        allow_role_grants("manager").await?;

        db::table("role_grant_rules")
            .insert(db::values! {source: "manager", target: "reviewers"})
            .await?;

        db::table("user_roles")
            .insert(db::values! { user_id: actor.id, role: "manager" })
            .await?;

        let permit = ActingUser::new(actor.clone())
            .permit::<GrantRoles>(Ok(Params(target.id)))
            .await?;

        db::table("role_permissions")
            .filter(db::col("role").eq("manager"))
            .filter(db::col("permission").eq(GrantRoles::PERMISSION.key()))
            .delete()
            .await?;

        let service = app.resolve::<RolesService>().await;
        let result = db::transaction(async |tx| service.grant_role(&permit, tx, RoleKey::new("reviewers")).await).await;

        assert_eq!(result.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

        app.post(format!("/api/users/{}/roles", target.id))
            .acting_as(&actor)
            .json(json!({ "role": "reviewers" }))
            .await
            .assert_forbidden();

        app.assert_database_missing("user_roles", json!({ "user_id": target.id }))
            .await;

        Ok(())
    }

    /// Revocation needs an exclusive lock on the assignments used to authorize the grant.
    #[laravel::test(app = roles_app_with_manager)]
    async fn grant_holds_its_supporting_assignment_and_mapping_until_the_transaction_ends(
        app: Application,
    ) -> laravel::Result<()> {
        let manager = TestAccount {
            id: db::table("users")
                .value("id")
                .await?
                .ok_or_else(|| laravel::Error::msg("missing seeded manager"))?,
        };

        let manager_id = manager.id;

        let recipient = TestAccount::persist().await?;

        let service = app.resolve::<RolesService>().await;

        let permit = ActingUser::new(manager)
            .permit::<GrantRoles>(Ok(Params(recipient.id)))
            .await?;

        let mut grant = db::begin().await?;

        service
            .grant_role(&permit, &mut grant, RoleKey::new("reviewers"))
            .await?;

        let revocable = db::default_connection()?
            .outside_transaction()
            .table("user_roles")
            .filter(db::col("user_id").eq(manager_id))
            .lock_for_update()
            .skip_locked();

        let mapping = db::default_connection()?
            .outside_transaction()
            .table("role_permissions")
            .filter(db::col("role").eq("manager"))
            .filter(db::col("permission").eq(GrantRoles::PERMISSION.key()))
            .lock_for_update()
            .skip_locked();

        let rule = db::default_connection()?
            .outside_transaction()
            .table("role_grant_rules")
            .filter(db::col("source").eq("manager"))
            .lock_for_update()
            .skip_locked();

        assert!(
            rule.clone().pluck::<String>("target").await?.is_empty(),
            "direct rule should be locked"
        );

        assert_eq!(revocable.clone().pluck::<String>("role").await?, ["reviewers"]);

        assert!(
            mapping.clone().pluck::<String>("permission").await?.is_empty(),
            "grant mapping should be locked"
        );

        grant.rollback().await?;

        assert_eq!(rule.pluck::<String>("target").await?, ["reviewers"]);

        assert_eq!(
            revocable.order_by("role").pluck::<String>("role").await?,
            ["manager", "reviewers"]
        );

        assert_eq!(
            mapping.pluck::<String>("permission").await?,
            [GrantRoles::PERMISSION.key()]
        );

        Ok(())
    }
}
