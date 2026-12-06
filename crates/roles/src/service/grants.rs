//! Discovering grantable roles and assigning one to an authorized recipient.

use laravel::{
    auth::{Authenticatable, Authenticated},
    db::{self, AnyTransaction},
    str::Ulid,
};

use super::Service;
use crate::{GrantRoles, Permit, RoleGrantData, RoleKey, data::RoleDefinition, repository::RolesRepository};

impl<R: RolesRepository> Service<R> {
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

    /// Issues the signed-in account's permit and grants the requested role in one transaction.
    ///
    /// # Errors
    ///
    /// Propagates authorization, invalid input, missing recipient, and database errors.
    pub(crate) async fn grant_role_as<U: Authenticatable<Id = Ulid>>(
        &self,
        actor: &Authenticated<U>,
        recipient: laravel::Result<Ulid>,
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
            .authorize_and_grant(tx, permit.actor_id, Ok(permit.recipient_id), Ok(role))
            .await
    }
}

/// Checks grants against current assignments, permissions, and direct rules in PostgreSQL.
#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, routing::Params, testing::prelude::*};
    use sqlx::{Connection, PgConnection, Postgres};

    use crate::{
        ActingUser, GrantRoles, RoleKey, RolesService,
        testing::{TestAccount, allow_role_grants, roles_app, roles_app_with_manager},
    };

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
