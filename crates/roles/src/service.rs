//! Role authorization and assignments.

use laravel::{
    auth::{Authenticatable, Authenticated},
    db::{self, AnyTransaction},
    routing::Params,
    str::Ulid,
};

use super::{CreateStaff, GrantRoles, Permission, Permit, RoleGrantData, RoleKey, repository::Repository};

#[cfg(test)]
use super::repository::MockRolesRepository;

/// Reads account roles and grants roles to authorized recipients.
#[derive(Debug, Default)]
pub struct RolesService {
    /// Storage for account role assignments.
    repository: Repository,
}

impl RolesService {
    /// Grants initial staff roles to the account inserted by `create`.
    /// Locks the creator's permission before calling `create` with a fresh ID
    /// so the caller cannot target an existing account.
    ///
    /// Staff creation requires its own permit even when the caller already holds a role-grant permit.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{GrantRoles, Permit, RolesService};
    /// # async fn create(service: &RolesService, tx: &mut AnyTransaction<'_>, grant: &Permit<GrantRoles>) -> laravel::Result<()> {
    /// service.grant_initial_staff_roles(grant, tx, false, async |_, _| Ok(())).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns 403 for a revoked permission, a field error for an unknown role, or a creation or storage error.
    pub async fn grant_initial_staff_roles<T>(
        &self,
        permit: &Permit<CreateStaff>,
        tx: &mut AnyTransaction<'_>,
        include_manager: bool,
        create: impl AsyncFnOnce(&mut AnyTransaction<'_>, Ulid) -> laravel::Result<T>,
    ) -> laravel::Result<(T, Vec<RoleKey>)> {
        if !self.lock_permission_in(tx, **permit, CreateStaff::PERMISSION).await? {
            return Err(laravel::abort(403));
        }

        let id = laravel::str::ulid();

        let account = create(tx, id).await?;

        let mut roles = vec![RoleKey::new("staff")];

        if include_manager {
            roles.push(RoleKey::new("manager"));
        }

        self.repository.grant_initial_roles(tx, id, &roles).await?;

        Ok((account, roles))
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
        db::transaction(async |tx| self.repository.grant_role_as(actor, recipient, tx, role).await).await
    }

    /// Rechecks an existing permit against current assignments and grants the role in the caller's transaction.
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
    /// The HTTP handler is internal to the authenticated route.
    ///
    /// ```compile_fail,E0603
    /// use roles::http::handlers::store;
    /// ```
    ///
    /// A permission value alone cannot authorize a grant to a recipient.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{GrantRoles, RoleKey, RolesService};
    /// # async fn grant(service: &RolesService, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.grant_role(&GrantRoles::PERMISSION, tx, RoleKey::new("staff")).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// An account's resolved permissions alone do not approve a recipient.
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
    /// Returns 403 for a policy denial, 422 for an unknown role key, and 404 for a missing recipient.
    /// Database errors propagate if the assignment cannot be stored.
    pub async fn grant_role(
        &self,
        permit: &Permit<GrantRoles>,
        tx: &mut AnyTransaction<'_>,
        role: RoleKey,
    ) -> laravel::Result<RoleGrantData> {
        self.repository.grant_role(permit, tx, role).await
    }

    /// Builds a roles service backed by a mock repository.
    #[cfg(test)]
    pub(crate) fn with_repository(repository: MockRolesRepository) -> Self {
        Self {
            repository: Repository::Mock(repository),
        }
    }
}

#[cfg(test)]
mod tests {
    use sqlx::{Connection, PgConnection, Postgres};

    use laravel::{db, http::StatusCode, routing::Params, testing::prelude::*};

    use crate::{
        CreateStaff, GrantRoles, RoleKey,
        permit::acting_user,
        repository::MockRolesRepository,
        testing::{TestAccount, VIEW_REPORTS, allow_role_grants, roles_app, roles_app_with_manager},
    };

    use super::RolesService;

    /// A read inside an existing transaction uses the permissions supplied by the registered store.
    #[laravel::test(app = roles_app)]
    async fn transactional_permission_checks_use_the_registered_store(app: Application) -> laravel::Result<()> {
        let actor_id = TestAccount::new().id;
        let mut repository = MockRolesRepository::new();
        repository
            .expect_account_permissions()
            .with(mockall::predicate::eq(actor_id))
            .return_once(|_| Ok(vec![VIEW_REPORTS]));
        app.swap(RolesService::with_repository(repository));

        let mut tx = db::begin().await?;
        VIEW_REPORTS.require_in(&mut tx, actor_id).await
    }

    /// A failed permission lock stops staff creation before the account is written.
    #[laravel::test(app = roles_app)]
    async fn a_permission_lock_failure_stops_staff_creation(app: Application) -> laravel::Result<()> {
        let actor = acting_user(TestAccount::new());
        let mut repository = MockRolesRepository::new();
        repository
            .expect_account_permissions()
            .return_once(|_| Ok(vec![CreateStaff::PERMISSION]));
        repository
            .expect_lock_permission()
            .with(
                mockall::predicate::eq(actor.user().id),
                mockall::predicate::eq(CreateStaff::PERMISSION),
            )
            .return_once(|_, _| Err(laravel::abort(503)));
        let service = app.swap(RolesService::with_repository(repository));

        let permit = actor.permit::<CreateStaff>(()).await?;
        let mut tx = db::begin().await?;
        let mut created = false;
        let result = service
            .grant_initial_staff_roles(&permit, &mut tx, false, async |_, _| {
                created = true;
                Ok(())
            })
            .await;

        assert_eq!(
            result.err().map(|error| error.status()),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert!(!created, "account creation must wait for the permission lock");
        Ok(())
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
            db::table("roles").insert(db::values! { key: role }).await?;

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
    #[laravel::test(app = roles_app)]
    async fn grant_permits_require_current_permission_and_a_different_recipient(
        app: Application,
    ) -> laravel::Result<()> {
        let actor = acting_user(TestAccount::new());
        let actor_id = actor.user().id;

        let recipient = TestAccount::new().id;

        let mut repository = MockRolesRepository::new();

        repository
            .expect_account_permissions()
            .with(mockall::predicate::eq(actor_id))
            .times(2)
            .returning(|_| Ok(vec![GrantRoles::PERMISSION]));

        repository
            .expect_account_permissions()
            .with(mockall::predicate::eq(actor_id))
            .once()
            .returning(|_| Ok(vec![VIEW_REPORTS]));

        app.swap(RolesService::with_repository(repository));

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
        let service = app.resolve::<RolesService>().await;

        for role in ["manager", "staff"] {
            db::table("user_roles")
                .insert(db::values! { user_id: manager.id, role: role })
                .await?;
        }

        let permit = acting_user(manager.clone())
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

    /// A concurrent revocation invalidates only permits whose last supporting role lost the permission.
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

        sqlx::query("INSERT INTO role_permissions (role, permission) VALUES ('delegates', $1) ON CONFLICT DO NOTHING")
            .bind(GrantRoles::PERMISSION.key())
            .execute(&mut writer)
            .await?;

        let delegate_permit = acting_user(delegate)
            .permit::<GrantRoles>(Ok(Params(target.id)))
            .await?;

        let manager_permit = acting_user(manager).permit::<GrantRoles>(Ok(Params(target.id))).await?;

        let service = app.resolve::<RolesService>().await;

        let mut grant = db::begin().await?;

        let removed = sqlx::query("DELETE FROM role_permissions WHERE role = 'delegates' AND permission = $1")
            .bind(GrantRoles::PERMISSION.key())
            .execute(&mut writer)
            .await?;

        assert_eq!(removed.rows_affected(), 1);

        let denied = service
            .grant_role(&delegate_permit, &mut grant, RoleKey::new("staff"))
            .await;

        assert_eq!(denied.err().map(|error| error.status()), Some(StatusCode::FORBIDDEN));

        let assignment = service
            .grant_role(&manager_permit, &mut grant, RoleKey::new("staff"))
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

        db::table("user_roles")
            .insert(db::values! { user_id: actor.id, role: "manager" })
            .await?;

        let permit = acting_user(actor.clone())
            .permit::<GrantRoles>(Ok(Params(target.id)))
            .await?;

        db::table("role_permissions")
            .filter(db::col("role").eq("manager"))
            .filter(db::col("permission").eq(GrantRoles::PERMISSION.key()))
            .delete()
            .await?;

        let service = app.resolve::<RolesService>().await;
        let result = db::transaction(async |tx| service.grant_role(&permit, tx, RoleKey::new("staff")).await).await;

        assert_eq!(result.err().map(|e| e.status()), Some(StatusCode::FORBIDDEN));

        app.post(format!("/api/users/{}/roles", target.id))
            .acting_as(&actor)
            .json(json!({ "role": "staff" }))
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

        let permit = acting_user(manager)
            .permit::<GrantRoles>(Ok(Params(recipient.id)))
            .await?;

        let mut grant = db::begin().await?;

        service.grant_role(&permit, &mut grant, RoleKey::new("staff")).await?;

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

        assert_eq!(revocable.clone().pluck::<String>("role").await?, ["staff"]);

        assert!(
            mapping.clone().pluck::<String>("permission").await?.is_empty(),
            "grant mapping should be locked"
        );

        grant.rollback().await?;

        assert_eq!(
            revocable.order_by("role").pluck::<String>("role").await?,
            ["manager", "staff"]
        );

        assert_eq!(
            mapping.pluck::<String>("permission").await?,
            [GrantRoles::PERMISSION.key()]
        );

        Ok(())
    }
}
