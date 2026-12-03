//! Role authorization and assignments.

use laravel::{
    auth::{Authenticatable, Authenticated},
    db::{self, AnyTransaction},
    routing::Params,
    str::Ulid,
};

use super::{GrantRoles, Permit, Role, RoleGrantData, repository::Repository};

#[cfg(any(test, feature = "testing"))]
use super::repository::MockRolesRepository;

/// Reads account roles and grants roles to authorized recipients.
#[derive(Debug, Default)]
pub struct RolesService {
    /// Storage for account role assignments.
    repository: Repository,
}

impl RolesService {
    /// Reads the authenticated account's roles once for this request.
    ///
    /// # Errors
    ///
    /// Returns the database error if the role lookup fails.
    pub(crate) async fn roles(&self, actor_id: Ulid) -> laravel::Result<Vec<Role>> {
        db::transaction(async |tx| self.repository.roles(tx, actor_id).await).await
    }

    /// Issues the signed-in account's permit and grants the requested role in one transaction.
    ///
    /// # Errors
    ///
    /// Propagates authorization, invalid input, missing recipient, and database errors.
    pub(crate) async fn grant_role_as<U: Authenticatable<Id = Ulid>>(
        &self,
        manager: &Authenticated<U>,
        recipient: laravel::Result<Params<Ulid>>,
        role: laravel::Result<Role>,
    ) -> laravel::Result<RoleGrantData> {
        db::transaction(async |tx| self.repository.grant_role_as(manager, recipient, tx, role).await).await
    }

    /// Rechecks an existing permit against current assignments and grants the role in the caller's transaction.
    ///
    /// A manager-only permit cannot authorize a grant.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{IsManager, Permit, Role, RolesService};
    /// # async fn grant(service: &RolesService, manager: &Permit<IsManager>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.grant_role(manager, tx, Role::Staff).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A different recipient does not confer manager authority.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{All, DifferentRecipient, IsStaff, Permit, Role, RolesService};
    /// # async fn grant(service: &RolesService, staff: &Permit<All<IsStaff, DifferentRecipient>>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.grant_role(staff, tx, Role::Staff).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Propagates a write-time policy denial, returns 404 for a missing recipient,
    /// or returns a database error if the assignment cannot be stored.
    pub async fn grant_role(
        &self,
        permit: &Permit<GrantRoles>,
        tx: &mut AnyTransaction<'_>,
        role: Role,
    ) -> laravel::Result<RoleGrantData> {
        self.repository.grant_role(permit, tx, role).await
    }

    /// Builds a roles service backed by a mock repository.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn with_repository(repository: MockRolesRepository) -> Self {
        Self {
            repository: Repository::Mock(repository),
        }
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, routing::Params, testing::prelude::*};

    use users::User;

    use crate::{
        GrantRoles, Role,
        testing::fixtures::{roles_app, roles_app_with_manager},
    };

    use super::RolesService;

    /// Removing the manager role invalidates a previously issued grant permit for future writes.
    #[laravel::test(app = roles_app)]
    async fn a_revoked_manager_permit_cannot_grant_roles(app: Application) -> laravel::Result<()> {
        let manager = User::factory().create().await?;

        let target = User::factory().create().await?;

        let service = app.resolve::<RolesService>().await;

        for role in [Role::Manager, Role::Staff] {
            db::table("user_roles")
                .insert(db::values! { user_id: manager.id, role: role })
                .await?;
        }

        let roles = service.roles(manager.id).await?;

        let permit = crate::testing::request_user(manager.clone(), roles)
            .permit::<GrantRoles>(Ok(Params(target.id)))
            .await?;

        db::table("user_roles")
            .filter(db::col("user_id").eq(manager.id))
            .filter(db::col("role").eq(Role::Manager))
            .delete()
            .await?;

        let result = db::transaction(async |tx| service.grant_role(&permit, tx, Role::Manager).await).await;

        assert_eq!(
            result.err().map(|error| error.status()),
            Some(laravel::http::StatusCode::FORBIDDEN)
        );

        app.assert_database_missing("user_roles", json!({ "user_id": target.id }))
            .await;

        Ok(())
    }

    /// Revocation needs an exclusive lock on the assignments used to authorize the grant.
    #[laravel::test(app = roles_app_with_manager)]
    async fn grant_holds_the_actors_role_locks_until_the_transaction_ends(app: Application) -> laravel::Result<()> {
        let manager = User::query().sole().await?;
        let manager_id = manager.id;

        let recipient = User::factory().create().email("recipient@example.com").await?;

        let service = app.resolve::<RolesService>().await;

        let roles = service.roles(manager_id).await?;

        let permit = crate::testing::request_user(manager, roles)
            .permit::<GrantRoles>(Ok(Params(recipient.id)))
            .await?;

        let mut grant = db::begin().await?;

        service.grant_role(&permit, &mut grant, Role::Staff).await?;

        let revocable = db::default_connection()?
            .outside_transaction()
            .table("user_roles")
            .filter(db::col("user_id").eq(manager_id))
            .lock_for_update()
            .skip_locked();

        assert!(revocable.clone().pluck::<String>("role").await?.is_empty());

        grant.rollback().await?;

        assert_eq!(
            revocable.order_by("role").pluck::<String>("role").await?,
            ["manager", "staff"]
        );

        Ok(())
    }
}
