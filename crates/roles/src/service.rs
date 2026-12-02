//! Role authorization and assignments.

use laravel::{
    db::{self, AnyTransaction},
    str::Ulid,
};

use super::{
    GrantRoles, Permit, Role, RoleGrantData,
    repository::{Repository, RolesRepository},
};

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

    /// Grants a role to another account in the caller's transaction.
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
    /// Returns HTTP 403 for expired manager authority, HTTP 404 for a missing
    /// recipient, or a database error if the assignment cannot be stored.
    pub async fn grant_role(
        &self,
        manager: &Permit<GrantRoles>,
        tx: &mut AnyTransaction<'_>,
        role: Role,
    ) -> laravel::Result<RoleGrantData> {
        self.repository
            .grant_role(tx, manager.actor_id, *manager.target(), role)
            .await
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
    use super::RolesService;
    use crate::{
        All, DifferentRecipient, IsManager, Role,
        testing::fixtures::{TestAccount, roles_app},
    };
    use laravel::{db, routing::Params, testing::prelude::*};

    /// Removing the manager role invalidates a previously issued grant permit for future writes.
    #[laravel::test(app = roles_app)]
    async fn a_revoked_manager_permit_cannot_grant_roles(app: Application) -> laravel::Result<()> {
        let manager = TestAccount::create().await?;
        let target = TestAccount::create().await?;
        let service = app.resolve::<RolesService>().await;
        db::table("user_roles")
            .insert(db::values! { user_id: manager.id, role: Role::Manager })
            .await?;
        let roles = service.roles(manager.id).await?;
        let permit = crate::testing::request_user(manager.clone(), roles)
            .permit::<All<IsManager, DifferentRecipient>>(Ok(Params(target.id)))
            .await?;
        db::table("user_roles")
            .filter(db::col("user_id").eq(manager.id))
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
}
