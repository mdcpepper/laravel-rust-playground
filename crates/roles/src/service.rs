//! Role authorization and assignments.

use laravel::{db::AnyTransaction, str::Ulid};

use super::{
    GrantRolePermit, Permit, Requirement, Role, RoleGrantData,
    authorization::check_permit,
    repository::{Repository, RolesRepository},
};

#[cfg(any(test, feature = "testing"))]
use super::repository::MockRolesRepository;

/// Issues role-based permits and grants roles to other accounts.
#[derive(Debug, Default)]
pub struct RolesService {
    /// Storage for account role assignments.
    repository: Repository,
}

impl RolesService {
    /// Checks a requirement against the authenticated actor's stored roles.
    ///
    /// # Errors
    ///
    /// Returns a database error if the roles cannot be read, or HTTP 403 for a missing requirement.
    pub(super) async fn authorize<R: Requirement>(
        &self,
        tx: &mut AnyTransaction<'_>,
        actor_id: Ulid,
    ) -> laravel::Result<Permit<R>> {
        check_permit(actor_id, &self.repository.roles(tx, actor_id).await?)
    }

    /// Grants a role to another account in the caller's transaction.
    ///
    /// A directory permit cannot authorize a role grant.
    ///
    /// ```compile_fail,E0308
    /// # use laravel::db::AnyTransaction;
    /// # use roles::{All, CanListUsers, IsStaff, Permit, Role, RolesService};
    /// # type ListUsersPermit = Permit<All<IsStaff, CanListUsers>>;
    /// # async fn grant(service: &RolesService, reader: &ListUsersPermit, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    /// service.grant_role(reader, tx, laravel::str::ulid(), Role::Staff).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns HTTP 403 for a self-grant or expired manager authority, HTTP 404 for a missing
    /// recipient, or a database error if the assignment cannot be stored.
    pub async fn grant_role(
        &self,
        manager: &GrantRolePermit,
        tx: &mut AnyTransaction<'_>,
        user_id: Ulid,
        role: Role,
    ) -> laravel::Result<RoleGrantData> {
        if manager.actor_id == user_id {
            return Err(laravel::abort(403));
        }

        self.repository.grant_role(tx, manager.actor_id, user_id, role).await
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
        GrantRolePermit, Role,
        testing::fixtures::{TestAccount, roles_app},
    };
    use laravel::{db, testing::prelude::*};

    /// Removing the manager role invalidates a previously issued grant permit for future writes.
    #[laravel::test(app = roles_app)]
    async fn a_revoked_manager_permit_cannot_grant_roles(app: Application) -> laravel::Result<()> {
        let manager = TestAccount::create().await?;
        let target = TestAccount::create().await?;
        let service = app.resolve::<RolesService>().await;
        db::table("user_roles")
            .insert(db::values! { user_id: manager.id, role: Role::Manager })
            .await?;
        let permit: GrantRolePermit = db::transaction(async |tx| service.authorize(tx, manager.id).await).await?;
        db::table("user_roles")
            .filter(db::col("user_id").eq(manager.id))
            .delete()
            .await?;

        let result = db::transaction(async |tx| service.grant_role(&permit, tx, target.id, Role::Manager).await).await;
        assert_eq!(
            result.err().map(|error| error.status()),
            Some(laravel::http::StatusCode::FORBIDDEN)
        );
        app.assert_database_missing("user_roles", json!({ "user_id": target.id }))
            .await;
        Ok(())
    }
}
