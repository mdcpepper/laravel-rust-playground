//! Storage for account role assignments.

mod database;

use laravel::{db::AnyTransaction, str::Ulid};

use super::{Role, RoleGrantData};

/// Selects the role assignment store for the roles service.
#[derive(Debug, Default)]
pub(super) enum Repository {
    /// Reads and grants roles using the application's database.
    #[default]
    Database,

    /// Supplies controlled role lookups and grant results in tests.
    #[cfg(any(test, feature = "testing"))]
    Mock(MockRolesRepository),
}

/// Reads and grants roles in the caller's transaction.
pub(super) trait RolesRepository {
    /// Reads all roles assigned to an account.
    ///
    /// # Errors
    ///
    /// Returns an error if the roles cannot be read.
    fn roles(
        &self,
        tx: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Role>>> + Send;

    /// Grants a role while the grantor still holds the manager role.
    ///
    /// # Errors
    ///
    /// Returns HTTP 403 for expired manager authority, HTTP 404 for a missing recipient,
    /// or a database error if the assignment cannot be stored.
    fn grant_role(
        &self,
        tx: &mut AnyTransaction<'_>,
        manager_id: Ulid,
        user_id: Ulid,
        role: Role,
    ) -> impl Future<Output = laravel::Result<RoleGrantData>> + Send;
}

#[cfg(any(test, feature = "testing"))]
mockall::mock! {
    /// Supplies role lookups and grants for HTTP tests.
    #[derive(Debug)]
    pub(crate) RolesRepository {
        /// Returns the roles assigned to the given account.
        pub(crate) fn account_roles(&self, user_id: Ulid) -> laravel::Result<Vec<Role>>;
        /// Returns the result of a manager's requested role grant.
        pub(crate) fn grant(&self, manager_id: Ulid, user_id: Ulid, role: Role) -> laravel::Result<RoleGrantData>;
    }
}

#[cfg(any(test, feature = "testing"))]
impl RolesRepository for MockRolesRepository {
    fn roles(
        &self,
        _: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Role>>> + Send {
        std::future::ready(self.account_roles(user_id))
    }

    fn grant_role(
        &self,
        _: &mut AnyTransaction<'_>,
        manager_id: Ulid,
        user_id: Ulid,
        role: Role,
    ) -> impl Future<Output = laravel::Result<RoleGrantData>> + Send {
        std::future::ready(self.grant(manager_id, user_id, role))
    }
}

impl RolesRepository for Repository {
    async fn roles(&self, tx: &mut AnyTransaction<'_>, user_id: Ulid) -> laravel::Result<Vec<Role>> {
        match self {
            Self::Database => database::DatabaseRolesRepository.roles(tx, user_id).await,
            #[cfg(any(test, feature = "testing"))]
            Self::Mock(repository) => repository.roles(tx, user_id).await,
        }
    }

    async fn grant_role(
        &self,
        tx: &mut AnyTransaction<'_>,
        manager_id: Ulid,
        user_id: Ulid,
        role: Role,
    ) -> laravel::Result<RoleGrantData> {
        match self {
            Self::Database => {
                database::DatabaseRolesRepository
                    .grant_role(tx, manager_id, user_id, role)
                    .await
            }
            #[cfg(any(test, feature = "testing"))]
            Self::Mock(repository) => repository.grant_role(tx, manager_id, user_id, role).await,
        }
    }
}
