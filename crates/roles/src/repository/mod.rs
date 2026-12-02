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

impl Repository {
    /// Reads all roles assigned to an account.
    ///
    /// # Errors
    ///
    /// Returns an error if the roles cannot be read.
    pub(super) async fn roles(&self, tx: &mut AnyTransaction<'_>, user_id: Ulid) -> laravel::Result<Vec<Role>> {
        match self {
            Self::Database => database::roles(tx, user_id).await,
            #[cfg(any(test, feature = "testing"))]
            Self::Mock(repository) => repository.account_roles(user_id),
        }
    }

    /// Grants a role while the grantor still holds the manager role.
    ///
    /// # Errors
    ///
    /// Returns HTTP 403 for expired manager authority, HTTP 404 for a missing recipient,
    /// or a database error if the assignment cannot be stored.
    pub(super) async fn grant_role(
        &self,
        tx: &mut AnyTransaction<'_>,
        manager_id: Ulid,
        user_id: Ulid,
        role: Role,
    ) -> laravel::Result<RoleGrantData> {
        match self {
            Self::Database => database::grant_role(tx, manager_id, user_id, role).await,
            #[cfg(any(test, feature = "testing"))]
            Self::Mock(repository) => repository.grant(manager_id, user_id, role),
        }
    }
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
