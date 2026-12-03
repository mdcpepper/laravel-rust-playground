//! Storage for account role assignments.

mod database;

use laravel::{
    auth::{Authenticatable, Authenticated},
    db::AnyTransaction,
    routing::Params,
    str::Ulid,
};

use super::{AccountRoles, GrantRoles, Permission, Permit, Role, RoleGrantData};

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

/// Role assignment queries in the caller's transaction.
trait RolesRepository {
    /// Reads the current assignments for a request.
    fn roles(
        &self,
        tx: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Role>>> + Send;

    /// Resolves the permissions supplied by the account's assignments.
    fn permissions(
        &self,
        tx: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Permission>>> + Send;

    /// Locks the assignments used to authorize the grant through the end of the transaction.
    fn lock_roles(
        &self,
        tx: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Role>>> + Send;

    /// Inserts the role for the approved recipient.
    fn insert_role(
        &self,
        permit: &Permit<GrantRoles>,
        tx: &mut AnyTransaction<'_>,
        role: Role,
    ) -> impl Future<Output = laravel::Result<RoleGrantData>> + Send;

    /// Checks the grant against locked assignments and writes in the same transaction.
    ///
    /// # Errors
    ///
    /// A policy denial takes precedence over invalid role input. A missing recipient
    /// returns 404. Database errors propagate to the caller.
    async fn authorize_and_grant(
        &self,
        tx: &mut AnyTransaction<'_>,
        manager_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
        role: laravel::Result<Role>,
    ) -> laravel::Result<RoleGrantData> {
        let roles = self.lock_roles(tx, manager_id).await?;
        let actor = AccountRoles { id: manager_id, roles };
        let permit = Permit::<GrantRoles>::issue(&actor, recipient).await?;

        self.insert_role(&permit, tx, role?).await
    }
}

impl Repository {
    /// Reads all roles assigned to an account.
    ///
    /// # Errors
    ///
    /// Returns an error if the roles cannot be read.
    pub(super) async fn roles(&self, tx: &mut AnyTransaction<'_>, user_id: Ulid) -> laravel::Result<Vec<Role>> {
        match self {
            Self::Database => database::DatabaseRolesRepository.roles(tx, user_id).await,
            #[cfg(any(test, feature = "testing"))]
            Self::Mock(repository) => repository.roles(tx, user_id).await,
        }
    }

    /// Reads the distinct permissions assigned through the account's roles.
    ///
    /// # Errors
    ///
    /// Returns a storage or permission decoding error.
    pub(super) async fn permissions(
        &self,
        tx: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> laravel::Result<Vec<Permission>> {
        match self {
            Self::Database => database::DatabaseRolesRepository.permissions(tx, user_id).await,
            #[cfg(any(test, feature = "testing"))]
            Self::Mock(repository) => repository.permissions(tx, user_id).await,
        }
    }

    /// Grants a role on behalf of the authenticated account.
    ///
    /// # Errors
    ///
    /// Propagates a policy denial, invalid input, a missing recipient, or a database error.
    pub(super) async fn grant_role_as<U: Authenticatable<Id = Ulid>>(
        &self,
        manager: &Authenticated<U>,
        recipient: laravel::Result<Params<Ulid>>,
        tx: &mut AnyTransaction<'_>,
        role: laravel::Result<Role>,
    ) -> laravel::Result<RoleGrantData> {
        self.authorize_and_grant(tx, manager.0.auth_id(), recipient, role).await
    }

    /// Rechecks an existing permit for its original manager and recipient.
    ///
    /// # Errors
    ///
    /// Propagates a policy denial, a missing recipient, or a database error.
    pub(super) async fn grant_role(
        &self,
        permit: &Permit<GrantRoles>,
        tx: &mut AnyTransaction<'_>,
        role: Role,
    ) -> laravel::Result<RoleGrantData> {
        self.authorize_and_grant(tx, permit.manager_id, Ok(Params(permit.recipient_id)), Ok(role))
            .await
    }

    /// Checks the grant against locked assignments and writes in the same transaction.
    ///
    /// # Errors
    ///
    /// A policy denial takes precedence over invalid role input. A missing recipient
    /// returns 404. Database errors propagate to the caller.
    async fn authorize_and_grant(
        &self,
        tx: &mut AnyTransaction<'_>,
        manager_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
        role: laravel::Result<Role>,
    ) -> laravel::Result<RoleGrantData> {
        match self {
            Self::Database => {
                database::DatabaseRolesRepository
                    .authorize_and_grant(tx, manager_id, recipient, role)
                    .await
            }
            #[cfg(any(test, feature = "testing"))]
            Self::Mock(repository) => repository.authorize_and_grant(tx, manager_id, recipient, role).await,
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

        /// Returns the permissions supplied by the account's assignments.
        pub(crate) fn account_permissions(&self, user_id: Ulid) -> laravel::Result<Vec<Permission>>;

        /// Returns the assignments read under the write transaction's locks.
        pub(crate) fn locked_account_roles(&self, user_id: Ulid) -> laravel::Result<Vec<Role>>;

        /// Returns the result of a manager's requested role grant.
        pub(crate) fn grant(&self, permit: &Permit<GrantRoles>, role: Role) -> laravel::Result<RoleGrantData>;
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

    fn permissions(
        &self,
        _: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Permission>>> + Send {
        std::future::ready(self.account_permissions(user_id))
    }

    fn lock_roles(
        &self,
        _: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Role>>> + Send {
        std::future::ready(self.locked_account_roles(user_id))
    }

    fn insert_role(
        &self,
        permit: &Permit<GrantRoles>,
        _: &mut AnyTransaction<'_>,
        role: Role,
    ) -> impl Future<Output = laravel::Result<RoleGrantData>> + Send {
        std::future::ready(self.grant(permit, role))
    }
}
