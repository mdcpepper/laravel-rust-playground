//! Storage for account role assignments.

mod database;

use laravel::{
    auth::{Authenticatable, Authenticated},
    db::AnyTransaction,
    routing::Params,
    str::Ulid,
};

use super::{GrantRoles, Permission, Permit, RoleGrantData, RoleKey, UserPermissions};

/// Selects the role assignment store for the roles service.
#[derive(Debug, Default)]
pub(super) enum Repository {
    /// Reads and grants roles using the application's database.
    #[default]
    Database,

    /// Supplies controlled role lookups and grant results in tests.
    #[cfg(test)]
    Mock(MockRolesRepository),
}

/// Role assignment queries in the caller's transaction.
trait RolesRepository {
    /// Resolves the permissions supplied by the account's assignments.
    fn permissions(
        &self,
        tx: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Permission>>> + Send;

    /// Resolves the actor's permissions, holding a supporting grant through the write.
    fn grant_permissions(
        &self,
        tx: &mut AnyTransaction<'_>,
        actor_id: Ulid,
    ) -> impl Future<Output = laravel::Result<UserPermissions>> + Send;

    /// Inserts the role for the approved recipient.
    fn insert_role(
        &self,
        permit: &Permit<GrantRoles>,
        tx: &mut AnyTransaction<'_>,
        role: RoleKey,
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
        actor_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
        role: laravel::Result<RoleKey>,
    ) -> laravel::Result<RoleGrantData> {
        let permissions = self.grant_permissions(tx, actor_id).await?;
        let permit = Permit::<GrantRoles>::issue(&permissions, recipient).await?;

        self.insert_role(&permit, tx, role?).await
    }
}

impl Repository {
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
            #[cfg(test)]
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
        actor: &Authenticated<U>,
        recipient: laravel::Result<Params<Ulid>>,
        tx: &mut AnyTransaction<'_>,
        role: laravel::Result<RoleKey>,
    ) -> laravel::Result<RoleGrantData> {
        self.authorize_and_grant(tx, actor.0.auth_id(), recipient, role).await
    }

    /// Rechecks an existing permit for its original actor and recipient.
    ///
    /// # Errors
    ///
    /// Propagates a policy denial, a missing recipient, or a database error.
    pub(super) async fn grant_role(
        &self,
        permit: &Permit<GrantRoles>,
        tx: &mut AnyTransaction<'_>,
        role: RoleKey,
    ) -> laravel::Result<RoleGrantData> {
        self.authorize_and_grant(tx, permit.actor_id, Ok(Params(permit.recipient_id)), Ok(role))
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
        actor_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
        role: laravel::Result<RoleKey>,
    ) -> laravel::Result<RoleGrantData> {
        match self {
            Self::Database => {
                database::DatabaseRolesRepository
                    .authorize_and_grant(tx, actor_id, recipient, role)
                    .await
            }
            #[cfg(test)]
            Self::Mock(repository) => repository.authorize_and_grant(tx, actor_id, recipient, role).await,
        }
    }
}

#[cfg(test)]
mockall::mock! {
    /// Supplies role lookups and grants for HTTP tests.
    #[derive(Debug)]
    pub(crate) RolesRepository {
        /// Returns the permissions supplied by the account's assignments.
        pub(crate) fn account_permissions(&self, user_id: Ulid) -> laravel::Result<Vec<Permission>>;

        /// Returns permissions checked in the write transaction.
        pub(crate) fn locked_grant_permissions(&self, user_id: Ulid) -> laravel::Result<Vec<Permission>>;

        /// Returns the result of a manager's requested role grant.
        pub(crate) fn grant(&self, permit: &Permit<GrantRoles>, role: RoleKey) -> laravel::Result<RoleGrantData>;
    }
}

#[cfg(test)]
impl RolesRepository for MockRolesRepository {
    fn permissions(
        &self,
        _: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Permission>>> + Send {
        std::future::ready(self.account_permissions(user_id))
    }

    fn grant_permissions(
        &self,
        _: &mut AnyTransaction<'_>,
        id: Ulid,
    ) -> impl Future<Output = laravel::Result<UserPermissions>> + Send {
        std::future::ready(
            self.locked_grant_permissions(id)
                .map(|permissions| UserPermissions { id, permissions }),
        )
    }

    fn insert_role(
        &self,
        permit: &Permit<GrantRoles>,
        _: &mut AnyTransaction<'_>,
        role: RoleKey,
    ) -> impl Future<Output = laravel::Result<RoleGrantData>> + Send {
        std::future::ready(self.grant(permit, role))
    }
}
