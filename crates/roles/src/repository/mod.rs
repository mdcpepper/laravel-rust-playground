//! Storage for account role assignments.

mod database;

use database::DatabaseRolesRepository;
use laravel::{
    auth::{Authenticatable, Authenticated},
    db::AnyTransaction,
    routing::Params,
    str::Ulid,
};

use super::{GrantRoles, Permission, Permit, RoleGrantData, RoleKey};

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

impl Repository {
    /// Assigns the approved roles to a newly inserted account.
    ///
    /// # Errors
    ///
    /// Returns a roles field error for an unknown key, or a database error.
    pub(super) async fn grant_initial_roles(
        &self,
        tx: &mut AnyTransaction<'_>,
        id: Ulid,
        roles: &[RoleKey],
    ) -> laravel::Result<()> {
        match self {
            Self::Database => DatabaseRolesRepository::new(tx)?.grant_initial_roles(id, roles).await,
            #[cfg(test)]
            Self::Mock(repository) => repository.grant_initial_roles(id, roles),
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
            Self::Database => DatabaseRolesRepository::new(tx)?.permissions(user_id).await,
            #[cfg(test)]
            Self::Mock(repository) => repository.account_permissions(user_id),
        }
    }

    /// Locks an assignment supporting this permission in the caller's transaction.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the lock cannot be checked.
    pub(super) async fn lock_permission(
        &self,
        tx: &mut AnyTransaction<'_>,
        actor_id: Ulid,
        permission: Permission,
    ) -> laravel::Result<bool> {
        match self {
            Self::Database => {
                DatabaseRolesRepository::new(tx)?
                    .lock_permission(actor_id, permission)
                    .await
            }
            #[cfg(test)]
            Self::Mock(repository) => repository.lock_permission(actor_id, permission),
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
                let grant = DatabaseRolesRepository::new(tx)?
                    .authorize_grant(actor_id, recipient)
                    .await?;

                grant.insert_role(role?).await
            }
            #[cfg(test)]
            Self::Mock(repository) => repository.authorize_and_grant(actor_id, recipient, role),
        }
    }
}

#[cfg(test)]
mockall::mock! {
    /// Supplies role lookups and grants for HTTP tests.
    #[derive(Debug)]
    pub(crate) RolesRepository {
        /// Returns the result of assigning initial roles.
        pub(crate) fn grant_initial_roles(&self, id: Ulid, roles: &[RoleKey]) -> laravel::Result<()>;

        /// Returns the permissions supplied by the account's assignments.
        pub(crate) fn account_permissions(&self, user_id: Ulid) -> laravel::Result<Vec<Permission>>;

        /// Returns whether the stored permission could be locked for this actor.
        pub(crate) fn lock_permission(&self, actor_id: Ulid, permission: Permission) -> laravel::Result<bool>;

        /// Returns the result of the complete grant operation.
        pub(crate) fn authorize_and_grant(
            &self,
            actor_id: Ulid,
            recipient: laravel::Result<Params<Ulid>>,
            role: laravel::Result<RoleKey>,
        ) -> laravel::Result<RoleGrantData>;
    }
}
