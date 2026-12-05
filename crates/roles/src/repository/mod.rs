//! Storage for account role assignments.

use laravel::{db::AnyTransaction, routing::Params, str::Ulid};

use crate::{Permission, RoleGrantData, RoleKey};

mod database;

pub(super) use database::DatabaseRolesRepository;
#[cfg(test)]
pub(super) use database::MockDatabaseRolesRepository as MockRolesRepository;

/// Resolves and locks account permissions and grants roles in the caller's transaction.
pub trait RolesRepository: Send + Sync + 'static {
    /// Reads the distinct permissions assigned through the account's roles.
    ///
    /// # Errors
    ///
    /// Returns a storage or permission decoding error.
    fn permissions(
        &self,
        tx: &mut AnyTransaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Permission>>> + Send;

    /// Locks an assignment supporting this permission in the caller's transaction.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the lock cannot be checked.
    fn lock_permission(
        &self,
        tx: &mut AnyTransaction<'_>,
        actor_id: Ulid,
        permission: Permission,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;

    /// Checks the grant against locked assignments and writes in the same transaction.
    ///
    /// # Errors
    ///
    /// A policy denial takes precedence over invalid role input. A missing recipient
    /// returns 404. Database errors propagate to the caller.
    fn authorize_and_grant(
        &self,
        tx: &mut AnyTransaction<'_>,
        actor_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
        role: laravel::Result<RoleKey>,
    ) -> impl Future<Output = laravel::Result<RoleGrantData>> + Send;
}
