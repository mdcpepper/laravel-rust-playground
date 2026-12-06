//! Storage for role definitions and assignments.

use laravel::{db::AnyTransaction, routing::Params, str::Ulid};

use crate::{
    Permission, RoleGrantData, RoleKey,
    data::{RoleChanges, RoleDefinition},
};

mod database;
mod revocation;

#[cfg(test)]
pub(super) use database::MockDatabaseRolesRepository as MockRolesRepository;
pub(super) use database::{DatabaseRolesRepository, insert_assignment};

/// Reads and writes role policy and assignments in the caller's transaction.
pub trait RolesRepository: Send + Sync + 'static {
    /// Lists the host's roles in key order, including those with no permissions.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the definitions cannot be read.
    fn definitions(
        &self,
        tx: &mut AnyTransaction<'_>,
    ) -> impl Future<Output = laravel::Result<Vec<RoleDefinition>>> + Send;

    /// Lists the actor's direct targets with the permissions and grant powers each confers.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the choices cannot be read.
    fn grantable_roles(
        &self,
        tx: &mut AnyTransaction<'_>,
        actor_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<RoleDefinition>>> + Send;

    /// Inserts a definition and its selected permissions in the same transaction.
    ///
    /// # Errors
    ///
    /// Returns a field error on a key collision or a storage error.
    fn create(
        &self,
        tx: &mut AnyTransaction<'_>,
        role: &RoleDefinition,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Serializes edits to this definition and reports whether it exists.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the lock cannot be acquired.
    fn lock_role(
        &self,
        tx: &mut AnyTransaction<'_>,
        key: &RoleKey,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;

    /// Applies changes to a locked role and reads back its complete definition.
    ///
    /// # Errors
    ///
    /// Returns a storage error if any write or the final read fails.
    fn edit(
        &self,
        tx: &mut AnyTransaction<'_>,
        key: &RoleKey,
        changes: RoleChanges,
    ) -> impl Future<Output = laravel::Result<RoleDefinition>> + Send;

    /// Locks both accounts in ID order so simultaneous self or reciprocal revocations
    /// cannot deadlock upgrading shared assignment locks. Reports whether the recipient exists.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the locks cannot be acquired.
    fn lock_revocation_accounts(
        &self,
        tx: &mut AnyTransaction<'_>,
        actor: Ulid,
        recipient: Ulid,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;

    /// Removes one assignment for an existing role, including an already absent assignment.
    ///
    /// # Errors
    ///
    /// Returns 404 for a missing role or a storage error.
    fn remove_assignment(
        &self,
        tx: &mut AnyTransaction<'_>,
        recipient: Ulid,
        role: &RoleKey,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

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

    /// Locks a supporting assignment and role-permission mapping, returning
    /// `false` if no role grants the permission.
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

    /// Locks the recipient in the caller's transaction and reports whether the account is eligible.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the lookup or lock fails.
    fn lock_recipient(
        &self,
        tx: &mut AnyTransaction<'_>,
        id: Ulid,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;

    /// Checks the grant against locked assignments and writes in the same transaction.
    ///
    /// # Errors
    ///
    /// A policy denial takes precedence over invalid input. A missing or
    /// ineligible recipient returns `404` before role field errors.
    /// Storage and permission decoding errors propagate to the caller.
    fn authorize_and_grant(
        &self,
        tx: &mut AnyTransaction<'_>,
        actor_id: Ulid,
        recipient: laravel::Result<Params<Ulid>>,
        role: laravel::Result<RoleKey>,
    ) -> impl Future<Output = laravel::Result<RoleGrantData>> + Send;
}
