//! Storage for role definitions and assignments.

use laravel::{db::AnyTransaction, str::Ulid};

use crate::{
    EditRole, ManageRoles, Permission, Permit, RevokeRole, RoleGrantData,
    data::{RequestedRole, RoleChanges, RoleDefinition},
};

pub(crate) mod postgres;

pub(super) use postgres::DatabaseRolesRepository;
#[cfg(test)]
pub(super) use postgres::MockDatabaseRolesRepository as MockRolesRepository;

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

    /// Locks the actor's `roles.manage` grant before validating and creating a definition.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority, a field error for invalid input or a key collision, or a storage error.
    fn create(
        &self,
        tx: &mut AnyTransaction<'_>,
        permit: &Permit<ManageRoles>,
        role: laravel::Result<RoleDefinition>,
    ) -> impl Future<Output = laravel::Result<RoleDefinition>> + Send;

    /// Locks the target and management grant, applies the edit and reads back its definition.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority, 404 for a missing role, a field error or a storage error.
    fn edit(
        &self,
        tx: &mut AnyTransaction<'_>,
        permit: &Permit<EditRole>,
        changes: laravel::Result<RoleChanges>,
    ) -> impl Future<Output = laravel::Result<RoleDefinition>> + Send;

    /// Rechecks the actor's `roles.manage` permission and removes the approved assignment atomically.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority, 404 for a missing account or role, or a storage error.
    fn revoke(
        &self,
        tx: &mut AnyTransaction<'_>,
        permit: &Permit<RevokeRole>,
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
        recipient: laravel::Result<Ulid>,
        role: laravel::Result<RequestedRole>,
    ) -> impl Future<Output = laravel::Result<RoleGrantData>> + Send;
}
