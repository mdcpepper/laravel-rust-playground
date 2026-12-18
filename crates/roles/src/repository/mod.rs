//! Storage for role definitions and assignments.
//!
//! This module defines the repository contract. Keep database calls in
//! [`postgres`] and its children under `src/repository/postgres/`. The
//! [data access check](../../check_data_access/index.html#where-queries-belong)
//! applies this narrower rule to the roles library.

use laravel::{db::Transaction, str::Ulid};

use crate::{
    ManageRoles, Permission, ReadPermit, RoleGrantData, RoleKey, WritePermit,
    actions::{BootstrapRoleRequest, ListGrantableRoles},
    data::{RoleChanges, RoleDefinition},
};

pub(crate) mod postgres;

#[cfg(test)]
pub(super) use postgres::MockDatabaseRolesRepository as MockRolesRepository;
pub(super) use postgres::{DatabaseRolesRepository, LockedGrant, LockedRevocation, LockedRoleEdit};

/// Reads and writes role policy and assignments in the caller's transaction.
pub trait RolesRepository: Send + Sync + 'static {
    /// Creates a management role and assigns it to the operator-selected account.
    ///
    /// # Errors
    ///
    /// Returns a definition, eligibility, or storage error.
    fn bootstrap_management(
        &self,
        tx: &mut Transaction<'_>,
        request: BootstrapRoleRequest,
    ) -> impl Future<Output = laravel::Result<RoleKey>> + Send;

    /// Lists the host's roles in key order, including those with no permissions.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the definitions cannot be read.
    fn definitions(
        &self,
        read: ReadPermit<'_, '_, '_, ManageRoles>,
    ) -> impl Future<Output = laravel::Result<Vec<RoleDefinition>>> + Send;

    /// Lists the checked actor's direct targets with the powers each confers.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the choices cannot be read.
    fn grantable_roles(
        &self,
        read: ReadPermit<'_, '_, '_, ListGrantableRoles>,
    ) -> impl Future<Output = laravel::Result<Vec<RoleDefinition>>> + Send;

    /// Creates a definition under the actor's locked management grant.
    ///
    /// # Errors
    ///
    /// Returns a field error for invalid input or a key collision, or a storage error.
    fn create(
        &self,
        write: WritePermit<'_, '_, '_, ManageRoles>,
        role: laravel::Result<RoleDefinition>,
    ) -> impl Future<Output = laravel::Result<RoleDefinition>> + Send;

    /// Applies an edit to the checked definition and reads it back.
    ///
    /// # Errors
    ///
    /// Returns a field or storage error.
    fn edit(
        &self,
        edit: LockedRoleEdit<'_, '_, '_>,
        changes: laravel::Result<RoleChanges>,
    ) -> impl Future<Output = laravel::Result<RoleDefinition>> + Send;

    /// Removes the approved assignment on its locked transaction.
    ///
    /// # Errors
    ///
    /// Returns 404 for a missing role or a storage error.
    fn revoke(&self, revoke: LockedRevocation<'_, '_, '_>) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Reads the distinct permissions assigned through the account's roles.
    ///
    /// # Errors
    ///
    /// Returns a storage or permission decoding error.
    fn permissions(
        &self,
        tx: &mut Transaction<'_>,
        user_id: Ulid,
    ) -> impl Future<Output = laravel::Result<Vec<Permission>>> + Send;

    /// Inserts the assignment approved by the locked direct grant rule.
    ///
    /// # Errors
    ///
    /// Returns 404 for a lost recipient, or a storage error.
    fn grant(&self, grant: LockedGrant<'_, '_>) -> impl Future<Output = laravel::Result<RoleGrantData>> + Send;
}
