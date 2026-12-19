//! Storage for role definitions and assignments.
//!
//! This module defines the repository contract. Keep database calls in
//! [`postgres`] and its children under `src/repository/postgres/`. The
//! [data access check](../../check_data_access/index.html#where-queries-belong)
//! applies this narrower rule to the roles library.

use laravel::{db::Transaction, str::Ulid};

use crate::{
    ManageRoles, Permission, ReadPermit, RoleGrantData, RoleKey, WritePermit,
    actions::{BootstrapRoleRequest, ListGrantableRoles, ListRoles},
    data::{RoleChanges, RoleDefinition, RolesPage},
};

pub(crate) mod postgres;

#[cfg(test)]
pub(super) use postgres::MockDatabaseRolesRepository as MockRolesRepository;
pub(super) use postgres::{
    DatabaseRoleCatalog, DatabaseRolesRepository, LockedGrant, LockedRevocation, LockedRoleEdit,
};

/// Streams the catalog while borrowing the transaction that checked the permit.
pub trait RoleCatalogRepository: Send + Sync + 'static {
    /// Opens the approved page of roles in key order, including those with no permissions.
    ///
    /// # Errors
    ///
    /// Returns count errors immediately. The stream yields row errors.
    fn definitions<'tx>(
        &self,
        read: ReadPermit<'tx, '_, '_, ListRoles>,
    ) -> impl Future<Output = laravel::Result<RolesPage<'tx>>> + Send;

    /// Streams one page of distinct direct targets for the approved actor.
    ///
    /// # Errors
    ///
    /// Returns count errors immediately. The stream yields row errors.
    fn grantable_roles<'tx>(
        &self,
        read: ReadPermit<'tx, '_, '_, ListGrantableRoles>,
    ) -> impl Future<Output = laravel::Result<RolesPage<'tx>>> + Send;
}

#[cfg(test)]
mockall::mock! {
    /// Supplies owned catalog pages independent of the caller's transaction lifetime.
    #[derive(Debug)]
    pub(super) RoleCatalogRepository {
        /// Returns the test rows for the approved page number.
        pub(super) fn page(&self, page: u64) -> laravel::Result<RolesPage<'static>>;

        /// Returns the actor's test choices for the approved page number.
        pub(super) fn choices(&self, actor: Ulid, page: u64) -> laravel::Result<RolesPage<'static>>;
    }
}

#[cfg(test)]
impl RoleCatalogRepository for MockRoleCatalogRepository {
    fn definitions<'tx>(
        &self,
        read: ReadPermit<'tx, '_, '_, ListRoles>,
    ) -> impl Future<Output = laravel::Result<RolesPage<'tx>>> + Send {
        std::future::ready(read.into_parts().and_then(|(_, page)| self.page(*page)))
    }

    fn grantable_roles<'tx>(
        &self,
        read: ReadPermit<'tx, '_, '_, ListGrantableRoles>,
    ) -> impl Future<Output = laravel::Result<RolesPage<'tx>>> + Send {
        std::future::ready(
            read.into_parts()
                .and_then(|(_, target)| self.choices(target.actor_id, target.page)),
        )
    }
}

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
