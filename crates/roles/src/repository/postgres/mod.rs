//! PostgreSQL adapter for the roles repository. Each operation borrows the caller's transaction.
//!
//! [`definitions`] owns catalog reads and policy edits. [`permissions`] resolves and locks
//! account permissions. [`assignments`] keeps direct grants, management revocations, and
//! trusted bootstrap writes on their respective authorization paths.

#![cfg_attr(
    test,
    expect(clippy::unused_async_trait_impl, reason = "Mockall generates ready futures")
)]

use kernel::database::postgres_transaction;
use laravel::{db::Transaction, str::Ulid};

pub(crate) mod assignments;
mod definitions;
mod permissions;

pub(crate) use assignments::{grants::LockedGrant, revocation::LockedRevocation};
pub(crate) use definitions::LockedRoleEdit;

use crate::{
    ManageRoles, Permission, ReadPermit, RoleGrantData, RoleKey, WritePermit,
    actions::{BootstrapRoleRequest, ListGrantableRoles},
    data::{RoleChanges, RoleDefinition},
};

use super::RolesRepository;

/// Stores role policy and grants in PostgreSQL.
#[derive(Debug, Default)]
pub struct DatabaseRolesRepository;

#[expect(
    clippy::elidable_lifetime_names,
    reason = "Mockall needs a named transaction lifetime"
)]
#[cfg_attr(test, mockall::automock)]
impl RolesRepository for DatabaseRolesRepository {
    async fn bootstrap_management<'conn>(
        &self,
        tx: &mut Transaction<'conn>,
        request: BootstrapRoleRequest,
    ) -> laravel::Result<RoleKey> {
        assignments::bootstrap_management(tx, request).await
    }

    async fn definitions<'tx, 'conn, 'request>(
        &self,
        read: ReadPermit<'tx, 'conn, 'request, ManageRoles>,
    ) -> laravel::Result<Vec<RoleDefinition>> {
        let (tx, _) = read.into_parts()?;

        definitions::list(postgres_transaction(tx)?).await
    }

    async fn grantable_roles<'tx, 'conn, 'request>(
        &self,
        read: ReadPermit<'tx, 'conn, 'request, ListGrantableRoles>,
    ) -> laravel::Result<Vec<RoleDefinition>> {
        let (tx, actor) = read.into_parts()?;

        kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/grantable_roles.sql",
            actor.to_string();
            select_as RoleDefinition {
                key, name, permissions, grantable_roles,
            }
        )
        .await
    }

    async fn create<'tx, 'conn, 'request>(
        &self,
        write: WritePermit<'tx, 'conn, 'request, ManageRoles>,
        role: laravel::Result<RoleDefinition>,
    ) -> laravel::Result<RoleDefinition> {
        let (tx, _) = write.into_parts()?;

        definitions::create(postgres_transaction(tx)?, role?).await
    }

    async fn edit<'tx, 'conn, 'request>(
        &self,
        edit: LockedRoleEdit<'tx, 'conn, 'request>,
        changes: laravel::Result<RoleChanges>,
    ) -> laravel::Result<RoleDefinition> {
        edit.apply(changes).await
    }

    async fn revoke<'tx, 'conn, 'request>(
        &self,
        revoke: LockedRevocation<'tx, 'conn, 'request>,
    ) -> laravel::Result<()> {
        revoke.revoke().await
    }

    async fn permissions<'conn>(&self, tx: &mut Transaction<'conn>, user_id: Ulid) -> laravel::Result<Vec<Permission>> {
        permissions::for_account(postgres_transaction(tx)?, user_id).await
    }

    async fn grant<'tx, 'conn>(&self, grant: LockedGrant<'tx, 'conn>) -> laravel::Result<RoleGrantData> {
        grant.insert().await
    }
}
