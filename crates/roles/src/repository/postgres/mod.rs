//! PostgreSQL adapter for the roles repository. Each operation borrows the caller's transaction.
//!
//! [`definitions`] owns catalog reads and policy edits. [`permissions`] resolves and locks
//! account permissions. [`assignments`] keeps direct grants, management revocations, and
//! trusted bootstrap writes on their respective authorization paths.

#![cfg_attr(
    test,
    expect(clippy::unused_async_trait_impl, reason = "Mockall generates ready futures")
)]

use laravel::{db::AnyTransaction, str::Ulid};

use kernel::database::postgres_transaction;

pub(crate) mod assignments;
mod definitions;
mod permissions;

use assignments::{grants, revocation};

use crate::{
    EditRole, ManageRoles, Permission, Permit, RevokeRole, RoleGrantData,
    data::{RequestedRole, RoleChanges, RoleDefinition},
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
    async fn definitions<'conn>(&self, tx: &mut AnyTransaction<'conn>) -> laravel::Result<Vec<RoleDefinition>> {
        definitions::list(postgres_transaction(tx)?).await
    }

    async fn grantable_roles<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        actor_id: Ulid,
    ) -> laravel::Result<Vec<RoleDefinition>> {
        grants::grantable_roles(postgres_transaction(tx)?, actor_id).await
    }

    async fn create<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        permit: &Permit<ManageRoles>,
        role: laravel::Result<RoleDefinition>,
    ) -> laravel::Result<RoleDefinition> {
        definitions::create_with_permit(postgres_transaction(tx)?, permit, role).await
    }

    async fn edit<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        permit: &Permit<EditRole>,
        changes: laravel::Result<RoleChanges>,
    ) -> laravel::Result<RoleDefinition> {
        definitions::edit(postgres_transaction(tx)?, permit, changes).await
    }

    async fn revoke<'conn>(&self, tx: &mut AnyTransaction<'conn>, permit: &Permit<RevokeRole>) -> laravel::Result<()> {
        revocation::revoke(postgres_transaction(tx)?, permit).await
    }

    async fn permissions<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        user_id: Ulid,
    ) -> laravel::Result<Vec<Permission>> {
        permissions::for_account(postgres_transaction(tx)?, user_id).await
    }

    async fn lock_permission<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        actor_id: Ulid,
        permission: Permission,
    ) -> laravel::Result<bool> {
        permissions::lock(postgres_transaction(tx)?, actor_id, permission).await
    }

    async fn authorize_and_grant<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        actor_id: Ulid,
        recipient: laravel::Result<Ulid>,
        role: laravel::Result<RequestedRole>,
    ) -> laravel::Result<RoleGrantData> {
        grants::authorize_and_grant(postgres_transaction(tx)?, actor_id, recipient, role).await
    }
}
