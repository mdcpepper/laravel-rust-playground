//! Role choices available to an authenticated grantor.

use std::future;

use crate::{
    GrantRoles, Permission, Permit, Policy, ReadPermit, UserPermissions,
    data::RoleDefinition,
    repository::{DatabaseRolesRepository, RolesRepository},
};
use laravel::{db::AnyTransaction, str::Ulid};

/// Authority to read the grantor's own choices.
#[derive(Debug)]
pub struct ListGrantableRoles;

impl Policy for ListGrantableRoles {
    const PERMISSION: Permission = GrantRoles::PERMISSION;
    type Input = ();
    type Target = Ulid;

    fn authorize_target(actor: &UserPermissions, (): ()) -> impl Future<Output = laravel::Result<Ulid>> + Send {
        future::ready(Ok(actor.id()))
    }
}

/// Lists the roles that the approved actor may grant.
#[derive(Debug, Default)]
pub(crate) struct ListGrantableRolesAction<R = DatabaseRolesRepository> {
    /// Storage for this operation.
    pub(crate) repository: R,
}

impl<R: RolesRepository> ListGrantableRolesAction<R> {
    /// Rechecks grant authority in the transaction used to read the choices.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost grant authority or a storage error.
    pub(crate) async fn execute(
        &self,
        permit: &Permit<ListGrantableRoles>,
        tx: &mut AnyTransaction<'_>,
    ) -> laravel::Result<Vec<RoleDefinition>> {
        let read = ReadPermit::check(permit, tx).await?;

        self.repository.grantable_roles(read).await
    }
}
