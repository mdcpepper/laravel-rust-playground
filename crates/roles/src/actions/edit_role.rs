//! Edits the definition named by a management permit.

use crate::{
    EditRole, Permit,
    data::{RoleChanges, RoleDefinition},
    repository::LockedRoleEdit,
    repository::{DatabaseRolesRepository, RolesRepository},
};
use laravel::db::AnyTransaction;

/// Edits the definition named by a management permit.
#[derive(Debug, Default)]
pub(crate) struct EditRoleAction<R = DatabaseRolesRepository> {
    /// Storage for this operation.
    pub(crate) repository: R,
}

impl<R: RolesRepository> EditRoleAction<R> {
    /// Updates only the supplied fields of the role approved by the permit.
    ///
    /// Locks the definition before locking the actor's `roles.manage` grant.
    /// An edit can remove the very mapping that authorized it. Existing
    /// assignments keep the role key and use the new permissions on the next check.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority or 404 for a missing target before reporting
    /// invalid changes. Storage errors roll back the entire edit.
    pub(crate) async fn execute(
        &self,
        permit: &Permit<EditRole>,
        tx: &mut AnyTransaction<'_>,
        changes: laravel::Result<RoleChanges>,
    ) -> laravel::Result<RoleDefinition> {
        let edit = LockedRoleEdit::lock(tx, permit).await?;

        self.repository.edit(edit, changes).await
    }
}
