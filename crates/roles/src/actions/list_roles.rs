//! Lists runtime role definitions.

use crate::{
    ManageRoles, Permit, ReadPermit,
    data::RoleDefinition,
    repository::{DatabaseRolesRepository, RolesRepository},
};
use laravel::db::AnyTransaction;

/// Lists runtime role definitions.
#[derive(Debug, Default)]
pub(crate) struct ListRolesAction<R = DatabaseRolesRepository> {
    /// Storage for this operation.
    pub(crate) repository: R,
}

impl<R: RolesRepository> ListRolesAction<R> {
    /// Rechecks `roles.manage` in the read transaction and returns all role definitions.
    ///
    /// # Errors
    ///
    /// Returns 403 when authority was lost, or a catalog or storage error.
    pub(crate) async fn execute(
        &self,
        permit: &Permit<ManageRoles>,
        tx: &mut AnyTransaction<'_>,
    ) -> laravel::Result<Vec<RoleDefinition>> {
        let read = ReadPermit::check(permit, tx).await?;

        self.repository.definitions(read).await
    }
}
