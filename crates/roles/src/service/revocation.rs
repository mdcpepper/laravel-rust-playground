//! Transactional removal of an approved role assignment.

use laravel::db::AnyTransaction;

use super::Service;
use crate::{Permit, RevokeRole, repository::RolesRepository};

impl<R: RolesRepository> Service<R> {
    /// Removes the approved assignment in the caller's transaction. An absent
    /// assignment succeeds as long as the recipient and role still exist.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost management authority, 404 for a missing account or role,
    /// or a database error.
    pub async fn revoke_role(&self, permit: &Permit<RevokeRole>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
        self.repository.revoke(tx, permit).await
    }
}
