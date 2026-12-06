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
        let recipient_exists = self
            .repository
            .lock_revocation_accounts(tx, permit.actor_id, permit.recipient_id)
            .await?;

        self.lock_manager(tx, permit.actor_id).await?;

        if !recipient_exists {
            return Err(laravel::abort(404));
        }

        self.repository
            .remove_assignment(tx, permit.recipient_id, &permit.role)
            .await
    }
}
