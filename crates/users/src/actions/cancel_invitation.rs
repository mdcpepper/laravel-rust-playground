//! Cancelling a pending invitation on behalf of its original inviter.

use laravel::db::AnyTransaction;
use roles::{Permit, WritePermit};

use crate::{
    CancelInvitation,
    repository::{DatabaseInvitationRepository, InvitationRepository},
};

/// Releases an invitation through the selected repository.
#[derive(Debug, Default)]
pub struct CancelInvitationAction<I = DatabaseInvitationRepository> {
    /// Storage for pending invitations.
    invitations: I,
}

impl<I: InvitationRepository> CancelInvitationAction<I> {
    /// Locks the inviter's grant and releases the pending account in the caller's transaction.
    ///
    /// The permit identifies the reservation. A caller cannot substitute a different account.
    ///
    /// ```compile_fail,E0061
    /// # use laravel::{db::AnyTransaction, str::Ulid};
    /// # use roles::Permit;
    /// # use users::{CancelInvitation, CancelInvitationAction};
    /// # async fn cancel(action: &CancelInvitationAction, permit: &Permit<CancelInvitation>,
    /// #                 tx: &mut AnyTransaction<'_>, other: Ulid) -> laravel::Result<()> {
    /// action.execute(permit, tx, other).await
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority or another inviter, 404 for a retired reservation,
    /// or a storage error.
    pub async fn execute(&self, permit: &Permit<CancelInvitation>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
        let write = WritePermit::lock(permit, tx).await?;

        self.invitations.cancel(write).await
    }
}
