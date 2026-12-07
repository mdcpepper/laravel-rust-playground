//! Leases one queued invitation for the delivery worker.

use crate::repository::{DatabaseInvitationRepository, DeliveryClaim, InvitationRepository};
use laravel::db::AnyTransaction;

/// Leases one queued invitation for the delivery worker.
#[derive(Debug, Default)]
pub(crate) struct ClaimInvitationDeliveryAction<I = DatabaseInvitationRepository> {
    /// Storage for invitation delivery leases.
    pub(crate) invitations: I,
}

impl<I: InvitationRepository> ClaimInvitationDeliveryAction<I> {
    /// Leases one queued invitation for the delivery worker.
    ///
    /// # Errors
    ///
    /// Returns a storage or decoding error.
    pub(crate) async fn execute(&self, tx: AnyTransaction<'static>) -> laravel::Result<DeliveryClaim> {
        self.invitations.claim(tx).await
    }
}
