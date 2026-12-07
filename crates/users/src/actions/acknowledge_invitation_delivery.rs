//! Acknowledges the exact lease whose invitation was sent.

use crate::repository::{ClaimedDelivery, DatabaseInvitationRepository, InvitationRepository};
use laravel::db::AnyTransaction;

/// Acknowledges the exact lease whose invitation was sent.
#[derive(Debug, Default)]
pub(crate) struct AcknowledgeInvitationDeliveryAction<I = DatabaseInvitationRepository> {
    /// Storage for invitation delivery leases.
    pub(crate) invitations: I,
}

impl<I: InvitationRepository> AcknowledgeInvitationDeliveryAction<I> {
    /// Acknowledges the exact lease whose invitation was sent.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the delivery cannot be acknowledged.
    pub(crate) async fn execute(&self, tx: &mut AnyTransaction<'_>, claim: ClaimedDelivery) -> laravel::Result<()> {
        self.invitations.mark_delivered(tx, claim).await
    }
}
