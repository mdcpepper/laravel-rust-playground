//! Rotating a pending invitation's code and queuing its replacement.

use laravel::db::AnyTransaction;
use roles::Permit;

use crate::{
    ResendInvitation,
    repository::{DatabaseInvitationRepository, InvitationRepository, ResendAuthorizedInvitation},
};

/// Resends an invitation through the selected repository.
#[derive(Debug, Default)]
pub struct ResendInvitationAction<I = DatabaseInvitationRepository> {
    /// Storage for pending invitations.
    invitations: I,
}

impl<I: InvitationRepository> ResendInvitationAction<I> {
    /// Rechecks ownership, grant authority and original powers in the caller's transaction.
    /// Pass the result of checking that the request supplied no fields. Authorization takes precedence.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority, 404 for a retired invitation, 409 for changed powers,
    /// 422 for submitted fields, or 429 with `Retry-After` for a second resend to the same
    /// normalized address within a rolling minute. Storage and encryption errors propagate.
    pub async fn execute(
        &self,
        permit: &Permit<ResendInvitation>,
        tx: &mut AnyTransaction<'_>,
        input: laravel::Result<()>,
    ) -> laravel::Result<()> {
        let invitation = ResendAuthorizedInvitation::authorize(tx, permit).await?;

        input?;

        self.invitations.resend(invitation).await
    }
}
