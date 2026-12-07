//! Revocation of an owned personal access token.

use laravel::{db::AnyTransaction, str::Ulid};

use crate::access_tokens::SessionTokenOwner;
use crate::repository::{AccessTokenRepository, DatabaseAccessTokenRepository};

/// Revokes a single credential owned by the signed-in account.
#[derive(Debug, Default)]
pub(crate) struct RevokeAccessTokenAction<R = DatabaseAccessTokenRepository> {
    /// Storage for this operation.
    repository: R,
}

impl<R: AccessTokenRepository> RevokeAccessTokenAction<R> {
    /// Removes the token only when it belongs to this owner.
    ///
    /// # Errors
    ///
    /// Returns 404 for a missing token or owner mismatch. Storage errors propagate.
    pub(crate) async fn execute(
        &self,
        tx: &mut AnyTransaction<'_>,
        owner: SessionTokenOwner,
        id: Ulid,
    ) -> laravel::Result<()> {
        if !self.repository.revoke(tx, owner.id(), id).await? {
            return Err(laravel::abort(404));
        }

        Ok(())
    }
}
