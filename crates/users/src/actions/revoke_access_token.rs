//! Revocation of an owned personal access token.

use kernel::AccessTokenId;
use laravel::db::Transaction;

use crate::access_tokens::SessionTokenOwner;
use crate::repository::{AccessTokenRepository, DatabaseAccessTokenRepository};

/// Revokes a single credential owned by the signed-in account.
#[derive(Debug, Default)]
pub(crate) struct RevokeAccessTokenAction<R = DatabaseAccessTokenRepository> {
    /// Storage for this operation.
    repository: R,
}

impl<R: AccessTokenRepository> RevokeAccessTokenAction<R> {
    /// Passes the [browser session owner](SessionTokenOwner) and the token ID
    /// from the route to storage. The delete must match both.
    ///
    /// # Errors
    ///
    /// Returns 404 for a missing token or owner mismatch. Storage errors propagate.
    pub(crate) async fn execute(
        &self,
        tx: &mut Transaction<'_>,
        owner: SessionTokenOwner,
        id: AccessTokenId,
    ) -> laravel::Result<()> {
        if !self.repository.revoke(tx, owner, id).await? {
            return Err(laravel::abort(404));
        }

        Ok(())
    }
}
