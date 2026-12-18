//! Authentication of a personal access token against its current owner.

use laravel::db::Transaction;
use roles::{Permission, PermissionCatalog};

use crate::{
    User,
    access_tokens::token_digest,
    repository::{AccessTokenRepository, DatabaseAccessTokenRepository},
};

/// Resolves an active account and its token's scope keys.
/// The permit issuer checks current role grants separately.
#[derive(Debug, Default)]
pub(crate) struct AuthenticateAccessTokenAction<R = DatabaseAccessTokenRepository> {
    /// Storage for this operation.
    repository: R,
}

impl<R: AccessTokenRepository> AuthenticateAccessTokenAction<R> {
    /// Returns the owner and recognized scopes for a valid bearer secret.
    ///
    /// # Errors
    ///
    /// Returns a failed lookup or account decoding error.
    pub(crate) async fn execute(
        &self,
        tx: &mut Transaction<'_>,
        secret: &str,
    ) -> laravel::Result<Option<(User, Vec<Permission>)>> {
        let Some((user, keys)) = self.repository.find(tx, &token_digest(secret)).await? else {
            return Ok(None);
        };

        let config = laravel::config();

        let catalog = config.section::<PermissionCatalog>();

        let scopes = keys
            .iter()
            .map(|key| catalog.decode(key))
            .collect::<laravel::Result<_>>()?;

        Ok(Some((user, scopes)))
    }
}
