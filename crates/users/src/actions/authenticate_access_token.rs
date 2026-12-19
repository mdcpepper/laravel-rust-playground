//! Authentication of a personal access token against its current owner.

use laravel::db::Transaction;

use roles::{Permission, PermissionCatalog};

use crate::{
    User,
    access_tokens::token_digest,
    repository::{AccessTokenRepository, DatabaseAccessTokenRepository},
};

/// Resolves the active account and scopes for a bearer request.
///
/// The permit issuer checks current role grants separately. This lookup
/// supplies neither the [issuance proof](crate::access_tokens::TokenOwner)
/// nor the [revocation proof](crate::access_tokens::SessionTokenOwner).
#[derive(Debug, Default)]
pub(crate) struct AuthenticateAccessTokenAction<R = DatabaseAccessTokenRepository> {
    /// Storage for this operation.
    repository: R,
}

impl<R: AccessTokenRepository> AuthenticateAccessTokenAction<R> {
    /// Looks up the secret's digest and decodes its scopes against the
    /// permission catalog. Returns `None` for an unknown or revoked token
    /// or when the account is no longer active.
    ///
    /// # Errors
    ///
    /// Propagates storage and account decoding errors. An undeclared scope
    /// fails the entire lookup.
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
