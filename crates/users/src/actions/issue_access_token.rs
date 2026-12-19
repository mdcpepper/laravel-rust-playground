//! Issuance of scoped personal access tokens.

use laravel::{db::Transaction, str};

use roles::PermissionCatalog;

use crate::{
    access_tokens::{IssuedToken, TokenOwner, token_digest},
    repository::{AccessTokenRepository, DatabaseAccessTokenRepository},
};

/// Issues an independent credential for an authenticated owner.
#[derive(Debug, Default)]
pub(crate) struct IssueAccessTokenAction<R = DatabaseAccessTokenRepository> {
    /// Storage for this operation.
    repository: R,
}

impl<R: AccessTokenRepository> IssueAccessTokenAction<R> {
    /// Validates the scope set and stores the secret's digest for the verified owner.
    ///
    /// Passes the [owner proof](TokenOwner) from password verification or a browser
    /// session to the repository. The caller must commit before returning the secret.
    ///
    /// # Errors
    ///
    /// Returns a scopes field error or propagates a database error.
    ///
    /// # Panics
    ///
    /// Panics if the operating system cannot supply random bytes.
    pub(crate) async fn execute(
        &self,
        tx: &mut Transaction<'_>,
        owner: TokenOwner,
        scopes: Vec<String>,
    ) -> laravel::Result<IssuedToken> {
        let scopes = laravel::config()
            .section::<PermissionCatalog>()
            .select("scopes", scopes)?;

        let token = str::random(48);
        let id = kernel::AccessTokenId::from(str::ulid());

        self.repository
            .create(tx, id, owner, &token_digest(&token), &scopes)
            .await?;

        Ok(IssuedToken { id, token })
    }
}
