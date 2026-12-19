//! PostgreSQL storage for independently revocable account credentials.

use laravel::db::Transaction;

use kernel::{AccessTokenId, database::postgres_transaction};

use crate::{
    User,
    access_tokens::{SessionTokenOwner, TokenOwner},
};

use super::authentication::find_active_user_in;

/// Persists token digests, resolves their active owners and removes owned credentials.
pub trait AccessTokenRepository: Send + Sync + 'static {
    /// Stores the digest and validated scopes together for the [authenticated owner](TokenOwner).
    /// The generated `id` identifies the new token.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the token or any of its scopes cannot be inserted.
    fn create(
        &self,
        tx: &mut Transaction<'_>,
        id: AccessTokenId,
        owner: TokenOwner,
        digest: &[u8],
        scopes: &[String],
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Looks up the active owner and permission keys by digest.
    ///
    /// # Errors
    ///
    /// Returns a lookup error or a decoding error for the stored owner or scopes.
    fn find(
        &self,
        tx: &mut Transaction<'_>,
        digest: &[u8],
    ) -> impl Future<Output = laravel::Result<Option<(User, Vec<String>)>>> + Send;

    /// Deletes `id` only if it belongs to the [browser session owner](SessionTokenOwner).
    /// Returns `false` for both a missing token and one belonging to another account.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the delete fails.
    fn revoke(
        &self,
        tx: &mut Transaction<'_>,
        owner: SessionTokenOwner,
        id: AccessTokenId,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;
}

/// Stores personal access tokens in PostgreSQL.
#[derive(Debug, Default)]
pub struct DatabaseAccessTokenRepository;

impl AccessTokenRepository for DatabaseAccessTokenRepository {
    async fn create(
        &self,
        tx: &mut Transaction<'_>,
        id: AccessTokenId,
        owner: TokenOwner,
        digest: &[u8],
        scopes: &[String],
    ) -> laravel::Result<()> {
        kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/create_access_token.sql",
            id.to_string(),
            owner.id().to_string(),
            digest,
            laravel::db::Json(scopes)
        )
        .await?;

        Ok(())
    }

    async fn find(&self, tx: &mut Transaction<'_>, digest: &[u8]) -> laravel::Result<Option<(User, Vec<String>)>> {
        let row = kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/find_access_token.sql",
            digest;
            select_one_as {
                owner: String = "owner!",
                scopes: laravel::db::Json<Vec<String>> = "scopes!",
            }
        )
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        let owner = row.owner.parse().map_err(laravel::Error::msg)?;

        let scopes = row.scopes.0;

        Ok(find_active_user_in(tx, owner).await?.map(|user| (user, scopes)))
    }

    async fn revoke(
        &self,
        tx: &mut Transaction<'_>,
        owner: SessionTokenOwner,
        id: AccessTokenId,
    ) -> laravel::Result<bool> {
        let deleted = kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/revoke_access_token.sql",
            id.to_string(),
            owner.id().to_string()
        )
        .await?;

        Ok(deleted.rows_affected() == 1)
    }
}
