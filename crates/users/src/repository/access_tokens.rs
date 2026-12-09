//! PostgreSQL storage for independently revocable account credentials.

use kernel::database::postgres_transaction;
use laravel::{db::Transaction, str::Ulid};

use kernel::parse_ulid;

use crate::User;

use super::authentication::find_active_user_in;

/// Persists token digests, resolves their active owners and removes owned credentials.
pub trait AccessTokenRepository: Send + Sync + 'static {
    /// Inserts a digest and its validated permission keys.
    ///
    /// # Errors
    ///
    /// Returns a storage or decoding error.
    fn create(
        &self,
        tx: &mut Transaction<'_>,
        id: Ulid,
        owner: Ulid,
        digest: &[u8],
        scopes: &[String],
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Looks up the active owner and permission keys by digest.
    ///
    /// # Errors
    ///
    /// Returns a storage or decoding error.
    fn find(
        &self,
        tx: &mut Transaction<'_>,
        digest: &[u8],
    ) -> impl Future<Output = laravel::Result<Option<(User, Vec<String>)>>> + Send;

    /// Deletes the owner's token and reports whether a row was removed.
    ///
    /// # Errors
    ///
    /// Returns a storage or decoding error.
    fn revoke(
        &self,
        tx: &mut Transaction<'_>,
        owner: Ulid,
        id: Ulid,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;
}

/// Stores personal access tokens in PostgreSQL.
#[derive(Debug, Default)]
pub struct DatabaseAccessTokenRepository;

impl AccessTokenRepository for DatabaseAccessTokenRepository {
    async fn create(
        &self,
        tx: &mut Transaction<'_>,
        id: Ulid,
        owner: Ulid,
        digest: &[u8],
        scopes: &[String],
    ) -> laravel::Result<()> {
        kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/create_access_token.sql",
            id.to_string(),
            owner.to_string(),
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

        let owner = parse_ulid(&row.owner).map_err(laravel::Error::msg)?;

        let scopes = row.scopes.0;
        Ok(find_active_user_in(tx, owner).await?.map(|user| (user, scopes)))
    }

    async fn revoke(&self, tx: &mut Transaction<'_>, owner: Ulid, id: Ulid) -> laravel::Result<bool> {
        let deleted = kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/revoke_access_token.sql",
            id.to_string(),
            owner.to_string()
        )
        .await?;

        Ok(deleted.rows_affected() == 1)
    }
}
