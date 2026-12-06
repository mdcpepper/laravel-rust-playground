//! Storage for user invitation acceptance and delivery.

#![cfg_attr(
    test,
    expect(clippy::unused_async_trait_impl, reason = "Mockall generates ready futures")
)]

use kernel::{database::postgres_transaction, parse_ulid};
use laravel::{
    db::{self, AnyTransaction},
    hash::PasswordHash,
    str::Ulid,
    time::{Timestamp, ToSpan},
};
use sqlx::types::time::PrimitiveDateTime;

use super::database::timestamp;

use crate::invitations::Delivery;

/// Storage for invitation acceptance and delivery.
pub trait InvitationRepository: Send + Sync + 'static {
    /// Stores the code digest, original address, inviter and encrypted code
    /// in the account creation transaction. The code expires 48 hours after `now`.
    ///
    /// # Errors
    ///
    /// Returns an error if the invitation cannot be inserted.
    fn issue(
        &self,
        tx: &mut AnyTransaction<'_>,
        id: Ulid,
        inviter_id: Ulid,
        delivery: &Delivery,
        now: Timestamp,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Finds the original inviter for a live code, if still present.
    ///
    /// # Errors
    ///
    /// Returns a storage error or an error decoding the inviter ID.
    fn find_inviter(
        &self,
        tx: &mut AnyTransaction<'_>,
        token_hash: &[u8],
    ) -> impl Future<Output = laravel::Result<Option<Ulid>>> + Send;

    /// Locks the account and invitation before checking expiry, then activates the account and consumes the code.
    ///
    /// Returns `false` if the code no longer matches a live invitation for
    /// this inviter and the pending account's current address.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the account or its invitation cannot be updated.
    fn accept(
        &self,
        tx: &mut AnyTransaction<'_>,
        token_hash: &[u8],
        inviter: Ulid,
        password: &PasswordHash,
    ) -> impl Future<Output = laravel::Result<bool>> + Send;

    /// Leases one due, unexpired invitation until `retry_at`, skipping locked rows.
    /// Commits before sending so no row lock is held during mail delivery.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the lease cannot be acquired or decoded.
    fn claim(
        &self,
        now: Timestamp,
        retry_at: Timestamp,
    ) -> impl Future<Output = laravel::Result<Option<(Delivery, PrimitiveDateTime)>>> + Send;

    /// Clears the encrypted code and delivery time only if the digest and
    /// lease still match. A stale acknowledgement leaves a newer lease alone.
    /// The digest remains available for acceptance.
    ///
    /// # Errors
    ///
    /// Returns a storage error if acknowledgement fails.
    fn mark_delivered(
        &self,
        token_hash: &[u8],
        lease_until: PrimitiveDateTime,
    ) -> impl Future<Output = laravel::Result<()>> + Send;
}

/// Stores pending invitations and their delivery leases in PostgreSQL.
#[derive(Debug, Default)]
pub struct DatabaseInvitationRepository;

#[expect(
    clippy::elidable_lifetime_names,
    reason = "Mockall needs a named transaction lifetime"
)]
#[cfg_attr(test, mockall::automock)]
impl InvitationRepository for DatabaseInvitationRepository {
    async fn issue<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        id: Ulid,
        inviter_id: Ulid,
        delivery: &Delivery,
        now: Timestamp,
    ) -> laravel::Result<()> {
        let tx = postgres_transaction(tx)?;

        sqlx::query_file!(
            "database/queries/create_invitation.sql",
            id.to_string(),
            inviter_id.to_string(),
            &delivery.email,
            &delivery.token_hash,
            timestamp(now.checked_add(48.hours())?)?,
            &delivery.encrypted_code,
            timestamp(now)?
        )
        .execute(&mut *tx.native().await?)
        .await?;

        Ok(())
    }

    async fn find_inviter<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        token_hash: &[u8],
    ) -> laravel::Result<Option<Ulid>> {
        let tx = postgres_transaction(tx)?;

        let inviter = sqlx::query_file_scalar!(
            "database/queries/find_inviter.sql",
            token_hash,
            timestamp(laravel::now().timestamp())?,
        )
        .fetch_optional(&mut *tx.native().await?)
        .await?;

        inviter
            .flatten()
            .as_deref()
            .map(parse_ulid)
            .transpose()
            .map_err(laravel::Error::msg)
    }

    async fn accept<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        token_hash: &[u8],
        inviter: Ulid,
        password: &PasswordHash,
    ) -> laravel::Result<bool> {
        let tx = postgres_transaction(tx)?;

        let Some(user_id) = sqlx::query_file_scalar!("database/queries/lock_invited_account.sql", token_hash)
            .fetch_optional(&mut *tx.native().await?)
            .await?
        else {
            return Ok(false);
        };

        let accepted_at = timestamp(laravel::now().timestamp())?;

        let activated = sqlx::query_file!(
            "database/queries/accept_invitation.sql",
            token_hash,
            accepted_at,
            password.as_str(),
            inviter.to_string(),
            user_id,
        )
        .execute(&mut *tx.native().await?)
        .await?;

        Ok(activated.rows_affected() == 1)
    }

    async fn claim(
        &self,
        now: Timestamp,
        retry_at: Timestamp,
    ) -> laravel::Result<Option<(Delivery, PrimitiveDateTime)>> {
        db::transaction(async |tx| {
            let tx = postgres_transaction(tx)?;

            let claimed = sqlx::query_file!(
                "database/queries/claim_invitation.sql",
                timestamp(retry_at)?,
                timestamp(now)?
            )
            .fetch_optional(&mut *tx.native().await?)
            .await?;

            Ok(claimed.map(|row| {
                let delivery = Delivery {
                    token_hash: row.token_hash,
                    email: row.email,
                    encrypted_code: row.encrypted_code,
                };

                (delivery, row.lease_until)
            }))
        })
        .await
    }

    async fn mark_delivered(&self, token_hash: &[u8], lease_until: PrimitiveDateTime) -> laravel::Result<()> {
        db::transaction(async |tx| {
            let tx = postgres_transaction(tx)?;

            sqlx::query_file!(
                "database/queries/mark_invitation_delivered.sql",
                token_hash,
                lease_until
            )
            .execute(&mut *tx.native().await?)
            .await?;

            Ok(())
        })
        .await
    }
}
