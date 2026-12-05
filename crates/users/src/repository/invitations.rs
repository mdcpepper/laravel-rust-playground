//! Storage for user invitation acceptance and delivery.

use kernel::database::postgres_transaction;
use laravel::{
    db::{self, AnyTransaction},
    hash::PasswordHash,
    str::Ulid,
    time::{Timestamp, ToSpan},
};
use sqlx::types::time::PrimitiveDateTime;

use super::database::timestamp;

use crate::invitations::Delivery;

/// Storage for pending invitations, independently replaceable in service tests.
#[derive(Debug, Default)]
pub(crate) enum InvitationRepository {
    /// Stores invitations together with the pending account.
    #[default]
    Database,

    /// Supplies controlled invitation storage outcomes in tests.
    #[cfg(test)]
    Mock(MockInvitationRepository),
}

impl InvitationRepository {
    /// Records a code and its queued delivery in the caller's account creation transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if the invitation cannot be inserted.
    pub(crate) async fn issue(
        &self,
        tx: &mut AnyTransaction<'_>,
        id: Ulid,
        inviter_id: Ulid,
        delivery: &Delivery,
        now: Timestamp,
    ) -> laravel::Result<()> {
        #[cfg(test)]
        if let Self::Mock(repository) = self {
            return repository.issue(id, inviter_id, delivery, now);
        }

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

    /// Finds the original inviter for a live code, if still present.
    ///
    /// # Errors
    ///
    /// Returns a storage error or an error decoding the inviter ID.
    pub(crate) async fn find_inviter(
        &self,
        tx: &mut AnyTransaction<'_>,
        token_hash: &[u8],
    ) -> laravel::Result<Option<Ulid>> {
        #[cfg(test)]
        if let Self::Mock(repository) = self {
            return repository.find_inviter(token_hash);
        }

        let tx = postgres_transaction(tx)?;

        let inviter = sqlx::query_file_scalar!(
            "database/queries/find_inviter.sql",
            token_hash,
            timestamp(laravel::now().timestamp())?,
        )
        .fetch_optional(&mut *tx.native().await?)
        .await?;

        Ok(inviter.flatten().map(|id| id.parse()).transpose()?)
    }

    /// Locks the invited account before checking expiry, then activates it and consumes the code.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the account or its invitation cannot be updated.
    pub(crate) async fn accept(
        &self,
        tx: &mut AnyTransaction<'_>,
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

    /// Leases one due invitation, committing the lease before returning to the mail sender.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the lease cannot be acquired or decoded.
    pub(crate) async fn claim(
        &self,
        now: Timestamp,
        retry_at: Timestamp,
    ) -> laravel::Result<Option<(Delivery, PrimitiveDateTime)>> {
        #[cfg(test)]
        if let Self::Mock(repository) = self {
            return repository.claim(now, retry_at);
        }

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

    /// Clears the delivery payload for the acknowledged code and lease.
    ///
    /// # Errors
    ///
    /// Returns a storage error if acknowledgement fails.
    pub(crate) async fn mark_delivered(
        &self,
        token_hash: &[u8],
        lease_until: PrimitiveDateTime,
    ) -> laravel::Result<()> {
        #[cfg(test)]
        if let Self::Mock(repository) = self {
            return repository.mark_delivered(token_hash, lease_until);
        }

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

#[cfg(test)]
mockall::mock! {
    /// Controlled results for invitation storage operations.
    #[derive(Debug)]
    pub(crate) InvitationRepository {
        /// Records the pending invitation.
        pub(crate) fn issue(&self, id: Ulid, inviter_id: Ulid, delivery: &Delivery, now: Timestamp) -> laravel::Result<()>;

        /// Supplies the original inviter for a live invitation.
        pub(crate) fn find_inviter(&self, token_hash: &[u8]) -> laravel::Result<Option<Ulid>>;

        /// Returns the next available delivery.
        pub(crate) fn claim(&self, now: Timestamp, retry_at: Timestamp) -> laravel::Result<Option<(Delivery, PrimitiveDateTime)>>;

        /// Acknowledges a sent invitation.
        pub(crate) fn mark_delivered(&self, token_hash: &[u8], lease_until: PrimitiveDateTime) -> laravel::Result<()>;
    }
}
