//! Storage for staff invitation acceptance and delivery.

use kernel::database::postgres_transaction;
use laravel::{
    db::{self, AnyTransaction},
    hash::PasswordHash,
    str::Ulid,
    time::Timestamp,
    validation::InvalidInput,
};
use sqlx::types::time::{OffsetDateTime, PrimitiveDateTime};

use crate::invitations::Delivery;

/// Storage for pending invitations, independently replaceable in service tests.
#[derive(Debug, Default)]
pub(crate) enum InvitationRepository {
    /// Stores invitations together with the account and its grants.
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
        delivery: &Delivery,
        now: Timestamp,
        expires: Timestamp,
    ) -> laravel::Result<()> {
        #[cfg(test)]
        if let Self::Mock(repository) = self {
            return repository.issue(id, delivery, now, expires);
        }

        let tx = postgres_transaction(tx)?;

        sqlx::query_file!(
            "database/queries/create_staff_invitation.sql",
            id.to_string(),
            &delivery.email,
            &delivery.token_hash,
            timestamp(expires)?,
            &delivery.encrypted_code,
            timestamp(now)?
        )
        .execute(&mut *tx.native().await?)
        .await?;

        Ok(())
    }

    /// Consumes an unexpired invitation and activates its original account and address atomically.
    ///
    /// # Errors
    ///
    /// Returns a token field error if no account matched, or a storage error. Either rolls back the write.
    pub(crate) async fn accept(&self, token_hash: &[u8], password: &PasswordHash) -> laravel::Result<()> {
        #[cfg(test)]
        if let Self::Mock(repository) = self {
            return repository.accept(token_hash, password);
        }

        db::transaction(async |tx| {
            let tx = postgres_transaction(tx)?;

            let activated = sqlx::query_file!(
                "database/queries/accept_staff_invitation.sql",
                token_hash,
                timestamp(laravel::now().timestamp())?,
                password.as_str(),
            )
            .execute(&mut *tx.native().await?)
            .await?;

            if activated.rows_affected() == 0 {
                return Err(InvalidInput::new()
                    .with("token", "This invitation code is invalid or expired.")
                    .into());
            }

            Ok(())
        })
        .await
    }

    /// Leases one due invitation, committing the lease before returning to the mail sender.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the lease cannot be acquired or decoded.
    pub(crate) async fn claim(&self, now: Timestamp, retry_at: Timestamp) -> laravel::Result<Option<Delivery>> {
        #[cfg(test)]
        if let Self::Mock(repository) = self {
            return repository.claim(now, retry_at);
        }

        db::transaction(async |tx| {
            let tx = postgres_transaction(tx)?;

            Ok(sqlx::query_file_as!(
                Delivery,
                "database/queries/claim_staff_invitation.sql",
                timestamp(retry_at)?,
                timestamp(now)?
            )
            .fetch_optional(&mut *tx.native().await?)
            .await?)
        })
        .await
    }

    /// Clears the delivery payload for the acknowledged code.
    ///
    /// # Errors
    ///
    /// Returns a storage error if acknowledgement fails.
    pub(crate) async fn mark_delivered(&self, token_hash: &[u8]) -> laravel::Result<()> {
        #[cfg(test)]
        if let Self::Mock(repository) = self {
            return repository.mark_delivered(token_hash);
        }

        db::transaction(async |tx| {
            let tx = postgres_transaction(tx)?;

            sqlx::query_file!("database/queries/mark_staff_invitation_delivered.sql", token_hash)
                .execute(&mut *tx.native().await?)
                .await?;

            Ok(())
        })
        .await
    }
}

/// Encodes UTC at the connection's configured precision, matching Laravel's timestamp bindings.
///
/// # Errors
///
/// Returns an error if the connection or timestamp cannot be represented.
fn timestamp(value: Timestamp) -> laravel::Result<PrimitiveDateTime> {
    let precision = db::default_connection()?.configuration().time_precision.min(6);
    let step = 10_i128.pow(u32::from(9 - precision));
    let nanos = value.as_nanosecond();

    let utc = OffsetDateTime::from_unix_timestamp_nanos(nanos - nanos.rem_euclid(step))?;

    Ok(PrimitiveDateTime::new(utc.date(), utc.time()))
}

#[cfg(test)]
mockall::mock! {
    /// Controlled results for invitation storage operations.
    #[derive(Debug)]
    pub(crate) InvitationRepository {
        /// Records the pending invitation.
        pub(crate) fn issue(&self, id: Ulid, delivery: &Delivery, now: Timestamp, expires: Timestamp) -> laravel::Result<()>;

        /// Supplies the outcome of activating the invited account.
        pub(crate) fn accept(&self, token_hash: &[u8], password: &PasswordHash) -> laravel::Result<()>;

        /// Returns the next available delivery.
        pub(crate) fn claim(&self, now: Timestamp, retry_at: Timestamp) -> laravel::Result<Option<Delivery>>;

        /// Acknowledges a sent invitation.
        pub(crate) fn mark_delivered(&self, token_hash: &[u8]) -> laravel::Result<()>;
    }
}
