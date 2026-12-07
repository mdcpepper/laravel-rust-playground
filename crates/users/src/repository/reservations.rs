//! Releasing a pending account after expiry or cancellation by its original inviter.

use kernel::database::postgres_transaction;
use laravel::db::{AnyTransaction, Transaction};
use roles::Permit;
use sqlx::Postgres;

use super::database::timestamp;
use crate::{CancelInvitation, UserEmail};

/// A live invitation locked in the transaction that checked the original inviter's grant.
pub(super) struct LockedCancellation<'tx, 'conn> {
    /// Transaction holding the permission, account and invitation locks.
    tx: &'tx mut Transaction<'conn, Postgres>,
    /// Pending account to release.
    id: String,
}

impl<'tx, 'conn> LockedCancellation<'tx, 'conn> {
    /// Locks the supporting grant and the live invitation owned by the approved actor.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost authority or another inviter, 404 for a retired reservation, or a storage error.
    pub(super) async fn authorize(
        tx: &'tx mut AnyTransaction<'conn>,
        permit: &Permit<CancelInvitation>,
    ) -> laravel::Result<Self> {
        let target = permit.lock_in(tx).await?;
        let id = target.invitation_id.to_string();
        let tx = postgres_transaction(tx)?;
        let invitation = sqlx::query_file!("database/queries/lock_invitation_for_cancellation.sql", &id)
            .fetch_optional(&mut *tx.native().await?)
            .await?
            .ok_or_else(|| laravel::abort(404))?;

        if invitation.expires_at <= timestamp(laravel::now().timestamp())? {
            return Err(laravel::abort(404));
        }

        if invitation.inviter_id.as_deref() != Some(target.inviter_id.to_string().as_str()) {
            return Err(laravel::abort(403));
        }

        Ok(Self { tx, id })
    }

    /// Releases the approved account and its invitation in the checked transaction.
    ///
    /// # Errors
    ///
    /// Propagates a failed release.
    pub(super) async fn cancel(self) -> laravel::Result<()> {
        release_pending_reservation(&mut *self.tx.native().await?, &self.id).await
    }
}

/// Locks a matching pending account and its invitation before reading the clock.
/// Deleting the account cascades to its invitation, delivery lease and role assignments.
/// The caller keeps the locks until the replacement commits or rolls back.
///
/// # Errors
///
/// Returns an error if the reservation cannot be locked or released.
pub(super) async fn release_expired_reservation(tx: &mut AnyTransaction<'_>, email: &UserEmail) -> laravel::Result<()> {
    let mut connection = postgres_transaction(tx)?.native().await?;

    let reservation = sqlx::query_file!("database/queries/lock_pending_reservation.sql", email.as_str())
        .fetch_optional(&mut *connection)
        .await?;

    if let Some(reservation) = reservation
        && reservation.expires_at <= timestamp(laravel::now().timestamp())?
    {
        release_pending_reservation(&mut connection, &reservation.id).await?;
    }

    Ok(())
}

/// Deletes a locked pending account and cascades to its invitation, queued mail and grants.
/// The caller checks the reason for release while holding both row locks.
///
/// # Errors
///
/// Returns a storage error or 404 if the matching account could not be removed.
async fn release_pending_reservation(connection: &mut sqlx::PgConnection, id: &str) -> laravel::Result<()> {
    let released = sqlx::query_file!("database/queries/release_pending_reservation.sql", id)
        .execute(connection)
        .await?;

    if released.rows_affected() == 0 {
        return Err(laravel::abort(404));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    /// The only argument to the release is the writer holding the checked transaction and target.
    #[test]
    fn cancellation_consumes_only_the_locked_invitation() {
        fn accepts_locked_invitation<F: Future<Output = laravel::Result<()>>>(
            _: impl FnOnce(super::LockedCancellation<'static, 'static>) -> F,
        ) {
        }

        accepts_locked_invitation(super::LockedCancellation::cancel);
    }
}
