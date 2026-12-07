//! Locking, resending and releasing pending account reservations.

use kernel::database::postgres_transaction;
use laravel::{
    db::{AnyTransaction, Transaction},
    str::Ulid,
    time::Timestamp,
};
use roles::{InvitationApproval, InvitationRoles, Permit};
use sqlx::{Postgres, types::Json};

use super::database::timestamp;
use crate::{
    CancelInvitation, ResendInvitation, UserEmail,
    invitations::{Delivery, OwnedInvitation},
};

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
        let invitation = PendingInvitation::lock(tx, target).await?;
        Ok(Self {
            tx: postgres_transaction(invitation.tx)?,
            id: invitation.id.to_string(),
        })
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

/// Original delivery address, deadline and approved powers read under the reservation lock.
pub(super) struct PendingInvitation<'tx, 'conn> {
    /// Transaction holding the pending account and invitation locks.
    tx: &'tx mut AnyTransaction<'conn>,
    /// Pending account whose code may be replaced.
    id: Ulid,
    /// Address shared by the pending account and invitation.
    email: UserEmail,

    /// Original UTC deadline.
    expires_at: Timestamp,

    /// Approved powers recorded at issue time.
    policy: Option<InvitationRoles>,
}

impl<'tx, 'conn> PendingInvitation<'tx, 'conn> {
    /// Locks the stored recipient and all grants supporting this specific resend.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost grant authority, 404 for a retired invitation, 409 for changed
    /// powers, or a storage error. Roleless invitations require only the invitation permission.
    pub(super) async fn authorize_resend(
        tx: &'tx mut AnyTransaction<'conn>,
        permit: &Permit<ResendInvitation>,
    ) -> laravel::Result<Self> {
        let target = permit.require_in(tx).await?;
        let invitation = Self::lock(tx, target).await?;
        let approval = match &invitation.policy {
            Some(policy) => {
                policy
                    .recheck(postgres_transaction(invitation.tx)?, target.inviter_id)
                    .await?
            }
            None => InvitationApproval::Approved,
        };
        permit.lock_in(invitation.tx).await?;
        invitation.require_live()?;
        match approval {
            InvitationApproval::Approved => Ok(invitation),
            InvitationApproval::MissingGrant => Err(laravel::abort(403)),
            InvitationApproval::ChangedPowers => Err(laravel::abort(409)),
        }
    }

    /// Locks the pending account and invitation, then checks expiry and ownership.
    ///
    /// # Errors
    ///
    /// Returns 404 for a retired reservation, 403 for another owner, or a storage error.
    async fn lock(tx: &'tx mut AnyTransaction<'conn>, target: &OwnedInvitation) -> laravel::Result<Self> {
        let row = sqlx::query_file!(
            "database/queries/lock_owned_invitation.sql",
            target.invitation_id.to_string()
        )
        .fetch_optional(&mut *postgres_transaction(tx)?.native().await?)
        .await?
        .ok_or_else(|| laravel::abort(404))?;

        let invitation = Self {
            tx,
            id: target.invitation_id,
            email: row.email.into(),
            expires_at: Timestamp::from_nanosecond(row.expires_at.assume_utc().unix_timestamp_nanos())?,
            policy: row.policy.map(|json| json.0),
        };
        invitation.require_live()?;
        if row.inviter_id.as_deref() != Some(target.inviter_id.to_string().as_str()) {
            return Err(laravel::abort(403));
        }
        Ok(invitation)
    }

    /// Checks the original deadline after a potentially blocking database operation.
    ///
    /// # Errors
    ///
    /// Returns 404 at or after the deadline.
    fn require_live(&self) -> laravel::Result<()> {
        if laravel::now().timestamp() >= self.expires_at {
            return Err(laravel::abort(404));
        }
        Ok(())
    }

    /// Replaces the queued code and records a full rolling minute after the write completes.
    ///
    /// # Errors
    ///
    /// Returns 404 on expiry, 429 with the seconds remaining on the allowance, or a storage
    /// or encryption error. Each error rolls the rotation back.
    pub(super) async fn rotate(self) -> laravel::Result<()> {
        let retry_after = sqlx::query_file_scalar!("database/queries/lock_resend_allowance.sql", self.email.as_str())
            .fetch_one(&mut *postgres_transaction(self.tx)?.native().await?)
            .await?;
        self.require_live()?;
        if retry_after > 0 {
            return Err(laravel::abort(429).with_header(laravel::http::header::RETRY_AFTER, retry_after.to_string()));
        }

        let delivery = Delivery::new(&self.email, self.expires_at)?;

        let rotated = sqlx::query_file!(
            "database/queries/resend_invitation.sql",
            self.id.to_string(),
            &delivery.token_hash,
            &delivery.encrypted_code,
            timestamp(laravel::now().timestamp())?
        )
        .execute(&mut *postgres_transaction(self.tx)?.native().await?)
        .await?;

        if rotated.rows_affected() != 1 {
            return Err(laravel::abort(404));
        }
        self.require_live()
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
