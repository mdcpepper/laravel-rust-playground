//! Locking, resending and releasing pending account reservations.

use laravel::{
    db::{Json, Transaction},
    str::Ulid,
    time::Timestamp,
};

use kernel::database::postgres_transaction;
use roles::{InvitationApproval, InvitationRoles, LockedRolePolicy, Permit, WritePermit};

use crate::{
    CancelInvitation, ResendInvitation, UserEmail,
    invitations::{Delivery, OwnedInvitation},
};

use super::database::timestamp;

/// Original delivery address, deadline and approved powers read under the reservation lock.
#[derive(Debug)]
struct PendingInvitation<'tx, 'conn> {
    /// Transaction holding the pending account and invitation locks.
    tx: &'tx mut Transaction<'conn>,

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
    /// Locks the pending account and invitation, then checks expiry and ownership.
    ///
    /// # Errors
    ///
    /// Returns 404 for a retired reservation, 403 for another owner, or a storage error.
    async fn lock(tx: &'tx mut Transaction<'conn>, target: &OwnedInvitation) -> laravel::Result<Self> {
        let tx = postgres_transaction(tx)?;

        let row = kernel::query_file!(
            tx,
            "database/queries/lock_owned_invitation.sql",
            target.invitation_id.to_string();
            select_one_as {
                inviter_id: Option<String>,
                expires_at: Timestamp,
                email: String,
                policy: Option<Json<InvitationRoles>>,
            }
        )
        .await?
        .ok_or_else(|| laravel::abort(404))?;

        let invitation = Self {
            tx,
            id: target.invitation_id,
            email: row.email.into(),
            expires_at: row.expires_at,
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
}

/// A pending invitation whose inviter and role grants have been checked and locked for resend.
#[derive(Debug)]
pub struct ResendAuthorizedInvitation<'tx, 'conn>(PendingInvitation<'tx, 'conn>);

impl<'tx, 'conn> ResendAuthorizedInvitation<'tx, 'conn> {
    /// Locks the stored recipient and all grants supporting this specific resend.
    ///
    /// # Errors
    ///
    /// Returns 403 for lost grant authority, 404 for a retired invitation, 409 for changed
    /// powers, or a storage error. Roleless invitations require only the invitation permission.
    pub(crate) async fn authorize(
        tx: &'tx mut Transaction<'conn>,
        permit: &Permit<ResendInvitation>,
    ) -> laravel::Result<Self> {
        let target = permit.require_in(tx).await?;

        let invitation = PendingInvitation::lock(tx, target).await?;

        let approval = match &invitation.policy {
            Some(policy) => {
                permit.require_scope(roles::GrantRoles::PERMISSION)?;
                policy
                    .recheck(LockedRolePolicy::lock(invitation.tx).await?, target.inviter_id)
                    .await?
            }
            None => InvitationApproval::Approved,
        };

        permit.lock_in(invitation.tx).await?;

        invitation.require_live()?;

        match approval {
            InvitationApproval::Approved => Ok(Self(invitation)),
            InvitationApproval::MissingGrant => Err(laravel::abort(403)),
            InvitationApproval::ChangedPowers => Err(laravel::abort(409)),
        }
    }

    /// Replaces the queued code and records a full rolling minute after the write completes.
    ///
    /// # Errors
    ///
    /// Returns 404 on expiry, 429 with the seconds remaining on the allowance, or a storage
    /// or encryption error. Each error rolls the rotation back.
    pub(super) async fn rotate(self) -> laravel::Result<()> {
        let Self(invitation) = self;

        let retry_after = kernel::query_file!(
            invitation.tx,
            "database/queries/lock_resend_allowance.sql",
            invitation.email.as_str();
            scalar<i64>
        )
        .await?
        .ok_or_else(|| laravel::Error::msg("Expected a row from lock_resend_allowance"))?;

        invitation.require_live()?;

        if retry_after > 0 {
            return Err(laravel::abort(429).with_header(laravel::http::header::RETRY_AFTER, retry_after.to_string()));
        }

        let delivery = Delivery::new(&invitation.email, invitation.expires_at)?;

        let rotated = kernel::query_file!(
            invitation.tx,
            "database/queries/resend_invitation.sql",
            invitation.id.to_string(),
            &delivery.token_hash,
            &delivery.encrypted_code,
            timestamp(laravel::now().timestamp())?
        )
        .await?;

        if rotated.rows_affected() != 1 {
            return Err(laravel::abort(404));
        }

        invitation.require_live()
    }
}

/// A pending account checked for cancellation or expiry in the transaction holding its locks.
pub(super) struct ReleasableReservation<'tx, 'conn> {
    /// Transaction holding both the account and invitation locks.
    tx: &'tx mut Transaction<'conn>,

    /// Database key of the checked pending account.
    id: String,
}

impl<'tx, 'conn> ReleasableReservation<'tx, 'conn> {
    /// Checks ownership and the live deadline under the inviter's locked cancellation grant.
    ///
    /// # Errors
    ///
    /// Returns 403 for another owner, 404 for a retired invitation, or a permit or storage error.
    pub(super) async fn for_cancellation(
        permit: WritePermit<'tx, 'conn, '_, CancelInvitation>,
    ) -> laravel::Result<Self> {
        let (tx, target) = permit.into_parts()?;
        let invitation = PendingInvitation::lock(tx, target).await?;

        Ok(Self {
            tx: invitation.tx,
            id: invitation.id.to_string(),
        })
    }

    /// Locks the matching pending account and invitation, then checks their deadline.
    ///
    /// # Errors
    ///
    /// Propagates storage and timestamp conversion errors.
    pub(super) async fn expired(tx: &'tx mut Transaction<'conn>, email: &UserEmail) -> laravel::Result<Option<Self>> {
        let tx = postgres_transaction(tx)?;

        let reservation = kernel::query_file!(
            tx,
            "database/queries/lock_pending_reservation.sql",
            email.as_str();
            select_one_as {
                id: String = "id!",
                expires_at: Timestamp,
            }
        )
        .await?;

        if let Some(reservation) = reservation
            && reservation.expires_at <= timestamp(laravel::now().timestamp())?
        {
            return Ok(Some(Self { tx, id: reservation.id }));
        }

        Ok(None)
    }

    /// Deletes this account, cascading to its invitation, queued delivery and role assignments.
    ///
    /// # Errors
    ///
    /// Returns a storage error or 404 if the matching account could not be removed.
    pub(super) async fn release(self) -> laravel::Result<()> {
        let released =
            kernel::query_file!(self.tx, "database/queries/release_pending_reservation.sql", self.id).await?;

        if released.rows_affected() == 0 {
            return Err(laravel::abort(404));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{PendingInvitation, ReleasableReservation};

    /// A reservation lock alone cannot rotate the invitation code.
    #[test]
    fn a_locked_invitation_has_no_rotate_method() {
        trait Fallback {
            fn rotate() {}
        }

        impl Fallback for PendingInvitation<'_, '_> {}

        // An inherent rotate method takes precedence over the fallback and fails this signature check.
        let _: fn() = PendingInvitation::rotate;
    }

    /// The only argument to the release is the writer holding the checked transaction and target.
    #[test]
    fn release_consumes_only_the_checked_reservation() {
        fn accepts_checked_reservation<F: Future<Output = laravel::Result<()>>>(
            _: impl FnOnce(ReleasableReservation<'static, 'static>) -> F,
        ) {
        }

        accepts_checked_reservation(ReleasableReservation::release);
    }
}
