//! Activating an invitee under the original inviter's current grant.

use kernel::database::postgres_transaction;
use laravel::{db::AnyTransaction, hash::PasswordHash};
use roles::InvitationGrantPermit;

use super::invalid_token;
use crate::{InviteUsers, repository::timestamp};

/// A locked pending account with its authorized role assignments staged for activation.
#[derive(Debug)]
pub struct InvitationAcceptance<'tx, 'conn> {
    /// Transaction that locked the account, invitation and supporting grants.
    tx: &'tx mut AnyTransaction<'conn>,

    /// ID read from the locked invitation.
    user_id: String,

    /// Digest validated against the pending account and original address.
    token_hash: Vec<u8>,
}

impl<'tx, 'conn> InvitationAcceptance<'tx, 'conn> {
    /// Locks the pending account and stages the assignments approved for its stored inviter.
    ///
    /// # Errors
    ///
    /// Returns the generic token error for unusable invitations, or a storage failure.
    pub(crate) async fn prepare(tx: &'tx mut AnyTransaction<'conn>, token_hash: Vec<u8>) -> laravel::Result<Self> {
        let user_id = sqlx::query_file_scalar!(
            "database/queries/lock_invited_account.sql",
            &token_hash,
            timestamp(laravel::now().timestamp())?
        )
        .fetch_optional(&mut *postgres_transaction(tx)?.native().await?)
        .await?
        .ok_or_else(invalid_token)?;

        let grants = InvitationGrantPermit::lock(tx, &token_hash, InviteUsers::PERMISSION)
            .await?
            .ok_or_else(invalid_token)?;

        grants.assign().await?;

        Ok(Self {
            tx,
            user_id,
            token_hash,
        })
    }

    /// Rechecks expiry, sets the password and consumes the validated code.
    ///
    /// # Errors
    ///
    /// Returns the generic token error on expiry, or a storage failure.
    pub(crate) async fn activate(self, password: &PasswordHash) -> laravel::Result<()> {
        let Self {
            tx,
            user_id,
            token_hash,
        } = self;

        let activated = sqlx::query_file!(
            "database/queries/accept_invitation.sql",
            &token_hash,
            timestamp(laravel::now().timestamp())?,
            password.as_str(),
            user_id,
        )
        .execute(&mut *postgres_transaction(tx)?.native().await?)
        .await?;

        if activated.rows_affected() == 0 {
            return Err(invalid_token());
        }

        Ok(())
    }
}
