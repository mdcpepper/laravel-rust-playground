//! Reserving the pending account and storing its authorized invitation.

use sqlx::types::Json;

use laravel::{
    db::AnyTransaction,
    str::Ulid,
    time::{Timestamp, ToSpan},
    validation::Validate,
};

use kernel::database::postgres_transaction;
use roles::{InvitationRoles, Permit, RoleKey, WritePermit};

use crate::{
    InviteUsers, NewAccount, UserData, UserEmail, UserName,
    repository::{InvitationRepository, UsersRepository, timestamp},
    service::Service,
};

use super::Delivery;

/// Fields required to reserve a new account for an invitation.
#[derive(Validate)]
struct InvitationDetails {
    /// The invitee's display name.
    #[validate(required, max_length(255), not_regex(r"\x00"))]
    name: UserName,

    /// The address that receives the invitation.
    #[validate(required, email, max_length(254))]
    email: UserEmail,
}

/// Binds a reserved account to the transaction holding its inviter's grant.
#[derive(Debug)]
pub struct InvitationIssue<'tx, 'conn> {
    /// Transaction that authorized and created the pending account.
    tx: &'tx mut AnyTransaction<'conn>,

    /// Account created for this invitation.
    id: Ulid,

    /// Authenticated inviter from the locked permission.
    inviter_id: Ulid,

    /// Requested roles approved under the grant-path locks in this transaction.
    roles: Option<InvitationRoles>,

    /// Code and delivery address for the newly reserved account.
    delivery: Delivery,

    /// Earliest time to send the invitation.
    deliver_at: Timestamp,
}

impl<R: UsersRepository, I: InvitationRepository> Service<R, I> {
    /// Creates the account under the locked grant and retains the transaction for issuing its invitation.
    ///
    /// # Errors
    ///
    /// Propagates a request denial, account conflict or storage failure.
    pub(crate) async fn reserve_invitation<'tx, 'conn>(
        &self,
        tx: &'tx mut AnyTransaction<'conn>,
        permit: &Permit<InviteUsers>,
        grants: Option<&Permit<InvitationRoles>>,
        details: laravel::Result<(UserName, UserEmail)>,
    ) -> laravel::Result<(InvitationIssue<'tx, 'conn>, UserData)> {
        let roles = match grants {
            Some(grants) => {
                permit.require_in(tx).await?;
                Some(InvitationRoles::approve(tx, grants).await?)
            }
            None => None,
        };

        let write = WritePermit::lock(permit, tx).await?;

        let (name, email) = details?;

        let details = InvitationDetails {
            name: name.as_str().trim().into(),
            email: email.as_str().trim().into(),
        };

        details.validate().await?;

        let account = NewAccount {
            name: details.name,
            email: details.email,
            password: "!".into(),
        };

        let (tx, inviter) = write.into_parts()?;
        let user = self.create_account(tx, account).await?;
        let deliver_at = laravel::now().timestamp();
        let delivery = Delivery::new(&user.email, deliver_at.checked_add(48.hours())?)?;

        Ok((
            InvitationIssue {
                tx,
                id: user.id,
                inviter_id: *inviter,
                roles,
                delivery,
                deliver_at,
            },
            user,
        ))
    }
}

impl InvitationIssue<'_, '_> {
    /// Approved role keys in response order.
    pub(crate) fn requested_roles(&self) -> Vec<RoleKey> {
        self.roles
            .iter()
            .flat_map(InvitationRoles::requested)
            .cloned()
            .collect()
    }

    /// Stores the invitation alongside the reserved account in the authorized transaction.
    ///
    /// # Errors
    ///
    /// Propagates a storage or timestamp error.
    pub(crate) async fn insert(self) -> laravel::Result<()> {
        let Self {
            tx,
            id,
            inviter_id,
            roles,
            delivery,
            deliver_at,
        } = self;
        let tx = postgres_transaction(tx)?;

        sqlx::query_file!(
            "database/queries/create_invitation.sql",
            id.to_string(),
            inviter_id.to_string(),
            &delivery.email,
            &delivery.token_hash,
            timestamp(delivery.expires_at)?,
            &delivery.encrypted_code,
            timestamp(deliver_at)?,
            roles.map(Json) as _
        )
        .execute(&mut *tx.native().await?)
        .await?;

        Ok(())
    }
}
