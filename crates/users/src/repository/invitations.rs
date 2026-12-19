//! Storage for issuing, accepting and delivering user invitations.

#![cfg_attr(
    test,
    expect(clippy::unused_async_trait_impl, reason = "Mockall generates ready futures")
)]

mod mail;

use laravel::{
    db::{Json, Transaction},
    hash::PasswordHash,
    time::{Timestamp, ToSpan},
    validation::Validate,
};

use kernel::{UserId, database::postgres_transaction};
use roles::{InvitationRoles, Permit, RoleKey, WritePermit};

use crate::{
    CancelInvitation, NewAccount, UserData, UserEmail, UserName,
    actions::InvitationPolicy,
    invitations::{Delivery, InvitationAcceptance},
};

use super::{
    AccountOrigin, UsersRepository,
    database::timestamp,
    reservations::{ReleasableReservation, ResendAuthorizedInvitation},
};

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
    tx: &'tx mut Transaction<'conn>,

    /// Account created for this invitation.
    user: UserData,

    /// Authenticated inviter from the locked permission.
    inviter_id: UserId,

    /// Requested roles approved under the grant-path locks in this transaction.
    roles: Option<InvitationRoles>,

    /// Code and delivery address for the newly reserved account.
    delivery: Delivery,

    /// Earliest time to send the invitation.
    deliver_at: Timestamp,
}

impl<'tx, 'conn> InvitationIssue<'tx, 'conn> {
    /// Creates the account under the locked grant and retains the transaction for issuing its invitation.
    ///
    /// # Errors
    ///
    /// Propagates a request denial, account conflict or storage failure.
    pub(crate) async fn reserve<P: InvitationPolicy>(
        users: &impl UsersRepository,
        tx: &'tx mut Transaction<'conn>,
        permit: &Permit<P>,
        details: laravel::Result<(UserName, UserEmail)>,
    ) -> laravel::Result<Self> {
        let (inviter_id, roles) = P::approve(permit, tx).await?;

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

        let user = users.create(tx, AccountOrigin::Invitation, account).await?;
        let deliver_at = laravel::now().timestamp();
        let delivery = Delivery::new(&user.email, deliver_at.checked_add(48.hours())?)?;

        Ok(Self {
            tx,
            user,
            inviter_id,
            roles,
            delivery,
            deliver_at,
        })
    }
}

/// A live invitation lease held in the transaction that acquired it.
/// Dropping the claim rolls back the lease.
///
/// ```compile_fail,E0599
/// use users::invitations::PendingDelivery;
/// async fn send_before_commit(pending: PendingDelivery) {
///     pending.send().await;
/// }
/// ```
#[derive(Debug)]
pub struct PendingDelivery {
    /// The open transaction holding the lease update.
    tx: Transaction<'static>,

    /// The sealed invitation returned by the lease update.
    delivery: Delivery,

    /// Deadline that identifies this lease during acknowledgement.
    lease_until: Timestamp,
}

impl PendingDelivery {
    /// Commits the lease and releases its invitation for sending.
    ///
    /// # Errors
    ///
    /// Propagates a transaction commit failure.
    pub(crate) async fn commit(self) -> laravel::Result<ClaimedDelivery> {
        self.tx.commit().await?;

        Ok(ClaimedDelivery {
            delivery: self.delivery,
            lease_until: self.lease_until,
        })
    }
}

/// One leased message, identified for acknowledgement by its code digest and lease deadline.
#[derive(Debug)]
pub struct ClaimedDelivery {
    /// The sealed invitation to send.
    delivery: Delivery,

    /// Deadline returned by the committed claim.
    lease_until: Timestamp,
}

/// A successful send awaiting acknowledgement against its original lease.
#[derive(Debug)]
pub struct SentDelivery {
    /// Digest of the code accepted by the mailer.
    token_hash: Vec<u8>,

    /// Deadline identifying the lease under which the code was sent.
    lease_until: Timestamp,
}

/// Result of attempting to lease one due message.
#[derive(Debug)]
pub enum DeliveryClaim {
    /// The worker may send the message after committing the lease.
    Claimed(PendingDelivery),

    /// The worker found no due invitations.
    Empty,

    /// A deadline passed and the update was rolled back. Claim with a fresh clock.
    Retry,
}

/// Storage for issuing, accepting and delivering invitations.
pub trait InvitationRepository: Send + Sync + 'static {
    /// Stores the code digest, original address, inviter and encrypted code
    /// in the account creation transaction. Returns the reserved account and its approved role keys.
    ///
    /// # Errors
    ///
    /// Returns an error if the invitation cannot be inserted.
    fn issue(
        &self,
        issue: InvitationIssue<'_, '_>,
    ) -> impl Future<Output = laravel::Result<(UserData, Vec<RoleKey>)>> + Send;

    /// Locks and releases a live pending reservation owned by the approved actor.
    ///
    /// # Errors
    ///
    /// Returns 403 for another owner, 404 for a retired reservation, or a storage error.
    fn cancel(
        &self,
        permit: WritePermit<'_, '_, '_, CancelInvitation>,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Rotates the code and delivery for the locked and authorized invitation.
    ///
    /// # Errors
    ///
    /// Returns expiry, throttle or storage errors.
    fn resend(
        &self,
        invitation: ResendAuthorizedInvitation<'_, '_>,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Activates the approved pending account and consumes its code in the checked transaction.
    ///
    /// # Errors
    ///
    /// Returns a generic token error for an unusable invitation or a storage error.
    fn accept(
        &self,
        acceptance: InvitationAcceptance<'_, '_>,
        password: &PasswordHash,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Leases one due invitation for five minutes, skipping locked rows and rechecking expiry under lock.
    /// The worker commits a live lease before sending.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the lease cannot be acquired or decoded.
    fn claim(&self, tx: Transaction<'static>) -> impl Future<Output = laravel::Result<DeliveryClaim>> + Send;

    /// Clears the encrypted code and delivery time only if the digest and
    /// lease still match. A stale acknowledgement leaves a newer lease alone.
    /// The digest remains available for acceptance.
    ///
    /// # Errors
    ///
    /// Returns a storage error if acknowledgement fails.
    fn mark_delivered(
        &self,
        tx: &mut Transaction<'_>,
        sent: SentDelivery,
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
    async fn issue<'tx, 'conn>(&self, issue: InvitationIssue<'tx, 'conn>) -> laravel::Result<(UserData, Vec<RoleKey>)> {
        let tx = postgres_transaction(issue.tx)?;
        let delivery = issue.delivery;

        kernel::query_file!(
            tx,
            "database/queries/create_invitation.sql",
            issue.user.id.to_string(),
            issue.inviter_id.to_string(),
            &delivery.email,
            &delivery.token_hash,
            timestamp(delivery.expires_at)?,
            &delivery.encrypted_code,
            timestamp(issue.deliver_at)?,
            issue.roles.as_ref().map(Json)
        )
        .await?;

        let roles = issue
            .roles
            .iter()
            .flat_map(InvitationRoles::requested)
            .cloned()
            .collect();

        Ok((issue.user, roles))
    }

    async fn cancel<'tx, 'conn, 'request>(
        &self,
        permit: WritePermit<'tx, 'conn, 'request, CancelInvitation>,
    ) -> laravel::Result<()> {
        ReleasableReservation::for_cancellation(permit).await?.release().await
    }

    async fn resend<'tx, 'conn>(&self, invitation: ResendAuthorizedInvitation<'tx, 'conn>) -> laravel::Result<()> {
        invitation.rotate().await
    }

    async fn accept<'tx, 'conn>(
        &self,
        acceptance: InvitationAcceptance<'tx, 'conn>,
        password: &PasswordHash,
    ) -> laravel::Result<()> {
        acceptance.activate(password).await
    }

    async fn claim(&self, mut transaction: Transaction<'static>) -> laravel::Result<DeliveryClaim> {
        if transaction.level() != 1 {
            return Err(laravel::Error::msg("Invitation delivery requires a root transaction."));
        }

        let tx = postgres_transaction(&mut transaction)?;

        let now = laravel::now().timestamp();

        let claimed = kernel::query_file!(
            tx,
            "database/queries/claim_invitation.sql",
            timestamp(now.checked_add(5.minutes())?)?,
            timestamp(now)?;
            select_one_as {
                expires_at: Timestamp = "expires_at!",
                lease_until: Timestamp = "lease_until!",
                token_hash: Vec<u8> = "token_hash!",
                email: String = "email!",
                encrypted_code: String = "encrypted_code!",
            }
        )
        .await?;

        let Some(row) = claimed else {
            kernel::query_file!(tx, "database/queries/prune_resend_limits.sql").await?;

            transaction.commit().await?;

            return Ok(DeliveryClaim::Empty);
        };

        // The lease update can wait on PostgreSQL past either deadline.
        let locked_at = timestamp(laravel::now().timestamp())?;

        let expires_at = row.expires_at;
        let lease_until = row.lease_until;

        if expires_at <= locked_at || lease_until <= locked_at {
            transaction.rollback().await?;

            return Ok(DeliveryClaim::Retry);
        }

        let delivery = Delivery {
            token_hash: row.token_hash,
            email: row.email,
            encrypted_code: row.encrypted_code,
            expires_at,
        };

        Ok(DeliveryClaim::Claimed(PendingDelivery {
            tx: transaction,
            delivery,
            lease_until,
        }))
    }

    async fn mark_delivered<'conn>(&self, tx: &mut Transaction<'conn>, sent: SentDelivery) -> laravel::Result<()> {
        kernel::query_file!(
            postgres_transaction(tx)?,
            "database/queries/mark_invitation_delivered.sql",
            &sent.token_hash,
            sent.lease_until
        )
        .await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use laravel::{auth::Authenticatable, crypt, db, testing::prelude::*};
    use serde::Deserialize;

    use crate::{
        InviteUsers,
        actions::{AcknowledgeInvitationDeliveryAction, ClaimInvitationDeliveryAction},
        invitations::claim_due,
        testing::{assign_reader, users_app, verified_user},
    };
    use test_accounts::PASSWORD;

    /// Even a valid code digest cannot open the role writer outside the validated activation transaction.
    #[laravel::test(app = users_app)]
    async fn a_pending_code_alone_cannot_authorize_an_assignment(app: Application) -> laravel::Result<()> {
        let inviter = verified_user().await?;

        assign_reader(&inviter).await?;

        for permission in [InviteUsers::PERMISSION, roles::GrantRoles::PERMISSION] {
            db::table("role_permissions")
                .insert(db::values! {role: "reader", permission: permission.key()})
                .await?;
        }

        db::table("role_grant_rules")
            .insert(db::values! {source: "reader", target: "reader"})
            .await?;

        app.post("/api/invitations")
            .acting_as(&inviter)
            .json(json!({"name":"Reader","email":"reader@example.test","roles":["reader"]}))
            .await
            .assert_status(201);

        let encrypted = db::table("invitations")
            .value::<String>("encrypted_code")
            .await?
            .ok_or_else(|| laravel::Error::msg("expected a queued invitation"))?;

        let digest = crate::invitations::token_hash(&crypt::decrypt_string(&encrypted)?);

        db::transaction(async |tx| {
            let grant = roles::InvitationGrantPermit::lock(tx, &digest).await?;

            assert!(grant.is_none(), "a pending account has no activation permit");

            Ok(())
        })
        .await?;

        app.assert_database_count("user_roles", 1).await;

        Ok(())
    }

    /// Queue one invitation and return its owner and pending account ID.
    async fn queue_invitation(app: &Application) -> laravel::Result<(crate::User, String)> {
        let owner = verified_user().await?;

        assign_reader(&owner).await?;

        db::table("role_permissions")
            .insert(db::values! {role:"reader", permission:InviteUsers::PERMISSION.key()})
            .await?;

        let issued = app
            .post("/api/invitations")
            .acting_as(&owner)
            .json(json!({"name":"Invitee","email":"invitee@example.test"}))
            .await;

        issued.assert_status(201);

        Ok((owner, String::deserialize(&issued.json()["id"])?))
    }

    /// A late acknowledgement cannot clear a newer lease, even when both workers sent the same code.
    #[laravel::test(app = users_app)]
    async fn a_late_acknowledgement_preserves_the_renewed_lease(app: Application) -> laravel::Result<()> {
        app.freeze_second();

        let _mail = laravel::mail::fake();
        let (_, id) = queue_invitation(&app).await?;

        let claim = app.resolve::<ClaimInvitationDeliveryAction>().await;
        let acknowledge = app.resolve::<AcknowledgeInvitationDeliveryAction>().await;

        let first = claim_due(&claim)
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected the initial lease"))?;

        let late = first.send().await?;

        app.travel(5.minutes());

        let renewed = claim_due(&claim)
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected a new lease at the deadline"))?;

        assert_eq!(late.token_hash, renewed.delivery.token_hash);
        assert!(late.lease_until < renewed.lease_until);

        db::transaction(async |tx| acknowledge.execute(tx, late).await).await?;

        let invitation = db::table("invitations").filter(db::col("user_id").eq(&id));

        assert_eq!(
            invitation.value::<laravel::time::Timestamp>("deliver_at").await?,
            Some(renewed.lease_until)
        );

        app.assert_database_has(
            "invitations",
            json!({"user_id": id, "encrypted_code": renewed.delivery.encrypted_code}),
        )
        .await;

        let sent = renewed.send().await?;

        db::transaction(async |tx| acknowledge.execute(tx, sent).await).await?;

        app.assert_database_has(
            "invitations",
            json!({"user_id": id, "encrypted_code": null, "deliver_at": null}),
        )
        .await;

        Ok(())
    }

    /// An acknowledgement for an in-flight code cannot clear a resend, even with identical lease times.
    #[laravel::test(app = users_app)]
    async fn an_old_acknowledgement_cannot_clear_a_resent_code(app: Application) -> laravel::Result<()> {
        app.freeze_second();

        let _mail = laravel::mail::fake();

        let (owner, id) = queue_invitation(&app).await?;

        let claim = app.resolve::<ClaimInvitationDeliveryAction>().await;
        let acknowledge = app.resolve::<AcknowledgeInvitationDeliveryAction>().await;

        let old = claim_due(&claim)
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected the original delivery"))?;

        app.post(format!("/api/invitations/{id}/resend"))
            .acting_as(&owner)
            .await
            .assert_status(202);

        let new = claim_due(&claim)
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected the replacement delivery"))?;

        assert_eq!(old.lease_until, new.lease_until);

        let old_code = crypt::decrypt_string(&old.delivery.encrypted_code)?;

        let sent = old.send().await?;

        db::transaction(async |tx| acknowledge.execute(tx, sent).await).await?;

        app.assert_database_has(
            "invitations",
            json!({"user_id":id, "encrypted_code":new.delivery.encrypted_code}),
        )
        .await;

        app.post("/api/invitations/accept")
            .json(json!({"token":old_code, "password":PASSWORD}))
            .await
            .assert_unprocessable()
            .assert_invalid(&["token"]);

        let sent = new.send().await?;

        db::transaction(async |tx| acknowledge.execute(tx, sent).await).await?;

        app.assert_database_has("invitations", json!({"user_id":id, "encrypted_code":null}))
            .await;

        Ok(())
    }

    /// A worker can finish an expired delivery after re-invitation.
    #[laravel::test(app = users_app)]
    async fn a_delayed_delivery_cannot_affect_a_replacement(app: Application) -> laravel::Result<()> {
        assert_replacement_survives_delivery(&app, false).await
    }

    /// Withdraws a claimed invitation while its worker holds the code and has yet to acknowledge it.
    #[laravel::test(app = users_app)]
    async fn a_cancelled_delivery_cannot_acknowledge_a_replacement(app: Application) -> laravel::Result<()> {
        assert_replacement_survives_delivery(&app, true).await
    }

    /// Retires a claimed invitation and interleaves its acknowledgement with the replacement's lease.
    async fn assert_replacement_survives_delivery(app: &Application, cancel: bool) -> laravel::Result<()> {
        app.freeze_second();

        let _mail = laravel::mail::fake();

        let first_inviter = verified_user().await?;
        let next_inviter = verified_user().await?;

        assign_reader(&first_inviter).await?;
        assign_reader(&next_inviter).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        let body = json!({"name": "Invitee", "email": "invitee@example.test"});
        let first = app.post("/api/invitations").acting_as(&first_inviter).json(&body).await;

        first.assert_status(201);

        let retired = String::deserialize(&first.json()["id"])?;

        let claim = app.resolve::<ClaimInvitationDeliveryAction>().await;
        let acknowledge = app.resolve::<AcknowledgeInvitationDeliveryAction>().await;

        let old_claim = claim_due(&claim)
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected a due invitation"))?;

        let old_code = crypt::decrypt_string(&old_claim.delivery.encrypted_code)?;

        if cancel {
            app.delete(format!("/api/invitations/{retired}"))
                .acting_as(&first_inviter)
                .await
                .assert_no_content();
        } else {
            app.travel(49.hours());
        }

        let now = laravel::now();

        assert!(claim_due(&claim).await?.is_none());

        let replacement = app.post("/api/invitations").acting_as(&next_inviter).json(&body).await;

        replacement.assert_status(201);

        let id = String::deserialize(&replacement.json()["id"])?;

        assert_ne!(retired, id);

        app.assert_database_missing("users", json!({"id": retired})).await;

        let expiry = db::table("invitations")
            .filter(db::col("inviter_id").eq(next_inviter.auth_id()))
            .value::<laravel::time::Timestamp>("expires_at")
            .await?;

        assert_eq!(expiry, Some(now.clone().plus(48.hours()).timestamp()));

        let unknown = app
            .post("/api/invitations/accept")
            .json(json!({"token": "unknown", "password": PASSWORD}))
            .await;

        unknown.assert_unprocessable().assert_invalid(&["token"]);

        app.post("/api/invitations/accept")
            .json(json!({"token": old_code, "password": PASSWORD}))
            .await
            .assert_unprocessable()
            .assert_exact_json(unknown.json());

        let new_claim = claim_due(&claim)
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected a due invitation"))?;

        let new_code = crypt::decrypt_string(&new_claim.delivery.encrypted_code)?;

        assert_ne!(old_code, new_code);

        if cancel {
            assert_eq!(old_claim.lease_until, new_claim.lease_until);
        }

        let sent = old_claim.send().await?;

        db::transaction(async |tx| acknowledge.execute(tx, sent).await).await?;

        app.assert_database_has(
            "invitations",
            json!({"user_id": id, "encrypted_code": new_claim.delivery.encrypted_code}),
        )
        .await;

        app.post("/api/invitations/accept")
            .json(json!({"token": new_code, "password": PASSWORD}))
            .await
            .assert_no_content();

        app.delete(format!("/api/invitations/{id}"))
            .acting_as(&next_inviter)
            .await
            .assert_not_found();

        app.travel(49.hours());

        app.post("/api/invitations")
            .acting_as(&first_inviter)
            .json(body)
            .await
            .assert_unprocessable()
            .assert_invalid(&["email"]);

        app.assert_database_has("users", json!({"id": id})).await;
        app.assert_database_missing("user_roles", json!({"user_id": id})).await;

        Ok(())
    }
}
