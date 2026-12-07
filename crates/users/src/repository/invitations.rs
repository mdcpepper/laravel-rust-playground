//! Storage for user invitation acceptance and delivery.

#![cfg_attr(
    test,
    expect(clippy::unused_async_trait_impl, reason = "Mockall generates ready futures")
)]

use laravel::{
    db::{self, AnyTransaction},
    hash::PasswordHash,
    str::Ulid,
    time::{Timestamp, ToSpan},
};

use sqlx::types::{Json, time::PrimitiveDateTime};

use kernel::database::postgres_transaction;
use roles::{InvitationGrantPermit, InvitationRoles, Permit};

use crate::{
    CancelInvitation, InviteUsers, ResendInvitation,
    invitations::{Delivery, invalid_token},
};

use super::{database::timestamp, reservations::PendingInvitation};

/// One leased message, identified for acknowledgement by its code digest and lease deadline.
#[derive(Debug)]
pub struct ClaimedDelivery {
    /// The sealed invitation to send.
    delivery: Delivery,

    /// Deadline returned by the committed claim.
    lease_until: PrimitiveDateTime,
}

impl ClaimedDelivery {
    /// Sends the message before acknowledging this exact claim.
    ///
    /// # Errors
    ///
    /// Returns the send or acknowledgement error. A live invitation can be reclaimed after its lease expires.
    pub(crate) async fn deliver(self, invitations: &impl InvitationRepository) -> laravel::Result<()> {
        self.delivery.send().await?;

        invitations.mark_delivered(self).await
    }
}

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
        roles: Option<InvitationRoles>,
        now: Timestamp,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Locks and releases a live pending reservation owned by the approved actor.
    ///
    /// # Errors
    ///
    /// Returns 403 for another owner, 404 for a retired reservation, or a storage error.
    fn cancel(
        &self,
        tx: &mut AnyTransaction<'_>,
        permit: &Permit<CancelInvitation>,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Checks the owner's live authority and rotates the code and delivery atomically.
    ///
    /// # Errors
    ///
    /// Returns authorization, expiry, policy, input, throttle or storage errors.
    fn resend(
        &self,
        tx: &mut AnyTransaction<'_>,
        permit: &Permit<ResendInvitation>,
        input: laravel::Result<()>,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Locks the live invitation and its recipient. Rechecks invitation and grant authority,
    /// applies the approved assignments, then activates the account and consumes the code.
    ///
    /// # Errors
    ///
    /// Returns a generic token error for an unusable invitation or a storage error.
    fn accept(
        &self,
        tx: &mut AnyTransaction<'_>,
        token_hash: &[u8],
        password: &PasswordHash,
    ) -> impl Future<Output = laravel::Result<()>> + Send;

    /// Leases one due invitation for five minutes, skipping locked rows and rechecking expiry under lock.
    /// Commits before sending so no row lock is held during mail delivery.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the lease cannot be acquired or decoded.
    fn claim(&self) -> impl Future<Output = laravel::Result<Option<ClaimedDelivery>>> + Send;

    /// Clears the encrypted code and delivery time only if the digest and
    /// lease still match. A stale acknowledgement leaves a newer lease alone.
    /// The digest remains available for acceptance.
    ///
    /// # Errors
    ///
    /// Returns a storage error if acknowledgement fails.
    fn mark_delivered(&self, claim: ClaimedDelivery) -> impl Future<Output = laravel::Result<()>> + Send;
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
        roles: Option<InvitationRoles>,
        now: Timestamp,
    ) -> laravel::Result<()> {
        let tx = postgres_transaction(tx)?;

        sqlx::query_file!(
            "database/queries/create_invitation.sql",
            id.to_string(),
            inviter_id.to_string(),
            &delivery.email,
            &delivery.token_hash,
            timestamp(delivery.expires_at)?,
            &delivery.encrypted_code,
            timestamp(now)?,
            roles.map(Json) as _
        )
        .execute(&mut *tx.native().await?)
        .await?;

        Ok(())
    }

    async fn cancel<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        permit: &Permit<CancelInvitation>,
    ) -> laravel::Result<()> {
        PendingInvitation::cancel_owned(tx, permit).await
    }

    async fn resend<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        permit: &Permit<ResendInvitation>,
        input: laravel::Result<()>,
    ) -> laravel::Result<()> {
        let invitation = PendingInvitation::authorize_resend(tx, permit).await?;
        input?;
        invitation.rotate().await
    }

    async fn accept<'conn>(
        &self,
        tx: &mut AnyTransaction<'conn>,
        token_hash: &[u8],
        password: &PasswordHash,
    ) -> laravel::Result<()> {
        let user_id = sqlx::query_file_scalar!(
            "database/queries/lock_invited_account.sql",
            token_hash,
            timestamp(laravel::now().timestamp())?
        )
        .fetch_optional(&mut *postgres_transaction(tx)?.native().await?)
        .await?
        .ok_or_else(invalid_token)?;

        let grants = InvitationGrantPermit::lock(tx, token_hash, InviteUsers::PERMISSION)
            .await?
            .ok_or_else(invalid_token)?;

        grants.assign().await?;

        let activated = sqlx::query_file!(
            "database/queries/accept_invitation.sql",
            token_hash,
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

    async fn claim(&self) -> laravel::Result<Option<ClaimedDelivery>> {
        loop {
            let mut tx = db::begin().await?;

            let now = laravel::now().timestamp();

            let claimed = sqlx::query_file!(
                "database/queries/claim_invitation.sql",
                timestamp(now.checked_add(5.minutes())?)?,
                timestamp(now)?,
            )
            .fetch_optional(&mut *postgres_transaction(&mut tx)?.native().await?)
            .await?;

            let Some(row) = claimed else {
                sqlx::query_file!("database/queries/prune_resend_limits.sql")
                    .execute(&mut *postgres_transaction(&mut tx)?.native().await?)
                    .await?;
                tx.commit().await?;
                return Ok(None);
            };

            // The lease update can wait on PostgreSQL past either deadline.
            let locked_at = timestamp(laravel::now().timestamp())?;

            if row.expires_at <= locked_at || row.lease_until <= locked_at {
                tx.rollback().await?;
                continue;
            }

            tx.commit().await?;

            let delivery = Delivery {
                token_hash: row.token_hash,
                email: row.email,
                encrypted_code: row.encrypted_code,
                expires_at: Timestamp::from_nanosecond(row.expires_at.assume_utc().unix_timestamp_nanos())?,
            };

            return Ok(Some(ClaimedDelivery {
                delivery,
                lease_until: row.lease_until,
            }));
        }
    }

    async fn mark_delivered(&self, claim: ClaimedDelivery) -> laravel::Result<()> {
        db::transaction(async |tx| {
            let tx = postgres_transaction(tx)?;

            sqlx::query_file!(
                "database/queries/mark_invitation_delivered.sql",
                &claim.delivery.token_hash,
                claim.lease_until
            )
            .execute(&mut *tx.native().await?)
            .await?;

            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use laravel::{crypt, db, testing::prelude::*};
    use serde::Deserialize;

    use crate::{
        InviteUsers, User, UserFactory,
        testing::{assign_reader, users_app},
    };

    use super::{DatabaseInvitationRepository, InvitationRepository};

    /// Even a valid code digest cannot open the role writer outside the validated activation transaction.
    #[laravel::test(app = users_app)]
    async fn a_pending_code_alone_cannot_authorize_an_assignment(app: Application) -> laravel::Result<()> {
        let inviter = User::factory().create().await?;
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
            let grant = roles::InvitationGrantPermit::lock(tx, &digest, InviteUsers::PERMISSION).await?;
            assert!(grant.is_none(), "a pending account has no activation permit");
            Ok(())
        })
        .await?;
        app.assert_database_count("user_roles", 1).await;
        Ok(())
    }

    /// An acknowledgement for an in-flight code cannot clear a resend, even with identical lease times.
    #[laravel::test(app = users_app)]
    async fn an_old_acknowledgement_cannot_clear_a_resent_code(app: Application) -> laravel::Result<()> {
        app.freeze_second();

        let owner = User::factory().create().await?;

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

        let id = String::deserialize(&issued.json()["id"])?;

        let queue = DatabaseInvitationRepository;

        let old = queue
            .claim()
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected the original delivery"))?;

        app.post(format!("/api/invitations/{id}/resend"))
            .acting_as(&owner)
            .await
            .assert_status(202);

        let new = queue
            .claim()
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected the replacement delivery"))?;

        assert_eq!(old.lease_until, new.lease_until);

        let old_code = crypt::decrypt_string(&old.delivery.encrypted_code)?;

        queue.mark_delivered(old).await?;

        app.assert_database_has(
            "invitations",
            json!({"user_id":id, "encrypted_code":new.delivery.encrypted_code}),
        )
        .await;

        app.post("/api/invitations/accept")
            .json(json!({"token":old_code, "password":UserFactory::PASSWORD}))
            .await
            .assert_unprocessable()
            .assert_invalid(&["token"]);

        queue.mark_delivered(new).await?;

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

        let first_inviter = User::factory().create().await?;
        let next_inviter = User::factory().create().await?;

        assign_reader(&first_inviter).await?;
        assign_reader(&next_inviter).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        let body = json!({"name": "Invitee", "email": "invitee@example.test"});
        let first = app.post("/api/invitations").acting_as(&first_inviter).json(&body).await;

        first.assert_status(201);

        let retired = String::deserialize(&first.json()["id"])?;

        let queue = DatabaseInvitationRepository;

        let old_claim = queue
            .claim()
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

        assert!(queue.claim().await?.is_none());

        let replacement = app.post("/api/invitations").acting_as(&next_inviter).json(&body).await;

        replacement.assert_status(201);

        let id = String::deserialize(&replacement.json()["id"])?;

        assert_ne!(retired, id);

        app.assert_database_missing("users", json!({"id": retired})).await;

        let expiry = db::table("invitations")
            .filter(db::col("inviter_id").eq(next_inviter.id))
            .value::<laravel::time::Timestamp>("expires_at")
            .await?;

        assert_eq!(expiry, Some(now.clone().plus(48.hours()).timestamp()));

        let unknown = app
            .post("/api/invitations/accept")
            .json(json!({"token": "unknown", "password": UserFactory::PASSWORD}))
            .await;

        unknown.assert_unprocessable().assert_invalid(&["token"]);

        app.post("/api/invitations/accept")
            .json(json!({"token": old_code, "password": UserFactory::PASSWORD}))
            .await
            .assert_unprocessable()
            .assert_exact_json(unknown.json());

        let new_claim = queue
            .claim()
            .await?
            .ok_or_else(|| laravel::Error::msg("Expected a due invitation"))?;

        let new_code = crypt::decrypt_string(&new_claim.delivery.encrypted_code)?;

        assert_ne!(old_code, new_code);

        if cancel {
            assert_eq!(old_claim.lease_until, new_claim.lease_until);
        }

        queue.mark_delivered(old_claim).await?;

        app.assert_database_has(
            "invitations",
            json!({"user_id": id, "encrypted_code": new_claim.delivery.encrypted_code}),
        )
        .await;

        app.post("/api/invitations/accept")
            .json(json!({"token": new_code, "password": UserFactory::PASSWORD}))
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
