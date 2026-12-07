//! Single-use invitation codes and scheduled email delivery.

mod acceptance;
mod delivery;

use std::future;

pub use crate::actions::{InviteUsers, InviteWithRoles};
pub(crate) use acceptance::InvitationAcceptance;
pub(crate) use delivery::Delivery;

use laravel::{db, routing::Params, str::Ulid, validation::InvalidInput};
use sha2::{Digest, Sha256};

use roles::{Policy, UserPermissions};

use crate::{
    actions::{AcknowledgeInvitationDeliveryAction, ClaimInvitationDeliveryAction},
    repository::{ClaimedDelivery, DatabaseInvitationRepository, DeliveryClaim, InvitationRepository},
};

/// Authorizes a request to withdraw a particular pending invitation.
///
/// Suppose Alice and Ben can both invite users. Alice sends an invitation.
/// When Ben asks to cancel it, the request policy checks his `users.invite`
/// permission and pairs **Ben's account ID** from the session with the
/// **invitation ID** from the URL. Ben can pass this check. The cancellation
/// action still checks whether that invitation belongs to him.
///
/// A handler passes those two facts to the action in the permit.
/// There is no second invitation ID for the caller to accidentally change.
///
/// ```no_run
/// use laravel::{container::Inject, db};
/// use roles::Authorized;
/// use users::{CancelInvitation, CancelInvitationAction, User};
///
/// async fn cancel(
///     inviter: Authorized<User, CancelInvitation>,
///     cancel: Inject<CancelInvitationAction>,
/// ) -> laravel::Result<()> {
///     db::transaction(async |tx| cancel.execute(inviter.permit(), tx).await).await
/// }
/// ```
///
/// Inside the transaction, the action locks one of Ben's role assignments
/// and the entry that gives that role `users.invite`. It then locks the
/// pending invitation and checks its original sender. Because Alice sent
/// this one, Ben gets `403` and the invitation stays pending. If Alice makes
/// the request while the invitation is live and she still holds the grant,
/// the database writer can release it. That writer holds the checked
/// transaction and invitation ID, so its final `cancel()` takes no arguments.
///
/// [Creating an invitation](InviteUsers) uses the same permission key, but its permit
/// carries only the inviter's ID. Rust rejects an attempt to pass that
/// permit to the cancellation action. Both the successful call above and
/// the type error below are checked by `cargo test --doc -p users`.
///
/// ```compile_fail,E0308
/// # use roles::Permit;
/// # use laravel::db::AnyTransaction;
/// # use users::{CancelInvitationAction, InviteUsers};
/// async fn cancel(action: &CancelInvitationAction, permit: &Permit<InviteUsers>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
///     action.execute(permit, tx).await
/// }
/// ```
#[derive(Debug)]
pub struct CancelInvitation;

/// Authorizes rotating a pending invitation's code for its original inviter.
///
/// Locking the request permission is one step. The resend action also locks the
/// invitation, checks its owner and rechecks any role powers approved at issue.
/// Only the resulting transaction-bound invitation can rotate the code.
///
/// ```compile_fail,E0599
/// # use roles::WritePermit;
/// # use users::ResendInvitation;
/// async fn rotate(permit: WritePermit<'_, '_, '_, ResendInvitation>) -> laravel::Result<()> {
///     permit.rotate().await
/// }
/// ```
///
/// A cancellation permit cannot authorize a resend.
///
/// ```compile_fail,E0308
/// # use laravel::db::AnyTransaction;
/// # use users::{CancelInvitation, ResendInvitationAction};
/// # use roles::Permit;
/// async fn resend(action: &ResendInvitationAction, cancel: &Permit<CancelInvitation>, tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
///     action.execute(cancel, tx, Ok(())).await
/// }
/// ```
#[derive(Debug)]
pub struct ResendInvitation;

/// Authenticated inviter and pending account identified by the URL.
#[derive(Debug)]
pub struct OwnedInvitation {
    /// Account whose current invitation authority must be locked.
    pub(crate) inviter_id: Ulid,

    /// Pending account named by the route.
    pub(crate) invitation_id: Ulid,
}

impl Policy for CancelInvitation {
    type Requires = InviteUsers;

    type Input = laravel::Result<Params<String>>;
    type Target = OwnedInvitation;

    fn authorize_target(
        actor: &UserPermissions,
        input: Self::Input,
    ) -> impl Future<Output = laravel::Result<Self::Target>> + Send {
        future::ready(OwnedInvitation::from_route(actor, input))
    }
}

impl Policy for ResendInvitation {
    type Requires = InviteUsers;
    type Input = laravel::Result<Params<String>>;
    type Target = OwnedInvitation;

    fn authorize_target(
        actor: &UserPermissions,
        input: Self::Input,
    ) -> impl Future<Output = laravel::Result<Self::Target>> + Send {
        future::ready(OwnedInvitation::from_route(actor, input))
    }
}

impl OwnedInvitation {
    /// Binds the authenticated account to the pending account named by the route.
    ///
    /// # Errors
    ///
    /// Propagates route extraction errors and returns 404 for an invalid invitation ID.
    fn from_route(actor: &UserPermissions, input: laravel::Result<Params<String>>) -> laravel::Result<Self> {
        let Params(id) = input?;

        Ok(Self {
            inviter_id: actor.id(),
            invitation_id: kernel::parse_ulid(&id).map_err(|_invalid_ulid| laravel::abort(404))?,
        })
    }
}

/// Error shared by all unusable invitation codes.
pub(crate) fn invalid_token() -> laravel::Error {
    InvalidInput::new()
        .with("token", "This invitation code is invalid or expired.")
        .into()
}

/// Digest used to identify an issued code without storing its plaintext.
pub(crate) fn token_hash(code: &str) -> Vec<u8> {
    Sha256::digest(code.as_bytes()).to_vec()
}

/// Sends a batch of up to 100 invitation emails queued in PostgreSQL.
///
/// Each send starts with a committed five-minute lease. An unacknowledged
/// delivery becomes eligible again when the lease ends, even after a restart.
/// A retry can send the same code twice if the mailer accepted the first
/// message but the acknowledgement was lost.
///
/// The worker consumes a claim to send it. Only a successful send yields the
/// receipt consumed by acknowledgement. Other crates run the worker through
/// this function. They cannot obtain the acknowledgement action directly.
///
/// ```compile_fail,E0603
/// use users::actions::AcknowledgeInvitationDeliveryAction;
/// ```
///
/// When the queue has no due deliveries, the worker removes expired per-address resend limits.
/// Retries keep the original 48-hour expiry. Expired invitations are skipped.
/// Delivery requires the application key to decrypt the code. A `log` mailer,
/// even in a failover chain, leaves the delivery pending and returns an error.
///
/// # Errors
///
/// Returns an error immediately if action resolution or a claim fails.
/// Otherwise reports the first send or acknowledgement error after the batch.
pub async fn deliver_pending() -> laravel::Result<()> {
    deliver_batch::<DatabaseInvitationRepository>().await
}

/// Commits each lease before sending and acknowledges only successful sends.
///
/// # Errors
///
/// Stops immediately on a claim failure. Other failures are reported after the batch.
async fn deliver_batch<I: InvitationRepository>() -> laravel::Result<()> {
    let claim = laravel::resolve::<ClaimInvitationDeliveryAction<I>>().await?;
    let acknowledge = laravel::resolve::<AcknowledgeInvitationDeliveryAction<I>>().await?;

    let mut first_error = None;

    for _ in 0..100 {
        let Some(message) = claim_due(&claim).await? else { break };

        let result = match message.send().await {
            Ok(sent) => db::transaction(async |tx| acknowledge.execute(tx, sent).await).await,
            Err(error) => Err(error),
        };

        if let Err(error) = result {
            first_error.get_or_insert(error);
        }
    }

    first_error.map_or(Ok(()), Err)
}

/// Commits a live claim or rolls back a lease that expired while waiting for a lock.
///
/// # Errors
///
/// Propagates claim and transaction errors.
pub(crate) async fn claim_due<I: InvitationRepository>(
    claim: &ClaimInvitationDeliveryAction<I>,
) -> laravel::Result<Option<ClaimedDelivery>> {
    loop {
        let mut tx = db::begin().await?;

        match claim.execute(&mut tx).await? {
            DeliveryClaim::Claimed(message) => {
                tx.commit().await?;

                return Ok(Some(message));
            }
            DeliveryClaim::Empty => {
                tx.commit().await?;

                return Ok(None);
            }
            DeliveryClaim::Retry => tx.rollback().await?,
        }
    }
}

#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, testing::prelude::*};

    use crate::{
        IssueInvitationAction, User,
        actions::{AcknowledgeInvitationDeliveryAction, ClaimInvitationDeliveryAction},
        repository::MockInvitationRepository,
        testing::{assign_reader, users_app, with_actor},
    };

    use super::InviteUsers;

    /// Directory access alone cannot authorize an invitation, even before field validation.
    #[laravel::test(app = users_app)]
    async fn directory_readers_cannot_issue_invitation_permits(app: Application) -> laravel::Result<()> {
        let reader = User::factory().create().await?;

        assign_reader(&reader).await?;

        with_actor(&app, &reader, async move |_app, actor| {
            let result = actor.permit::<InviteUsers>(()).await;

            assert_eq!(result.err().map(|error| error.status()), Some(StatusCode::FORBIDDEN));

            Ok(())
        })
        .await
    }

    /// Direct action callers must supply a valid name and email before storage or delivery is created.
    #[laravel::test(app = users_app)]
    async fn the_invitation_action_rejects_invalid_account_details(app: Application) -> laravel::Result<()> {
        let inviter = User::factory().create().await?;

        assign_reader(&inviter).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        with_actor(&app, &inviter, async move |app, actor| {
            let permit = actor.permit::<InviteUsers>(()).await?;
            let issue = app.resolve::<IssueInvitationAction>().await;

            for (name, email) in [("   ", "recipient@example.test"), ("Recipient", "invalid email")] {
                let result =
                    db::transaction(async |tx| issue.execute(&permit, tx, Ok((name.into(), email.into()))).await).await;

                assert_eq!(
                    result.err().map(|error| error.status()),
                    Some(StatusCode::UNPROCESSABLE_ENTITY)
                );
            }

            app.assert_database_count("users", 1).await;
            app.assert_database_empty("invitations").await;

            Ok(())
        })
        .await
    }

    /// Revoking the creator's permission after permit issuance stops all creation writes.
    #[laravel::test(app = users_app)]
    async fn a_revoked_invitation_permit_cannot_create_an_account(app: Application) -> laravel::Result<()> {
        let creator = User::factory().create().await?;

        assign_reader(&creator).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        with_actor(&app, &creator, async move |app, actor| {
            let permit = actor.permit::<InviteUsers>(()).await?;

            db::table("role_permissions")
                .filter(db::col("role").eq("reader"))
                .filter(db::col("permission").eq(InviteUsers::PERMISSION.key()))
                .delete()
                .await?;

            let issue = app.resolve::<IssueInvitationAction>().await;

            let result = db::transaction(async |tx| {
                issue
                    .execute(&permit, tx, Ok(("Invitee".into(), "invitee@example.test".into())))
                    .await
            })
            .await;

            assert_eq!(result.err().map(|error| error.status()), Some(StatusCode::FORBIDDEN));

            app.assert_database_count("users", 1).await;
            app.assert_database_count("user_roles", 1).await;
            app.assert_database_count("invitations", 0).await;

            Ok(())
        })
        .await
    }

    /// A delivery batch reports a failed lease without acknowledging a delivery.
    #[laravel::test(app = crate::testing::mock_invitations_app)]
    async fn invitation_delivery_propagates_a_lease_error(app: Application) {
        let failure = "Invitation lease unavailable";

        let mut invitations = MockInvitationRepository::new();

        invitations
            .expect_claim()
            .once()
            .return_once(move |_| Err(laravel::Error::msg(failure)));

        app.swap(ClaimInvitationDeliveryAction { invitations });

        let mut invitations = MockInvitationRepository::new();

        invitations.expect_mark_delivered().never();

        app.swap(AcknowledgeInvitationDeliveryAction { invitations });

        let result = super::deliver_batch::<MockInvitationRepository>().await;

        assert_eq!(result.err().map(|e| e.to_string()).as_deref(), Some(failure));
    }
}
