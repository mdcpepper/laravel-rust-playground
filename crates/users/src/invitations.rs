//! Single-use invitation codes and scheduled email delivery.

mod acceptance;
mod delivery;
mod issue;

use std::future;

pub(crate) use acceptance::InvitationAcceptance;
pub(crate) use delivery::Delivery;
pub(crate) use issue::InvitationIssue;

use laravel::{routing::Params, str::Ulid, validation::InvalidInput};
use roles::{Permission, Policy, UserPermissions};
use sha2::{Digest, Sha256};

use crate::UsersService;

/// Authorizes an authenticated account to invite a new user.
///
/// The policy takes `()` because the invitee has no account yet. It checks
/// `users.invite` and retains the signed-in inviter's ID. Supply the name
/// and email to the service, which validates them under the inviter's grant.
///
/// ```no_run
/// use roles::ActingUser;
/// use users::{InviteUsers, User, UserData, UserEmail, UserName, UsersService};
///
/// async fn invite(
///     actor: &ActingUser<User>,
///     users: &UsersService,
///     name: UserName,
///     email: UserEmail,
/// ) -> laravel::Result<UserData> {
///     let permit = actor.permit::<InviteUsers>(()).await?;
///     users.invite(&permit, name, email).await
/// }
/// ```
///
/// A handler taking `Authorized<User, InviteUsers>` can pass its borrowed
/// `permit()` directly. On acceptance the service uses the stored inviter
/// ID to check and lock the inviter's current grant again.
#[derive(Debug)]
pub struct InviteUsers;

impl InviteUsers {
    /// The original inviter must hold this permission at issue and again at acceptance.
    pub const PERMISSION: Permission = <Self as Policy>::PERMISSION;
}

impl Policy for InviteUsers {
    const PERMISSION: Permission = Permission::new("users.invite");

    type Input = ();
    type Target = Ulid;

    fn authorize_target(actor: &UserPermissions, (): ()) -> impl Future<Output = laravel::Result<Ulid>> + Send {
        future::ready(Ok(actor.id()))
    }
}

/// Authorizes a request to withdraw a particular pending invitation.
///
/// Suppose Alice and Ben can both invite users. Alice sends an invitation.
/// When Ben asks to cancel it, the request policy checks his `users.invite`
/// permission and pairs **Ben's account ID** from the session with the
/// **invitation ID** from the URL. Ben can pass this check. The service
/// still has to decide whether that invitation belongs to him.
///
/// A handler can pass those two facts to the service in one argument.
/// There is no second invitation ID for the caller to accidentally change.
///
/// ```no_run
/// use roles::Authorized;
/// use users::{CancelInvitation, User, UsersService};
///
/// async fn cancel(
///     inviter: Authorized<User, CancelInvitation>,
///     users: &UsersService,
/// ) -> laravel::Result<()> {
///     users.cancel_invitation(inviter.permit()).await
/// }
/// ```
///
/// Inside the transaction, the service locks one of Ben's role assignments
/// and the entry that gives that role `users.invite`. It then locks the
/// pending invitation and checks its original sender. Because Alice sent
/// this one, Ben gets `403` and the invitation stays pending. If Alice makes
/// the request while the invitation is live and she still holds the grant,
/// the database writer can release it. That writer holds the checked
/// transaction and invitation ID, so its final `cancel()` takes no arguments.
///
/// [Creating an invitation](InviteUsers) uses the same permission key, but its permit
/// carries only the inviter's ID. Rust rejects an attempt to pass that
/// permit to the cancellation service. Both the successful call above and
/// the type error below are checked by `cargo test --doc -p users`.
///
/// ```compile_fail,E0308
/// # use roles::Permit;
/// # use users::{InviteUsers, UsersService};
/// async fn cancel(service: &UsersService, permit: &Permit<InviteUsers>) -> laravel::Result<()> {
///     service.cancel_invitation(permit).await
/// }
/// ```
#[derive(Debug)]
pub struct CancelInvitation;

/// Authorizes rotating a pending invitation's code for its original inviter.
///
/// A cancellation permit cannot authorize a resend.
///
/// ```compile_fail,E0308
/// # use users::{CancelInvitation, UsersService};
/// # use roles::Permit;
/// async fn resend(service: &UsersService, cancel: &Permit<CancelInvitation>) -> laravel::Result<()> {
///     service.resend_invitation(cancel, Ok(())).await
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
    const PERMISSION: Permission = InviteUsers::PERMISSION;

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
    const PERMISSION: Permission = InviteUsers::PERMISSION;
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
/// When the queue has no due deliveries, the worker removes expired per-address resend limits.
/// Retries keep the original 48-hour expiry. Expired invitations are skipped.
/// Delivery requires the application key to decrypt the code. A `log` mailer,
/// even in a failover chain, leaves the delivery pending and returns an error.
///
/// # Errors
///
/// Returns an error immediately if service resolution or a claim fails.
/// Otherwise reports the first send or acknowledgement error after the batch.
pub async fn deliver_pending() -> laravel::Result<()> {
    laravel::resolve::<UsersService>()
        .await?
        .deliver_pending_invitations()
        .await
}

#[cfg(test)]
mod tests {
    use laravel::{db, http::StatusCode, testing::prelude::*};

    use crate::{
        User, UsersService,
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

    /// Direct service callers must supply a valid name and email before storage or delivery is created.
    #[laravel::test(app = users_app)]
    async fn the_invitation_service_rejects_invalid_account_details(app: Application) -> laravel::Result<()> {
        let inviter = User::factory().create().await?;

        assign_reader(&inviter).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        with_actor(&app, &inviter, async move |app, actor| {
            let permit = actor.permit::<InviteUsers>(()).await?;
            let accounts = app.resolve::<UsersService>().await;

            for (name, email) in [("   ", "recipient@example.test"), ("Recipient", "invalid email")] {
                let result = accounts.invite(&permit, name.into(), email.into()).await;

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

            let result = app
                .resolve::<UsersService>()
                .await
                .invite(&permit, "Invitee".into(), "invitee@example.test".into())
                .await;

            assert_eq!(result.err().map(|error| error.status()), Some(StatusCode::FORBIDDEN));

            app.assert_database_count("users", 1).await;
            app.assert_database_count("user_roles", 1).await;
            app.assert_database_count("invitations", 0).await;

            Ok(())
        })
        .await
    }
}
