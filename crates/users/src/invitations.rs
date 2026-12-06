//! Single-use invitation codes and scheduled email delivery.

mod delivery;

pub(crate) use delivery::Delivery;

use laravel::{auth::Authorizable, routing::Params, str::Ulid, validation::InvalidInput};
use roles::{Permission, Policy, RolePolicy, UserPermissions};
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
    pub const PERMISSION: Permission = Permission::new("users.invite");
}

impl Policy for InviteUsers {
    type Input = ();
    type Target = Ulid;

    async fn authorize(actor: &UserPermissions, (): ()) -> laravel::Result<Ulid> {
        actor.authorize(RolePolicy::has_permission, Self::PERMISSION).await?;

        Ok(actor.id())
    }
}

/// Permission to withdraw a particular pending invitation as its original inviter.
/// The service checks ownership under lock before releasing the account.
///
/// A creation permit cannot authorize withdrawal.
///
/// ```compile_fail,E0308
/// # use roles::Permit;
/// # use users::{InviteUsers, UsersService};
/// # async fn cancel(service: &UsersService, permit: &Permit<InviteUsers>) -> laravel::Result<()> {
/// service.cancel_invitation(permit).await
/// # }
/// ```
#[derive(Debug)]
pub struct CancelInvitation {
    /// Account whose current invitation authority must be locked.
    pub(crate) inviter_id: Ulid,

    /// Pending account named by the route.
    pub(crate) invitation_id: Ulid,
}

impl Policy for CancelInvitation {
    type Input = laravel::Result<Params<String>>;
    type Target = Self;

    async fn authorize(actor: &UserPermissions, input: Self::Input) -> laravel::Result<Self> {
        let inviter_id = InviteUsers::authorize(actor, ()).await?;
        let Params(id) = input?;
        let invitation_id = kernel::parse_ulid(&id).map_err(|_invalid_ulid| laravel::abort(404))?;

        Ok(Self {
            inviter_id,
            invitation_id,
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
        testing::{acting_user, assign_reader, users_app},
    };

    use super::InviteUsers;

    /// Direct service callers must supply a valid name and email before storage or delivery is created.
    #[laravel::test(app = users_app)]
    async fn the_invitation_service_rejects_invalid_account_details(app: Application) -> laravel::Result<()> {
        let inviter = User::factory().create().await?;

        assign_reader(&inviter).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        let permit = acting_user(&app, &inviter).await?.permit::<InviteUsers>(()).await?;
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
    }

    /// Revoking the creator's permission after permit issuance stops all creation writes.
    #[laravel::test(app = users_app)]
    async fn a_revoked_invitation_permit_cannot_create_an_account(app: Application) -> laravel::Result<()> {
        let creator = User::factory().create().await?;

        assign_reader(&creator).await?;

        db::table("role_permissions")
            .insert(db::values! { role: "reader", permission: InviteUsers::PERMISSION.key() })
            .await?;

        let permit = acting_user(&app, &creator).await?.permit::<InviteUsers>(()).await?;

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
    }
}
