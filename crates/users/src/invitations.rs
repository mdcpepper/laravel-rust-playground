//! User invitation codes, mail delivery and the scheduled delivery entry point.

use laravel::{
    auth::Authorizable,
    config::mail::{Mail, MailerConfig},
    crypt,
    str::Ulid,
    validation::InvalidInput,
};
use roles::{Permission, Policy, RolePolicy, UserPermissions};
use sha2::{Digest, Sha256};

use crate::{UserEmail, UsersService};

/// Authorizes an authenticated account to invite a new user.
#[derive(Debug)]
pub struct InviteUsers;

impl InviteUsers {
    /// Permission required both to issue an invitation and to activate the invited account.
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

/// The sealed invitation code and its intended recipient.
#[derive(Debug)]
pub(crate) struct Delivery {
    /// Digest identifying exactly one invitation, including during retries.
    pub(crate) token_hash: Vec<u8>,

    /// Address bound to this invitation.
    pub(crate) email: String,

    /// Code sealed with the application key.
    pub(crate) encrypted_code: String,
}

impl Delivery {
    /// Generates a code for the recipient and seals it until delivery.
    ///
    /// # Errors
    ///
    /// Returns an error if the application key cannot encrypt the code.
    pub(crate) fn new(email: &UserEmail) -> laravel::Result<Self> {
        let code = laravel::str::random(48);

        Ok(Self {
            token_hash: token_hash(&code),
            email: email.as_str().to_owned(),
            encrypted_code: crypt::encrypt_string(&code)?,
        })
    }

    /// Opens the sealed payload and sends it to the original recipient.
    ///
    /// # Errors
    ///
    /// Returns an error if the code cannot be decrypted or delivered privately.
    pub(crate) async fn send(&self) -> laravel::Result<()> {
        let config = laravel::config();

        if logs_email(&config.mail, &config.mail.default) {
            return Err(laravel::Error::msg(
                "Account invitations require a mail transport that delivers email.",
            ));
        }

        let code = crypt::decrypt_string(&self.encrypted_code)?;

        let message = laravel::mail::Message::new()
            .subject("Your account invitation")
            .text(format!(
                "Use this invitation code to choose your password within 48 hours of your invitation.\n\n{code}"
            ));

        laravel::mail::to(self.email.as_str()).send(message).await?;

        Ok(())
    }
}

/// Runs one scheduled batch of pending user invitations.
///
/// # Errors
///
/// Returns a service resolution, storage or delivery error.
pub async fn deliver_pending() -> laravel::Result<()> {
    laravel::resolve::<UsersService>()
        .await?
        .deliver_pending_invitations()
        .await
}

/// Failover transports must keep invitation codes out of the application log as well.
fn logs_email(mail: &Mail, name: &str) -> bool {
    match mail.mailers.get(name) {
        Some(MailerConfig::Failover(chain)) => chain.mailers.iter().any(|name| logs_email(mail, name)),
        Some(mailer) => mailer.driver().eq_ignore_ascii_case("log"),
        None => false,
    }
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
