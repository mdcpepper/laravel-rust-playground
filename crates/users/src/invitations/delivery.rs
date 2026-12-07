//! Sealing and sending a private invitation code.

use super::token_hash;
use crate::UserEmail;
use laravel::{
    config::mail::{Mail, MailerConfig},
    crypt,
    time::Timestamp,
};

/// The sealed invitation code and its intended recipient.
#[derive(Debug)]
pub struct Delivery {
    /// Digest identifying exactly one invitation, including during retries.
    pub(crate) token_hash: Vec<u8>,

    /// Address bound to this invitation.
    pub(crate) email: String,

    /// Original activation deadline stated in every email, including a resend.
    pub(crate) expires_at: Timestamp,

    /// Code sealed with the application key.
    pub(crate) encrypted_code: String,
}

impl Delivery {
    /// Generates a code for the recipient and seals it until delivery.
    ///
    /// # Errors
    ///
    /// Returns an error if the application key cannot encrypt the code.
    pub(crate) fn new(email: &UserEmail, expires_at: Timestamp) -> laravel::Result<Self> {
        let code = laravel::str::random(48);

        Ok(Self {
            token_hash: token_hash(&code),
            email: email.as_str().to_owned(),
            expires_at,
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
                "Use this invitation code to choose your password before {}.\n\n{code}",
                self.expires_at
            ));

        laravel::mail::to(self.email.as_str()).send(message).await?;

        Ok(())
    }
}

/// Failover transports must keep invitation codes out of the application log as well.
fn logs_email(mail: &Mail, name: &str) -> bool {
    match mail.mailers.get(name) {
        Some(MailerConfig::Failover(chain)) => chain.mailers.iter().any(|name| logs_email(mail, name)),
        Some(mailer) => mailer.driver().eq_ignore_ascii_case("log"),
        None => false,
    }
}
