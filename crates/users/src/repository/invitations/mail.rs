//! Private mail transport for committed invitation deliveries.

use laravel::{
    config::mail::{Mail, MailerConfig},
    crypt,
};

use super::{ClaimedDelivery, SentDelivery};

impl ClaimedDelivery {
    /// Consumes the claim and returns its acknowledgement details once the mailer accepts the message.
    ///
    /// # Errors
    ///
    /// Returns the mail error. A live invitation can be reclaimed after its lease expires.
    pub(crate) async fn send(self) -> laravel::Result<SentDelivery> {
        let config = laravel::config();

        if logs_email(&config.mail, &config.mail.default) {
            return Err(laravel::Error::msg(
                "Account invitations require a mail transport that delivers email.",
            ));
        }

        let code = crypt::decrypt_string(&self.delivery.encrypted_code)?;

        let message = laravel::mail::Message::new()
            .subject("Your account invitation")
            .text(format!(
                "Use this invitation code to choose your password before {}.\n\n{code}",
                self.delivery.expires_at
            ));

        laravel::mail::to(self.delivery.email.as_str()).send(message).await?;

        Ok(SentDelivery {
            token_hash: self.delivery.token_hash,
            lease_until: self.lease_until,
        })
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
