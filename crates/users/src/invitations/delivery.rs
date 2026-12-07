//! Sealing a private invitation code for queued delivery.

use laravel::{crypt, time::Timestamp};

use crate::UserEmail;

use super::token_hash;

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
}
