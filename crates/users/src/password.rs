//! Passwords supplied when creating an account or signing in through the session guard.

use std::fmt;

use argon2::{
    Argon2, PasswordHasher, PasswordVerifier,
    password_hash::{PasswordHash as ArgonHash, SaltString, rand_core::OsRng},
};
use laravel::{Newtype, hash::PasswordHash, model::FillValue, validation::InvalidInput};
use serde::Deserialize;
use tokio::task::spawn_blocking;

/// The exact password submitted by the client. Debug output is redacted.
///
/// Registration and invitation acceptance count Unicode scalar values,
/// including whitespace, and require 15–128. Argon2 hashes the complete
/// UTF-8 byte sequence with a fresh salt.
#[derive(Deserialize, Newtype)]
#[serde(transparent)]
pub struct AccountPassword(String);

/// A credential validated and hashed with Argon2 by [`AccountPassword::hash`].
#[derive(Debug)]
pub struct HashedAccountPassword(pub(crate) PasswordHash);

impl fmt::Debug for AccountPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountPassword([redacted])")
    }
}

impl From<&str> for AccountPassword {
    fn from(password: &str) -> Self {
        Self(password.to_owned())
    }
}

impl FillValue<PasswordHash> for AccountPassword {
    /// Produces the salted hash to assign to an account at registration or invitation acceptance.
    ///
    /// # Errors
    ///
    /// Returns a field error for a password outside 15–128 characters, or a hashing error.
    async fn fill(self) -> laravel::Result<PasswordHash> {
        if !(15..=128).contains(&self.0.chars().count()) {
            return Err(InvalidInput::new()
                .with("password", "The password must be between 15 and 128 characters.")
                .into());
        }

        spawn_blocking(move || self.salted_hash()).await?
    }
}

impl AccountPassword {
    /// Prepares a validated credential before starting a registration or acceptance transaction.
    ///
    /// # Errors
    ///
    /// Returns a password field error outside the 15–128 character range, or a hashing error.
    pub async fn hash(self) -> laravel::Result<HashedAccountPassword> {
        FillValue::<PasswordHash>::fill(self).await.map(HashedAccountPassword)
    }

    /// Verifies the candidate on a blocking worker. If the hash is missing
    /// or cannot be parsed, hashes the candidate before returning `false`.
    ///
    /// # Errors
    ///
    /// Returns an error if hashing cannot run.
    pub(crate) async fn matches(self, stored: Option<PasswordHash>) -> laravel::Result<bool> {
        spawn_blocking(move || {
            let Some(hash) = stored.as_ref().and_then(|value| ArgonHash::new(value.as_str()).ok()) else {
                self.salted_hash()?;

                return Ok(false);
            };

            Ok(Argon2::default().verify_password(self.0.as_bytes(), &hash).is_ok())
        })
        .await?
    }

    /// Hashes on the calling blocking worker using an independent salt per write.
    ///
    /// # Errors
    ///
    /// Returns an error if Argon2 cannot generate the hash.
    fn salted_hash(&self) -> laravel::Result<PasswordHash> {
        let salt = SaltString::generate(&mut OsRng);
        let hash = Argon2::default().hash_password(self.0.as_bytes(), &salt)?;

        Ok(PasswordHash::from(hash.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::AccountPassword;

    /// Debug output always hides the submitted password.
    #[test]
    fn password_debug_output_redacts_the_submitted_value() {
        let password = AccountPassword::from("recognizable test password");

        assert_eq!(format!("{password:?}"), "AccountPassword([redacted])");
    }
}
