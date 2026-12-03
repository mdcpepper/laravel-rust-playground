//! Email addresses supplied for and read from user accounts.

use serde::Deserialize;

/// An email address as stored for a user account.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, laravel::Newtype)]
#[serde(transparent)]
pub struct UserEmail(String);

impl UserEmail {
    /// Borrows the address as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for UserEmail {
    fn from(address: String) -> Self {
        Self(address)
    }
}

impl From<&str> for UserEmail {
    fn from(address: &str) -> Self {
        Self(address.to_owned())
    }
}

impl From<UserEmail> for String {
    fn from(email: UserEmail) -> Self {
        email.0
    }
}
