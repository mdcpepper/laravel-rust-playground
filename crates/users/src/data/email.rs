//! Email addresses supplied for and read from user accounts.

use serde::Deserialize;

/// An account email address. Wrapping a string preserves its spelling.
///
/// Account creation trims the address. PostgreSQL enforces uniqueness across
/// active and pending accounts after trimming whitespace and applying Unicode
/// case folding. Sign-in uses the same comparison
/// and preserves the address as stored.
#[derive(utoipa::ToSchema, Clone, Debug, PartialEq, Eq, Deserialize, laravel::Newtype)]
#[serde(transparent)]
#[schema(
    format = Email,
    description = "Sign-in and duplicate checks ignore case and surrounding whitespace. \
        A new account or invitation requires a valid address of up to 254 characters."
)]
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
