//! Email addresses read from user records.

/// An email address as stored for a user account.
#[derive(Clone, Debug, PartialEq, Eq)]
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
