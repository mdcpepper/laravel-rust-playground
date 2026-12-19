//! Display names supplied for and read from user accounts.

use serde::Deserialize;

/// The display name on a user account.
#[derive(utoipa::ToSchema, Clone, Debug, PartialEq, Eq, Deserialize, laravel::Newtype)]
#[serde(transparent)]
#[schema(
    max_length = 255,
    description = "Display name. Enter at least one non-whitespace character."
)]
pub struct UserName(String);

impl UserName {
    /// Borrows the display name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for UserName {
    fn from(name: String) -> Self {
        Self(name)
    }
}

impl From<&str> for UserName {
    fn from(name: &str) -> Self {
        Self(name.to_owned())
    }
}

impl From<UserName> for String {
    fn from(name: UserName) -> Self {
        name.0
    }
}
