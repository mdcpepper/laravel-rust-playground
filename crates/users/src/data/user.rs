//! Conversion from stored accounts to directory entries.

use laravel::str::Ulid;

use crate::User;

use super::{UserEmail, UserName};

/// The account details returned by the user directory repository.
#[derive(Debug)]
pub struct UserData {
    /// The account's ULID.
    pub id: Ulid,

    /// The user's display name.
    pub name: UserName,

    /// The account's email address.
    pub email: UserEmail,
}

impl From<User> for UserData {
    fn from(user: User) -> Self {
        Self {
            id: user.id,
            name: user.name.into(),
            email: user.email.into(),
        }
    }
}
