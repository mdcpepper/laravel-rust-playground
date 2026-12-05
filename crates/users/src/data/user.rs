//! Account details used when creating and listing users.

use laravel::{hash::PasswordHash, str::Ulid};

use crate::User;

use super::{UserEmail, UserName};

/// Details and prepared credential for a new, unverified account.
#[derive(Debug)]
pub struct NewAccount {
    /// The user's display name.
    pub name: UserName,

    /// The address whose uniqueness is checked on insert.
    pub email: UserEmail,

    /// The credential to store for the account.
    pub password: PasswordHash,
}

/// Account details returned on creation and when listing active users.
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
