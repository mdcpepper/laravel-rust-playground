//! JSON fields exposed for an individual directory entry.

use laravel::str::Ulid;
use serde::Serialize;

use crate::{User, UserData};

/// The account details visible to signed-in users in the directory.
#[derive(Debug, Serialize)]
pub struct UserResource {
    /// Database ID of the listed account.
    id: Ulid,

    /// Display name shown in the directory.
    name: String,

    /// Email address shown in the directory.
    email: String,
}

impl From<UserData> for UserResource {
    fn from(user: UserData) -> Self {
        Self {
            id: user.id,
            name: user.name.into(),
            email: user.email.into(),
        }
    }
}

impl From<User> for UserResource {
    fn from(user: User) -> Self {
        UserData::from(user).into()
    }
}
