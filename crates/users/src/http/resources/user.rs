//! JSON fields returned for each listed user.

use laravel::str::Ulid;
use serde::Serialize;

use crate::{User, UserData};

/// The account details returned for each listed user.
#[derive(Debug, Serialize)]
pub struct UserResource {
    /// Database ID of the listed account.
    id: Ulid,

    /// The listed user's display name.
    name: String,

    /// The listed user's email address.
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
