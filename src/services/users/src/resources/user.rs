use serde::Serialize;

use crate::{User, UserData};

/// The account details visible to signed-in users in the directory.
#[derive(Debug, Serialize)]
pub struct UserResource {
    id: i64,
    name: String,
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
