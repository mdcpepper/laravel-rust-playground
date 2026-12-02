use serde::Serialize;

use crate::User;

/// The account details visible to signed-in users in the directory.
#[derive(Debug, Serialize)]
pub struct UserResource {
    id: i64,
    name: String,
    email: String,
}

impl From<User> for UserResource {
    fn from(user: User) -> Self {
        Self {
            id: user.id,
            name: user.name,
            email: user.email,
        }
    }
}
