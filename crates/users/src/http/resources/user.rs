//! JSON fields returned for each listed user.

use laravel::str::Ulid;
use roles::RoleKey;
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

/// Public account details returned after registering a user.
#[derive(Debug, Serialize)]
pub(crate) struct CreatedAccount {
    /// The new account's identity.
    #[serde(flatten)]
    pub(crate) user: UserResource,

    /// The roles assigned at creation.
    pub(crate) roles: Vec<RoleKey>,
}

/// Public account details returned after creating an invitation.
#[derive(Debug, Serialize)]
pub(crate) struct CreatedInvitation {
    /// Identity of the pending account and its invitation.
    #[serde(flatten)]
    pub(crate) user: UserResource,

    /// Roles requested for activation. This slice supports roleless invitations only.
    pub(crate) requested_roles: [RoleKey; 0],
}
