//! JSON fields shared by user listing, registration and invitation creation.

use laravel::str::Ulid;
use roles::RoleKey;
use serde::Serialize;

use crate::{User, UserData};

/// Public account details, also flattened into both creation responses.
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub(crate) struct UserResource {
    /// The account's ULID.
    id: Ulid,

    /// The display name.
    name: String,

    /// The stored email address.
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
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub(crate) struct CreatedAccount {
    /// The new account's identity.
    #[serde(flatten)]
    pub(crate) user: UserResource,

    /// Always empty on public registration.
    pub(crate) roles: Vec<RoleKey>,
}

/// Public account details returned after creating an invitation.
#[derive(utoipa::ToSchema, Debug, Serialize)]
pub(crate) struct CreatedInvitation {
    /// Identity of the pending account and its invitation.
    #[serde(flatten)]
    pub(crate) user: UserResource,

    /// Approved role keys staged for acceptance, in lexical order.
    pub(crate) requested_roles: Vec<RoleKey>,
}
