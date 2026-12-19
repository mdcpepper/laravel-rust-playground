//! JSON fields shared by user listing, registration and invitation creation.

use laravel::str::Ulid;
use serde::Serialize;

use roles::RoleKey;

use crate::UserData;

/// Public account details, also flattened into both creation responses.
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[schema(description = "Use the stable account `id` when assigning or removing roles.")]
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
            id: user.id.into(),
            name: user.name.into(),
            email: user.email.into(),
        }
    }
}

/// Public account details returned after registering a user.
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[schema(
    description = "A newly registered account starts with an empty `roles` array.",
    example = json!({
        "id": "01arz3ndektsv4rrffq69g5fav", "name": "Alex Lee", "email": "alex@example.com", "roles": []
    })
)]
pub(crate) struct CreatedAccount {
    /// The new account's identity.
    #[serde(flatten)]
    pub(crate) user: UserResource,

    /// Always empty on public registration.
    pub(crate) roles: Vec<RoleKey>,
}

/// Public account details returned after creating an invitation.
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[schema(
    description = "Keep `id` to resend or cancel the invitation. The recipient gets the code by email.",
    example = json!({
        "id": "01arz3ndektsv4rrffq69g5fav", "name": "Alex Lee", "email": "alex@example.com",
        "requested_roles": ["auditor"]
    })
)]
pub(crate) struct CreatedInvitation {
    /// Identity of the pending account and its invitation.
    #[serde(flatten)]
    pub(crate) user: UserResource,

    /// Approved role keys staged for acceptance, in lexical order.
    pub(crate) requested_roles: Vec<RoleKey>,
}
