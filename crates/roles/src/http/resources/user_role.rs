//! JSON representation of an account's role assignment.

use laravel::str::Ulid;
use serde::Serialize;

use crate::{RoleGrantData, RoleKey};

/// The account and role associated by a grant.
#[derive(utoipa::ToSchema, Debug, Serialize)]
#[schema(
    description = "The recipient's account ID and assigned role key.",
    example = json!({"user_id": "01arz3ndektsv4rrffq69g5fav", "role": "auditor"})
)]
pub(crate) struct UserRoleResource {
    /// Account receiving the role.
    user_id: Ulid,

    /// Role assigned to the account.
    role: RoleKey,
}

impl From<RoleGrantData> for UserRoleResource {
    fn from(grant: RoleGrantData) -> Self {
        Self {
            user_id: grant.user_id,
            role: grant.role,
        }
    }
}
