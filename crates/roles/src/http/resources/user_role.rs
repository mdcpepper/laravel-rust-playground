//! JSON representation of an account's role assignment.

use laravel::str::Ulid;
use serde::Serialize;

use crate::{RoleGrantData, RoleKey};

/// The account and role associated by a grant.
#[derive(utoipa::ToSchema, Debug, Serialize)]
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
