//! JSON representation of an account's role assignment.

use serde::Serialize;

use crate::{Role, RoleGrantData};

/// The account and role associated by a grant.
#[derive(Debug, Serialize)]
pub struct UserRoleResource {
    /// Account receiving the role.
    user_id: i64,

    /// Role assigned to the account.
    role: Role,
}

impl From<RoleGrantData> for UserRoleResource {
    fn from(grant: RoleGrantData) -> Self {
        Self {
            user_id: grant.user_id,
            role: grant.role,
        }
    }
}
