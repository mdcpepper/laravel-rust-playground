//! The result of assigning a role to an account.

use super::Role;

/// The assignment returned after granting a role to an account.
#[derive(Debug)]
pub struct RoleGrantData {
    /// Account receiving the role.
    pub user_id: i64,

    /// The assigned role.
    pub role: Role,

    /// Whether this grant inserted a new assignment.
    pub created: bool,
}
