//! Account roles and role assignment data.

mod role;
mod role_grant;

pub use role::{CanListUsers, IsManager, IsStaff, Role, RolePolicy};
pub use role_grant::{DifferentRecipient, GrantRolePermit, GrantRoles, RoleGrantData};
