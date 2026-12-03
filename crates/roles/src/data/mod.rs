//! Account roles and role assignment data.

mod role;
mod role_grant;

pub use role::{Permission, Role, RolePolicy};
pub use role_grant::{GrantRoles, RoleGrantData};
