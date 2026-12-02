//! Account roles and role assignment data.

mod role;
mod role_grant;

pub(crate) use role::Permission;
pub use role::Role;
pub use role_grant::RoleGrantData;
