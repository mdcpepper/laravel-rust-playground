//! Account roles and role assignment data.

mod permission;
mod role;
mod role_grant;
mod role_revocation;

pub use permission::{Permission, PermissionCatalog};
pub use role::{EditRole, KeyArray, ManageRoles, RoleKey, RolePolicy};
pub(crate) use role::{RoleChanges, RoleDefinition};
pub(crate) use role_grant::RequestedRole;
pub use role_grant::{GrantRecipient, GrantRoles, RoleGrantData};
pub use role_revocation::RevokeRole;
