//! Account roles and role assignment data.

mod permission;
mod role;
mod role_grant;
mod role_revocation;

pub use permission::{Permission, PermissionCatalog};
pub use role::{EditRole, KeyArray, ManageRoles, RoleKey, RolePolicy};
pub(crate) use role::{RoleChanges, RoleDefinition};
pub use role_grant::{GrantRecipient, GrantRoles, RequestedRole, RoleGrantData};
pub use role_revocation::RevokeRole;
