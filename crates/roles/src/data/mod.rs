//! Account roles and role assignment data.

mod permission;
mod role;
mod role_grant;
mod role_revocation;

pub use permission::PermissionCatalog;
pub use role::{EditRole, KeyArray, ManageRoles, RoleKey};
pub(crate) use role::{RoleChanges, RoleDefinition, RolePolicy};
pub use role_grant::{GrantRecipient, GrantRoles, RequestedRole, RoleGrantData};
pub use role_revocation::RevokeRole;

/// Role definitions streamed in ascending key order on the reader's transaction.
pub(crate) type RolesPage<'tx> = kernel::pagination::Page<'tx, RoleDefinition>;
