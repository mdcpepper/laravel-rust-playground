//! Role catalog, assignment and permission lookup actions.

mod bootstrap_role;
mod create_role;
mod edit_role;
mod grant_role;
mod list_grantable_roles;
mod list_roles;
mod resolve_permissions;
mod revoke_role;

pub(crate) use bootstrap_role::{BootstrapRoleAction, BootstrapRoleRequest};
pub(crate) use create_role::CreateRoleAction;
pub(crate) use edit_role::EditRoleAction;
pub use grant_role::GrantRoleAction;
pub(crate) use list_grantable_roles::{ListGrantableRoles, ListGrantableRolesAction};
pub(crate) use list_roles::ListRolesAction;
pub use resolve_permissions::ResolvePermissionsAction;
pub use revoke_role::RevokeRoleAction;
