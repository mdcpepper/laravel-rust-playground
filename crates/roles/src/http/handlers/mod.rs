//! Permission discovery, role management and individual role assignments.

mod grant;
mod grantable_roles;
mod permissions;
mod revocation;
mod roles;

pub(crate) use grant::RoleGrants;
pub(crate) use grantable_roles::GrantableRoles;
pub(crate) use permissions::Permissions;
pub(crate) use revocation::RoleAssignments;
pub(crate) use roles::Roles;

/// `OpenAPI` operations and wire schemas contributed by the roles package.
#[derive(Debug, utoipa::OpenApi)]
#[openapi(paths(
    roles::operations::index,
    roles::operations::store,
    roles::operations::update,
    roles::operations::update_grantable,
    permissions::operations::index,
    grantable_roles::operations::index,
    grant::operations::store,
    revocation::operations::destroy,
))]
pub struct RolesApi;
