//! Discovery of the permission keys declared by the installed packages.

use std::future::{Ready, ready};

use laravel::http::Json;

use crate::{ManageRoles, PermissionCatalog, http::authorized::AuthorizedUser};

/// The host's permission catalog, visible to accounts with `roles.manage`.
pub(crate) struct Permissions;

#[api_docs_macros::documented(operations)]
impl Permissions {
    /// List permission keys.
    ///
    /// `GET /api/permissions` returns `200` with a sorted JSON array of permission keys.
    ///
    /// Requires a signed-in account with `roles.manage`. The installed packages
    /// declare which keys can be selected when creating or editing a role.
    /// The workspace application declares these keys.
    ///
    /// ```json
    /// ["roles.grant", "roles.manage", "users.invite", "users.list"]
    /// ```
    ///
    /// # Errors
    ///
    /// The route returns `401` for guests or `403` without permission.
    #[utoipa::path(
        get, path = "/api/permissions", tag = "Roles",
        operation_id = "listPermissions",
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "OK", body = Vec<String>),
            (status = 401, description = "Authentication required"),
            (status = 403, description = "Insufficient permission"),
        )
    )]
    pub(crate) fn index<U, R>(_: AuthorizedUser<U, ManageRoles, R>) -> Ready<Json<Vec<&'static str>>> {
        ready(Json(laravel::config().section::<PermissionCatalog>().keys().collect()))
    }
}
