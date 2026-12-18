//! Discovery of the permission keys declared by the installed packages.

use std::future::{Ready, ready};

use laravel::http::Json;

use crate::{ManageRoles, PermissionCatalog, permit::AuthorizedUser};

/// The host's permission catalog, visible to accounts with `roles.manage`.
pub(crate) struct Permissions;

#[api_docs_macros::documented(operations)]
impl Permissions {
    /// List permission keys.
    ///
    /// `GET /api/permissions` returns `200` with a sorted JSON array of permission keys.
    ///
    /// Requires `roles.manage` on the account and, for bearer requests, in the token's scopes.
    /// The catalog lists all keys available when creating or editing a role.
    /// It includes keys the caller cannot exercise with their own roles or token.
    /// The workspace application declares these keys.
    ///
    /// ```json
    /// ["roles.grant", "roles.manage", "users.invite", "users.list"]
    /// ```
    ///
    /// # Errors
    ///
    /// The route returns `401` for missing or invalid credentials and `403` for a missing grant or scope.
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
