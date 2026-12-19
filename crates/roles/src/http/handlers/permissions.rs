//! Discovery of the permission keys declared by the installed packages.

use std::convert::identity;

use laravel::{
    http::Json,
    pagination::{self, Paginator},
};

use kernel::api_errors::ApiError;
use kernel::pagination::{Page, PageSchema};

use crate::{ManageRoles, PermissionCatalog, permit::AuthorizedUser};

/// The host's permission catalog, visible to accounts with `roles.manage`.
pub(crate) struct Permissions;

#[api_docs_macros::documented(operations)]
impl Permissions {
    /// List permission keys.
    ///
    /// `GET /api/permissions` returns up to 15 permission keys in lexical order in `data`.
    /// Follow `next_page_url` or request `?page=2` to continue.
    ///
    /// Requires `roles.manage` on the account and, for bearer requests, in the token's scopes.
    /// The catalog lists all keys available when creating or editing a role.
    /// It includes keys the caller cannot exercise with their own roles or token.
    /// The workspace application returns these keys on the first page.
    /// This excerpt omits the links and other pagination fields.
    ///
    /// ```json
    /// {
    ///   "data": ["roles.grant", "roles.manage", "users.invite", "users.list"],
    ///   "current_page": 1, "per_page": 15, "total": 4
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// The route returns `401` for missing or invalid credentials and `403` for a missing grant or scope.
    #[utoipa::path(
        get, path = "/api/permissions", tag = "Roles",
        operation_id = "listPermissions",
        summary = "List permission keys",
        description = "Use the keys in `data` to fill the `permissions` array when creating or editing a role. \
            The catalog includes permissions your account may lack.\n\n\
            Requires `roles.manage`. Follow `next_page_url` to read the next page.",
        params(("page" = Option<u64>, Query, description = "One-based page number (default 1)")),
        security(("session" = []), ("bearer" = [])),
        responses(
            (status = 200, description = "Up to 15 permission keys in alphabetical order.", body = PageSchema<String>,
                example = json!(PageSchema::example("/api/permissions", vec![
                    "roles.grant", "roles.manage", "users.invite", "users.list"
                ]))),
            (status = 401, description = "Authentication required",
                body = ApiError, example = json!(ApiError::UNAUTHORIZED)),
            (status = 403, description = "The account or bearer token lacks `roles.manage`.",
                body = ApiError, example = json!(ApiError::PERMISSION_DENIED)),
        )
    )]
    pub(crate) async fn index<U, R>(
        _: AuthorizedUser<U, ManageRoles, R>,
    ) -> laravel::Result<Json<Paginator<&'static str>>> {
        let config = laravel::config();
        let keys = config.section::<PermissionCatalog>().keys();

        Page::from_items(pagination::current_page(), keys)
            .into_json(identity)
            .await
    }
}
