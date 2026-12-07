//! Discovery of the permission keys declared by the installed packages.

use std::{
    future::{Ready, ready},
    marker::PhantomData,
};

use laravel::{auth::Authenticatable, http::Json, str::Ulid};

use crate::{
    ManageRoles, PermissionCatalog, http::authorized::AuthorizedUser, repository::RolesRepository, service::Service,
};

/// The host's permission catalog, visible to accounts with `roles.manage`.
pub(crate) struct Permissions<U, S>(PhantomData<(U, S)>);

impl<U: Authenticatable<Id = Ulid>, R: RolesRepository> Permissions<U, Service<R>> {
    /// `GET /api/permissions` returns `200` with a sorted JSON array of permission keys.
    ///
    /// Requires a signed-in account with `roles.manage`. The installed packages
    /// declare which keys can be selected when [creating or editing a role](super::Roles).
    /// The workspace application declares these keys.
    ///
    /// ```json
    /// ["roles.grant", "roles.manage", "users.invite", "users.list"]
    /// ```
    ///
    /// # Errors
    ///
    /// The route returns `401` for guests or `403` without permission.
    pub(crate) fn index(_: AuthorizedUser<U, ManageRoles, R>) -> Ready<Json<Vec<&'static str>>> {
        ready(Json(laravel::config().section::<PermissionCatalog>().keys().collect()))
    }
}
